"""Debugger-style views that never stop the target on their own: thread locations from pidin,
host-side symbolization, and host gdb on core files. snapshot_backtrace is the one opt-in tool
with target side effects (dumper pauses the process and writes a core file).

Host tools run with a fixed argv (no shell), a minimal environment, and only paths the owner
configured or this module created. Module names from the target are checked against a strict
pattern and must resolve inside a configured symbols directory."""

import asyncio
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import asyncssh

from .config import SymbolConfig, TargetProfile
from .errors import ToolFailure
from .parsers import parse_processes
from .policy import remote_path, safe_text
from .reports import (
    Mapping,
    hex_address,
    locate,
    parse_addr2line,
    parse_gdb_backtraces,
    parse_maps,
    parse_regs,
    parse_threads,
)
from .schemas import (
    CoreAnalysisArgs,
    CoreAnalysisData,
    Envelope,
    FrameVariablesArgs,
    FrameVariablesData,
    LocationData,
    Missing,
    SnapshotArgs,
    SnapshotData,
    ThreadBacktrace,
    ThreadLocation,
    ThreadLocationArgs,
    Variable,
)
from .tools import _PERMISSION, Record, command_warnings, query, result_for
from .transport import Command, Files, Session

_MODULE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}")
HOST_OUTPUT_LIMIT = 1024 * 1024
HOST_TIMEOUT_S = 40.0
CORE_LIMIT = 256 * 1024 * 1024
CORE_CHUNK = 256 * 1024
GDB_FRAMES = 32
BOGUS_ADDRESS = "0xffffffffffffffff"


def find_binary(symbols: SymbolConfig | None, name: str | None) -> Path | None:
    """A regular file called `name` directly inside a configured symbols directory."""
    if symbols is None or name is None:
        return None
    base = PurePosixPath(name).name
    if not _MODULE.fullmatch(base):
        return None
    for directory in symbols.dirs:
        root = Path(directory).resolve()
        candidate = (root / base).resolve()
        if candidate.parent == root and candidate.is_file():
            return candidate
    return None


def host_env(symbols: SymbolConfig | None, cwd: str | None) -> dict[str, str]:
    """A minimal environment: no inherited secrets, only what the SDK tools need."""
    home = cwd or tempfile.gettempdir()
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": home, "XDG_CACHE_HOME": home}
    for key, configured in (
        ("QNX_HOST", symbols.qnx_host if symbols else None),
        ("QNX_TARGET", symbols.qnx_target if symbols else None),
    ):
        value = configured or os.environ.get(key)
        if value:
            env[key] = value
    return env


async def run_host(
    argv: list[str], cwd: str | None = None, symbols: SymbolConfig | None = None
) -> str:
    """Run a configured host tool without a shell; output is capped and decoded leniently."""
    env = host_env(symbols, cwd)
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=cwd,
            env=env,
        )
    except OSError:
        raise ToolFailure("configuration_error", "A configured host tool could not start") from None
    try:
        async with asyncio.timeout(HOST_TIMEOUT_S):
            assert proc.stdout is not None
            data = bytearray()
            # Keep reading to EOF so the tool never blocks on a full pipe; keep the first part.
            while chunk := await proc.stdout.read(64 * 1024):
                data.extend(chunk[: max(0, HOST_OUTPUT_LIMIT - len(data))])
            await proc.wait()
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise ToolFailure("timeout", "A host symbolization tool exceeded its deadline") from None
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    return bytes(data).decode("utf-8", "replace")


async def symbolize(
    symbols: SymbolConfig | None, module: str, offsets: list[int]
) -> list[tuple[str | None, str | None, int | None]] | None:
    """addr2line on a module's file-relative offsets, or None without a tool or a binary."""
    if symbols is None or symbols.addr2line is None or not offsets:
        return None
    binary = find_binary(symbols, module)
    if binary is None:
        return None
    text = await run_host(
        [symbols.addr2line, "-f", "-C", "-e", str(binary), *(f"0x{o:x}" for o in offsets)],
        symbols=symbols,
    )
    return parse_addr2line(text, len(offsets))


async def resolve_pid(session: Session, args: ThreadLocationArgs, record: Record) -> int:
    if args.pid is not None:
        return args.pid
    raw = await query(session, Command.PROCESSES, record)
    processes, _ = parse_processes(raw.stdout)
    matches = sorted({p.pid for p in processes if PurePosixPath(p.executable).name == args.name})
    if not matches:
        raise ToolFailure("process_not_found", "No visible process has this name")
    if len(matches) > 1:
        raise ToolFailure(
            "ambiguous_name",
            "Several visible processes have this name; pass one PID: "
            + ", ".join(map(str, matches[:20])),
        )
    return matches[0]


async def thread_locations(
    profile: TargetProfile, session: Session, args: ThreadLocationArgs, record: Record
) -> Envelope[LocationData]:
    pid = await resolve_pid(session, args, record)
    raw_threads = await query(session, Command.PROCESS_THREADS, record, pid=pid)
    executable, threads, notes = parse_threads(raw_threads.stdout, pid)
    if not threads:
        if _PERMISSION.search(raw_threads.stderr):
            raise ToolFailure("permission_denied", "This process is not visible to the account")
        raise ToolFailure("process_not_found", "No visible process has this PID")
    raw_regs = await query(session, Command.PROCESS_REGS, record, pid=pid)
    regs, reg_notes = parse_regs(raw_regs.stdout, pid)
    notes.update(reg_notes)
    raw_maps = await query(session, Command.PROCESS_MAPS, record, pid=pid)
    maps = parse_maps(raw_maps.stdout)
    warnings = (
        command_warnings(raw_threads) + command_warnings(raw_regs) + command_warnings(raw_maps)
    )
    missing: list[Missing] = []
    if not regs:
        warnings.append("pidin printed no registers for this process to this account")
        missing.append(
            Missing(reason="permission_denied", scope="registers of this process's threads")
        )
    by_tid = {t.tid: t for t in threads}
    located: list[ThreadLocation] = []
    wanted: dict[str, list[int]] = {}
    for r in regs:
        thread = by_tid.get(r.tid)
        module = locate(r.ip, maps) if r.ip is not None else None
        location = ThreadLocation(
            tid=r.tid,
            state=thread.state if thread else None,
            priority=thread.priority if thread else None,
            ip=hex_address(r.ip) or "unknown",
            sp=hex_address(r.sp),
        )
        if module is not None and module.name is not None and r.ip is not None:
            offset = r.ip - module.base
            location.module = module.name
            location.module_base = hex_address(module.base)
            location.module_offset = hex_address(offset)
            wanted.setdefault(module.name, []).append(offset)
        located.append(location)
    symbolized = False
    for module_name, offsets in wanted.items():
        resolved = await symbolize(profile.symbols, module_name, sorted(set(offsets)))
        if resolved is None:
            continue
        table = dict(zip(sorted(set(offsets)), resolved, strict=True))
        for location in located:
            if location.module == module_name and location.module_offset is not None:
                function, source, line = table[int(location.module_offset, 16)]
                location.function, location.source, location.line = function, source, line
                symbolized |= function is not None
    if profile.symbols is None or profile.symbols.addr2line is None:
        warnings.append("No host symbolization is configured; addresses are raw")
    elif wanted and not symbolized:
        warnings.append("No module of this process was found in the symbols directories")
    if maps and not wanted:
        warnings.append("No instruction pointer fell inside a named module mapping")
    warnings.extend(f"{n} {note}" for note, n in sorted(notes.items()))
    return result_for(
        profile,
        LocationData(pid=pid, executable=executable or "", threads=located, symbolized=symbolized),
        warnings,
        raw_threads.truncated or raw_regs.truncated or raw_maps.truncated,
        missing,
    )


async def fetch(files: Files, path: str, size: int, destination: Path) -> None:
    """Copy a target file of known size to a new private host file, in bounded chunks."""
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        offset = 0
        while offset < size:
            chunk = await files.read(path, offset, min(CORE_CHUNK, size - offset))
            if not chunk:
                raise ToolFailure("target_error", "Core file shrank while it was copied")
            out.write(chunk)
            offset += len(chunk)


def gdb_argv(
    gdb: str,
    symbols: SymbolConfig,
    core: Path,
    executable: Path | None,
    modules: list[tuple[Path, int]],
) -> list[str]:
    """A fixed gdb batch: no init files, no auto-loaded scripts, no debuginfod, no arguments
    printed, then one backtrace per thread. Module bases come from pidin mem when known."""
    argv = [
        gdb,
        "-nx",
        "-nh",
        "-batch",
        "-iex",
        "set auto-load off",
        "-iex",
        "set debuginfod enabled off",
        "-iex",
        "set solib-search-path " + ":".join(symbols.dirs),
        "-ex",
        "set print frame-arguments none",
        "-ex",
        "set pagination off",
    ]
    if modules:
        for path, base in modules:
            argv += ["-ex", f"add-symbol-file {path} -o 0x{base:x}"]
    elif executable is not None:
        argv += ["-ex", f"file {executable}"]
    argv += ["-ex", f"core-file {core}", "-ex", f"thread apply all bt {GDB_FRAMES}"]
    return argv


_SIGNAL = re.compile(r"Program terminated with signal (SIG[A-Z0-9]{1,12}), ([^\n]{0,80})")


def clean_frames(threads: list[ThreadBacktrace]) -> int:
    """Drop the 0xffff... frames gdb prints when the stack memory is not in the core."""
    dropped = 0
    for thread in threads:
        kept = [f for f in thread.frames if f.address != BOGUS_ADDRESS]
        dropped += len(thread.frames) - len(kept)
        thread.frames = kept
    return dropped


async def copy_core(
    files: Files, directory: str, name: str, record: Record
) -> tuple[str, int, Path, tempfile.TemporaryDirectory[str]]:
    path = remote_path(f"{directory}/{name}")
    entry = await files.lstat(str(path))
    if entry.kind != "file" or entry.size is None:
        raise ToolFailure("path_denied", "The core must be a regular file")
    if entry.size > CORE_LIMIT:
        raise ToolFailure("too_large", f"Core file exceeds {CORE_LIMIT // 2**20} MiB")
    if remote_path(await files.realpath(str(path))) != path:
        raise ToolFailure("path_denied", "The core path is not canonical")
    scratch = tempfile.TemporaryDirectory(prefix="runtimelens-core-")
    local = Path(scratch.name) / "target.core"
    record("sftp_fetch_core", bytes=entry.size)
    try:
        await fetch(files, str(path), entry.size, local)
    except BaseException:
        scratch.cleanup()
        raise
    return str(path), entry.size, local, scratch


async def run_gdb(
    profile: TargetProfile,
    local: Path,
    executable: Path | None,
    modules: list[tuple[Path, int]],
    record: Record,
) -> tuple[list[ThreadBacktrace], str | None, list[str], list[Missing]]:
    symbols = profile.symbols
    assert symbols is not None and symbols.gdb is not None
    record("host_gdb", modules=len(modules))
    text = await run_host(
        gdb_argv(symbols.gdb, symbols, local, executable, modules),
        cwd=str(local.parent),
        symbols=symbols,
    )
    threads, notes = parse_gdb_backtraces(text)
    warnings = [f"{n} {note}" for note, n in sorted(notes.items())]
    missing: list[Missing] = []
    if dropped := clean_frames(threads):
        missing.append(
            Missing(
                reason="permission_denied",
                scope=f"{dropped} deeper frames: the core holds no stack memory past the first "
                "frame (a non-root dumper cannot read it)",
            )
        )
        warnings.append(
            f"{dropped} frames dropped: the core holds no readable stack memory past the "
            "first frame (seen with a non-root dumper)"
        )
    if not threads:
        warnings.append("gdb printed no thread backtraces for this core")
        missing.append(Missing(reason="not_found", scope="thread backtraces in this core"))
    signal = _SIGNAL.search(text)
    found = f"{signal[1]}, {signal[2].rstrip('.')}" if signal else None
    return threads, found, warnings, missing


async def analyze_core(
    profile: TargetProfile, session: Session, args: CoreAnalysisArgs, record: Record
) -> Envelope[CoreAnalysisData]:
    if args.location == "snapshots":
        if profile.snapshot_dir is None:
            raise ToolFailure("configuration_error", "This profile names no snapshot_dir")
        directory = profile.snapshot_dir
    else:
        directory = profile.dump_dir
    name = args.executable or re.sub(r"(-\d{1,10})?\.core$", "", args.core)
    binary = find_binary(profile.symbols, name)
    async with session.files() as files:
        path, size, local, scratch = await copy_core(files, directory, args.core, record)
    with scratch:
        threads, signal, warnings, missing = await run_gdb(profile, local, binary, [], record)
    if binary is None:
        warnings.append("The executable was not found in the symbols directories")
    warnings.append("The core was copied to a private host temp directory and deleted after")
    return result_for(
        profile,
        CoreAnalysisData(
            core=path,
            core_bytes=size,
            executable=safe_text(name),
            symbol_file=binary.name if binary else None,
            signal=signal,
            threads=threads,
        ),
        warnings,
        missing=missing,
    )


def safety_prefix(gdb: str, symbols: SymbolConfig) -> list[str]:
    """The flags every gdb run starts with: no init files, no auto-loaded scripts, no
    debuginfod, batch mode."""
    return [
        gdb,
        "-nx",
        "-nh",
        "-batch",
        "-iex",
        "set auto-load off",
        "-iex",
        "set debuginfod enabled off",
        "-iex",
        "set solib-search-path " + ":".join(symbols.dirs),
        "-ex",
        "set pagination off",
    ]


MARKS = ("@@RL-FRAME@@", "@@RL-ARGS@@", "@@RL-LOCALS@@", "@@RL-STACK@@", "@@RL-END@@")
VARIABLE_LIMIT = 100
VALUE_LIMIT = 512
_VARIABLE = re.compile(r"([A-Za-z_][A-Za-z0-9_:<>]{0,127}) = (.*)")


def frame_argv(
    gdb: str,
    symbols: SymbolConfig,
    core: Path,
    executable: Path | None,
    frame: int,
    thread: int | None,
    modules: list[tuple[Path, int]] | None = None,
) -> list[str]:
    """A fixed batch: values are printed with small limits, then one frame's arguments and
    locals between marker lines. Only the two validated integers are formatted in."""
    argv = safety_prefix(gdb, symbols) + [
        "-ex",
        "set print elements 64",
        "-ex",
        "set print repeats 8",
        "-ex",
        "set print max-depth 3",
        "-ex",
        "set max-value-size 65536",
    ]
    if modules:
        for path, base in modules:
            argv += ["-ex", f"add-symbol-file {path} -o 0x{base:x}"]
    elif executable is not None:
        argv += ["-ex", f"file {executable}"]
    argv += ["-ex", f"core-file {core}"]
    if thread is not None:
        argv += ["-ex", f"thread {int(thread)}"]
    argv += ["-ex", f"echo {MARKS[0]}\\n", "-ex", f"frame {int(frame)}"]
    argv += ["-ex", f"echo {MARKS[1]}\\n", "-ex", "info args"]
    argv += ["-ex", f"echo {MARKS[2]}\\n", "-ex", "info locals"]
    argv += ["-ex", f"echo {MARKS[3]}\\n", "-ex", "x/4gx $sp"]
    argv += ["-ex", f"echo {MARKS[4]}\\n"]
    return argv


def parse_variables(text: str, notes: list[str]) -> list[Variable] | None:
    """`name = value` lines; a value that spans lines is joined. A gdb message such as
    "No locals." or "No symbol table info available." goes to notes and returns None."""
    variables: list[Variable] = []
    for line in text.split("\n"):
        if not line.strip():
            continue
        if m := _VARIABLE.fullmatch(line):
            if len(variables) < VARIABLE_LIMIT:
                variables.append(Variable(name=m[1], value=safe_text(m[2][:VALUE_LIMIT])))
            continue
        if variables and line[:1] in (" ", "}"):
            last = variables[-1]
            last.value = safe_text((last.value + " " + line.strip())[:VALUE_LIMIT])
            continue
        notes.append(safe_text(line.strip()[:200]))
    if not variables and notes:
        return None
    return variables


@dataclass
class FrameOutput:
    frame_line: str | None = None
    arguments: list[Variable] | None = None
    local_vars: list[Variable] | None = None
    # False when the words at the stack pointer read as all ones: the core holds no stack
    # memory there, and gdb shows fill bytes as values.
    stack_readable: bool | None = None
    thread_missing: bool = False
    notes: list[str] = field(default_factory=list)


_WORD = re.compile(r"0x[0-9a-fA-F]{1,16}")


def parse_frame_output(text: str) -> FrameOutput:
    out = FrameOutput()
    positions = [text.find(mark) for mark in MARKS]
    if any(p == -1 for p in positions) or positions != sorted(positions):
        out.notes.append("gdb did not reach the end of the fixed command list")
        return out
    parts = [text[positions[i] + len(MARKS[i]) : positions[i + 1]] for i in range(len(MARKS) - 1)]
    head, (frame_part, args_part, locals_part, stack_part) = text[: positions[0]], parts
    for line in head.split("\n"):
        if re.search(r"Invalid thread ID|Unknown thread", line):
            out.thread_missing = True
            out.notes.append(safe_text(line.strip()[:200]))
    for line in frame_part.split("\n"):
        if line.startswith("#"):
            out.frame_line = safe_text(line.strip()[:300])
        elif re.match(r"\d+\t", line):
            continue  # gdb echoes the source line from the host's source files
        elif line.strip():
            out.notes.append(safe_text(line.strip()[:200]))
    if out.frame_line is not None and not out.thread_missing:
        # gdb keeps the previous frame when `frame N` fails; its values would be the wrong ones.
        out.arguments = parse_variables(args_part, out.notes)
        out.local_vars = parse_variables(locals_part, out.notes)
        words = [
            w for line in stack_part.split("\n") for w in _WORD.findall(line.partition(":")[2])
        ]
        if words:
            out.stack_readable = any(int(w, 16) != 2**64 - 1 for w in words)
        elif "Cannot access memory" in stack_part:
            out.stack_readable = False
    out.notes = list(dict.fromkeys(out.notes))
    return out


async def live_modules(
    profile: TargetProfile,
    session: Session,
    core: str,
    name: str,
    record: Record,
    warnings: list[str],
) -> list[tuple[Path, int]]:
    """Load bases for a `name-PID.core` whose process still runs the same executable: dumper
    as a non-root account writes no link map, so gdb needs them to place the modules."""
    m = re.fullmatch(r".+-(\d{1,10})\.core", core)
    if m is None or not 1 <= int(m[1]) <= 2**31 - 1:
        return []
    pid = int(m[1])
    try:
        raw = await query(session, Command.PROCESS_THREADS, record, pid=pid)
        executable, threads, _ = parse_threads(raw.stdout, pid)
        if not threads or PurePosixPath(executable or "").name != name:
            return []
        maps = parse_maps((await query(session, Command.PROCESS_MAPS, record, pid=pid)).stdout)
    except ToolFailure:
        return []
    modules = module_files(profile, maps)
    if modules:
        warnings.append(
            f"Module load bases were read from the running PID {pid} now; they match the core "
            "only if the process has not restarted under the same PID"
        )
    return modules


async def core_frame_variables(
    profile: TargetProfile, session: Session, args: FrameVariablesArgs, record: Record
) -> Envelope[FrameVariablesData]:
    symbols = profile.symbols
    if symbols is None or symbols.gdb is None:
        raise ToolFailure("disabled_on_target", "This target's profile names no host gdb")
    if args.location == "snapshots":
        if profile.snapshot_dir is None:
            raise ToolFailure("configuration_error", "This profile names no snapshot_dir")
        directory = profile.snapshot_dir
    else:
        directory = profile.dump_dir
    name = args.executable or re.sub(r"(-\d{1,10})?\.core$", "", args.core)
    binary = find_binary(symbols, name)
    warnings = ["The core was copied to a private host temp directory and deleted after"]
    modules: list[tuple[Path, int]] = []
    if args.location == "snapshots":
        modules = await live_modules(profile, session, args.core, name, record, warnings)
    async with session.files() as files:
        path, size, local, scratch = await copy_core(files, directory, args.core, record)
    with scratch:
        record("host_gdb_frame", frame=args.frame, thread=args.thread, modules=len(modules))
        text = await run_host(
            frame_argv(symbols.gdb, symbols, local, binary, args.frame, args.thread, modules),
            cwd=str(local.parent),
            symbols=symbols,
        )
    parsed = parse_frame_output(text)
    if parsed.thread_missing:
        raise ToolFailure("thread_not_found", "The core has no thread with this gdb number")
    arguments, local_vars, notes = parsed.arguments, parsed.local_vars, parsed.notes
    missing: list[Missing] = []
    if binary is None and not modules:
        warnings.append("The executable was not found in the symbols directories")
    if parsed.frame_line is None:
        missing.append(
            Missing(reason="not_found", scope=f"frame {args.frame} in the selected thread")
        )
    else:
        for kind, values in (("arguments", arguments), ("locals", local_vars)):
            if values is None:
                missing.append(
                    Missing(
                        reason="unsupported_on_target"
                        if any("symbol table" in n for n in notes)
                        else "not_found",
                        scope=f"{kind} of frame {args.frame}: " + "; ".join(notes[:3]),
                    )
                )
    if parsed.stack_readable is False:
        missing.append(
            Missing(
                reason="permission_denied",
                scope="stack memory at this frame: the core holds none (a non-root dumper "
                "cannot read it), so stack-held values shown are fill bytes",
            )
        )
        warnings.append(
            "The core holds no stack memory at this frame (it reads as all ones, seen with a "
            "non-root dumper): values kept on the stack are fill bytes, not the program's values"
        )
    elif any("Cannot access memory" in v.value for v in (arguments or []) + (local_vars or [])):
        warnings.append(
            "Some values were not readable: the core holds no memory at their address (seen "
            "with a non-root dumper)"
        )
    return result_for(
        profile,
        FrameVariablesData(
            core=path,
            executable=safe_text(name),
            symbol_file=binary.name if binary else None,
            thread=args.thread,
            frame=args.frame,
            frame_line=parsed.frame_line,
            arguments=arguments,
            locals=local_vars,
            stack_readable=parsed.stack_readable,
            gdb_notes=notes,
        ),
        warnings,
        missing=missing,
    )


def module_files(profile: TargetProfile, maps: list[Mapping]) -> list[tuple[Path, int]]:
    """Each named mapping whose binary is in a symbols directory, with its load base. Only
    the first (lowest) mapping of a name is its load base."""
    seen: set[str] = set()
    out = []
    for item in maps:
        if item.name is None or item.name in seen:
            continue
        seen.add(item.name)
        if path := find_binary(profile.symbols, item.name):
            out.append((path, item.base))
    return out


async def snapshot_backtrace(
    profile: TargetProfile, session: Session, args: SnapshotArgs, record: Record
) -> Envelope[SnapshotData]:
    if not profile.allow_snapshots or profile.snapshot_dir is None:
        raise ToolFailure("disabled_on_target", "This target's profile does not allow snapshots")
    raw_threads = await query(session, Command.PROCESS_THREADS, record, pid=args.pid)
    executable, threads, _ = parse_threads(raw_threads.stdout, args.pid)
    if not threads:
        if _PERMISSION.search(raw_threads.stderr):
            raise ToolFailure("permission_denied", "This process is not visible to the account")
        raise ToolFailure("process_not_found", "No visible process has this PID")
    maps = parse_maps((await query(session, Command.PROCESS_MAPS, record, pid=args.pid)).stdout)
    dumped = await query(session, Command.SNAPSHOT, record, pid=args.pid)
    warnings = command_warnings(dumped)
    suffix = f"-{args.pid}.core"
    async with session.files() as files:
        try:
            listing, _ = await files.listdir(profile.snapshot_dir, 2000)
        except asyncssh.SFTPPermissionDenied:
            raise ToolFailure("permission_denied", "snapshot_dir is not readable") from None
        cores = [(e.mtime or 0, n) for n, e in listing if n.endswith(suffix) and e.kind == "file"]
        if not cores:
            if _PERMISSION.search(dumped.stderr):
                raise ToolFailure("permission_denied", "dumper could not dump this process")
            raise ToolFailure("target_error", "dumper wrote no core file for this PID")
        name = max(cores)[1]
        if not _MODULE.fullmatch(name):
            raise ToolFailure("path_denied", "Unexpected core file name")
        path, size, local, scratch = await copy_core(files, profile.snapshot_dir, name, record)
    with scratch:
        modules = module_files(profile, maps)
        backtraces, _, gdb_warnings, missing = await run_gdb(profile, local, None, modules, record)
    warnings.extend(gdb_warnings)
    if not modules:
        warnings.append("No mapped module was found in the symbols directories")
    exe_name = PurePosixPath(executable or "").name
    symbol = find_binary(profile.symbols, exe_name)
    return result_for(
        profile,
        SnapshotData(
            pid=args.pid,
            executable=executable or "",
            core_path=path,
            core_bytes=size,
            side_effects=[
                "dumper paused the process while it wrote the core",
                f"the core file stays on the target at {path}; remove it there when done",
                "the host copy was deleted after gdb read it",
            ],
            symbol_file=symbol.name if symbol else None,
            threads=backtraces,
        ),
        warnings,
        missing=missing,
    )
