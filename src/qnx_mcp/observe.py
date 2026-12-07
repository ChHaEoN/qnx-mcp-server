"""Observation tools beyond the first four: CPU, memory, one process, network, cores, mounts.

Each runs only fixed `Command` members (a PID is the one parameter, a validated int), parses
target output as data and returns the common envelope."""

import asyncio
import time
from collections import Counter

import asyncssh

from .config import TargetProfile
from .errors import ToolFailure
from .parsers import parse_info
from .policy import safe_text
from .reports import (
    TimeRow,
    parse_arguments,
    parse_df,
    parse_fds,
    parse_ifconfig,
    parse_memory,
    parse_mounts,
    parse_routes,
    parse_sockets,
    parse_thread_times,
    parse_threads,
)
from .schemas import (
    CoreDumpArgs,
    CoreDumpData,
    CoreFile,
    CpuArgs,
    CpuData,
    DirectoryEntry,
    Envelope,
    FilesystemUsage,
    Memory,
    MemoryArgs,
    MemoryData,
    Missing,
    MountArgs,
    MountData,
    NetworkArgs,
    NetworkData,
    ProcessCpu,
    ProcessDetailArgs,
    ProcessDetailData,
    ProcessMemory,
    ThreadCpu,
    ThreadRef,
)
from .tools import (
    _PERMISSION,
    Record,
    command_warnings,
    failure_gap,
    output_cut,
    permission_gap,
    query,
    result_for,
)
from .transport import Command, CommandResult, Session

DIRECTORY_SCAN_LIMIT = 2000
# Indirections so tests can run the sampling window without waiting.
clock = time.monotonic
pause = asyncio.sleep
DEV_LIMIT = 500


def note_warnings(notes: Counter[str]) -> list[str]:
    return [f"{n} {note}" for note, n in sorted(notes.items())]


async def cpu_count(session: Session, record: Record) -> tuple[int | None, Memory]:
    """Best effort: `pidin info` for CPU count and system memory; None when unavailable."""
    try:
        info = await query(session, Command.INFO, record)
    except ToolFailure:
        return None, Memory()
    count, _, memory = parse_info(info.stdout)
    return count, memory


def percent(seconds: float, window: float) -> float:
    return round(100.0 * seconds / window, 1) if window > 0 else 0.0


async def cpu_usage(
    profile: TargetProfile, session: Session, args: CpuArgs, record: Record
) -> Envelope[CpuData]:
    first = await query(session, Command.THREAD_TIMES, record)
    start = clock()
    record("sample_wait", duration_s=args.duration_s)
    await pause(args.duration_s)
    second = await query(session, Command.THREAD_TIMES, record)
    window = clock() - start
    before, notes = parse_thread_times(first.stdout)
    after, later = parse_thread_times(second.stdout)
    notes.update(later)
    cpus, _ = await cpu_count(session, record)
    warnings = command_warnings(first) + command_warnings(second) + note_warnings(notes)
    if not after and _PERMISSION.search(second.stderr):
        raise ToolFailure("permission_denied", "No pidin thread rows were visible to this account")
    threads: list[ThreadCpu] = []
    changed = len(set(before) ^ set(after))
    for key, row in after.items():
        old: TimeRow | None = before.get(key)
        if old is None or old.executable != row.executable or row.seconds < old.seconds:
            continue
        if args.pid is not None and key[0] != args.pid:
            continue
        delta = row.seconds - old.seconds
        threads.append(
            ThreadCpu(
                pid=key[0],
                tid=key[1],
                executable=row.executable,
                state=row.state,
                priority=row.priority,
                last_cpu=row.last_cpu,
                cpu_seconds=round(delta, 3),
                percent_of_one_cpu=percent(delta, window),
            )
        )
    by_pid: dict[int, list[ThreadCpu]] = {}
    for thread in threads:
        by_pid.setdefault(thread.pid, []).append(thread)
    processes = [
        ProcessCpu(
            pid=pid,
            executable=rows[0].executable,
            threads=len(rows),
            cpu_seconds=round(sum(t.cpu_seconds for t in rows), 3),
            percent_of_one_cpu=percent(sum(t.cpu_seconds for t in rows), window),
            percent_of_system=percent(sum(t.cpu_seconds for t in rows), window * cpus)
            if cpus
            else None,
        )
        for pid, rows in by_pid.items()
    ]
    processes.sort(key=lambda p: (-p.cpu_seconds, p.pid))
    threads.sort(key=lambda t: (-t.cpu_seconds, t.pid, t.tid))
    ready = [
        ThreadRef(pid=t.pid, tid=t.tid)
        for t in threads
        if t.state.removesuffix("?") == "READY" and t.percent_of_one_cpu < 1.0
    ]
    missing = permission_gap(second, "threads of processes this account may not inspect")
    missing += output_cut(first, "first pidin reading") + output_cut(second, "second reading")
    if args.pid is not None and not threads:
        warnings.append("No visible thread of this PID was present in both readings")
        missing.append(
            Missing(reason="not_found", scope="threads of this PID present in both readings")
        )
    if cpus is None:
        missing.append(Missing(reason="unsupported_on_target", scope="CPU count from pidin info"))
    warnings.append(
        "Only threads visible to the SSH account are included; CPU time has 1 ms resolution"
    )
    capped = len(processes) > args.limit or len(threads) > args.limit
    if capped:
        warnings.append("Top-N limit applied; raise limit or filter by pid for more")
        missing.append(Missing(reason="truncated", scope="processes and threads beyond limit"))
    return result_for(
        profile,
        CpuData(
            window_s=round(window, 3),
            cpu_count=cpus,
            processes=processes[: args.limit],
            threads=threads[: args.limit],
            ready_without_cpu=ready[: args.limit],
            threads_seen=len(after),
            started_or_exited=changed,
        ),
        warnings,
        first.truncated or second.truncated or capped,
        missing,
    )


async def memory_usage(
    profile: TargetProfile, session: Session, args: MemoryArgs, record: Record
) -> Envelope[MemoryData]:
    raw = await query(session, Command.MEMORY, record)
    rows, notes = parse_memory(raw.stdout)
    _, system = await cpu_count(session, record)
    warnings = command_warnings(raw) + note_warnings(notes)
    if not rows and _PERMISSION.search(raw.stderr):
        raise ToolFailure("permission_denied", "No pidin memory rows were visible to this account")
    processes = [
        ProcessMemory(
            pid=pid,
            executable=row.executable,
            threads=row.threads,
            code_bytes=row.code,
            data_bytes=row.data,
            stack_bytes=row.stack,
        )
        for pid, row in rows.items()
        if args.pid is None or pid == args.pid
    ]

    def key(p: ProcessMemory) -> int:
        parts = {"code": p.code_bytes, "data": p.data_bytes, "stack": p.stack_bytes}
        if args.sort == "total":
            return sum(v or 0 for v in parts.values())
        return parts[args.sort] or 0

    processes.sort(key=lambda p: (-key(p), p.pid))
    missing = permission_gap(raw, "processes this account may not inspect")
    missing += output_cut(raw, "pidin memory table")
    if args.pid is not None and not processes:
        missing.append(
            Missing(reason="not_found", scope="an account-visible process with this PID")
        )
    if system.total_bytes is None:
        missing.append(
            Missing(reason="unsupported_on_target", scope="system memory from pidin info")
        )
        warnings.append("System free/total memory was unavailable from pidin info")
    warnings.append(
        "Sizes are pidin's per-process code, data and stack figures, rounded to K or M; shared "
        "libraries count toward every process that maps them"
    )
    capped = len(processes) > args.limit
    if capped:
        warnings.append("Top-N limit applied; raise limit or filter by pid for more")
        missing.append(Missing(reason="truncated", scope="processes beyond limit"))
    return result_for(
        profile,
        MemoryData(
            system=system,
            sort=args.sort,
            processes=processes[: args.limit],
            processes_seen=len(rows),
        ),
        warnings,
        raw.truncated or capped,
        missing,
    )


def missing_process(result: CommandResult) -> ToolFailure:
    if _PERMISSION.search(result.stderr):
        return ToolFailure("permission_denied", "This process is not visible to the SSH account")
    return ToolFailure("process_not_found", "No visible process has this PID")


async def process_detail(
    profile: TargetProfile, session: Session, args: ProcessDetailArgs, record: Record
) -> Envelope[ProcessDetailData]:
    raw_threads = await query(session, Command.PROCESS_THREADS, record, pid=args.pid)
    executable, threads, notes = parse_threads(raw_threads.stdout, args.pid)
    if not threads:
        raise missing_process(raw_threads)
    raw_args = await query(session, Command.PROCESS_ARGS, record, pid=args.pid)
    raw_fds = await query(session, Command.PROCESS_FDS, record, pid=args.pid)
    arguments = parse_arguments(raw_args.stdout, args.pid)
    _, fds, fd_notes = parse_fds(raw_fds.stdout, args.pid)
    notes.update(fd_notes)
    warnings = (
        command_warnings(raw_threads)
        + command_warnings(raw_args)
        + command_warnings(raw_fds)
        + note_warnings(notes)
    )
    missing = [
        Missing(
            reason="permission_denied",
            scope="channels and timers: pidin lists none without read access to "
            "/proc/PID/as, which the validated non-root account lacks even for its own "
            "processes; RECEIVE threads still show their channel",
        )
    ]
    missing += permission_gap(raw_fds, "file descriptors")
    for result, scope in ((raw_threads, "threads"), (raw_args, "arguments"), (raw_fds, "fds")):
        missing += output_cut(result, scope)
    if arguments is None:
        warnings.append("Arguments were not visible for this process")
        missing.append(Missing(reason="permission_denied", scope="arguments of this process"))
    return result_for(
        profile,
        ProcessDetailData(
            pid=args.pid,
            executable=executable or "",
            arguments=arguments,
            threads=threads,
            fds=fds,
            not_collected=[
                "environment: never read, it can hold secrets",
                "channels and timers: pidin lists none for a non-root account on the "
                "validated guest; RECEIVE threads still show their channel",
            ],
        ),
        warnings,
        raw_threads.truncated or raw_args.truncated or raw_fds.truncated,
        missing,
    )


async def network_status(
    profile: TargetProfile, session: Session, args: NetworkArgs, record: Record
) -> Envelope[NetworkData]:
    warnings: list[str] = []
    truncated = False
    outputs: dict[Command, str] = {}
    failures: list[ToolFailure] = []
    missing: list[Missing] = []
    for command in (Command.INTERFACES, Command.ROUTES, Command.SOCKETS):
        try:
            result = await query(session, command, record)
        except ToolFailure as exc:
            failures.append(exc)
            warnings.append(f"{command.value}: {exc.message}")
            missing.append(failure_gap(exc, command.value))
            continue
        outputs[command] = result.stdout
        warnings.extend(command_warnings(result))
        missing += permission_gap(result, command.value) + output_cut(result, command.value)
        truncated |= result.truncated
    if not outputs:
        raise failures[0]
    interfaces, notes = parse_ifconfig(outputs.get(Command.INTERFACES, ""))
    routes, route_notes = parse_routes(outputs.get(Command.ROUTES, ""))
    sockets, unix, socket_notes = parse_sockets(outputs.get(Command.SOCKETS, ""))
    notes.update(route_notes)
    notes.update(socket_notes)
    warnings.extend(note_warnings(notes))
    return result_for(
        profile,
        NetworkData(
            interfaces=interfaces,
            routes=routes,
            sockets=sockets,
            listening=sum(1 for s in sockets if s.state == "LISTEN"),
            unix_sockets=unix if args.include_unix and Command.SOCKETS in outputs else None,
        ),
        warnings,
        truncated,
        missing,
    )


async def list_core_dumps(
    profile: TargetProfile, session: Session, args: CoreDumpArgs, record: Record
) -> Envelope[CoreDumpData]:
    directory = profile.dump_dir
    record("sftp_list_dumps")
    warnings: list[str] = []
    try:
        async with session.files() as files:
            raw, more = await files.listdir(directory, DIRECTORY_SCAN_LIMIT)
    except (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath):
        warnings.append("The dump directory does not exist; dumper may not be running")
        return result_for(
            profile,
            CoreDumpData(directory=directory, readable=False, files=[], total_entries=None),
            warnings,
            missing=[Missing(reason="not_found", scope=f"the dump directory {directory}")],
        )
    except asyncssh.SFTPPermissionDenied:
        warnings.append("The dump directory is not readable by the SSH account; cores may exist")
        return result_for(
            profile,
            CoreDumpData(directory=directory, readable=False, files=[], total_entries=None),
            warnings,
            missing=[Missing(reason="permission_denied", scope=f"core files in {directory}")],
        )
    entries = [
        CoreFile(
            name=safe_text(name),
            type=entry.kind,
            size=entry.size if entry.kind == "file" else None,
            mtime_epoch_s=entry.mtime,
        )
        for name, entry in raw
    ]
    entries.sort(key=lambda e: (-(e.mtime_epoch_s or 0), e.name))
    if not entries:
        warnings.append("No core files; this does not show that dumper is running")
    if more:
        warnings.append(f"More than {DIRECTORY_SCAN_LIMIT} entries; only those read are listed")
    capped = len(entries) > args.limit
    missing = []
    if not entries:
        missing.append(Missing(reason="not_found", scope=f"core files in {directory}"))
    if more or capped:
        missing.append(Missing(reason="truncated", scope="core files beyond the limit"))
    return result_for(
        profile,
        CoreDumpData(
            directory=directory,
            readable=True,
            files=entries[: args.limit],
            total_entries=None if more else len(entries),
        ),
        warnings,
        more or capped,
        missing,
    )


async def list_mounts(
    profile: TargetProfile, session: Session, args: MountArgs, record: Record
) -> Envelope[MountData]:
    mounts_raw = await query(session, Command.MOUNTS, record)
    mounts, notes = parse_mounts(mounts_raw.stdout)
    warnings = command_warnings(mounts_raw)
    truncated = mounts_raw.truncated
    filesystems: list[FilesystemUsage] = []
    missing = output_cut(mounts_raw, "mount")
    try:
        df = await query(session, Command.DISK, record)
        filesystems, df_notes = parse_df(df.stdout)
        notes.update(df_notes)
        warnings.extend(command_warnings(df))
        truncated |= df.truncated
    except ToolFailure as exc:
        warnings.append(f"df: {exc.message}")
        missing.append(failure_gap(exc, "filesystem usage (df)"))
    dev: list[DirectoryEntry] | None = None
    if args.include_dev:
        record("sftp_list_dev")
        try:
            async with session.files() as files:
                raw, more = await files.listdir("/dev", DEV_LIMIT)
            dev = [
                DirectoryEntry(name=safe_text(name), type=entry.kind)
                for name, entry in sorted(raw, key=lambda item: item[0])
            ]
            if more:
                warnings.append(f"/dev has more than {DEV_LIMIT} names; the list is cut")
                truncated = True
                missing.append(Missing(reason="truncated", scope=f"/dev names beyond {DEV_LIMIT}"))
        except (asyncssh.Error, OSError):
            warnings.append("/dev could not be listed over SFTP by this account")
            missing.append(Missing(reason="permission_denied", scope="names under /dev"))
    warnings.extend(note_warnings(notes))
    return result_for(
        profile,
        MountData(mounts=mounts, filesystems=filesystems, dev_entries=dev),
        warnings,
        truncated,
        missing,
    )


# Configured utility names reported by system_info, paired with their profile attribute.
UTILITY_NAMES = ("uname", "pidin", "slog2info", "ifconfig", "netstat", "mount", "df", "dumper")


async def utility_presence(
    profile: TargetProfile, session: Session, record: Record
) -> dict[str, bool | None]:
    """Each configured utility path, checked by SFTP lstat: True for a regular file."""
    found: dict[str, bool | None] = {}
    record("sftp_utility_check")
    async with session.files() as files:
        for name in UTILITY_NAMES:
            path = getattr(profile.utilities, name)
            try:
                found[name] = (await files.lstat(path)).kind == "file"
            except (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath):
                found[name] = False
            except (asyncssh.Error, OSError):
                found[name] = None
    return found
