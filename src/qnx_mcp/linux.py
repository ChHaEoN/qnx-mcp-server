"""The Linux adapter: the tools that have a Linux meaning, on a profile with `os: linux`.

Over the same SSH/SFTP transport and policy as the QNX side, but most evidence is read from
/proc and /sys over SFTP and parsed on the host. Two fixed commands run, with no argument a
client chooses: `uname -srm` and `journalctl -o json` (see transport.Command). Process
environments are never read. Linux names no IPC peer, so a wait is the kernel function a
thread sleeps in (wchan) and every edge is at most "possible"."""

import asyncio
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

import asyncssh

from .config import TargetProfile
from .errors import ToolFailure
from .investigate import (
    MAX_CHAINS,
    MAX_GRAPH_EDGES,
    SNAPSHOT_CODES_SHOWN,
    SNAPSHOT_THREADS_SHOWN,
    clip,
    decode_cursor,
    encode_cursor,
    event_filters,
    query_digest,
    select,
    snapshot_processes,
)
from .linux_proc import (
    IFNAME,
    count_unix,
    interface_from,
    is_futex_wait,
    parse_cmdline,
    parse_cpuinfo,
    parse_fib_locals,
    parse_if_inet6,
    parse_ipv6_route,
    parse_journal,
    parse_meminfo,
    parse_net_dev,
    parse_route,
    parse_sockets,
    parse_stat,
    parse_uname,
    place_v4_addresses,
    thread_from,
    v4_route_rows,
)
from .schemas import (
    Capabilities,
    CaptureArgs,
    CaptureData,
    Chain,
    ChainStep,
    Envelope,
    EventArgs,
    EventData,
    EventScope,
    FileDescriptor,
    GraphEdge,
    LogArgs,
    LogData,
    LogEntry,
    Memory,
    Missing,
    NetworkArgs,
    NetworkData,
    Process,
    ProcessArgs,
    ProcessData,
    ProcessDetailArgs,
    ProcessDetailData,
    StableWait,
    SystemArgs,
    SystemData,
    Thread,
    ThreadRef,
    WaitAnalysis,
    WaitEdge,
    WaitGraphArgs,
    WaitGraphData,
)
from .tools import Record, command_warnings, query, result_for
from .transport import JOURNAL_ENTRIES, Command, Files, Session
from .workspace import LogKey, LogTally, Snapshot, Workspace, new_id

# /proc entries one call reads at most, threads it reads at most, and reads in flight.
PROC_SCAN_LIMIT = 5000
MAX_TASKS = 4000
PARALLEL_READS = 16
STAT_BYTES = 4096
CMDLINE_BYTES = 8192
NET_BYTES = 256 * 1024
MAX_FDS = 512
MAX_SOCKETS = 1000
MAX_ROUTES = 300

LIMITATIONS = [
    "Linux reports no IPC peer: a thread's wait is the kernel function it sleeps in (wchan), "
    "so no edge here is observed",
    "A futex wait (wchan futex_*) may be a mutex, a condition variable or a thread join; the "
    "kernel does not name the holder, so every other thread of the process is a possible "
    "candidate, and a futex shared between processes is not followed",
    "wchan reads 0 for threads this account may not trace and for threads not asleep",
    "Processes hidden from the SSH account (hidepid, other namespaces) cannot be followed",
    "One /proc read: tasks are read one after the other and states can change between them",
]


@dataclass
class TaskTable:
    processes: list[Process] = field(default_factory=list)
    cpu_seconds: dict[tuple[int, int], float] = field(default_factory=dict)
    notes: Counter[str] = field(default_factory=Counter)
    denied: int = 0
    truncated: bool = False

    def gaps(self) -> list[Missing]:
        gaps = []
        if self.denied:
            gaps.append(
                Missing(
                    reason="permission_denied",
                    scope=f"tasks of {self.denied} processes this account may not read",
                )
            )
        if self.truncated:
            gaps.append(
                Missing(
                    reason="truncated",
                    scope=f"/proc beyond {PROC_SCAN_LIMIT} entries or {MAX_TASKS} threads",
                )
            )
        return gaps

    def warnings(self) -> list[str]:
        return [f"{n} {note}" for note, n in sorted(self.notes.items())]


async def read_bytes(files: Files, path: str, limit: int) -> bytes:
    """A whole /proc or /sys file: they report size 0, so read up to `limit` until EOF."""
    return await files.read(path, 0, limit)


async def read_text(files: Files, path: str, limit: int = STAT_BYTES) -> str:
    return (await read_bytes(files, path, limit)).decode("utf-8", "replace")


async def read_optional(files: Files, path: str, limit: int = STAT_BYTES) -> str | None:
    try:
        return await read_text(files, path, limit)
    except (asyncssh.Error, OSError):
        return None


async def read_process(
    files: Files, pid: int, table: TaskTable, gate: asyncio.Semaphore, listed: bool
) -> Process | None:
    """One process's threads from /proc/PID/task/*/{stat,wchan}; None when it is gone. A
    PID that /proc listed and then lost exited during the read; a requested one may never
    have existed."""
    try:
        async with gate:
            names, _ = await files.listdir(f"/proc/{pid}/task", MAX_TASKS)
    except asyncssh.SFTPPermissionDenied:
        table.denied += 1
        return None
    except (asyncssh.Error, OSError):
        if listed:
            table.notes["processes exited during the read"] += 1
        return None
    tids = sorted(int(name) for name, _ in names if name.isdigit())

    async def one(tid: int) -> tuple[Thread, str, float] | None:
        base = f"/proc/{pid}/task/{tid}"
        async with gate:
            try:
                stat = parse_stat(await read_text(files, f"{base}/stat"))
            except (asyncssh.Error, OSError):
                table.notes["threads exited during the read"] += 1
                return None
            except ValueError:
                table.notes["task stat lines not parsed"] += 1
                return None
            wchan = await read_optional(files, f"{base}/wchan", 256)
        return thread_from(stat, wchan), stat.comm, stat.cpu_seconds

    rows = [row for row in await asyncio.gather(*(one(t) for t in tids)) if row is not None]
    if not rows:
        return None
    by_tid = {thread.tid: (thread, comm, cpu) for thread, comm, cpu in rows}
    executable = by_tid[pid][1] if pid in by_tid else rows[0][1]
    for thread, _, cpu in rows:
        table.cpu_seconds[(pid, thread.tid)] = cpu
    return Process(pid=pid, executable=executable, threads=[row[0] for row in rows])


async def read_tasks(session: Session, record: Record, pids: list[int] | None = None) -> TaskTable:
    """Every account-visible thread, or only those of `pids`, read from /proc over SFTP."""
    table = TaskTable()
    listed = pids is None
    record("proc_read", scope="all" if listed else "pids")
    async with session.files() as files:
        if pids is None:
            entries, more = await files.listdir("/proc", PROC_SCAN_LIMIT)
            pids = sorted(int(name) for name, e in entries if name.isdigit())
            table.truncated = more
        gate = asyncio.Semaphore(PARALLEL_READS)
        found: list[Process] = []
        threads = 0
        capped = False
        # Batches keep the thread cap meaningful without reading every process first.
        for start in range(0, len(pids), PARALLEL_READS):
            batch = pids[start : start + PARALLEL_READS]
            for proc in await asyncio.gather(
                *(read_process(files, p, table, gate, listed) for p in batch)
            ):
                if proc is None:
                    continue
                if threads + len(proc.threads) > MAX_TASKS:
                    capped = True
                    break
                threads += len(proc.threads)
                found.append(proc)
            if capped:
                table.truncated = True
                break
    table.processes = found
    return table


def linux_analysis(processes: list[Process], returned: set[tuple[int, int]]) -> WaitAnalysis:
    """Possible futex edges among the returned threads; no observed edge, no cycle."""
    edges = []
    blocked = 0
    for proc in processes:
        for thread in proc.threads:
            if (proc.pid, thread.tid) not in returned:
                continue
            if thread.state in ("S", "D"):
                blocked += 1
            if not is_futex_wait(thread):
                continue
            others = [t.tid for t in proc.threads if t.tid != thread.tid][:64]
            edges.append(
                WaitEdge(
                    source=ThreadRef(pid=proc.pid, tid=thread.tid),
                    relation="mutex",
                    target_pid=proc.pid,
                    target_visible=True,
                    candidates=others,
                    candidate_basis="possible" if others else None,
                )
            )
    return WaitAnalysis(
        blocked_threads=blocked,
        edges=edges[:300],
        limitations=LIMITATIONS,
        truncated=len(edges) > 300,
    )


def no_tasks(table: TaskTable) -> None:
    if not table.processes and table.denied:
        raise ToolFailure("permission_denied", "No /proc task was readable by this account")


# system_info ------------------------------------------------------------------------------


async def system_info(
    profile: TargetProfile, session: Session, _: SystemArgs, record: Record
) -> Envelope[SystemData]:
    uname = await query(session, Command.LINUX_UNAME, record)
    release, machine, arch = parse_uname(uname.stdout)
    if arch != profile.arch:
        raise ToolFailure(
            "unsupported_target", "Linux machine architecture does not match its profile"
        )
    warnings = command_warnings(uname)
    missing: list[Missing] = []
    cpu_count = cpu_model = None
    memory = Memory()
    utilities: dict[str, bool | None] = {}
    record("sftp_read", scope="proc_system")
    async with session.files() as files:
        cpuinfo = await read_optional(files, "/proc/cpuinfo", NET_BYTES)
        meminfo = await read_optional(files, "/proc/meminfo")
        for name in ("uname", "journalctl"):
            try:
                kind = (await files.lstat(getattr(profile.utilities, name))).kind
                utilities[name] = kind == "file"
            except (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath):
                utilities[name] = False
            except (asyncssh.Error, OSError):
                utilities[name] = None
    if cpuinfo is None:
        missing.append(Missing(reason="permission_denied", scope="CPU count from /proc/cpuinfo"))
    else:
        cpu_count, cpu_model = parse_cpuinfo(cpuinfo)
    if meminfo is None:
        missing.append(Missing(reason="permission_denied", scope="memory from /proc/meminfo"))
    else:
        memory = parse_meminfo(meminfo)
        if memory.total_bytes is None:
            warnings.append("MemTotal or MemAvailable was missing from /proc/meminfo")
    return result_for(
        profile,
        SystemData(
            os="Linux",
            release=release,
            machine=machine,
            arch=arch,
            cpu_count=cpu_count,
            cpu_model=cpu_model,
            memory=memory,
            capabilities=Capabilities(pidin=None, slog2info=None, sftp=True, utilities=utilities),
        ),
        warnings,
        uname.truncated,
        missing,
    )


# list_processes ---------------------------------------------------------------------------


async def list_processes(
    profile: TargetProfile, session: Session, args: ProcessArgs, record: Record
) -> Envelope[ProcessData]:
    table = await read_tasks(session, record, [args.pid] if args.pid is not None else None)
    if args.pid is None:
        no_tasks(table)
    warnings = table.warnings() + [
        "Only threads visible to the SSH account are included; this is not a system-wide "
        "snapshot. Executables are the kernel's 15-character task names (comm)"
    ]
    filtered: list[Process] = []
    remaining = args.limit
    capped = False
    for proc in table.processes:
        if args.name is not None and args.name not in proc.executable:
            continue
        included = proc.threads[:remaining]
        if included:
            filtered.append(proc.model_copy(update={"threads": included}))
            remaining -= len(included)
        if len(included) < len(proc.threads):
            capped = True
            break
    missing = table.gaps()
    if capped:
        warnings.append("Thread limit reached; refine the filters for more detail")
        missing.append(
            Missing(reason="truncated", scope="threads beyond limit; raise limit or filter")
        )
    if not filtered and (args.pid is not None or args.name is not None):
        missing.append(
            Missing(
                reason="not_found",
                scope="account-visible processes matching the filters",
            )
        )
    returned = {(p.pid, t.tid) for p in filtered for t in p.threads}
    stable, changed = await later_readings(session, args, filtered, record)
    if stable is not None:
        warnings.append(
            f"{args.samples} readings {args.interval_ms} ms apart; a stable wait held in every "
            "reading but may still have changed between them"
        )
    analysis = linux_analysis(table.processes, returned)
    return result_for(
        profile,
        ProcessData(
            processes=filtered,
            returned_threads=args.limit - remaining,
            permission_denied=table.denied,
            wait_analysis=analysis,
            samples=args.samples,
            stable_waits=stable,
            changed_waits=changed,
        ),
        warnings,
        table.truncated or capped or analysis.truncated,
        missing,
    )


async def later_readings(
    session: Session, args: ProcessArgs, first: list[Process], record: Record
) -> tuple[list[StableWait] | None, int | None]:
    """Re-read the returned processes; a sleeping thread (S or D) whose state and wchan are
    the same in every reading is a stable wait."""
    if args.samples == 1:
        return None, None

    def waits(processes: list[Process]) -> dict[tuple[int, int], tuple[str, str]]:
        return {
            (p.pid, t.tid): (t.state, t.blocked_on.raw)
            for p in processes
            for t in p.threads
            if t.state in ("S", "D")
        }

    candidates = waits(first)
    blocked_first = len(candidates)
    pids = [p.pid for p in first]
    for _ in range(args.samples - 1):
        await asyncio.sleep(args.interval_ms / 1000)
        seen = waits((await read_tasks(session, record, pids)).processes)
        candidates = {k: v for k, v in candidates.items() if seen.get(k) == v}
    stable = [
        StableWait(pid=pid, tid=tid, state=state, blocked=blocked)
        for (pid, tid), (state, blocked) in sorted(candidates.items())
    ]
    return stable, blocked_first - len(stable)


# process_detail ---------------------------------------------------------------------------


async def process_detail(
    profile: TargetProfile, session: Session, args: ProcessDetailArgs, record: Record
) -> Envelope[ProcessDetailData]:
    table = await read_tasks(session, record, [args.pid])
    if not table.processes:
        if table.denied:
            raise ToolFailure("permission_denied", "This process is not visible to the SSH account")
        raise ToolFailure("process_not_found", "No visible process has this PID")
    proc = table.processes[0]
    warnings = table.warnings()
    missing: list[Missing] = []
    arguments: str | None = None
    fds: list[FileDescriptor] = []
    truncated = False
    record("sftp_read", scope="proc_process", pid=args.pid)
    async with session.files() as files:
        try:
            arguments = parse_cmdline(
                await read_bytes(files, f"/proc/{args.pid}/cmdline", CMDLINE_BYTES)
            )
        except (asyncssh.Error, OSError):
            missing.append(Missing(reason="permission_denied", scope="arguments of this process"))
        try:
            names, more = await files.listdir(f"/proc/{args.pid}/fd", MAX_FDS)
        except asyncssh.SFTPPermissionDenied:
            names, more = [], False
            missing.append(
                Missing(
                    reason="permission_denied",
                    scope="file descriptors: /proc/PID/fd is readable only by the process owner",
                )
            )
        except (asyncssh.Error, OSError):
            names, more = [], False
            missing.append(Missing(reason="permission_denied", scope="file descriptors"))
        for name in sorted((n for n, _ in names if n.isdigit()), key=int):
            try:
                link = (await files.readlink(f"/proc/{args.pid}/fd/{name}"))[:512]
            except (asyncssh.Error, OSError):
                continue
            fds.append(
                FileDescriptor(
                    fd=int(name), side_channel=False, server_pid=None, server=link, raw=link
                )
            )
        if more:
            truncated = True
            missing.append(Missing(reason="truncated", scope=f"descriptors beyond {MAX_FDS}"))
    if arguments == "":
        warnings.append("Empty command line: a kernel thread or a process that cleared it")
    return result_for(
        profile,
        ProcessDetailData(
            pid=args.pid,
            executable=proc.executable,
            arguments=arguments,
            threads=proc.threads,
            fds=fds,
            not_collected=[
                "environment: never read, it can hold secrets",
                "IPC peers: Linux names none; fds show socket:[inode] and pipe:[inode] only",
                "memory maps, kernel stacks and fd positions are not read",
            ],
        ),
        warnings,
        table.truncated or truncated,
        missing + table.gaps(),
    )


# network_status ---------------------------------------------------------------------------


async def network_status(
    profile: TargetProfile, session: Session, args: NetworkArgs, record: Record
) -> Envelope[NetworkData]:
    notes: Counter[str] = Counter()
    missing: list[Missing] = []
    texts: dict[str, str | None] = {}
    record("sftp_read", scope="proc_net")
    async with session.files() as files:
        for name in (
            "dev",
            "route",
            "ipv6_route",
            "fib_trie",
            "if_inet6",
            "tcp",
            "tcp6",
            "udp",
            "udp6",
            "unix",
        ):
            if name == "unix" and not args.include_unix:
                continue
            texts[name] = await read_optional(files, f"/proc/net/{name}", NET_BYTES)
            if texts[name] is None:
                missing.append(
                    Missing(reason="unsupported_on_target", scope=f"/proc/net/{name}: not readable")
                )
        interfaces = []
        for ifname in parse_net_dev(texts.get("dev") or ""):
            sysfs = {
                key: await read_optional(files, f"/sys/class/net/{ifname}/{key}", 256)
                for key in ("flags", "mtu", "operstate", "address")
            }
            interfaces.append(interface_from(ifname, sysfs))
    routes = parse_route(texts.get("route") or "", notes)
    addresses, unplaced = place_v4_addresses(parse_fib_locals(texts.get("fib_trie") or ""), routes)
    for ifname, items in parse_if_inet6(texts.get("if_inet6") or "").items():
        if IFNAME.fullmatch(ifname):
            addresses.setdefault(ifname, []).extend(items)
    interfaces = [i.model_copy(update={"addresses": addresses.get(i.name, [])}) for i in interfaces]
    warnings = []
    if unplaced:
        warnings.append(f"{unplaced} local IPv4 addresses matched no on-link route; not shown")
    route_rows = v4_route_rows(routes) + parse_ipv6_route(texts.get("ipv6_route") or "", notes)
    sockets = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        sockets += parse_sockets(texts.get(proto) or "", proto, notes)
    truncated = False
    if len(sockets) > MAX_SOCKETS or len(route_rows) > MAX_ROUTES:
        truncated = True
        missing.append(
            Missing(
                reason="truncated",
                scope=f"sockets beyond {MAX_SOCKETS}, routes beyond {MAX_ROUTES}",
            )
        )
    if all(texts.get(p) is None for p in ("dev", "route", "tcp", "udp")):
        raise ToolFailure("permission_denied", "No /proc/net file was readable by this account")
    warnings += [f"{n} {note}" for note, n in sorted(notes.items())]
    unix = texts.get("unix")
    return result_for(
        profile,
        NetworkData(
            interfaces=interfaces,
            routes=route_rows[:MAX_ROUTES],
            sockets=sockets[:MAX_SOCKETS],
            listening=sum(1 for s in sockets if s.state == "LISTEN"),
            unix_sockets=count_unix(unix) if args.include_unix and unix is not None else None,
        ),
        warnings,
        truncated,
        missing,
    )


# journald ---------------------------------------------------------------------------------


_JOURNAL_DENIED = re.compile(r"insufficient permissions|permission denied", re.I)


@dataclass
class Journal:
    entries: list[LogEntry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    missing: list[Missing] = field(default_factory=list)
    truncated: bool = False
    available: bool = False


async def read_journal(session: Session, record: Record) -> Journal:
    """journalctl's newest entries, or a Missing entry saying why there are none. journalctl
    exits 0 or 1 with only a diagnostic when it can open no journal, so the diagnostic text,
    not the exit code alone, says which gap this is."""
    journal = Journal()
    record("command", command=Command.JOURNAL.value)
    raw = await session.run(Command.JOURNAL)
    stderr = raw.stderr
    gap: tuple[str, str] | None = None
    if raw.exit_code == 127 or re.search(r"\bnot found\b", stderr, re.I):
        gap = ("unsupported_on_target", "journald: journalctl is not installed on this target")
    elif "No journal files were found" in stderr:
        gap = ("unsupported_on_target", "journald: no journal files (journald not running)")
    elif _JOURNAL_DENIED.search(stderr) and not raw.stdout.strip():
        gap = (
            "permission_denied",
            "journald: no journal file is readable by this account (it needs the "
            "systemd-journal or adm group)",
        )
    elif raw.exit_code != 0 and not raw.truncated:
        gap = ("unsupported_on_target", "journald: journalctl did not complete successfully")
    if gap is not None:
        journal.missing.append(Missing(reason=gap[0], scope=gap[1]))  # type: ignore[arg-type]
        return journal
    entries, notes = parse_journal(raw.stdout)
    journal.entries = entries
    journal.truncated = raw.truncated
    journal.available = True
    journal.warnings = [f"{n} {note}" for note, n in sorted(notes.items())]
    if "not seeing messages from other users" in stderr or _JOURNAL_DENIED.search(stderr):
        journal.missing.append(
            Missing(
                reason="permission_denied",
                scope="journal entries of the system and other users: the account is not in "
                "the systemd-journal or adm group, or some journal files are not readable",
            )
        )
    elif stderr.strip():
        journal.warnings += command_warnings(raw)
    if raw.truncated:
        journal.missing.append(
            Missing(reason="truncated", scope="older journal entries beyond the byte limit")
        )
    if len(entries) >= JOURNAL_ENTRIES:
        journal.missing.append(
            Missing(
                reason="truncated",
                scope=f"journal entries older than the newest {JOURNAL_ENTRIES} read",
            )
        )
    return journal


async def read_system_log(
    profile: TargetProfile,
    session: Session,
    args: LogArgs,
    record: Record,
    *,
    workspace: Workspace | None = None,
) -> Envelope[LogData]:
    journal = await read_journal(session, record)
    missing = list(journal.missing)
    warnings = list(journal.warnings)
    entries = journal.entries
    if journal.available and not entries:
        missing.append(
            Missing(reason="not_found", scope="journal entries readable by this account")
        )
    filtered = [
        e
        for e in entries
        if (args.buffer_set is None or args.buffer_set == e.buffer_set)
        and (args.pid is None or args.pid == e.pid)
        and (args.severity_max is None or e.severity <= args.severity_max)
        and (args.since_epoch_ms is None or e.epoch_ms >= args.since_epoch_ms)
        and (args.until_epoch_ms is None or e.epoch_ms <= args.until_epoch_ms)
    ]
    if entries and not filtered:
        missing.append(
            Missing(
                reason="not_found",
                scope=f"entries matching the filters among {len(entries)} journal entries"
                + (
                    "; no entry had this SYSLOG_IDENTIFIER"
                    if args.buffer_set and all(e.buffer_set != args.buffer_set for e in entries)
                    else ""
                ),
            )
        )
    capped = len(filtered) > args.limit
    resource = None
    if capped:
        warnings.append("Entry limit reached; returning the latest matching entries")
        if workspace is not None:
            resource = workspace.store(
                "log",
                profile.target_id,
                f"{len(filtered)} matching journal entries, oldest first",
                [e.model_dump(mode="json") for e in filtered],
            )
        missing.append(
            Missing(
                reason="truncated",
                scope=f"{len(filtered) - args.limit} older matching entries",
                resource_uri=resource,
            )
        )
    return result_for(
        profile,
        LogData(entries=filtered[-args.limit :]),
        warnings,
        journal.truncated or capped,
        missing,
        resource,
    )


async def query_events(
    profile: TargetProfile,
    session: Session,
    args: EventArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[EventData]:
    """buffer_sets are SYSLOG_IDENTIFIER values; codes match journald's code, always 0."""
    digest = query_digest(args)
    after = decode_cursor(args.cursor, digest) if args.cursor else None
    journal = await read_journal(session, record)
    entries = journal.entries
    wanted = list(dict.fromkeys(args.buffer_sets))
    seen = sorted({e.buffer_set for e in entries} & set(wanted))
    codes = set(args.codes or ())
    merged = [
        e
        for e in entries
        if e.buffer_set in wanted
        and (not codes or e.code in codes)
        and (args.pid is None or e.pid == args.pid)
        and (args.since_epoch_ms is None or e.epoch_ms >= args.since_epoch_ms)
        and (args.until_epoch_ms is None or e.epoch_ms <= args.until_epoch_ms)
        and (args.contains is None or args.contains in e.message)
    ]
    merged.sort(key=lambda e: e.epoch_ms)
    remaining = merged
    if after is not None:
        epoch_ms, skip = after
        older = sum(1 for e in merged if e.epoch_ms < epoch_ms)
        same = sum(1 for e in merged if e.epoch_ms == epoch_ms)
        remaining = merged[older + min(skip, same) :]
    page = remaining[: args.limit]
    more = len(remaining) > len(page)
    next_cursor = None
    if more:
        last = page[-1].epoch_ms
        done_same = sum(1 for e in merged if e.epoch_ms == last) - sum(
            1 for e in remaining[len(page) :] if e.epoch_ms == last
        )
        next_cursor = encode_cursor(last, done_same, digest)
    warnings = list(journal.warnings)
    if after is not None or more:
        warnings.append("Each page reads the journal again; entries it rotated away are gone")
    missing = list(journal.missing)
    resource = None
    if more:
        resource = workspace.store(
            "events",
            profile.target_id,
            f"{len(remaining)} matching journal entries in time order",
            [e.model_dump(mode="json") for e in remaining],
        )
        missing.append(
            Missing(
                reason="truncated",
                scope=f"{len(remaining) - len(page)} more matching entries",
                next_cursor=next_cursor,
                resource_uri=resource,
            )
        )
    not_seen = [b for b in wanted if b not in seen]
    if journal.available:
        for name in not_seen:
            missing.append(
                Missing(
                    reason="not_found",
                    scope=f"SYSLOG_IDENTIFIER {name}: no entry among the journal entries read",
                )
            )
        if not page and seen:
            missing.append(
                Missing(
                    reason="not_found",
                    scope=f"entries matching {event_filters(args) or 'no filter'} in {seen}",
                )
            )
    return result_for(
        profile,
        EventData(
            entries=page,
            searched=EventScope(
                buffer_sets=wanted,
                buffer_sets_seen=seen,
                buffer_sets_not_seen=not_seen,
                filters=event_filters(args),
                entries_scanned=len(entries),
                entries_matched=len(merged),
            ),
            next_cursor=next_cursor,
        ),
        warnings,
        more or journal.truncated,
        missing,
        resource,
    )


# capture_snapshot and analyze_waits -------------------------------------------------------


async def capture_snapshot(
    profile: TargetProfile,
    session: Session,
    args: CaptureArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[CaptureData]:
    taken_at = datetime.now(UTC)
    table = await read_tasks(session, record)
    no_tasks(table)
    selected, absent = select(table.processes, args)
    missing = [
        Missing(reason="not_found", scope=f"{item}: no account-visible process") for item in absent
    ] + table.gaps()
    warnings = table.warnings()
    logs: dict[int, dict[LogKey, LogTally]] = {pid: {} for pid in selected}
    journal = await read_journal(session, record)
    warnings += journal.warnings
    missing += journal.missing
    for entry in journal.entries:
        if entry.pid in logs:
            tally = logs[entry.pid].setdefault(LogKey(entry.buffer_set, entry.code), LogTally())
            tally.entries += 1
            tally.last_epoch_ms = max(tally.last_epoch_ms, entry.epoch_ms)
    if journal.available and selected and not any(logs.values()):
        missing.append(
            Missing(reason="not_found", scope="journal entries of the selected processes")
        )
    selected_set = set(selected)
    snapshot = Snapshot(
        id="snapshot-" + new_id(),
        target_id=profile.target_id,
        label=args.label,
        taken_at=taken_at,
        processes=table.processes,
        selected=selected,
        cpu_seconds={k: v for k, v in table.cpu_seconds.items() if k[0] in selected_set},
        logs=logs,
        log_source="journald",
    )
    evicted = workspace.add_snapshot(snapshot)
    shown = snapshot_processes(snapshot)
    resource = None
    truncated = table.truncated or journal.truncated
    if (
        sum(len(p.threads) for p in shown) > SNAPSHOT_THREADS_SHOWN
        or sum(len(p.log_codes) for p in shown) > SNAPSHOT_CODES_SHOWN
    ):
        resource = workspace.store(
            "snapshot",
            profile.target_id,
            f"{snapshot.id}: one item per selected process",
            [p.model_dump(mode="json") for p in shown],
        )
        shown = clip(shown)
        truncated = True
        missing.append(
            Missing(
                reason="truncated",
                scope="threads and log codes beyond the shown limit",
                resource_uri=resource,
            )
        )
    if args.pids is None and args.names is None:
        warnings.append("No pids or names given: every account-visible process was taken")
    return result_for(
        profile,
        CaptureData(
            snapshot_id=snapshot.id,
            label=args.label,
            taken_at=taken_at,
            processes=shown,
            selected="pids" if args.pids else "names" if args.names else "all_visible",
            log_entries_scanned=len(journal.entries),
            snapshots_held=len(workspace.snapshots),
            evicted=evicted,
            note="One /proc read of every task (state, wchan, CPU time in 10 ms ticks), then "
            "one journalctl read; a state can change between them. Log codes are journald "
            "SYSLOG_IDENTIFIER values with code 0",
        ),
        warnings,
        truncated,
        missing,
        resource,
    )


def wait_roots(processes: list[Process], selected: set[int]) -> list[tuple[Process, Thread]]:
    """Threads in a futex wait or an uninterruptible kernel wait (D)."""
    return [
        (p, t)
        for p in processes
        if p.pid in selected
        for t in p.threads
        if t.state == "D" or is_futex_wait(t)
    ]


async def analyze_wait_graph(
    profile: TargetProfile,
    session: Session | None,
    args: WaitGraphArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[WaitGraphData]:
    warnings: list[str] = []
    missing: list[Missing] = []
    truncated = False
    if args.snapshot_id is not None:
        snap = workspace.snapshot(args.snapshot_id, profile.target_id)
        processes = snap.processes
        selected = set(snap.selected)
        record("wait_graph", source="snapshot")
    else:
        assert session is not None
        table = await read_tasks(session, record)
        no_tasks(table)
        processes = table.processes
        selected = {p.pid for p in processes}
        warnings += table.warnings()
        missing += table.gaps()
        truncated = table.truncated
    if args.pid is not None:
        if args.pid not in {p.pid for p in processes}:
            raise ToolFailure("process_not_found", "No visible process has this PID")
        selected = {args.pid}
    roots = wait_roots(processes, selected)
    edges: list[GraphEdge] = []
    chains: list[Chain] = []
    for proc, thread in roots:
        source = ThreadRef(pid=proc.pid, tid=thread.tid)
        step = ChainStep(
            pid=proc.pid,
            tid=thread.tid,
            executable=proc.executable,
            state=thread.state,
            blocked=thread.blocked_on.raw,
        )
        if is_futex_wait(thread):
            others = [t.tid for t in proc.threads if t.tid != thread.tid]
            for tid in others:
                edges.append(
                    GraphEdge(
                        source=source,
                        relation="mutex",
                        target=ThreadRef(pid=proc.pid, tid=tid),
                        basis="possible",
                        reason="futex wait: the kernel does not name the holder (a mutex, "
                        "condition variable or join); any other thread of the process",
                    )
                )
            chains.append(
                Chain(
                    steps=[step],
                    processes=[proc.executable],
                    basis="possible",
                    stop="mutex_owner_not_reported",
                    stop_detail=f"futex wait in {thread.blocked_on.raw}: the holder is not "
                    f"reported; candidates are the other threads of {proc.executable}: {others}",
                )
            )
        else:
            chains.append(
                Chain(
                    steps=[step],
                    processes=[proc.executable],
                    basis="observed",
                    stop="end_of_waits",
                    stop_detail="uninterruptible kernel wait (D) in "
                    f"{thread.blocked_on.raw or 'an unreported function'}; Linux does not "
                    "report what it waits for",
                )
            )
    if len(chains) > MAX_CHAINS:
        chains = chains[:MAX_CHAINS]
        truncated = True
        missing.append(Missing(reason="truncated", scope=f"chains beyond {MAX_CHAINS}"))
    if len(edges) > MAX_GRAPH_EDGES:
        edges = edges[:MAX_GRAPH_EDGES]
        truncated = True
    if not roots:
        missing.append(
            Missing(
                reason="not_found",
                scope="threads in a futex wait or an uninterruptible wait (D) in "
                + ("this process" if args.pid else "the selected processes"),
            )
        )
    return result_for(
        profile,
        WaitGraphData(
            source="snapshot" if args.snapshot_id else "fresh_read",
            snapshot_id=args.snapshot_id,
            roots=[ThreadRef(pid=p.pid, tid=t.tid) for p, t in roots],
            edges=edges,
            chains=chains,
            cycles=[],
            limitations=LIMITATIONS,
        ),
        warnings,
        truncated,
        missing,
    )
