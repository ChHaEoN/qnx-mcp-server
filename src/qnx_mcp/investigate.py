"""Investigation tools: snapshots over time, their comparison, a standalone wait-for graph and
an event search across slog2 buffer sets.

They run only the fixed `pidin` and `slog2info` commands the other tools use. Snapshots and
full results stay in the server's memory (`workspace.Workspace`); comparing snapshots and
analyzing a stored one never contacts the target. Every filter is applied on the host."""

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import PurePosixPath

from .config import TargetProfile
from .errors import ToolFailure
from .parsers import base_state, parse_logs, parse_processes
from .reports import parse_thread_times
from .schemas import (
    Basis,
    CaptureArgs,
    CaptureData,
    Chain,
    ChainStep,
    CodeDelta,
    CompareArgs,
    CompareData,
    Envelope,
    EventArgs,
    EventData,
    EventScope,
    Evidence,
    GraphCycle,
    GraphEdge,
    LogCount,
    Missing,
    Process,
    ProcessDelta,
    SnapshotProcess,
    SnapshotThread,
    Thread,
    ThreadDelta,
    ThreadRef,
    WaitEdge,
    WaitGraphArgs,
    WaitGraphData,
)
from .tools import _PERMISSION, Record, command_warnings, permission_gap, query, result_for
from .transport import Command, Session
from .waits import _STRENGTH, LIMITATIONS, Key, _edge, analyze_waits
from .workspace import LogKey, LogTally, Snapshot, Workspace, new_id

# What one capture_snapshot result shows; the full snapshot is a resource beyond this.
SNAPSHOT_THREADS_SHOWN = 300
SNAPSHOT_CODES_SHOWN = 200
MAX_CHAINS = 50
MAX_GRAPH_EDGES = 300
# Executables whose waits continue in the network stack: the remote peer is not visible.
NETWORK_STACKS = frozenset({"io-sock", "io-pkt-v6-hc", "io-pkt-v4-hc", "io-pkt-v4", "qnet"})


def basename(executable: str) -> str:
    return PurePosixPath(executable).name


# capture_snapshot ------------------------------------------------------------------------


def select(processes: list[Process], args: CaptureArgs) -> tuple[list[int], list[str]]:
    """The selected PIDs, and each requested PID or name that matched no visible process."""
    if args.pids is not None:
        visible = {p.pid for p in processes}
        return (
            [pid for pid in dict.fromkeys(args.pids) if pid in visible],
            [f"pid {pid}" for pid in dict.fromkeys(args.pids) if pid not in visible],
        )
    if args.names is not None:
        chosen, absent = [], []
        for name in dict.fromkeys(args.names):
            pids = [p.pid for p in processes if basename(p.executable) == name]
            chosen.extend(pids)
            if not pids:
                absent.append(f"name {name}")
        return list(dict.fromkeys(chosen)), absent
    return [p.pid for p in processes], []


async def capture_snapshot(
    profile: TargetProfile,
    session: Session,
    args: CaptureArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[CaptureData]:
    taken_at = datetime.now(UTC)
    table = await query(session, Command.PROCESSES, record)
    processes, notes = parse_processes(table.stdout)
    if not processes and _PERMISSION.search(table.stderr):
        raise ToolFailure("permission_denied", "No pidin thread rows were visible to this account")
    selected, absent = select(processes, args)
    names = {p.pid: p.executable for p in processes if p.pid in set(selected)}
    times = await query(session, Command.THREAD_TIMES, record)
    seconds, time_notes = parse_thread_times(times.stdout)
    notes.update(time_notes)
    warnings = command_warnings(table) + command_warnings(times)
    missing: list[Missing] = [
        Missing(reason="not_found", scope=f"{item}: no account-visible process") for item in absent
    ]
    missing += permission_gap(table, "threads of processes this account may not inspect")
    logs: dict[int, dict[LogKey, LogTally]] = {pid: {} for pid in selected}
    scanned = 0
    try:
        raw_log = await query(session, Command.LOG, record)
        entries, log_notes = parse_logs(raw_log.stdout)
        notes.update(log_notes)
        warnings.extend(command_warnings(raw_log))
        missing += permission_gap(raw_log, "slog2 buffers this account may not read")
        scanned = len(entries)
        for entry in entries:
            if entry.pid in logs:
                tally = logs[entry.pid].setdefault(LogKey(entry.buffer_set, entry.code), LogTally())
                tally.entries += 1
                tally.last_epoch_ms = max(tally.last_epoch_ms, entry.epoch_ms)
        if raw_log.truncated:
            missing.append(
                Missing(reason="truncated", scope="slog2info output reached its byte limit")
            )
    except ToolFailure as exc:
        missing.append(
            Missing(
                reason="permission_denied"
                if exc.code == "permission_denied"
                else "unsupported_on_target",
                scope=f"slog2 entry counts: {exc.message}",
            )
        )
    if selected and not any(logs.values()):
        missing.append(
            Missing(
                reason="not_found",
                scope="slog2 entries of the selected processes in the account-visible buffers",
            )
        )
    warnings.extend(f"{n} {note}" for note, n in sorted(notes.items()))
    snapshot = Snapshot(
        id="snapshot-" + new_id(),
        target_id=profile.target_id,
        label=args.label,
        taken_at=taken_at,
        processes=processes,
        selected=selected,
        cpu_seconds={
            key: row.seconds
            for key, row in seconds.items()
            if key[0] in names and names[key[0]] == row.executable
        },
        logs=logs,
    )
    evicted = workspace.add_snapshot(snapshot)
    shown = snapshot_processes(snapshot)
    threads = sum(len(p.threads) for p in shown)
    codes = sum(len(p.log_codes) for p in shown)
    resource = None
    truncated = table.truncated or times.truncated
    if threads > SNAPSHOT_THREADS_SHOWN or codes > SNAPSHOT_CODES_SHOWN:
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
    if table.truncated:
        missing.append(Missing(reason="truncated", scope="pidin thread table byte limit"))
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
            log_entries_scanned=scanned,
            snapshots_held=len(workspace.snapshots),
            evicted=evicted,
        ),
        warnings,
        truncated,
        missing,
        resource,
    )


def snapshot_processes(snapshot: Snapshot) -> list[SnapshotProcess]:
    by_pid = {p.pid: p for p in snapshot.processes}
    out = []
    for pid in snapshot.selected:
        proc = by_pid[pid]
        out.append(
            SnapshotProcess(
                pid=pid,
                executable=proc.executable,
                threads=[
                    SnapshotThread(
                        tid=t.tid,
                        state=t.state,
                        priority=t.priority,
                        policy=t.policy,
                        blocked=t.blocked_on.raw,
                        cpu_seconds=snapshot.cpu_seconds.get((pid, t.tid)),
                    )
                    for t in proc.threads
                ],
                log_codes=[
                    LogCount(
                        buffer_set=key.buffer_set,
                        code=key.code,
                        entries=tally.entries,
                        last_epoch_ms=tally.last_epoch_ms,
                    )
                    for key, tally in sorted(
                        snapshot.logs.get(pid, {}).items(),
                        key=lambda item: (item[0].buffer_set, item[0].code),
                    )
                ],
            )
        )
    return out


def clip(processes: list[SnapshotProcess]) -> list[SnapshotProcess]:
    threads, codes = SNAPSHOT_THREADS_SHOWN, SNAPSHOT_CODES_SHOWN
    out = []
    for proc in processes:
        kept = proc.model_copy(
            update={"threads": proc.threads[:threads], "log_codes": proc.log_codes[:codes]}
        )
        threads -= len(kept.threads)
        codes -= len(kept.log_codes)
        out.append(kept)
        if threads <= 0 and codes <= 0:
            break
    return out


# compare_snapshots -----------------------------------------------------------------------


def thread_delta(snaps: list[Snapshot], pid: int, tid: int) -> ThreadDelta:
    rows: list[Thread | None] = []
    for snap in snaps:
        proc = next((p for p in snap.processes if p.pid == pid), None)
        rows.append(next((t for t in proc.threads if t.tid == tid), None) if proc else None)
    present = [r for r in rows if r is not None]
    cpu = [s.cpu_seconds.get((pid, tid)) for s in snaps]
    known = [c for c in cpu if c is not None]
    delta = round(known[-1] - known[0], 3) if len(known) >= 2 else None
    return ThreadDelta(
        tid=tid,
        states=[r.state if r else None for r in rows],
        state_changed=len({r.state if r else None for r in rows}) > 1,
        blocked_changed=len({r.blocked_on.raw for r in present}) > 1,
        priority_changed=len({(r.priority, r.policy) for r in present}) > 1,
        cpu_seconds_delta=delta,
        cpu_advanced=None if delta is None else delta > 0,
    )


def code_deltas(snaps: list[Snapshot], pid: int) -> list[CodeDelta]:
    keys = sorted(
        {key for s in snaps for key in s.logs.get(pid, {})},
        key=lambda k: (k.buffer_set, k.code),
    )
    out = []
    for key in keys:
        tallies = [s.logs.get(pid, {}).get(key) for s in snaps]
        last = [t.last_epoch_ms if t else None for t in tallies]
        counts = [t.entries if t else 0 for t in tallies]
        advanced = any(
            (b is not None and (a is None or b > a)) for a, b in zip(last, last[1:], strict=False)
        )
        out.append(
            CodeDelta(
                buffer_set=key.buffer_set,
                code=key.code,
                entries=counts,
                last_epoch_ms=last,
                advanced=advanced,
            )
        )
    return out


def evidence_for(
    threads: list[ThreadDelta], codes: list[CodeDelta], logs_seen: bool, source: str = "slog2"
) -> list[Evidence]:
    changed = [t.tid for t in threads if t.state_changed or t.blocked_changed]
    timed = [t for t in threads if t.cpu_advanced is not None]
    ran = [t.tid for t in timed if t.cpu_advanced]
    moved = [f"{c.buffer_set}/{c.code}" for c in codes if c.advanced]
    return [
        Evidence(
            kind="thread_state",
            available=bool(threads),
            advanced=bool(changed) if threads else None,
            detail=(
                f"state or wait changed in threads {changed}"
                if changed
                else "every thread showed the same state and wait in each snapshot"
            ),
        ),
        Evidence(
            kind="cpu_time",
            available=bool(timed),
            advanced=bool(ran) if timed else None,
            detail=(
                f"CPU time advanced in threads {ran}"
                if ran
                else "no thread's CPU time advanced"
                if timed
                else "CPU time was not read for these threads"
            ),
        ),
        Evidence(
            kind="log_codes",
            available=logs_seen,
            advanced=bool(moved) if logs_seen else None,
            detail=(
                f"log codes advanced: {', '.join(moved)}"
                if moved
                else "no log code advanced"
                if logs_seen
                else f"no {source} entry of this process was visible in any snapshot"
            ),
        ),
    ]


def summary_text(evidence: list[Evidence]) -> str:
    advanced = [e.kind for e in evidence if e.advanced]
    still = [e.kind for e in evidence if e.available and e.advanced is False]
    unknown = [e.kind for e in evidence if not e.available]
    parts = []
    if advanced:
        parts.append("advanced: " + ", ".join(advanced))
    if still:
        parts.append("did not advance: " + ", ".join(still))
    if unknown:
        parts.append("not available: " + ", ".join(unknown))
    text = "; ".join(parts)
    if not {"cpu_time", "log_codes"} & set(advanced) and "thread_state" in still:
        text += (
            ". Unchanged thread states alone do not show a lack of progress; rely on CPU time "
            "and log codes"
        )
    return text


async def compare_snapshots(
    profile: TargetProfile,
    _: Session | None,
    args: CompareArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[CompareData]:
    if len(set(args.snapshot_ids)) != len(args.snapshot_ids):
        raise ToolFailure("invalid_arguments", "snapshot_ids must not repeat an id")
    snaps = [workspace.snapshot(sid, profile.target_id) for sid in args.snapshot_ids]
    if any(b.taken_at < a.taken_at for a, b in zip(snaps, snaps[1:], strict=False)):
        raise ToolFailure("invalid_arguments", "List snapshot_ids in the order they were taken")
    record("compare", snapshots=len(snaps))
    warnings: list[str] = []
    pids = list(dict.fromkeys(pid for s in snaps for pid in s.selected))
    deltas = []
    for pid in pids:
        rows = [next((p for p in s.processes if p.pid == pid), None) for s in snaps]
        names = {basename(p.executable) for p in rows if p is not None}
        if len(names) > 1:
            warnings.append(f"PID {pid} names different executables across snapshots; skipped")
            continue
        executable = next(p.executable for p in rows if p is not None)
        tids = sorted({t.tid for p in rows if p is not None for t in p.threads})
        threads = [thread_delta(snaps, pid, tid) for tid in tids]
        codes = code_deltas(snaps, pid)
        logs_seen = any(pid in s.logs and s.logs[pid] for s in snaps)
        evidence = evidence_for(threads, codes, logs_seen, snaps[0].log_source)
        deltas.append(
            ProcessDelta(
                pid=pid,
                executable=executable,
                present=[p is not None for p in rows],
                threads=threads,
                log_codes_advanced=[c for c in codes if c.advanced],
                log_codes_not_advanced=[c for c in codes if not c.advanced],
                evidence=evidence,
                summary=summary_text(evidence),
            )
        )
    if any(pid not in s.selected for s in snaps for pid in pids):
        warnings.append("The snapshots selected different processes; absent ones show as None")
    return result_for(
        profile,
        CompareData(
            snapshot_ids=args.snapshot_ids,
            labels=[s.label for s in snaps],
            taken_at=[s.taken_at for s in snaps],
            interval_s=round((snaps[-1].taken_at - snaps[0].taken_at).total_seconds(), 3),
            processes=deltas,
        ),
        warnings,
        missing=[]
        if deltas
        else [Missing(reason="not_found", scope="processes selected in these snapshots")],
    )


# analyze_waits ---------------------------------------------------------------------------


def weakest(bases: list[Basis]) -> Basis:
    return max(bases, key=_STRENGTH.__getitem__) if bases else "observed"


def graph_edges(processes: list[Process]) -> tuple[dict[Key, WaitEdge], list[GraphEdge]]:
    """waits.py's per-thread edges, and each split into what pidin reported (observed) and
    which threads could release it (inferred or possible, with the reason)."""
    by_pid = {p.pid: p for p in processes}
    raw: dict[Key, WaitEdge] = {}
    out: list[GraphEdge] = []
    for proc in processes:
        for thread in proc.threads:
            edge = _edge(proc, thread, by_pid)
            if edge is None:
                continue
            raw[(proc.pid, thread.tid)] = edge
            source = ThreadRef(pid=proc.pid, tid=thread.tid)
            if edge.relation in ("send", "reply"):
                out.append(
                    GraphEdge(
                        source=source,
                        relation=edge.relation,
                        target=ThreadRef(pid=edge.target_pid),
                        basis="observed",
                        reason="pidin reports the peer process (not the thread)",
                        channel_id=edge.channel_id,
                    )
                )
                reason = (
                    "the only other thread of the peer process"
                    if edge.candidate_basis == "inferred"
                    else "any other thread of the peer process may reply; servers can defer replies"
                )
            elif edge.relation == "mutex":
                reason = "pidin does not report the mutex owner; any other thread of the process"
            else:
                reason = "pidin reports the joined thread"
            for tid in edge.candidates:
                out.append(
                    GraphEdge(
                        source=source,
                        relation=edge.relation,
                        target=ThreadRef(pid=edge.target_pid, tid=tid),
                        basis=edge.candidate_basis or "possible",
                        reason=reason,
                        channel_id=edge.channel_id,
                    )
                )
    return raw, out


def walk_chains(
    processes: list[Process], edges: dict[Key, WaitEdge], roots: list[Key], max_depth: int
) -> tuple[list[Chain], bool]:
    """Follow each root's wait across processes. A step into a peer process continues with
    that process's threads that are themselves blocked on something followable."""
    by_pid = {p.pid: p for p in processes}
    threads = {(p.pid, t.tid): (p, t) for p in processes for t in p.threads}
    chains: list[Chain] = []
    capped = False

    def step(key: tuple[int, int], via: Basis | None) -> ChainStep:
        proc, thread = threads[key]
        return ChainStep(
            pid=key[0],
            tid=key[1],
            executable=proc.executable,
            state=thread.state,
            blocked=thread.blocked_on.raw,
            via=via,
        )

    def finish(path: list[ChainStep], bases: list[Basis], stop: str, detail: str) -> None:
        nonlocal capped
        if len(chains) >= MAX_CHAINS:
            capped = True
            return
        names = list(dict.fromkeys(basename(s.executable) for s in path))
        chains.append(
            Chain(
                steps=path,
                processes=names,
                basis=weakest(bases),
                stop=stop,  # type: ignore[arg-type]
                stop_detail=detail,
            )
        )

    def visit(path: list[ChainStep], keys: list[tuple[int, int]], bases: list[Basis]) -> None:
        key = keys[-1]
        proc, thread = threads[key]
        edge = edges.get(key)
        state = base_state(thread.state)
        if edge is None:
            if state in ("SEND", "REPLY"):
                finish(path, bases, "peer_not_reported", f"pidin printed {thread.blocked_on.raw!r}")
            else:
                finish(path, bases, "end_of_waits", f"{basename(proc.executable)} is {state}")
            return
        if edge.relation == "mutex":
            finish(
                path,
                bases,
                "mutex_owner_not_reported",
                "MUTEX: pidin does not name the owner; candidates are the other threads of "
                f"{basename(proc.executable)}: {edge.candidates}",
            )
            return
        if not edge.target_visible:
            finish(
                path,
                bases,
                "process_not_visible",
                f"PID {edge.target_pid} is not visible to the SSH account",
            )
            return
        target = by_pid[edge.target_pid]
        if basename(target.executable) in NETWORK_STACKS:
            path.append(
                ChainStep(
                    pid=target.pid,
                    tid=None,
                    executable=target.executable,
                    state=None,
                    via="observed",
                )
            )
            finish(
                path,
                bases + ["observed"],
                "crosses_network",
                f"the wait continues in {basename(target.executable)}; the remote peer is not "
                "visible here",
            )
            return
        if len({s.pid for s in path}) - 1 >= max_depth:
            finish(path, bases, "depth_limit", f"stopped after {max_depth} process hops")
            return
        if edge.relation == "join":
            nxt = (edge.target_pid, edge.target_tid or 0)
            if nxt in keys:
                finish(path, bases, "cycle", f"thread {nxt} is already in this chain")
            elif nxt in threads:
                visit(path + [step(nxt, "observed")], keys + [nxt], bases + ["observed"])
            else:
                finish(path, bases, "end_of_waits", f"joined thread {nxt[1]} is not listed")
            return
        # SEND/REPLY: pidin names the process; follow its threads that are blocked in turn.
        basis = edge.candidate_basis or "possible"
        onward = [(target.pid, tid) for tid in edge.candidates if (target.pid, tid) in edges]
        looped = [k for k in onward if k in keys]
        onward = [k for k in onward if k not in keys]
        if not onward:
            states = ", ".join(
                f"{tid} {threads[(target.pid, tid)][1].state}" for tid in edge.candidates
            )
            path.append(
                ChainStep(
                    pid=target.pid,
                    tid=None,
                    executable=target.executable,
                    state=None,
                    via="observed",
                )
            )
            if looped:
                finish(path, bases + ["observed"], "cycle", f"threads {looped} are in this chain")
            else:
                finish(
                    path,
                    bases + ["observed"],
                    "end_of_waits",
                    f"no thread of {basename(target.executable)} waits on another process "
                    f"(threads: {states or 'none other'})",
                )
            return
        for nxt in onward:
            visit(path + [step(nxt, basis)], keys + [nxt], bases + [basis])

    for root in roots:
        visit([step(root, None)], [root], [])
    return chains, capped


def process_cycles(raw: dict[Key, WaitEdge]) -> list[list[int]]:
    """Cycles among processes over observed SEND/REPLY edges (PID to peer PID)."""
    graph: dict[int, set[int]] = {}
    for (pid, _), edge in raw.items():
        if edge.relation in ("send", "reply") and edge.target_pid != pid:
            graph.setdefault(pid, set()).add(edge.target_pid)
    found: set[tuple[int, ...]] = set()

    def dfs(start: int, node: int, path: list[int]) -> None:
        for nxt in sorted(graph.get(node, ())):
            if nxt == start:
                found.add(tuple(path))
            elif nxt not in path and nxt > start and len(path) < 16:
                dfs(start, nxt, path + [nxt])

    for start in sorted(graph):
        dfs(start, start, [start])
    return [list(c) for c in sorted(found)][:20]


async def analyze_wait_graph(
    profile: TargetProfile,
    session: Session | None,
    args: WaitGraphArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[WaitGraphData]:
    warnings: list[str] = []
    truncated = False
    if args.snapshot_id is not None:
        snap = workspace.snapshot(args.snapshot_id, profile.target_id)
        processes = snap.processes
        selected = set(snap.selected)
        record("wait_graph", source="snapshot")
    else:
        assert session is not None
        raw_table = await query(session, Command.PROCESSES, record)
        processes, notes = parse_processes(raw_table.stdout)
        if not processes and _PERMISSION.search(raw_table.stderr):
            raise ToolFailure(
                "permission_denied", "No pidin thread rows were visible to this account"
            )
        warnings += command_warnings(raw_table)
        warnings += [f"{n} {note}" for note, n in sorted(notes.items())]
        truncated = raw_table.truncated
        selected = {p.pid for p in processes}
        gaps = permission_gap(raw_table, "threads of processes this account may not inspect")
    if args.pid is not None:
        if args.pid not in {p.pid for p in processes}:
            raise ToolFailure("process_not_found", "No visible process has this PID")
        selected = {args.pid}
    raw, edges = graph_edges(processes)
    roots = sorted(key for key in raw if key[0] in selected)
    chains, capped = walk_chains(processes, raw, roots, args.max_depth)
    analysis = analyze_waits(processes, set(roots))
    cycles = [
        GraphCycle(
            level="thread",
            members=g.threads,
            basis=g.basis,
            note="observed cycle"
            if g.basis == "observed"
            else "candidate cycle: at least one hop is inferred, not reported by pidin",
        )
        for g in analysis.cycles
    ]
    cycles += [
        GraphCycle(
            level="process",
            members=[ThreadRef(pid=pid) for pid in members],
            basis="observed",
            note="observed cycle between processes: each process has a thread whose SEND or "
            "REPLY names the next; whether those threads wait on each other is not reported",
        )
        for members in process_cycles(raw)
    ]
    reach = {(c.pid, c.tid) for chain in chains for c in chain.steps}
    shown = [e for e in edges if (e.source.pid, e.source.tid) in reach]
    if len(shown) > MAX_GRAPH_EDGES:
        shown = shown[:MAX_GRAPH_EDGES]
        truncated = True
    missing: list[Missing] = [] if args.snapshot_id else gaps
    if capped:
        truncated = True
        missing.append(Missing(reason="truncated", scope=f"chains beyond {MAX_CHAINS}"))
    if not roots:
        missing.append(
            Missing(
                reason="not_found",
                scope="threads blocked on a followable wait (SEND, REPLY, MUTEX, JOIN) in "
                + ("this process" if args.pid else "the selected processes"),
            )
        )
    limitations = [LIMITATIONS["peer"], LIMITATIONS["mutex"], LIMITATIONS["hidden"]]
    limitations.append(
        "Snapshot: one stored pidin read" if args.snapshot_id else LIMITATIONS["snapshot"]
    )
    return result_for(
        profile,
        WaitGraphData(
            source="snapshot" if args.snapshot_id else "fresh_read",
            snapshot_id=args.snapshot_id,
            roots=[ThreadRef(pid=p, tid=t) for p, t in roots],
            edges=shown,
            chains=chains,
            cycles=cycles,
            limitations=limitations,
        ),
        warnings,
        truncated,
        missing,
    )


# query_events ----------------------------------------------------------------------------


def query_digest(args: EventArgs) -> str:
    body = args.model_dump(exclude={"cursor", "limit"})
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:12]


def encode_cursor(epoch_ms: int, skip: int, digest: str) -> str:
    raw = json.dumps({"t": epoch_ms, "n": skip, "q": digest}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode()


def decode_cursor(cursor: str, digest: str) -> tuple[int, int]:
    try:
        body = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        epoch_ms, skip, query_id = int(body["t"]), int(body["n"]), str(body["q"])
    except (ValueError, KeyError, TypeError):
        raise ToolFailure("invalid_arguments", "cursor is not one this tool returned") from None
    if query_id != digest or epoch_ms < 0 or skip < 0:
        raise ToolFailure("invalid_arguments", "cursor belongs to a different query")
    return epoch_ms, skip


def event_filters(args: EventArgs) -> list[str]:
    return [
        name
        for name, value in (
            ("contains", args.contains),
            ("codes", args.codes),
            ("pid", args.pid),
            ("since_epoch_ms", args.since_epoch_ms),
            ("until_epoch_ms", args.until_epoch_ms),
        )
        if value is not None
    ]


async def query_events(
    profile: TargetProfile,
    session: Session,
    args: EventArgs,
    record: Record,
    *,
    workspace: Workspace,
) -> Envelope[EventData]:
    digest = query_digest(args)
    after = decode_cursor(args.cursor, digest) if args.cursor else None
    raw = await query(session, Command.LOG, record)
    entries, notes = parse_logs(raw.stdout)
    if not entries and _PERMISSION.search(raw.stderr):
        raise ToolFailure("permission_denied", "No slog2 buffers were readable to this account")
    wanted = list(dict.fromkeys(args.buffer_sets))
    seen = sorted({e.buffer_set for e in entries} & set(wanted))
    codes = set(args.codes or ())
    matched = [
        (i, e)
        for i, e in enumerate(entries)
        if e.buffer_set in wanted
        and (not codes or e.code in codes)
        and (args.pid is None or e.pid == args.pid)
        and (args.since_epoch_ms is None or e.epoch_ms >= args.since_epoch_ms)
        and (args.until_epoch_ms is None or e.epoch_ms <= args.until_epoch_ms)
        and (args.contains is None or args.contains in e.message)
    ]
    # Merged by time; entries of one timestamp keep slog2info's order.
    merged = [e for _, e in sorted(matched, key=lambda item: (item[1].epoch_ms, item[0]))]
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
    warnings = command_warnings(raw) + [f"{n} {note}" for note, n in sorted(notes.items())]
    if after is not None or more:
        warnings.append("Each page reads slog2 again; entries the ring buffers dropped are gone")
    missing: list[Missing] = permission_gap(raw, "slog2 buffers this account may not read")
    resource = None
    if more:
        resource = workspace.store(
            "events",
            profile.target_id,
            f"{len(remaining)} matching slog2 entries in time order",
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
    for name in not_seen:
        missing.append(
            Missing(
                reason="not_found",
                scope=f"buffer set {name}: not among the account-visible buffers (absent, empty "
                "or not readable; slog2info does not say which)",
            )
        )
    if not page and seen:
        missing.append(
            Missing(
                reason="not_found",
                scope=f"entries matching {event_filters(args) or 'no filter'} in {seen}",
            )
        )
    if raw.truncated:
        missing.append(Missing(reason="truncated", scope="slog2info output reached its byte limit"))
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
        more or raw.truncated,
        missing,
        resource,
    )
