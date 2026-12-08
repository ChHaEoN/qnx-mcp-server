"""The opt-in control tier: tools that change the target.

Every tool here is refused unless the target profile sets `control.enabled`. A tool that acts on
a process looks the PID up with pidin immediately before acting and refuses unless the
executable's basename is in `control.processes`. Commands carry only validated integers and
members of fixed enums; `run_action` runs one owner-written profile command exactly as written.
Each result reads back what it can and lists its side effects."""

import asyncio
import re
from pathlib import PurePosixPath

from .config import TargetProfile
from .errors import ToolFailure
from .policy import safe_text
from .reports import parse_threads
from .schemas import (
    ActionArgs,
    ActionData,
    Envelope,
    PriorityArgs,
    PriorityData,
    RunmaskArgs,
    RunmaskData,
    SignalArgs,
    SignalData,
    Thread,
    ThreadChange,
    ThreadMask,
    ThreadState,
)
from .tools import _PERMISSION, Record, command_warnings, query, result_for
from .transport import Command, CommandResult, Control, Session, Signal, command_line

ACTION_OUTPUT_LIMIT = 4096
# Signals that may end the process: its existence is checked a few times after.
ENDING = {Signal.TERM, Signal.KILL, Signal.INT, Signal.HUP}
EXIT_CHECKS = 4
EXIT_CHECK_INTERVAL_S = 0.25
_NO_PROCESS = re.compile("no such process", re.I)


def require_control(profile: TargetProfile) -> None:
    if not profile.control.enabled:
        raise ToolFailure("disabled_on_target", "This target's profile does not enable control")


async def read_threads(
    session: Session, pid: int, record: Record
) -> tuple[str | None, list[Thread], CommandResult]:
    raw = await query(session, Command.PROCESS_THREADS, record, pid=pid)
    executable, threads, _ = parse_threads(raw.stdout, pid)
    return executable, threads, raw


async def allowed_process(
    profile: TargetProfile, session: Session, pid: int, record: Record, tid: int | None = None
) -> tuple[str, list[Thread]]:
    """Look the PID up now, right before acting, and refuse unless its executable's basename
    is in control.processes (and the thread exists, when one is named)."""
    require_control(profile)
    executable, threads, raw = await read_threads(session, pid, record)
    if not threads or executable is None:
        if _PERMISSION.search(raw.stderr):
            raise ToolFailure("permission_denied", "This process is not visible to the account")
        raise ToolFailure("process_not_found", "No visible process has this PID")
    name = PurePosixPath(executable).name
    if name not in profile.control.processes:
        record("control_refused", pid=pid, reason="process_not_allowed")
        raise ToolFailure(
            "process_not_allowed",
            "This PID's executable is not in the target's control.processes list",
        )
    if tid is not None and tid not in {t.tid for t in threads}:
        raise ToolFailure("thread_not_found", "This process has no visible thread with this TID")
    return executable, threads


async def act(
    session: Session, command: Command, pid: int | None, control: Control, record: Record
) -> CommandResult:
    """Run one control command; numbers are recorded, strings only as digests by the caller."""
    record(
        "control_command",
        command=command.value,
        pid=pid,
        tid=control.tid,
        priority=control.priority,
        runmask=control.runmask,
    )
    return await session.run(command, pid, control)


def refused(result: CommandResult, what: str) -> None:
    if result.exit_code == 0:
        return
    if result.exit_code == 127 or re.search(r"\bnot found\b", result.stderr, re.I):
        raise ToolFailure("utility_unavailable", f"The target has no usable {what}")
    if _PERMISSION.search(result.stderr):
        raise ToolFailure("permission_denied", f"The target refused {what}")
    if _NO_PROCESS.search(result.stderr):
        raise ToolFailure("process_not_found", "The process ended before it could be changed")
    raise ToolFailure("target_error", f"Target {what} did not complete successfully")


def slay_refused(result: CommandResult) -> None:
    """QNX slay exits with the number of processes it acted on: 0 when it matched none, 1 for
    the one PID `-m pid` can match (seen as root on the lab guest). The read-back decides."""
    if result.exit_code == 1 and not result.stderr.strip():
        return
    refused(result, "slay")


def changes(before: list[Thread], after: list[Thread]) -> list[ThreadChange]:
    old = {t.tid: t for t in before}
    return [
        ThreadChange(
            tid=t.tid,
            state=t.state,
            priority_before=old[t.tid].priority if t.tid in old else None,
            policy_before=old[t.tid].policy if t.tid in old else None,
            priority_after=t.priority,
            policy_after=t.policy,
        )
        for t in after
    ]


async def set_thread_priority(
    profile: TargetProfile, session: Session, args: PriorityArgs, record: Record
) -> Envelope[PriorityData]:
    executable, before = await allowed_process(profile, session, args.pid, record, args.tid)
    control = Control(tid=args.tid, priority=args.priority, policy=args.policy)
    result = await act(session, Command.SET_PRIORITY, args.pid, control, record)
    slay_refused(result)
    _, after, raw_after = await read_threads(session, args.pid, record)
    letter = {"fifo": "f", "rr": "r", "other": "o"}.get(args.policy or "")

    def matches(t: Thread) -> bool:
        return t.priority == args.priority and (letter is None or t.policy == letter)

    old = {t.tid: t for t in before}
    if args.tid is not None:
        applied = any(t.tid == args.tid and matches(t) for t in after)
    else:
        applied = any(matches(t) and not (t.tid in old and matches(old[t.tid])) for t in after)
    warnings = command_warnings(result) + command_warnings(raw_after)
    if not after:
        warnings.append("The process was not visible after the change; nothing was read back")
    elif not applied:
        warnings.append(
            "The read-back priority does not show the change. slay exits 0 when it matches no "
            "process; on the validated guest it matches none for a non-root account."
        )
    warnings.append(
        "pidin shows the current priority, which priority inheritance can raise for a while"
    )
    return result_for(
        profile,
        PriorityData(
            pid=args.pid,
            executable=executable,
            tid=args.tid,
            requested=f"{args.priority}{letter or ''}",
            command=command_line(profile, Command.SET_PRIORITY, args.pid, control),
            slay_matched=result.exit_code,
            applied=applied,
            threads=changes(before, after),
            side_effects=[
                "the thread's priority, and its policy when given, changed if applied is true",
                "the change lasts until the process or the thread changes it or ends",
            ],
        ),
        warnings,
    )


_HEX = re.compile(r"\b(?:0x)?([0-9a-fA-F]{1,16})\b")


def parse_runmasks(text: str, pid: int) -> list[ThreadMask]:
    """`pidin -p PID -F "%a|%b|%i|%n"`: the mask column may be empty for the account."""
    out = []
    for line in text.split("\n")[1:]:
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 4 or cells[0] != str(pid) or not cells[1].isdigit():
            continue
        masks = _HEX.findall(cells[2])
        out.append(
            ThreadMask(
                tid=int(cells[1]),
                runmask=f"0x{int(masks[0], 16):x}" if masks else None,
                inherit_mask=f"0x{int(masks[1], 16):x}" if len(masks) > 1 else None,
            )
        )
    return out


async def set_thread_runmask(
    profile: TargetProfile, session: Session, args: RunmaskArgs, record: Record
) -> Envelope[RunmaskData]:
    executable, _ = await allowed_process(profile, session, args.pid, record, args.tid)
    control = Control(tid=args.tid, runmask=args.runmask)
    result = await act(session, Command.SET_RUNMASK, args.pid, control, record)
    slay_refused(result)
    raw = await query(session, Command.PROCESS_RUNMASK, record, pid=args.pid)
    masks = parse_runmasks(raw.stdout, args.pid)
    wanted = f"0x{args.runmask:x}"
    readable = [m for m in masks if m.runmask is not None]
    applied: bool | None = None
    if readable:
        chosen = [m for m in readable if args.tid is None or m.tid == args.tid]
        applied = any(m.runmask == wanted for m in chosen)
    warnings = command_warnings(result) + command_warnings(raw)
    if not readable:
        warnings.append(
            "pidin printed no run mask for this account, so the change could not be read back; "
            "slay exits 0 when it matches no process"
        )
    elif not applied:
        warnings.append("The read-back run mask does not show the change")
    return result_for(
        profile,
        RunmaskData(
            pid=args.pid,
            executable=executable,
            tid=args.tid,
            requested=wanted,
            command=command_line(profile, Command.SET_RUNMASK, args.pid, control),
            slay_matched=result.exit_code,
            applied=applied,
            read_back=masks,
            side_effects=[
                "the thread may run only on the CPUs in the mask, if the change applied",
                "a mask naming no existing CPU can keep the thread from running",
            ],
        ),
        warnings,
    )


async def signal_process(
    profile: TargetProfile, session: Session, args: SignalArgs, record: Record
) -> Envelope[SignalData]:
    executable, _ = await allowed_process(profile, session, args.pid, record)
    signal = Signal(args.signal)
    control = Control(signal=signal)
    result = await act(session, Command.SIGNAL, args.pid, control, record)
    refused(result, "kill")
    after: list[Thread] = []
    raw_after = CommandResult("")
    for attempt in range(EXIT_CHECKS if signal in ENDING else 1):
        if attempt:
            await asyncio.sleep(EXIT_CHECK_INTERVAL_S)
        _, after, raw_after = await read_threads(session, args.pid, record)
        if not after:
            break
    effects = {
        Signal.STOP: "the process is stopped until it receives SIGCONT",
        Signal.CONT: "a stopped process resumes",
    }
    warnings = command_warnings(raw_after)
    if after and signal in ENDING:
        warnings.append("The process still existed at the last check; it may handle the signal")
    return result_for(
        profile,
        SignalData(
            pid=args.pid,
            executable=executable,
            signal=f"SIG{signal.value}",
            command=command_line(profile, Command.SIGNAL, args.pid, control),
            delivered=result.exit_code == 0,
            still_exists=bool(after),
            threads_after=[ThreadState(tid=t.tid, state=t.state) for t in after],
            side_effects=[
                effects.get(
                    signal,
                    "the process received the signal; its handler or default "
                    "action ran, which can end it",
                )
            ],
        ),
        warnings,
    )


async def run_action(
    profile: TargetProfile, session: Session, args: ActionArgs, record: Record
) -> Envelope[ActionData]:
    require_control(profile)
    action = profile.control.actions.get(args.name)
    if action is None:
        raise ToolFailure("unknown_action", "This target's profile defines no such action")
    record("control_command", command=Command.ACTION.value)
    result = await session.run(Command.ACTION, None, Control(action=args.name))
    started = None
    warnings = []
    if action.detach:
        line = result.stdout.strip().split("\n")[-1] if result.stdout.strip() else ""
        started = int(line) if line.isdigit() else None
        if started is None:
            warnings.append("The target printed no PID for the background command")
    elif result.exit_code != 0:
        warnings.append("The action exited with a non-zero status")
    if result.truncated:
        warnings.append("Action output reached its byte limit")
    return result_for(
        profile,
        ActionData(
            name=args.name,
            argv=list(action.argv),
            cwd=action.cwd,
            detach=action.detach,
            exit_code=result.exit_code,
            started_pid=started,
            stdout="" if action.detach else safe_text(result.stdout[:ACTION_OUTPUT_LIMIT]),
            stderr=safe_text(result.stderr[:ACTION_OUTPUT_LIMIT]),
            side_effects=[
                "the target ran the profile's command as written; what it changes is up to "
                "that command" + ("; it keeps running in the background" if action.detach else "")
            ],
        ),
        warnings,
    )
