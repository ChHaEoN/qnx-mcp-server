"""Small SSH/SFTP boundary, replaceable by a synthetic backend in tests. Read-only, except the
snapshot command and the control commands that a target profile enables."""

import asyncio
import shlex
import stat
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, aclosing, asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol

import asyncssh

from .config import TargetProfile
from .errors import ToolFailure

PIDIN_FORMAT = "%a|%b|%p|%J|%80B|%n"
# Per-thread CPU time (%z), last CPU (%l); per-process code, data and stack sizes.
TIMES_FORMAT = "%a|%b|%p|%J|%z|%l|%n"
MEMORY_FORMAT = "%a|%b|%c|%d|%m|%n"
ARGS_FORMAT = "%a|%A"
# Per-thread run mask and inherit mask (%i); empty for a non-root account on the lab guest.
RUNMASK_FORMAT = "%a|%b|%i|%n"
STREAM_LIMIT = 256 * 1024
LOG_LIMIT = 1024 * 1024


class Command(StrEnum):
    UNAME = "uname"
    PROCESSOR = "uname_processor"
    INFO = "pidin_info"
    PROCESSES = "pidin_threads"
    LOG = "slog2_snapshot"
    THREAD_TIMES = "pidin_thread_times"
    MEMORY = "pidin_memory"
    INTERFACES = "ifconfig"
    ROUTES = "netstat_routes"
    SOCKETS = "netstat_sockets"
    MOUNTS = "mount_list"
    DISK = "df_posix"
    # The commands below take one validated PID and nothing else.
    PROCESS_THREADS = "pidin_pid_threads"
    PROCESS_ARGS = "pidin_pid_arguments"
    PROCESS_FDS = "pidin_pid_fds"
    PROCESS_REGS = "pidin_pid_regs"
    PROCESS_MAPS = "pidin_pid_mem"
    # Opt-in only (allow_snapshots): writes one core file into the profile's snapshot_dir.
    SNAPSHOT = "dumper_snapshot"
    PROCESS_RUNMASK = "pidin_pid_rmasks"
    # Control tier only (control.enabled). Each takes a PID plus validated integers or a
    # member of a fixed enum; run_action takes the name of an owner-written profile action.
    SET_PRIORITY = "slay_priority"
    SET_RUNMASK = "slay_runmask"
    SIGNAL = "kill_signal"
    ACTION = "profile_action"
    # Linux targets only (profile os: linux). Neither takes any argument.
    LINUX_UNAME = "linux_uname"
    JOURNAL = "journalctl_json"


class Signal(StrEnum):
    TERM = "TERM"
    KILL = "KILL"
    INT = "INT"
    HUP = "HUP"
    USR1 = "USR1"
    USR2 = "USR2"
    STOP = "STOP"
    CONT = "CONT"


POLICY_LETTERS = {"fifo": "f", "rr": "r", "other": "o"}
MAX_TID = 2**31 - 1
MAX_RUNMASK = 2**32 - 1


@dataclass(frozen=True)
class Control:
    """The validated values a control command may carry; no free text."""

    tid: int | None = None
    priority: int | None = None
    policy: Literal["fifo", "rr", "other"] | None = None
    runmask: int | None = None
    signal: Signal | None = None
    action: str | None = None


CONTROL_COMMANDS = frozenset(
    {Command.SET_PRIORITY, Command.SET_RUNMASK, Command.SIGNAL, Command.ACTION}
)
PID_COMMANDS = frozenset(
    {
        Command.PROCESS_THREADS,
        Command.PROCESS_ARGS,
        Command.PROCESS_FDS,
        Command.PROCESS_REGS,
        Command.PROCESS_MAPS,
        Command.PROCESS_RUNMASK,
        Command.SNAPSHOT,
        Command.SET_PRIORITY,
        Command.SET_RUNMASK,
        Command.SIGNAL,
    }
)
MAX_PID = 2**31 - 1
LINUX_COMMANDS = frozenset({Command.LINUX_UNAME, Command.JOURNAL})
# The newest journal entries, newest first, so a byte limit drops the oldest; fixed fields.
JOURNAL_ENTRIES = 5000
JOURNAL_FIELDS = "MESSAGE,PRIORITY,_PID,TID,SYSLOG_IDENTIFIER,_COMM,_SYSTEMD_UNIT"


def bounded(value: object, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ToolFailure("invalid_arguments", f"{what} must be an integer in {low}..{high}")
    return value


def control_line(profile: TargetProfile, command: Command, pid: int | None, c: Control) -> str:
    """The control tier's command lines: integers and enum members only, or a profile action."""
    if not profile.control.enabled:
        raise ToolFailure("disabled_on_target", "This target's profile does not enable control")
    if command is Command.ACTION:
        action = profile.control.actions.get(c.action or "")
        if action is None:
            raise ToolFailure("unknown_action", "This target's profile defines no such action")
        run = shlex.join(action.argv)
        if action.detach:
            run = f"({run} </dev/null >/dev/null 2>&1 & echo $!)"
        return f"cd {shlex.quote(action.cwd)} && {run}" if action.cwd else run
    assert pid is not None
    if command is Command.SIGNAL:
        if not isinstance(c.signal, Signal):
            raise ToolFailure("invalid_arguments", "signal must be one of the listed names")
        # The target shell's kill builtin; the lab guest ships no kill binary.
        return "LC_ALL=C " + shlex.join(("kill", f"-{c.signal.value}", str(pid)))
    # -m pid: slay matches the PID only, never a process name.
    argv: list[str] = [profile.utilities.slay, "-f", "-m", "pid"]
    if c.tid is not None:
        argv += ["-T", str(bounded(c.tid, 1, MAX_TID, "tid"))]
    if command is Command.SET_PRIORITY:
        priority = bounded(c.priority, 1, 63, "priority")
        letter = POLICY_LETTERS[c.policy] if c.policy is not None else ""
        argv += ["-P", f"{priority}{letter}"]
    else:
        argv += ["-R", f"0x{bounded(c.runmask, 1, MAX_RUNMASK, 'runmask'):x}"]
    return "LC_ALL=C " + shlex.join((*argv, str(pid)))


def command_line(
    profile: TargetProfile,
    command: Command,
    pid: int | None = None,
    control: Control | None = None,
) -> str:
    """The fixed argv for `command`. A PID command takes one validated integer and no text;
    a control command adds only the validated values in `control`."""
    if (command in PID_COMMANDS) != (pid is not None):
        raise ToolFailure("internal_error", "Command and PID argument do not match")
    if (command in CONTROL_COMMANDS) != (control is not None):
        raise ToolFailure("internal_error", "Command and control arguments do not match")
    if pid is not None and (type(pid) is not int or not 1 <= pid <= MAX_PID):
        raise ToolFailure("invalid_arguments", "PID must be a positive integer")
    if (command in LINUX_COMMANDS) != (profile.os == "linux"):
        raise ToolFailure("internal_error", "Command does not apply to this target's OS")
    if control is not None:
        return control_line(profile, command, pid, control)
    u = profile.utilities
    target = ("-p", str(pid)) if pid is not None else ()
    if command is Command.SNAPSHOT:
        if not profile.allow_snapshots or profile.snapshot_dir is None:
            raise ToolFailure("snapshots_disabled", "This target profile does not allow snapshots")
        # -I puts the PID in the core file name; the directory is owner configuration.
        argv: tuple[str, ...] = (u.dumper, "-I", *target, "-d", profile.snapshot_dir)
    else:
        argv = {
            # QNX uname prints -p with no separating space after other fields, so ask alone.
            Command.UNAME: (u.uname, "-srm"),
            Command.PROCESSOR: (u.uname, "-p"),
            Command.INFO: (u.pidin, "info"),
            Command.PROCESSES: (u.pidin, "-v", "-F", PIDIN_FORMAT),
            Command.LOG: (u.slog2info, "-f", "-s", "-t"),
            Command.THREAD_TIMES: (u.pidin, "-F", TIMES_FORMAT),
            Command.MEMORY: (u.pidin, "-F", MEMORY_FORMAT),
            Command.INTERFACES: (u.ifconfig,),
            Command.ROUTES: (u.netstat, "-rn"),
            Command.SOCKETS: (u.netstat, "-an"),
            Command.MOUNTS: (u.mount,),
            Command.DISK: (u.df, "-P"),
            Command.PROCESS_THREADS: (u.pidin, *target, "-v", "-F", PIDIN_FORMAT),
            Command.PROCESS_ARGS: (u.pidin, *target, "-F", ARGS_FORMAT),
            Command.PROCESS_FDS: (u.pidin, *target, "fds"),
            Command.PROCESS_REGS: (u.pidin, *target, "regs"),
            Command.PROCESS_MAPS: (u.pidin, *target, "mem"),
            Command.PROCESS_RUNMASK: (u.pidin, *target, "-F", RUNMASK_FORMAT),
            Command.LINUX_UNAME: (u.uname, "-srm"),
            Command.JOURNAL: (
                u.journalctl,
                "-o",
                "json",
                "--no-pager",
                "-q",
                "-r",
                "-n",
                str(JOURNAL_ENTRIES),
                f"--output-fields={JOURNAL_FIELDS}",
            ),
        }[command]
    return "LC_ALL=C " + shlex.join(argv)


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str = ""
    exit_code: int | None = 0
    truncated: bool = False


@dataclass(frozen=True)
class Entry:
    kind: Literal["file", "directory", "symlink", "other"]
    size: int | None = None
    mtime: int | None = None


class Files(Protocol):
    async def lstat(self, path: str) -> Entry: ...
    async def realpath(self, path: str) -> str: ...
    async def read(self, path: str, offset: int, size: int) -> bytes: ...
    async def listdir(self, path: str, limit: int) -> tuple[list[tuple[str, Entry]], bool]: ...
    async def readlink(self, path: str) -> str: ...


class Session(Protocol):
    @property
    def fingerprint(self) -> str: ...
    async def run(
        self, command: Command, pid: int | None = None, control: Control | None = None
    ) -> CommandResult: ...
    def files(self) -> AbstractAsyncContextManager[Files]: ...


class Backend(Protocol):
    def connect(self) -> AbstractAsyncContextManager[Session]: ...


def entry_from(attrs: asyncssh.SFTPAttrs) -> Entry:
    """Classify lstat-style attributes; a symlink is reported, never followed."""
    mode = attrs.permissions
    if attrs.type == asyncssh.FILEXFER_TYPE_SYMLINK or (mode is not None and stat.S_ISLNK(mode)):
        return Entry("symlink")
    if attrs.type == asyncssh.FILEXFER_TYPE_DIRECTORY or (mode is not None and stat.S_ISDIR(mode)):
        return Entry("directory")
    if attrs.type == asyncssh.FILEXFER_TYPE_REGULAR or (mode is not None and stat.S_ISREG(mode)):
        return Entry("file", attrs.size, attrs.mtime)
    return Entry("other")


class SFTPFiles:
    def __init__(self, client: asyncssh.SFTPClient):
        self.client = client

    async def lstat(self, path: str) -> Entry:
        return entry_from(await self.client.lstat(path))

    async def listdir(self, path: str, limit: int) -> tuple[list[tuple[str, Entry]], bool]:
        """Up to `limit` entries in server order, and whether more exist. Names stay bytes on
        the wire and are decoded leniently, so one odd name cannot fail the whole listing."""
        entries: list[tuple[str, Entry]] = []
        async with aclosing(self.client.scandir(path.encode())) as names:
            async for name in names:
                raw = name.filename
                if not isinstance(raw, bytes) or raw in (b".", b".."):
                    continue
                if len(entries) == limit:
                    return entries, True
                entries.append((raw.decode("utf-8", "backslashreplace"), entry_from(name.attrs)))
        return entries, False

    async def realpath(self, path: str) -> str:
        resolved = await self.client.realpath(path)
        if not isinstance(resolved, str):
            raise ToolFailure("path_denied", "Target did not return a canonical text path")
        return resolved

    async def readlink(self, path: str) -> str:
        """A symlink's target text; used for /proc/PID/fd entries, never to follow them."""
        target = await self.client.readlink(path.encode())
        return target.decode("utf-8", "backslashreplace") if isinstance(target, bytes) else target

    async def read(self, path: str, offset: int, size: int) -> bytes:
        async with self.client.open(path, "rb", block_size=32 * 1024, max_requests=1) as file:
            return await file.read(size, offset)


class AsyncSession:
    def __init__(self, connection: asyncssh.SSHClientConnection, profile: TargetProfile):
        self.connection = connection
        self.profile = profile

    @property
    def fingerprint(self) -> str:
        key = self.connection.get_server_host_key()
        if key is None:
            raise ToolFailure("host_key_mismatch", "No SSH server host key was verified")
        return key.get_fingerprint("sha256")

    async def run(
        self, command: Command, pid: int | None = None, control: Control | None = None
    ) -> CommandResult:
        limit = (
            LOG_LIMIT if command in (Command.LOG, Command.MEMORY, Command.JOURNAL) else STREAM_LIMIT
        )
        async with self.connection.create_process(
            command_line(self.profile, command, pid, control), encoding=None, request_pty=False
        ) as proc:
            proc.stdin.write_eof()

            async def collect(reader: asyncssh.SSHReader, cap: int) -> tuple[bytes, bool]:
                data = bytearray()
                while chunk := await reader.read(min(32 * 1024, cap + 1 - len(data))):
                    data.extend(chunk)
                    if len(data) > cap:
                        proc.close()
                        # A truncated final record is never treated as a complete observation.
                        prefix = bytes(data[:cap])
                        return prefix[: prefix.rfind(b"\n") + 1], True
                return bytes(data), False

            readers = [
                asyncio.create_task(collect(proc.stdout, limit)),
                asyncio.create_task(collect(proc.stderr, STREAM_LIMIT)),
            ]
            try:
                (out, out_cut), (err, err_cut) = await asyncio.gather(*readers)
                await proc.wait_closed()
            finally:
                for reader in readers:
                    if not reader.done():
                        reader.cancel()
                await asyncio.gather(*readers, return_exceptions=True)
            return CommandResult(
                out.decode("utf-8", "replace"),
                err.decode("utf-8", "replace"),
                proc.exit_status,
                out_cut or err_cut,
            )

    @asynccontextmanager
    async def files(self) -> AsyncIterator[Files]:
        async with self.connection.start_sftp_client() as sftp:
            yield SFTPFiles(sftp)


def connect_options(profile: TargetProfile) -> dict[str, object]:
    if not Path(profile.key_path).is_file() or not Path(profile.known_hosts).is_file():
        raise ToolFailure(
            "configuration_error", "Configure an existing SSH key and trusted known_hosts file"
        )
    return {
        "port": profile.port,
        "username": profile.user,
        "client_keys": [profile.key_path],
        "known_hosts": profile.known_hosts,
        "config": None,
        "agent_path": None,
        "agent_forwarding": False,
        "preferred_auth": ["publickey"],
        "password_auth": False,
        "kbdint_auth": False,
        "login_timeout": 8,
    }


class SSHBackend:
    """One SSH connection per call; a bound jump profile adds one fixed, verified hop."""

    def __init__(self, profile: TargetProfile, jump: TargetProfile | None = None):
        self.profile = profile
        self.jump = jump

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[Session]:
        p = self.profile
        options = connect_options(p)
        if self.jump is None:
            async with asyncssh.connect(p.host, **options) as connection:
                yield AsyncSession(connection, p)
            return
        # The jump host's key is verified like any target's; the tunnel only relays this
        # one connection to the configured guest address and port.
        async with asyncssh.connect(self.jump.host, **connect_options(self.jump)) as hop:
            async with asyncssh.connect(p.host, tunnel=hop, **options) as connection:
                yield AsyncSession(connection, p)
