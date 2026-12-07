"""Small read-only SSH/SFTP boundary, replaceable by a synthetic backend in tests."""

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


PID_COMMANDS = frozenset(
    {
        Command.PROCESS_THREADS,
        Command.PROCESS_ARGS,
        Command.PROCESS_FDS,
        Command.PROCESS_REGS,
        Command.PROCESS_MAPS,
        Command.SNAPSHOT,
    }
)
MAX_PID = 2**31 - 1


def command_line(profile: TargetProfile, command: Command, pid: int | None = None) -> str:
    """The fixed argv for `command`. A PID command takes one validated integer and no text."""
    if (command in PID_COMMANDS) != (pid is not None):
        raise ToolFailure("internal_error", "Command and PID argument do not match")
    if pid is not None and (type(pid) is not int or not 1 <= pid <= MAX_PID):
        raise ToolFailure("invalid_arguments", "PID must be a positive integer")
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


class Session(Protocol):
    @property
    def fingerprint(self) -> str: ...
    async def run(self, command: Command, pid: int | None = None) -> CommandResult: ...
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

    async def run(self, command: Command, pid: int | None = None) -> CommandResult:
        limit = LOG_LIMIT if command in (Command.LOG, Command.MEMORY) else STREAM_LIMIT
        async with self.connection.create_process(
            command_line(self.profile, command, pid), encoding=None, request_pty=False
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
