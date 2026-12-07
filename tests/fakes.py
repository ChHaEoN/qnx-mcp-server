from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath

import asyncssh

from qnx_mcp.config import TargetProfile
from qnx_mcp.transport import Command, CommandResult, Control, Entry, command_line

from . import synthetic_reports as sr

FIXTURES = Path(__file__).parent / "fixtures/synthetic"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# Synthetic `uname -srm`, `uname -p` and `pidin info`; aarch64 follows a QEMU virt guest layout.
SYSTEM_OUTPUT = {
    "x86_64": (
        "QNX 8.0.0 x86pc\n",
        "x86_64\n",
        "CPU:X86_64 Release:8.0.0 FreeMem:128MB/512MB\n"
        "Processor1: 45 Fictional Model 100MHz FPU\n"
        "Processor2: 45 Fictional Model 100MHz FPU\n",
    ),
    "aarch64": (
        "QNX 8.0.0 Imaginary_virt\n",
        "aarch64le\n",
        "CPU:AARCH64 Release:8.0.0  FreeMem:700MB/1024MB BootTime:Jan 01 00:00:00 UTC 2026\n"
        "Processes: 3, Threads: 3\n"
        "Processor1: 1234567890 Fictional-A7 0MHz FPU \n"
        "Processor2: 1234567890 Fictional-A7 0MHz FPU \n",
    ),
}


class FakeFiles:
    def __init__(self):
        self.entries = {
            "/data": Entry("directory"),
            "/data/demo": Entry("directory"),
            "/data/demo/link": Entry("symlink"),
            "/data/demo/fifo": Entry("other"),
            "/dev": Entry("directory"),
            "/dev/ser1": Entry("other"),
            "/dev/shmem": Entry("directory"),
            "/var/dumps": Entry("directory"),
        }
        self.contents: dict[str, bytes] = {}
        self.canonical: dict[str, str] = {}
        self.reads: list[tuple[str, int, int]] = []
        self.listings: list[str] = []
        self.denied: set[str] = set()
        self.links: dict[str, str] = {}
        self.add("/data/demo/probe.txt", b"original synthetic marker\n")

    def add(self, path: str, content: bytes, mtime: int | None = None) -> None:
        self.entries[path] = Entry("file", len(content), mtime)
        self.contents[path] = content

    async def lstat(self, path: str) -> Entry:
        if path not in self.entries:
            raise asyncssh.SFTPNoSuchFile("synthetic")
        return self.entries[path]

    async def realpath(self, path: str) -> str:
        return self.canonical.get(path, path)

    async def read(self, path: str, offset: int, size: int) -> bytes:
        self.reads.append((path, offset, size))
        return self.contents[path][offset : offset + size]

    async def readlink(self, path: str) -> str:
        if path not in self.links:
            raise asyncssh.SFTPNoSuchFile("synthetic")
        return self.links[path]

    async def listdir(self, path: str, limit: int) -> tuple[list[tuple[str, Entry]], bool]:
        """Children in insertion order, like an unsorted readdir, stopping after the limit."""
        self.listings.append(path)
        if path in self.denied:
            raise asyncssh.SFTPPermissionDenied("synthetic")
        if self.entries.get(path, Entry("other")).kind != "directory":
            raise asyncssh.SFTPNoSuchFile("synthetic")
        children = [
            (PurePosixPath(p).name, e)
            for p, e in self.entries.items()
            if PurePosixPath(p).parent == PurePosixPath(path) and p != path
        ]
        return children[:limit], len(children) > limit


class FakeBackend:
    fingerprint = "SHA256:synthetic-test"

    def __init__(self, arch: str = "x86_64"):
        uname, processor, info = SYSTEM_OUTPUT[arch]
        self.results = {
            Command.UNAME: CommandResult(uname),
            Command.PROCESSOR: CommandResult(processor),
            Command.INFO: CommandResult(info),
            Command.PROCESSES: CommandResult(
                fixture("pidin.txt"), "fixture: Operation not permitted"
            ),
            Command.LOG: CommandResult(fixture("slog2.txt")),
            Command.THREAD_TIMES: CommandResult(sr.TIMES_1),
            Command.MEMORY: CommandResult(sr.MEMORY),
            Command.INTERFACES: CommandResult(sr.IFCONFIG),
            Command.ROUTES: CommandResult(sr.ROUTES),
            Command.SOCKETS: CommandResult(sr.SOCKETS),
            Command.MOUNTS: CommandResult(sr.MOUNTS),
            Command.DISK: CommandResult(sr.DF),
            Command.SNAPSHOT: CommandResult("", "Unable to find link_map.: No error\n"),
        }
        # PID commands answer for PID 701 only; any other PID sees an empty table.
        self.pid_results = {
            Command.PROCESS_THREADS: sr.THREADS_701,
            Command.PROCESS_ARGS: sr.ARGS_701,
            Command.PROCESS_FDS: sr.FDS_701,
            Command.PROCESS_REGS: sr.REGS_701,
            Command.PROCESS_MAPS: sr.MAPS_701,
            Command.PROCESS_RUNMASK: sr.RUNMASK_701,
        }
        # A second reading of a command returns this instead, when set.
        self.second: dict[Command, CommandResult] = {
            Command.THREAD_TIMES: CommandResult(sr.TIMES_2)
        }
        self.pids: list[int | None] = []
        self.filesystem = FakeFiles()
        self.commands: list[Command] = []
        self.connections = 0
        self.connect_error: Exception | None = None
        # Control commands: the line a real session would send (with `profile` set), what ran,
        # and their result.
        self.profile: TargetProfile | None = None
        self.lines: list[str] = []
        self.controls: list[tuple[Command, int | None, Control]] = []
        self.on_control: Callable[[Command, int | None, Control], CommandResult] | None = None

    @asynccontextmanager
    async def connect(self) -> AsyncIterator["FakeBackend"]:
        self.connections += 1
        if self.connect_error:
            raise self.connect_error
        yield self

    async def run(
        self, command: Command, pid: int | None = None, control: Control | None = None
    ) -> CommandResult:
        repeat = command in self.commands
        self.commands.append(command)
        self.pids.append(pid)
        # The real session builds every line the same way, so its refusals apply here too.
        line = command_line(self.profile, command, pid, control) if self.profile else None
        if control is not None:
            if line is not None:
                self.lines.append(line)
            self.controls.append((command, pid, control))
            if self.on_control is not None:
                return self.on_control(command, pid, control)
            return CommandResult("")
        if command in self.pid_results:
            if pid == 701:
                return CommandResult(self.pid_results[command])
            header = self.pid_results[command].split("\n", 1)[0] + "\n"
            return CommandResult(header, sr.DENIED if pid == 1 else "")
        if command is Command.SNAPSHOT:
            self.filesystem.entries["/data/demo/cores"] = Entry("directory")
            self.filesystem.add(f"/data/demo/cores/client-{pid}.core", b"SYNTHETIC-CORE")
        if repeat and command in self.second:
            return self.second[command]
        return self.results[command]

    @asynccontextmanager
    async def files(self) -> AsyncIterator[FakeFiles]:
        yield self.filesystem
