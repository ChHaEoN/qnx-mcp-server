from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath

from qnx_mcp.transport import Command, CommandResult, Entry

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
        }
        self.contents: dict[str, bytes] = {}
        self.canonical: dict[str, str] = {}
        self.reads: list[tuple[str, int, int]] = []
        self.listings: list[str] = []
        self.add("/data/demo/probe.txt", b"original synthetic marker\n")

    def add(self, path: str, content: bytes) -> None:
        self.entries[path] = Entry("file", len(content))
        self.contents[path] = content

    async def lstat(self, path: str) -> Entry:
        return self.entries[path]

    async def realpath(self, path: str) -> str:
        return self.canonical.get(path, path)

    async def read(self, path: str, offset: int, size: int) -> bytes:
        self.reads.append((path, offset, size))
        return self.contents[path][offset : offset + size]

    async def listdir(self, path: str, limit: int) -> tuple[list[tuple[str, Entry]], bool]:
        """Children in insertion order, like an unsorted readdir, stopping after the limit."""
        self.listings.append(path)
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
        }
        self.filesystem = FakeFiles()
        self.commands: list[Command] = []
        self.connections = 0
        self.connect_error: Exception | None = None

    @asynccontextmanager
    async def connect(self) -> AsyncIterator["FakeBackend"]:
        self.connections += 1
        if self.connect_error:
            raise self.connect_error
        yield self

    async def run(self, command: Command) -> CommandResult:
        self.commands.append(command)
        return self.results[command]

    @asynccontextmanager
    async def files(self) -> AsyncIterator[FakeFiles]:
        yield self.filesystem
