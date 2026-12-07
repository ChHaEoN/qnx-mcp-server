"""A synthetic Linux target: a hand-written /proc and /sys tree and the two fixed commands.

Every name, address and number here is invented; addresses come from the documentation
ranges (192.0.2.0/24, 203.0.113.0/24, 2001:db8::/32)."""

import json
from pathlib import PurePosixPath

import asyncssh

from qnx_mcp.config import TargetProfile
from qnx_mcp.transport import Command, CommandResult, Entry

from .fakes import FakeBackend, FakeFiles

UNAME = "Linux 6.1.0-synthetic x86_64\n"
CPUINFO = (
    "processor\t: 0\nmodel name\t: Fictional CPU 100\n\n"
    "processor\t: 1\nmodel name\t: Fictional CPU 100\n\n"
)
MEMINFO = "MemTotal:        1024000 kB\nMemFree:          200000 kB\nMemAvailable:     512000 kB\n"


def stat_line(tid: int, comm: str, state: str, ticks: int = 0, prio: int = 20, policy: int = 0):
    """A /proc/PID/task/TID/stat line: fields 3.. after the name, policy in field 41."""
    fields = ["0"] * 50
    fields[0] = state
    fields[11] = str(ticks)  # utime
    fields[12] = "0"  # stime
    fields[15] = str(prio)
    fields[38] = str(policy)
    return f"{tid} ({comm}) {' '.join(fields)}\n"


# pid -> (comm, {tid: (state, wchan, ticks)})
TASKS: dict[int, tuple[str, dict[int, tuple[str, str, int]]]] = {
    1: ("init", {1: ("S", "do_epoll_wait", 50)}),
    400: (
        "worker",
        {
            400: ("S", "futex_wait_queue", 10),
            401: ("R", "0", 300),
            402: ("D", "io_schedule", 5),
        },
    ),
    500: ("server (x)", {500: ("S", "inet_csk_accept", 7)}),
}

NET_DEV = (
    "Inter-|   Receive                |  Transmit\n"
    " face |bytes    packets errs drop|bytes    packets errs drop\n"
    "    lo:       0       0    0    0        0       0    0    0\n"
    "  eth0:       0       0    0    0        0       0    0    0\n"
)
ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
    "eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
)
ZERO6 = "0" * 32
IPV6_ROUTE = (
    f"20010db8000000000000000000000000 40 {ZERO6} 00 {ZERO6} 00000100 00000001 00000000 "
    "00000001     eth0\n"
    f"{ZERO6} 00 {ZERO6} 00 {ZERO6} ffffffff 00000001 00000000 00200200       lo\n"
)
FIB_TRIE = (
    "Main:\n"
    "  +-- 0.0.0.0/0 3 0 5\n"
    "     |-- 0.0.0.0\n"
    "        /0 universe UNICAST\n"
    "     +-- 127.0.0.0/8 2 0 2\n"
    "        |-- 127.0.0.1\n"
    "           /32 host LOCAL\n"
    "     |-- 192.0.2.15\n"
    "        /32 host LOCAL\n"
    "Local:\n"
    "     |-- 192.0.2.15\n"
    "        /32 host LOCAL\n"
)
IF_INET6 = (
    "00000000000000000000000000000001 01 80 10 80       lo\n"
    "20010db8000000000000000000000015 02 40 00 80     eth0\n"
)
TCP_HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
TCP = (
    TCP_HEAD
    + "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
    + "   1: 0F0200C0:0016 097100CB:9C40 01 00000010:00000002 00:00000000 00000000     0\n"
)
TCP6 = TCP_HEAD + (
    "   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A "
    "00000000:00000000 00:00000000 00000000     0\n"
)
UDP = TCP_HEAD + (
    "   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0\n"
)
UNIX = "Num       RefCount Protocol Flags    Type St Inode Path\n0: 2 0 0 1 01 100\n0: 2 0 0 1 01 101\n"

# journalctl -o json -r: newest first.
JOURNAL = [
    {
        "__REALTIME_TIMESTAMP": "1767225602000000",
        "MESSAGE": "worker stalled",
        "PRIORITY": "3",
        "_PID": "400",
        "SYSLOG_IDENTIFIER": "worker",
    },
    {
        "__REALTIME_TIMESTAMP": "1767225601000000",
        "MESSAGE": "worker started",
        "PRIORITY": "6",
        "_PID": "400",
        "TID": "401",
        "SYSLOG_IDENTIFIER": "worker",
        "_SYSTEMD_UNIT": "worker.service",
    },
    {
        "__REALTIME_TIMESTAMP": "1767225600000000",
        "MESSAGE": [98, 105, 110],
        "PRIORITY": "6",
        "_PID": "1",
        "_COMM": "init",
    },
]


def journal_text(records: list[dict[str, object]]) -> str:
    return "".join(json.dumps(r) + "\n" for r in records)


class LinuxFiles(FakeFiles):
    """FakeFiles plus missing-file and permission errors on reads, and parent directories."""

    def __init__(self) -> None:
        super().__init__()
        self.read_denied: set[str] = set()

    def put(self, path: str, content: bytes | str) -> None:
        for parent in reversed(PurePosixPath(path).parents):
            if str(parent) != "/":
                self.entries.setdefault(str(parent), Entry("directory"))
        # /proc and /sys files report size 0 over SFTP.
        self.entries[path] = Entry("file", 0)
        self.contents[path] = content.encode() if isinstance(content, str) else content

    def link(self, path: str, target: str) -> None:
        self.put(path, b"")
        self.entries[path] = Entry("symlink")
        self.links[path] = target

    def mkdir(self, path: str) -> None:
        self.put(path + "/.keep", b"")
        del self.entries[path + "/.keep"]

    async def read(self, path: str, offset: int, size: int) -> bytes:
        if path in self.read_denied:
            raise asyncssh.SFTPPermissionDenied("synthetic")
        if path not in self.contents:
            raise asyncssh.SFTPNoSuchFile("synthetic")
        return await super().read(path, offset, size)


def set_task(files: LinuxFiles, pid: int, comm: str, tid: int, state: str, wchan: str, ticks: int):
    base = f"/proc/{pid}/task/{tid}"
    files.put(f"{base}/stat", stat_line(tid, comm, state, ticks))
    files.put(f"{base}/wchan", wchan)


class LinuxBackend(FakeBackend):
    def __init__(self, journal: str | None = None) -> None:
        super().__init__()
        self.results = {
            Command.LINUX_UNAME: CommandResult(UNAME),
            Command.JOURNAL: CommandResult(
                journal if journal is not None else journal_text(JOURNAL)
            ),
        }
        self.second = {}
        files = LinuxFiles()
        files.put("/proc/cpuinfo", CPUINFO)
        files.put("/proc/meminfo", MEMINFO)
        files.put("/usr/bin/uname", b"ELF")
        files.entries["/usr/bin/uname"] = Entry("file", 3)
        for pid, (comm, threads) in TASKS.items():
            for tid, (state, wchan, ticks) in threads.items():
                set_task(files, pid, comm, tid, state, wchan, ticks)
        # A process whose task list this account may not read.
        files.mkdir("/proc/600/task")
        files.denied.add("/proc/600/task")
        files.put("/proc/400/cmdline", b"/opt/demo/worker\x00--mode\x00demo\x00")
        files.put("/proc/400/environ", b"SECRET=never-read\x00")
        files.link("/proc/400/fd/0", "/dev/null")
        files.link("/proc/400/fd/1", "pipe:[1001]")
        files.link("/proc/400/fd/3", "socket:[2002]")
        files.put("/proc/500/cmdline", b"server\x00")
        files.mkdir("/proc/500/fd")
        files.denied.add("/proc/500/fd")
        for name, text in (
            ("dev", NET_DEV),
            ("route", ROUTE),
            ("ipv6_route", IPV6_ROUTE),
            ("fib_trie", FIB_TRIE),
            ("if_inet6", IF_INET6),
            ("tcp", TCP),
            ("tcp6", TCP6),
            ("udp", UDP),
            ("udp6", TCP_HEAD),
            ("unix", UNIX),
        ):
            files.put(f"/proc/net/{name}", text)
        for ifname, flags, mtu, state, mac in (
            ("lo", "0x9", "65536", "unknown", "00:00:00:00:00:00"),
            ("eth0", "0x1043", "1500", "up", "02:00:00:00:00:01"),
        ):
            for key, value in (
                ("flags", flags),
                ("mtu", mtu),
                ("operstate", state),
                ("address", mac),
            ):
                files.put(f"/sys/class/net/{ifname}/{key}", value + "\n")
        files.put("/data/demo/app.log", b"line one\nline two\n")
        files.entries["/data/demo/app.log"] = Entry("file", 18)
        self.filesystem = files


def linux_profile(**overrides: object) -> TargetProfile:
    values: dict[str, object] = {
        "target_id": "linux-a",
        "os": "linux",
        "user": "diag",
        "read_roots": ("/data/demo",),
    }
    values.update(overrides)
    return TargetProfile(**values)  # type: ignore[arg-type]
