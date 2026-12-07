"""Parsers for the fixed reports behind the second tool set: pidin sub-reports, ifconfig,
netstat, mount, df and gdb. Unrecognized lines are counted, never guessed at."""

import re
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from .errors import ToolFailure
from .parsers import parse_blocked
from .policy import safe_text
from .schemas import (
    FileDescriptor,
    FilesystemUsage,
    Frame,
    Interface,
    InterfaceAddress,
    Mount,
    Route,
    Socket,
    Thread,
    ThreadBacktrace,
)

_NUMBER = re.compile(r"\d{1,10}")
_PRIORITY = re.compile(r"(\d{1,3})([a-zA-Z]?)")
_STATE = re.compile(r"[A-Z][A-Z0-9_-]{0,31}\??")
_SIZE = re.compile(r"(\d{1,16}(?:\.\d{1,3})?)([KMG]?)")
_SECONDS = re.compile(r"(?:(?:(\d{1,6}):)?(\d{1,6}):)?(\d{1,10}(?:\.\d{1,9})?)")
_HEX = re.compile(r"[0-9a-fA-F]{1,16}")


def split_header(line: str) -> list[str]:
    return [cell.strip() for cell in line.split("|")]


def require_header(lines: list[str], expected: list[str], what: str) -> None:
    if not lines or split_header(lines[0]) != expected:
        raise ToolFailure("parse_error", f"Unexpected {what} header")


def parse_size(text: str) -> int | None:
    """pidin sizes: plain bytes, or K/M/G with powers of 1024."""
    m = _SIZE.fullmatch(text.strip())
    if m is None:
        return None
    scale = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}[m[2]]
    return int(Decimal(m[1]) * scale)


def parse_seconds(text: str) -> float | None:
    m = _SECONDS.fullmatch(text.strip())
    if m is None:
        return None
    hours, minutes, seconds = m.groups()
    try:
        value = Decimal(seconds) + 60 * int(minutes or 0) + 3600 * int(hours or 0)
    except InvalidOperation:
        return None
    return float(value)


@dataclass(frozen=True)
class TimeRow:
    executable: str
    state: str
    priority: int | None
    last_cpu: int | None
    seconds: float


TIMES_HEADER = ["pid", "tid", "prio", "STATE", "sutime", "cpu", "name"]


def parse_thread_times(text: str) -> tuple[dict[tuple[int, int], TimeRow], Counter[str]]:
    """`pidin -F "%a|%b|%p|%J|%z|%l|%n"`: one row per account-visible thread."""
    lines = [line for line in text.split("\n") if line.strip()]
    require_header(lines, TIMES_HEADER, "pidin thread times")
    rows: dict[tuple[int, int], TimeRow] = {}
    notes: Counter[str] = Counter()
    for line in lines[1:]:
        fields = [f.strip() for f in line.split("|", 6)]
        if len(fields) != 7:
            notes["malformed time rows"] += 1
            continue
        pid, tid, prio, state, sutime, cpu, name = fields
        seconds = parse_seconds(sutime)
        if not (_NUMBER.fullmatch(pid) and _NUMBER.fullmatch(tid)) or seconds is None:
            notes["malformed time rows"] += 1
            continue
        priority = _PRIORITY.fullmatch(prio)
        rows[(int(pid), int(tid))] = TimeRow(
            executable=safe_text(name),
            state=state if _STATE.fullmatch(state) else safe_text(state[:32]),
            priority=int(priority[1]) if priority else None,
            last_cpu=int(cpu) if _NUMBER.fullmatch(cpu) else None,
            seconds=seconds,
        )
    if not rows and notes:
        raise ToolFailure("parse_error", "No valid pidin time rows")
    return rows, notes


@dataclass
class MemoryRow:
    executable: str
    threads: int
    code: int | None
    data: int | None
    stack: int | None


MEMORY_HEADER = ["pid", "tid", "code", "data", "stack", "name"]


def parse_memory(text: str) -> tuple[dict[int, MemoryRow], Counter[str]]:
    """`pidin -F "%a|%b|%c|%d|%m|%n"`: one row per thread; sizes are per process. The stack
    column reads `thread/process`, so the process total is the part after the slash."""
    lines = [line for line in text.split("\n") if line.strip()]
    require_header(lines, MEMORY_HEADER, "pidin memory")
    rows: dict[int, MemoryRow] = {}
    notes: Counter[str] = Counter()
    for line in lines[1:]:
        fields = [f.strip() for f in line.split("|", 5)]
        if len(fields) != 6 or not _NUMBER.fullmatch(fields[0]):
            notes["malformed memory rows"] += 1
            continue
        pid = int(fields[0])
        if pid in rows:
            rows[pid].threads += 1
            continue
        stack = fields[4].rsplit("/", 1)[-1]
        rows[pid] = MemoryRow(
            executable=safe_text(fields[5]),
            threads=1,
            code=parse_size(fields[2]),
            data=parse_size(fields[3]),
            stack=parse_size(stack),
        )
    if not rows and notes:
        raise ToolFailure("parse_error", "No valid pidin memory rows")
    return rows, notes


def parse_arguments(text: str, pid: int) -> str | None:
    """`pidin -p PID -F "%a|%A"`: the argument column after argv[0], or None if no row."""
    lines = [line for line in text.split("\n") if line.strip()]
    require_header(lines, ["pid", "Arguments"], "pidin arguments")
    for line in lines[1:]:
        head, _, rest = line.partition("|")
        if head.strip() == str(pid):
            return safe_text(rest.strip()[:4096])
    return None


_FD = re.compile(r"\s*(\d{1,10})(s?)\s+(\d{1,10})\s+(.*?)\s*")
_SERVER = re.compile(r"<(.{1,128})>:(\d{1,10})")
_HEADER_ROW = re.compile(r"\s*(\d{1,10})\s+(\S.*?)\s*")


def parse_fds(text: str, pid: int) -> tuple[str | None, list[FileDescriptor], Counter[str]]:
    """`pidin -p PID fds`: a process row, then one indented row per fd or side-channel coid.
    A server shown as `<name>:N` is a connection to that process's channel N."""
    lines = [line for line in text.split("\n") if line.strip()]
    if not lines or lines[0].split() != ["pid", "name"]:
        raise ToolFailure("parse_error", "Unexpected pidin fds header")
    executable = None
    fds: list[FileDescriptor] = []
    notes: Counter[str] = Counter()
    for line in lines[1:]:
        # The process row is space-indented; fd rows start with a tab.
        head = _HEADER_ROW.fullmatch(line)
        if not line.startswith("\t") and head and head[1] == str(pid):
            executable = executable or safe_text(head[2])
            continue
        if line.startswith("\t") and (m := _FD.fullmatch(line)):
            fd, side, server_pid, rest = m.groups()
            server = _SERVER.fullmatch(rest)
            fds.append(
                FileDescriptor(
                    fd=int(fd),
                    side_channel=side == "s",
                    server_pid=int(server_pid),
                    server=safe_text(server[1] if server else rest[:256]),
                    channel_id=int(server[2]) if server else None,
                    raw=safe_text(line.strip()[:256]),
                )
            )
        else:
            notes["unrecognized fd lines"] += 1
    return executable, fds, notes


def parse_threads(text: str, pid: int) -> tuple[str | None, list[Thread], Counter[str]]:
    """The list_processes thread format, restricted to one PID."""
    from .parsers import THREAD_HEADER

    lines = [line for line in text.split("\n") if line.strip()]
    require_header(lines, THREAD_HEADER, "pidin thread")
    executable = None
    threads: list[Thread] = []
    notes: Counter[str] = Counter()
    for line in lines[1:]:
        fields = [f.strip() for f in line.split("|")]
        if len(fields) != 6 or fields[0] != str(pid) or not _NUMBER.fullmatch(fields[1]):
            notes["malformed thread rows"] += 1
            continue
        _, tid, prio, state, blocked, name = fields
        executable = executable or safe_text(name)
        priority = _PRIORITY.fullmatch(prio)
        threads.append(
            Thread(
                tid=int(tid),
                state=state if _STATE.fullmatch(state) else safe_text(state[:32]),
                priority=int(priority[1]) if priority else None,
                policy=(priority[2] or None) if priority else None,
                blocked_on=parse_blocked(state, blocked),
            )
        )
    return executable, threads, notes


_REGS_HEAD = re.compile(r"\s*(\d{1,10})\s+(\d{1,10})\s+(\S.*?)\s*")
_REG = re.compile(r"([a-z][a-z0-9]{0,7}):\s*([0-9a-fA-F]{1,16})\b")
IP_REGISTERS = ("rip", "pc", "elr")
SP_REGISTERS = ("rsp", "sp")


@dataclass(frozen=True)
class Registers:
    tid: int
    executable: str
    ip: int | None
    sp: int | None


def parse_regs(text: str, pid: int) -> tuple[list[Registers], Counter[str]]:
    """`pidin -p PID regs`: per thread a `pid tid name` row, then `reg:hex` pairs. Only the
    instruction and stack pointers are kept; other register values are not returned."""
    lines = [line for line in text.split("\n") if line.strip()]
    if not lines or lines[0].split() != ["pid", "tid", "name"]:
        raise ToolFailure("parse_error", "Unexpected pidin regs header")
    out: list[Registers] = []
    notes: Counter[str] = Counter()
    current: tuple[int, str] | None = None
    regs: dict[str, int] = {}

    def flush() -> None:
        if current is not None:
            ip = next((regs[k] for k in IP_REGISTERS if k in regs), None)
            sp = next((regs[k] for k in SP_REGISTERS if k in regs), None)
            if ip is None:
                notes["threads without an instruction pointer"] += 1
            out.append(Registers(current[0], current[1], ip, sp))

    for line in lines[1:]:
        head = _REGS_HEAD.fullmatch(line)
        if head and head[1] == str(pid) and not _REG.search(line):
            flush()
            current, regs = (int(head[2]), safe_text(head[3])), {}
            continue
        pairs = _REG.findall(line)
        if not pairs or current is None:
            notes["unrecognized register lines"] += 1
            continue
        for key, value in pairs:
            regs[key] = int(value, 16)
    flush()
    return out, notes


_MAP = re.compile(r"\s+(\S(?:.*?\S)?)\s+@([0-9a-fA-F]{1,16})(?:\s+\(\s*\d+\))?(?:\s+(\S+))?.*")


@dataclass(frozen=True)
class Mapping:
    name: str | None
    base: int


def parse_maps(text: str) -> list[Mapping]:
    """`pidin -p PID mem`: mapping rows `name @base ...`. `**...**` rows are anonymous."""
    maps = []
    for line in text.split("\n"):
        if m := _MAP.fullmatch(line):
            name = m[1]
            maps.append(Mapping(None if name.startswith("**") else safe_text(name), int(m[2], 16)))
    return sorted(maps, key=lambda item: item.base)


def locate(ip: int, maps: list[Mapping]) -> Mapping | None:
    """The named mapping with the highest base at or below ip, when no anonymous mapping lies
    between them; otherwise the address is not attributed to a module."""
    best = None
    for item in maps:
        if item.base > ip:
            break
        best = item
    return best if best is not None and best.name is not None else None


_IFACE = re.compile(r"([A-Za-z0-9_.-]{1,32}): flags=[0-9a-fA-F]+<([A-Z0-9_,]*)>.*?(?:mtu (\d+))?")
_INET = re.compile(r"inet (\S+) netmask (0x[0-9a-fA-F]{8})")
_INET6 = re.compile(r"inet6 (\S+) prefixlen (\d{1,3})")
_ETHER = re.compile(r"ether ([0-9a-fA-F:]{17})")
_STATUS = re.compile(r"status: (\S+)")


def netmask(hexmask: str) -> str:
    value = int(hexmask, 16)
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def parse_ifconfig(text: str) -> tuple[list[Interface], Counter[str]]:
    interfaces: list[Interface] = []
    notes: Counter[str] = Counter()
    for line in text.split("\n"):
        if not line.strip():
            continue
        if not line[0].isspace():
            if m := _IFACE.fullmatch(line.rstrip()):
                flags = [f for f in m[2].split(",") if f]
                interfaces.append(
                    Interface(
                        name=m[1],
                        flags=flags,
                        up="UP" in flags,
                        mtu=int(m[3]) if m[3] else None,
                    )
                )
            else:
                notes["unrecognized interface lines"] += 1
            continue
        if not interfaces:
            notes["unrecognized interface lines"] += 1
            continue
        iface = interfaces[-1]
        body = line.strip()
        if m := _INET.match(body):
            iface.addresses.append(
                InterfaceAddress(family="inet", address=m[1], netmask=netmask(m[2]))
            )
        elif m := _INET6.match(body):
            iface.addresses.append(
                InterfaceAddress(family="inet6", address=safe_text(m[1]), prefixlen=int(m[2]))
            )
        elif m := _ETHER.match(body):
            iface.mac = m[1].lower()
        elif m := _STATUS.match(body):
            iface.status = m[1]
    return interfaces, notes


def parse_routes(text: str) -> tuple[list[Route], Counter[str]]:
    routes: list[Route] = []
    notes: Counter[str] = Counter()
    family: str | None = None
    for line in text.split("\n"):
        body = line.strip()
        if not body or body == "Routing tables" or body.startswith("Destination"):
            continue
        if body in ("Internet:", "Internet6:"):
            family = "inet" if body == "Internet:" else "inet6"
            continue
        fields = body.split()
        if family is None or len(fields) < 3:
            notes["unrecognized route lines"] += 1
            continue
        routes.append(
            Route(
                family="inet" if family == "inet" else "inet6",
                destination=safe_text(fields[0]),
                gateway=safe_text(fields[1]),
                flags=fields[2],
                interface=safe_text(fields[3]) if len(fields) > 3 else None,
            )
        )
    return routes, notes


def parse_sockets(text: str) -> tuple[list[Socket], int, Counter[str]]:
    """`netstat -an`: Internet sockets as rows; UNIX domain sockets are only counted."""
    sockets: list[Socket] = []
    notes: Counter[str] = Counter()
    unix = 0
    section = None
    for line in text.split("\n"):
        body = line.strip()
        if not body:
            continue
        if body.startswith("Active Internet"):
            section = "inet"
            continue
        if body.startswith("Active UNIX"):
            section = "unix"
            continue
        if body.startswith(("Proto", "Address")):
            continue
        if section == "unix":
            unix += 1
            continue
        fields = body.split()
        if (
            section != "inet"
            or len(fields) not in (5, 6)
            or not (fields[1].isdigit() and fields[2].isdigit())
        ):
            notes["unrecognized socket lines"] += 1
            continue
        sockets.append(
            Socket(
                proto=fields[0],
                recv_q=int(fields[1]),
                send_q=int(fields[2]),
                local=safe_text(fields[3]),
                foreign=safe_text(fields[4]),
                state=fields[5] if len(fields) == 6 else None,
            )
        )
    return sockets, unix, notes


_MOUNT = re.compile(r"(\S{1,1024}) on (\S{1,1024}) type (\S{1,64})\s*")


def parse_mounts(text: str) -> tuple[list[Mount], Counter[str]]:
    mounts: list[Mount] = []
    notes: Counter[str] = Counter()
    for line in text.split("\n"):
        if not line.strip():
            continue
        if m := _MOUNT.fullmatch(line):
            mounts.append(Mount(device=safe_text(m[1]), mount_point=safe_text(m[2]), type=m[3]))
        else:
            notes["unrecognized mount lines"] += 1
    return mounts, notes


def parse_df(text: str) -> tuple[list[FilesystemUsage], Counter[str]]:
    lines = [line for line in text.split("\n") if line.strip()]
    if not lines or not lines[0].split()[:2] == ["Filesystem", "512-blocks"]:
        raise ToolFailure("parse_error", "Unexpected df -P header")
    rows: list[FilesystemUsage] = []
    notes: Counter[str] = Counter()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) not in (5, 6) or not all(f.isdigit() for f in fields[1:4]):
            notes["unrecognized df lines"] += 1
            continue
        capacity = fields[4].removesuffix("%")
        rows.append(
            FilesystemUsage(
                filesystem=safe_text(fields[0]),
                blocks_512=int(fields[1]),
                used_512=int(fields[2]),
                available_512=int(fields[3]),
                capacity_percent=int(capacity) if capacity.isdigit() else None,
                mounted_on=safe_text(fields[5]) if len(fields) == 6 else None,
            )
        )
    return rows, notes


def parse_addr2line(text: str, count: int) -> list[tuple[str | None, str | None, int | None]]:
    """`addr2line -f -C -e FILE ADDR...`: two lines per address, function then file:line."""
    lines = text.split("\n")
    out = []
    for i in range(count):
        function = lines[2 * i].strip() if 2 * i < len(lines) else ""
        where = lines[2 * i + 1].strip() if 2 * i + 1 < len(lines) else ""
        source, _, line = where.rpartition(":")
        line = line.split(" ", 1)[0]
        out.append(
            (
                None if function in ("", "??") else safe_text(function[:256]),
                None if source in ("", "??") else safe_text(source[:512]),
                int(line) if line.isdigit() and int(line) > 0 else None,
            )
        )
    return out


_GDB_THREAD = re.compile(r"Thread (\d{1,6}) \((.*)\):?")
_GDB_TID = re.compile(r"\btid:? (\d{1,10})")
_GDB_FRAME = re.compile(
    r"#(\d{1,4})\s+(?:(0x[0-9a-fA-F]{1,16}) in )?(\S+?)\s*(?:\(.*?\))?"
    r"(?: at (\S+):(\d{1,9}))?(?: from (\S+))?\s*"
)


def parse_gdb_backtraces(text: str) -> tuple[list[ThreadBacktrace], Counter[str]]:
    """`thread apply all bt` in gdb batch mode, with frame arguments switched off."""
    threads: list[ThreadBacktrace] = []
    notes: Counter[str] = Counter()
    for line in text.split("\n"):
        body = line.strip()
        if m := _GDB_THREAD.fullmatch(body):
            tid = _GDB_TID.search(m[2])
            threads.append(
                ThreadBacktrace(thread=int(m[1]), tid=int(tid[1]) if tid else None, frames=[])
            )
        elif (m := _GDB_FRAME.fullmatch(body)) and body.startswith("#"):
            if not threads:
                # gdb prints the current frame when it loads the core; the per-thread
                # backtraces that follow repeat it under their own headers.
                continue
            frames = threads[-1].frames
            if len(frames) >= 64:
                notes["frames beyond 64 per thread dropped"] += 1
                continue
            index, address, function, source, line_no, module = m.groups()
            frames.append(
                Frame(
                    index=int(index),
                    address=address,
                    function=None if function == "??" else safe_text(function[:256]),
                    source=safe_text(source[:512]) if source else None,
                    line=int(line_no) if line_no else None,
                    module=safe_text(module.rsplit("/", 1)[-1][:128]) if module else None,
                )
            )
    return threads, notes


def hex_address(value: int | None) -> str | None:
    return None if value is None else f"0x{value:x}"


def valid_hex(text: str) -> bool:
    return bool(_HEX.fullmatch(text))
