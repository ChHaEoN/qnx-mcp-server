"""Parse what a Linux target exposes under /proc and /sys, and journalctl's JSON lines.

Every function here is pure: it takes text the target returned and never touches the target.
Nothing infers a value the text does not hold."""

import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from .errors import ToolFailure
from .policy import safe_text
from .schemas import (
    BlockedOn,
    Interface,
    InterfaceAddress,
    LogEntry,
    Memory,
    Route,
    Socket,
    Thread,
)

# USER_HZ: the unit of utime and stime in /proc/PID/stat. 100 on every mainstream Linux
# architecture; the target's sysconf(_SC_CLK_TCK) cannot be read over SFTP.
CLOCK_TICKS = 100
POLICIES = {0: "other", 1: "fifo", 2: "rr", 3: "batch", 5: "idle", 6: "deadline"}
# Thread states that are not waiting for anything.
RUNNING_STATES = frozenset({"R"})
GONE_STATES = frozenset({"Z", "X"})
LOG_MESSAGE_LIMIT = 2048
# An interface name as the kernel allows it; anything else is not used to build a path.
IFNAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,15}$")


def parse_uname(text: str) -> tuple[str, str, str]:
    """`uname -srm` on Linux: kernel name, release and machine."""
    fields = text.strip().split()
    if len(fields) != 3:
        raise ToolFailure("parse_error", "Unexpected uname -srm layout")
    os_name, release, machine = fields
    arch = {"x86_64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
    if os_name != "Linux" or arch is None:
        raise ToolFailure("unsupported_target", "Expected a Linux x86_64 or aarch64 target")
    return safe_text(release[:128]), machine, arch


def parse_cpuinfo(text: str) -> tuple[int | None, str | None]:
    count = len(re.findall(r"(?m)^processor\s*:", text))
    models = {safe_text(m.strip()[:128]) for m in re.findall(r"(?m)^model name\s*:(.*)$", text)}
    return count or None, next(iter(models)) if len(models) == 1 else None


def parse_meminfo(text: str) -> Memory:
    """MemTotal, and MemAvailable (MemFree when the kernel predates it), both exact in kB."""
    values = {k: int(v) * 1024 for k, v in re.findall(r"(?m)^(\w+):\s+(\d{1,15}) kB$", text)}
    total = values.get("MemTotal")
    free = values.get("MemAvailable", values.get("MemFree"))
    if total is None or free is None or not 0 <= free <= total:
        return Memory()
    return Memory(free_bytes=free, total_bytes=total, approximate=False)


@dataclass(frozen=True)
class TaskStat:
    tid: int
    comm: str
    state: str
    cpu_seconds: float
    priority: int
    policy: str | None


def parse_stat(text: str) -> TaskStat:
    """/proc/PID/task/TID/stat. The name sits in parentheses and may itself hold any byte,
    so the fields are split after the last closing parenthesis."""
    head, sep, tail = text.rpartition(")")
    pid_text, _, comm = head.partition(" (")
    fields = tail.split()
    if not sep or not pid_text.isdigit() or len(fields) < 16:
        raise ValueError("stat layout")
    try:
        utime, stime = int(fields[11]), int(fields[12])
        priority = int(fields[15])
        policy = POLICIES.get(int(fields[38])) if len(fields) > 38 else None
    except ValueError:
        raise ValueError("stat fields") from None
    return TaskStat(
        tid=int(pid_text),
        comm=safe_text(comm[:64]),
        state=fields[0][:1],
        cpu_seconds=round((utime + stime) / CLOCK_TICKS, 3),
        priority=priority,
        policy=policy,
    )


def blocked_on(state: str, wchan: str | None) -> BlockedOn:
    """A Linux thread's wait: the kernel function it sleeps in (wchan), never a peer. The
    kernel prints 0 when it hides wchan from this account or the thread is not sleeping."""
    if state in RUNNING_STATES or state in GONE_STATES:
        return BlockedOn(kind="none", availability="not_applicable")
    symbol = (wchan or "").strip()
    if symbol and symbol != "0":
        return BlockedOn(kind="other", availability="observed", raw=safe_text(symbol[:64]))
    return BlockedOn(kind="other", availability="unknown")


def thread_from(stat: TaskStat, wchan: str | None) -> Thread:
    return Thread(
        tid=stat.tid,
        state=stat.state,
        priority=stat.priority,
        policy=stat.policy,
        blocked_on=blocked_on(stat.state, wchan),
    )


def is_futex_wait(thread: Thread) -> bool:
    return thread.state == "S" and thread.blocked_on.raw.startswith("futex")


def parse_cmdline(blob: bytes) -> str:
    """NUL-separated argv, shown joined by spaces; a trailing NUL ends the last argument."""
    parts = blob.rstrip(b"\x00").split(b"\x00")
    return safe_text(" ".join(p.decode("utf-8", "backslashreplace") for p in parts))


# network ----------------------------------------------------------------------------------


def hex_ipv4(value: str) -> str:
    """/proc/net prints IPv4 addresses as host-order (little-endian here) hex words."""
    return str(ipaddress.IPv4Address(int(value, 16).to_bytes(4, "little")))


def hex_ipv6(value: str, words_little: bool) -> str:
    raw = bytes.fromhex(value)
    if words_little:
        raw = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    return str(ipaddress.IPv6Address(raw))


def parse_net_dev(text: str) -> list[str]:
    names = []
    for line in text.splitlines()[2:]:
        name = line.partition(":")[0].strip()
        if IFNAME.fullmatch(name) and name not in (".", ".."):
            names.append(name)
    return names


IFF_FLAGS = (
    (0x1, "UP"),
    (0x2, "BROADCAST"),
    (0x8, "LOOPBACK"),
    (0x10, "POINTOPOINT"),
    (0x40, "RUNNING"),
    (0x80, "NOARP"),
    (0x100, "PROMISC"),
    (0x1000, "MULTICAST"),
)


def interface_from(name: str, sysfs: dict[str, str | None]) -> Interface:
    """One interface from /sys/class/net/NAME/{flags,mtu,operstate,address}."""
    flags: list[str] = []
    try:
        value = int((sysfs.get("flags") or "").strip(), 16)
        flags = [label for bit, label in IFF_FLAGS if value & bit]
    except ValueError:
        pass
    mtu_text = (sysfs.get("mtu") or "").strip()
    mac = (sysfs.get("address") or "").strip().lower()
    return Interface(
        name=name,
        flags=flags,
        up="UP" in flags,
        mtu=int(mtu_text) if mtu_text.isdigit() else None,
        mac=mac if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else None,
        status=safe_text((sysfs.get("operstate") or "").strip()[:32]) or None,
    )


@dataclass(frozen=True)
class V4Route:
    interface: str
    network: ipaddress.IPv4Network
    gateway: str
    flags: int


def route_flags(value: int) -> str:
    return "".join(letter for bit, letter in ((0x1, "U"), (0x2, "G"), (0x4, "H")) if value & bit)


def parse_route(text: str, notes: Counter[str]) -> list[V4Route]:
    routes = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if not f:
            continue
        try:
            dest, gateway, mask = hex_ipv4(f[1]), hex_ipv4(f[2]), hex_ipv4(f[7])
            network = ipaddress.IPv4Network(f"{dest}/{mask}", strict=False)
            routes.append(V4Route(safe_text(f[0][:16]), network, gateway, int(f[3], 16)))
        except (IndexError, ValueError):
            notes["route lines not parsed"] += 1
    return routes


def v4_route_rows(routes: list[V4Route]) -> list[Route]:
    return [
        Route(
            family="inet",
            destination="default" if r.network.prefixlen == 0 else str(r.network),
            gateway=r.gateway,
            flags=route_flags(r.flags),
            interface=r.interface,
        )
        for r in routes
    ]


def parse_ipv6_route(text: str, notes: Counter[str]) -> list[Route]:
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) != 10:
            if line.strip():
                notes["ipv6_route lines not parsed"] += 1
            continue
        try:
            dest = hex_ipv6(f[0], words_little=False)
            length = int(f[1], 16)
            gateway = hex_ipv6(f[4], words_little=False)
            flags = int(f[8], 16)
        except ValueError:
            notes["ipv6_route lines not parsed"] += 1
            continue
        if flags & 0x200:  # RTF_REJECT: the kernel's unreachable placeholders
            continue
        out.append(
            Route(
                family="inet6",
                destination="default" if length == 0 else f"{dest}/{length}",
                gateway=gateway,
                flags=route_flags(flags),
                interface=safe_text(f[9][:16]),
            )
        )
    return out


def parse_if_inet6(text: str) -> dict[str, list[InterfaceAddress]]:
    out: dict[str, list[InterfaceAddress]] = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) != 6:
            continue
        try:
            address = hex_ipv6(f[0], words_little=False)
            prefix = int(f[2], 16)
        except ValueError:
            continue
        out.setdefault(f[5], []).append(
            InterfaceAddress(family="inet6", address=address, prefixlen=prefix)
        )
    return out


def parse_fib_locals(text: str) -> list[str]:
    """The addresses the kernel holds as local (`/32 host LOCAL`) in /proc/net/fib_trie."""
    found: dict[str, None] = {}
    last: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("|-- "):
            last = stripped[4:].strip()
        elif last and stripped.startswith("/32 host LOCAL"):
            try:
                found[str(ipaddress.IPv4Address(last))] = None
            except ValueError:
                pass
    return list(found)


def place_v4_addresses(
    locals_: list[str], routes: list[V4Route]
) -> tuple[dict[str, list[InterfaceAddress]], int]:
    """Attribute each local IPv4 address to the interface of the longest on-link route that
    contains it; /proc names no interface for an address. Returns those left unplaced."""
    placed: dict[str, list[InterfaceAddress]] = {}
    unplaced = 0
    for text in locals_:
        address = ipaddress.IPv4Address(text)
        if address.is_loopback:
            placed.setdefault("lo", []).append(
                InterfaceAddress(family="inet", address=text, prefixlen=8)
            )
            continue
        best = max(
            (
                r
                for r in routes
                if not r.flags & 0x2 and r.network.prefixlen > 0 and address in r.network
            ),
            key=lambda r: r.network.prefixlen,
            default=None,
        )
        if best is None:
            unplaced += 1
            continue
        placed.setdefault(best.interface, []).append(
            InterfaceAddress(
                family="inet",
                address=text,
                netmask=str(best.network.netmask),
                prefixlen=best.network.prefixlen,
            )
        )
    return placed, unplaced


TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT_1",
    "05": "FIN_WAIT_2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def endpoint(value: str, v6: bool) -> str:
    address, _, port = value.partition(":")
    host = hex_ipv6(address, words_little=True) if v6 else hex_ipv4(address)
    return f"[{host}]:{int(port, 16)}" if v6 else f"{host}:{int(port, 16)}"


def parse_sockets(text: str, proto: str, notes: Counter[str]) -> list[Socket]:
    """/proc/net/{tcp,tcp6,udp,udp6}. UDP state 07 means unconnected and gets no state."""
    v6 = proto.endswith("6")
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 5:
            continue
        try:
            local, foreign = endpoint(f[1], v6), endpoint(f[2], v6)
            tx, _, rx = f[4].partition(":")
            send_q, recv_q = int(tx, 16), int(rx, 16)
        except ValueError:
            notes[f"{proto} lines not parsed"] += 1
            continue
        state = TCP_STATES.get(f[3].upper())
        if proto.startswith("udp"):
            state = "ESTABLISHED" if f[3] == "01" else None
        out.append(
            Socket(
                proto=proto,
                recv_q=recv_q,
                send_q=send_q,
                local=local,
                foreign=foreign,
                state=state,
            )
        )
    return out


def count_unix(text: str) -> int:
    return max(0, sum(1 for line in text.splitlines() if line.strip()) - 1)


# journald ---------------------------------------------------------------------------------


def field(record: dict[str, object], name: str) -> str | None:
    """journalctl JSON: a string, a list of byte values (binary data), or a list of either
    when a field repeats; the first value is used."""
    value = record.get(name)
    if isinstance(value, list) and value and all(isinstance(b, int) for b in value):
        try:
            return bytes(value).decode("utf-8", "replace")  # type: ignore[arg-type]
        except ValueError:
            return None
    if isinstance(value, list):
        value = value[0] if value else None
        if isinstance(value, list):
            return field({"v": value}, "v")
    return value if isinstance(value, str) else None


def number(text: str | None, digits: int = 10) -> int | None:
    return int(text) if text is not None and text.isdigit() and len(text) <= digits else None


def parse_journal(text: str) -> tuple[list[LogEntry], Counter[str]]:
    """journalctl -o json lines, newest first as -r prints them, returned oldest first.

    buffer_set is SYSLOG_IDENTIFIER (else _COMM), buffer is _SYSTEMD_UNIT, severity is the
    syslog PRIORITY 0-7. journald has no numeric message code, so code is always 0."""
    notes: Counter[str] = Counter()
    entries: list[LogEntry] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            notes["journal lines not parsed"] += 1
            continue
        if not isinstance(record, dict):
            notes["journal lines not parsed"] += 1
            continue
        micros = number(field(record, "__REALTIME_TIMESTAMP"), digits=17)
        if micros is None:
            notes["journal entries without a timestamp skipped"] += 1
            continue
        message = field(record, "MESSAGE") or ""
        if len(message) > LOG_MESSAGE_LIMIT:
            message = message[:LOG_MESSAGE_LIMIT]
            notes["log message segments clipped"] += 1
        priority = number(field(record, "PRIORITY"))
        identifier = field(record, "SYSLOG_IDENTIFIER") or field(record, "_COMM") or "unknown"
        entries.append(
            LogEntry(
                timestamp=datetime.fromtimestamp(micros / 1_000_000, UTC).isoformat(
                    timespec="microseconds"
                ),
                epoch_ms=micros // 1000,
                pid=number(field(record, "_PID")),
                tid=number(field(record, "TID")) or 0,
                buffer_set=safe_text(identifier[:128]),
                buffer=safe_text((field(record, "_SYSTEMD_UNIT") or "")[:128]),
                severity=priority if priority is not None and priority <= 7 else 6,
                code=0,
                message=safe_text(message),
            )
        )
    entries.reverse()
    return entries, notes
