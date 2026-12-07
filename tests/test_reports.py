import pytest

from qnx_mcp.errors import ToolFailure
from qnx_mcp.reports import (
    locate,
    parse_addr2line,
    parse_arguments,
    parse_df,
    parse_fds,
    parse_gdb_backtraces,
    parse_ifconfig,
    parse_maps,
    parse_memory,
    parse_mounts,
    parse_regs,
    parse_routes,
    parse_seconds,
    parse_size,
    parse_sockets,
    parse_thread_times,
    parse_threads,
)

from . import synthetic_reports as sr


@pytest.mark.parametrize(
    ("text", "expected"),
    [("8192", 8192), ("1032K", 1032 * 1024), ("2M", 2 * 1024**2), ("1.5K", 1536), ("x", None)],
)
def test_sizes(text, expected):
    assert parse_size(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [("0.012", 0.012), ("1:00.050", 60.05), ("1:02:03.5", 3723.5), ("", None), ("1.2.3", None)],
)
def test_cpu_seconds(text, expected):
    assert parse_seconds(text) == expected


def test_thread_times_rows_and_bad_lines():
    rows, notes = parse_thread_times(sr.TIMES_1)
    assert rows[(701, 1)].seconds == 1.0 and rows[(701, 1)].last_cpu == 0
    assert rows[(804, 1)].state == "READY" and rows[(804, 1)].priority == 9
    assert notes["malformed time rows"] == 1
    with pytest.raises(ToolFailure):
        parse_thread_times("pid|tid|name\n")


def test_memory_rows_count_threads_and_take_the_process_stack():
    rows, notes = parse_memory(sr.MEMORY)
    assert rows[701].threads == 2 and rows[701].stack == 1024 * 1024
    assert rows[804].code == 6636 * 1024 and rows[900].data == 2 * 1024**2
    assert notes["malformed memory rows"] == 1


def test_arguments_fds_and_threads_for_one_pid():
    assert parse_arguments(sr.ARGS_701, 701) == "--mode demo --rate 5"
    assert parse_arguments(sr.ARGS_701, 702) is None
    executable, fds, notes = parse_fds(sr.FDS_701, 701)
    assert executable == "/data/demo/client"
    assert [(f.fd, f.side_channel, f.server_pid, f.server, f.channel_id) for f in fds] == [
        (0, False, 7, "pipe", 1),
        (1, False, 7, "pipe", 1),
        (3, False, 4103, "/data/demo/settings.txt", None),
        (0, True, 1, "procnto", 1),
        (3, True, 900, "server", 1),
    ]
    assert notes["unrecognized fd lines"] == 1
    name, threads, _ = parse_threads(sr.THREADS_701, 701)
    assert name == "/data/demo/client"
    assert threads[0].blocked_on.peer_pid == 900 and threads[1].state == "NANOSLEEP"


def test_regs_keep_only_instruction_and_stack_pointers():
    regs, notes = parse_regs(sr.REGS_701, 701)
    assert [(r.tid, hex(r.ip), hex(r.sp)) for r in regs] == [
        (1, "0x20000049aa", "0x1000000b28"),
        (2, "0x3000000ab4", "0x1000001e70"),
    ]
    assert not notes
    with pytest.raises(ToolFailure):
        parse_regs("garbage\n", 701)


def test_maps_attribute_addresses_to_named_modules_only():
    maps = parse_maps(sr.MAPS_701)
    assert [(m.name, hex(m.base)) for m in maps] == [
        ("libc.so.6", "0x2000000000"),
        (None, "0x20000a7000"),
        ("client", "0x3000000000"),
        (None, "0x5000000000"),
    ]
    assert locate(0x20000049AA, maps).name == "libc.so.6"
    assert locate(0x20000A7010, maps) is None
    assert locate(0x1000, maps) is None


def test_network_reports():
    interfaces, notes = parse_ifconfig(sr.IFCONFIG)
    assert [(i.name, i.up, i.mtu) for i in interfaces] == [
        ("lo0", True, 16384),
        ("vtnet0", True, 1500),
        ("pflog0", False, 33152),
    ]
    vtnet = interfaces[1]
    assert vtnet.mac == "02:00:00:00:00:01" and vtnet.status == "active"
    assert [(a.family, a.address, a.netmask, a.prefixlen) for a in vtnet.addresses] == [
        ("inet", "192.0.2.15", "255.255.255.0", None),
        ("inet6", "2001:db8::15", None, 64),
    ]
    assert not notes
    routes, _ = parse_routes(sr.ROUTES)
    assert [(r.family, r.destination, r.interface) for r in routes] == [
        ("inet", "default", "vtnet0"),
        ("inet", "192.0.2.0/24", "vtnet0"),
        ("inet6", "::1", "lo0"),
    ]
    sockets, unix, _ = parse_sockets(sr.SOCKETS)
    assert [(s.proto, s.local, s.state) for s in sockets] == [
        ("tcp4", "192.0.2.15.22", "ESTABLISHED"),
        ("tcp4", "*.47000", "LISTEN"),
        ("udp4", "*.68", None),
    ]
    assert unix == 2


def test_mounts_and_df():
    mounts, notes = parse_mounts(sr.MOUNTS + "nonsense\n")
    assert [(m.device, m.mount_point, m.type) for m in mounts][1] == (
        "/dev/hd0t179",
        "/data",
        "qnx6",
    )
    assert notes["unrecognized mount lines"] == 1
    rows, _ = parse_df(sr.DF)
    assert [(r.filesystem, r.capacity_percent, r.mounted_on) for r in rows] == [
        ("ifs", 100, "/"),
        ("/dev/hd0t179", 9, "/data/"),
        ("/dev/hd0", 100, None),
    ]
    with pytest.raises(ToolFailure):
        parse_df("Mounted on\n")


def test_host_tool_outputs():
    assert parse_addr2line(sr.ADDR2LINE, 2) == [
        ("spin_inner", "/src/demo/client.c", 42),
        (None, None, None),
    ]
    threads, _ = parse_gdb_backtraces(sr.GDB)
    assert [(t.thread, t.tid, len(t.frames)) for t in threads] == [(2, 2, 3), (1, 1, 2)]
    top = threads[0].frames[0]
    assert (top.function, top.source, top.line) == ("spin_inner", "/src/demo/client.c", 42)
    assert threads[0].frames[1].function == "worker"
    assert threads[1].frames[0].address is None and threads[1].frames[0].line == 11
    assert threads[1].frames[1].module == "libc.so.6"
