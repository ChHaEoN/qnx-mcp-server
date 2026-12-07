"""The Linux adapter through the MCP boundary, on a synthetic /proc tree (tests/linux_fakes)."""

from collections import Counter

import pytest
from mcp import Client

from qnx_mcp.audit import AuditLog
from qnx_mcp.config import TargetProfile, TargetSet
from qnx_mcp.errors import ToolFailure
from qnx_mcp.linux_proc import (
    blocked_on,
    endpoint,
    parse_journal,
    parse_stat,
    parse_uname,
)
from qnx_mcp.server import LINUX_GUIDE, create_server
from qnx_mcp.transport import Command, CommandResult, command_line

from . import linux_fakes as lf
from .linux_fakes import LinuxBackend, linux_profile


def error_code(result):
    assert result.is_error, result.structured_content
    return result.structured_content["code"]


def body(result):
    assert not result.is_error, result.structured_content
    return result.structured_content


def reasons(result):
    return {m["reason"] for m in body(result)["missing"]}


@pytest.fixture
def linux(tmp_path):
    backend = LinuxBackend()
    profile = linux_profile()
    backend.profile = profile
    return backend, profile, AuditLog(tmp_path / "audit" / "linux.jsonl")


async def call(setup, tool, args=None):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        return await client.call_tool(tool, args or {})


def no_qnx_commands(backend):
    assert set(backend.commands) <= {Command.LINUX_UNAME, Command.JOURNAL}
    assert not any("environ" in path for path, _, _ in backend.filesystem.reads)


async def test_system_info_reads_uname_and_proc(linux):
    result = body(await call(linux, "system_info"))
    data = result["data"]
    assert data["os"] == "Linux" and data["arch"] == "x86_64"
    assert data["release"] == "6.1.0-synthetic"
    assert data["cpu_count"] == 2 and data["cpu_model"] == "Fictional CPU 100"
    assert data["memory"] == {
        "free_bytes": 512000 * 1024,
        "total_bytes": 1024000 * 1024,
        "approximate": False,
    }
    assert data["capabilities"]["utilities"] == {"uname": True, "journalctl": False}
    assert data["capabilities"]["pidin"] is None
    assert result["status"] == "ok"
    no_qnx_commands(linux[0])


async def test_system_info_refuses_an_architecture_mismatch(linux):
    linux[0].results[Command.LINUX_UNAME] = CommandResult("Linux 6.1.0 aarch64\n")
    assert error_code(await call(linux, "system_info")) == "unsupported_target"


async def test_list_processes_maps_linux_states_and_wchan(linux):
    result = body(await call(linux, "list_processes"))
    data = result["data"]
    procs = {p["pid"]: p for p in data["processes"]}
    assert set(procs) == {1, 400, 500}
    assert procs[500]["executable"] == "server (x)"
    threads = {t["tid"]: t for t in procs[400]["threads"]}
    assert threads[400]["state"] == "S" and threads[400]["policy"] == "other"
    assert threads[400]["blocked_on"] == {
        "kind": "other",
        "availability": "observed",
        "peer_pid": None,
        "peer_tid": None,
        "channel_id": None,
        "coid": None,
        "scoid": None,
        "raw": "futex_wait_queue",
    }
    assert threads[401]["blocked_on"]["kind"] == "none"
    assert threads[402]["state"] == "D"
    # PID 600's task list was refused: counted, and said in missing.
    assert data["permission_denied"] == 1
    assert "permission_denied" in reasons(await call(linux, "list_processes"))
    edges = data["wait_analysis"]["edges"]
    assert [(e["source"]["tid"], e["candidates"], e["candidate_basis"]) for e in edges] == [
        (400, [401, 402], "possible")
    ]
    assert data["wait_analysis"]["cycles"] == []
    assert any("no edge here is observed" in x for x in data["wait_analysis"]["limitations"])
    no_qnx_commands(linux[0])


async def test_list_processes_filters_and_samples(linux):
    by_pid = body(await call(linux, "list_processes", {"pid": 400, "limit": 2}))
    assert [t["tid"] for p in by_pid["data"]["processes"] for t in p["threads"]] == [400, 401]
    assert by_pid["truncated"]
    absent = body(await call(linux, "list_processes", {"name": "nothing"}))
    assert absent["data"]["processes"] == [] and "not_found" in {
        m["reason"] for m in absent["missing"]
    }
    sampled = body(
        await call(linux, "list_processes", {"pid": 400, "samples": 2, "interval_ms": 100})
    )["data"]
    assert [(w["tid"], w["blocked"]) for w in sampled["stable_waits"]] == [
        (400, "futex_wait_queue"),
        (402, "io_schedule"),
    ]
    assert sampled["changed_waits"] == 0


async def test_process_detail_reads_cmdline_and_fds_never_environ(linux):
    data = body(await call(linux, "process_detail", {"pid": 400}))["data"]
    assert data["executable"] == "worker"
    assert data["arguments"] == "/opt/demo/worker --mode demo"
    assert [(f["fd"], f["server"]) for f in data["fds"]] == [
        (0, "/dev/null"),
        (1, "pipe:[1001]"),
        (3, "socket:[2002]"),
    ]
    assert any(n.startswith("environment: never read") for n in data["not_collected"])
    other = await call(linux, "process_detail", {"pid": 500})
    assert any("fd is readable only" in m["scope"] for m in body(other)["missing"])
    assert error_code(await call(linux, "process_detail", {"pid": 999})) == "process_not_found"
    assert error_code(await call(linux, "process_detail", {"pid": 600})) == "permission_denied"
    no_qnx_commands(linux[0])


async def test_network_status_reads_proc_net_and_sysfs(linux):
    data = body(await call(linux, "network_status", {"include_unix": True}))["data"]
    interfaces = {i["name"]: i for i in data["interfaces"]}
    eth = interfaces["eth0"]
    assert eth["up"] and eth["mtu"] == 1500 and eth["status"] == "up"
    assert {"UP", "BROADCAST", "RUNNING", "MULTICAST"} == set(eth["flags"])
    assert [(a["family"], a["address"], a["prefixlen"]) for a in eth["addresses"]] == [
        ("inet", "192.0.2.15", 24),
        ("inet6", "2001:db8::15", 64),
    ]
    assert ("inet", "127.0.0.1", 8) in [
        (a["family"], a["address"], a["prefixlen"]) for a in interfaces["lo"]["addresses"]
    ]
    routes = [(r["family"], r["destination"], r["gateway"], r["flags"]) for r in data["routes"]]
    assert ("inet", "default", "192.0.2.1", "UG") in routes
    assert ("inet", "192.0.2.0/24", "0.0.0.0", "U") in routes
    assert ("inet6", "2001:db8::/64", "::", "U") in routes
    assert not any(r[1] == "default" and r[0] == "inet6" for r in routes)  # reject route
    sockets = [(s["proto"], s["local"], s["foreign"], s["state"]) for s in data["sockets"]]
    assert ("tcp", "0.0.0.0:22", "0.0.0.0:0", "LISTEN") in sockets
    assert ("tcp", "192.0.2.15:22", "203.0.113.9:40000", "ESTABLISHED") in sockets
    assert ("tcp6", "[::1]:8080", "[::]:0", "LISTEN") in sockets
    assert ("udp", "0.0.0.0:68", "0.0.0.0:0", None) in sockets
    established = next(s for s in data["sockets"] if s["state"] == "ESTABLISHED")
    assert (established["send_q"], established["recv_q"]) == (16, 2)
    assert data["listening"] == 2 and data["unix_sockets"] == 2
    no_qnx_commands(linux[0])


async def test_read_system_log_from_journald(linux):
    result = body(await call(linux, "read_system_log"))
    entries = result["data"]["entries"]
    assert [e["message"] for e in entries] == ["bin", "worker started", "worker stalled"]
    assert entries[0]["buffer_set"] == "init" and entries[0]["pid"] == 1
    assert entries[1]["buffer"] == "worker.service" and entries[1]["tid"] == 401
    assert {e["code"] for e in entries} == {0}
    assert entries[2]["epoch_ms"] == 1767225602000
    severe = body(await call(linux, "read_system_log", {"severity_max": 3}))["data"]["entries"]
    assert [e["message"] for e in severe] == ["worker stalled"]
    named = body(await call(linux, "read_system_log", {"buffer_set": "worker", "limit": 1}))
    assert [e["message"] for e in named["data"]["entries"]] == ["worker stalled"]
    assert named["missing"][0]["reason"] == "truncated"
    assert linux[0].commands == [Command.JOURNAL] * 3


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (CommandResult("", "sh: /usr/bin/journalctl: not found\n", 127), "unsupported_on_target"),
        (CommandResult("", "No journal files were found.\n"), "unsupported_on_target"),
        (
            CommandResult("", "No journal files were opened due to insufficient permissions.\n", 1),
            "permission_denied",
        ),
        (CommandResult("", "", 2), "unsupported_on_target"),
        (
            CommandResult(
                lf.journal_text(lf.JOURNAL[:1]),
                "Hint: You are currently not seeing messages from other users and the system.\n",
            ),
            "permission_denied",
        ),
    ],
)
async def test_journal_gaps_are_missing_entries_not_errors(linux, result, reason):
    linux[0].results[Command.JOURNAL] = result
    log = body(await call(linux, "read_system_log"))
    assert log["status"] == "partial" and reason in {m["reason"] for m in log["missing"]}
    events = body(await call(linux, "query_events", {"buffer_sets": ["worker"]}))
    assert reason in {m["reason"] for m in events["missing"]}


async def test_query_events_filters_on_the_host_and_pages(linux):
    first = body(
        await call(linux, "query_events", {"buffer_sets": ["worker", "absent"], "limit": 1})
    )
    data = first["data"]
    assert [e["message"] for e in data["entries"]] == ["worker started"]
    assert data["searched"]["buffer_sets_not_seen"] == ["absent"]
    assert data["next_cursor"]
    second = body(
        await call(
            linux,
            "query_events",
            {"buffer_sets": ["worker", "absent"], "limit": 1, "cursor": data["next_cursor"]},
        )
    )
    assert [e["message"] for e in second["data"]["entries"]] == ["worker stalled"]
    found = body(
        await call(linux, "query_events", {"buffer_sets": ["worker"], "contains": "stall"})
    )
    assert [e["message"] for e in found["data"]["entries"]] == ["worker stalled"]


async def test_snapshots_compare_and_waits_on_linux(linux):
    backend, profile, audit = linux
    async with Client(create_server(profile, audit, backend)) as client:
        one = body(await client.call_tool("capture_snapshot", {"names": ["worker"]}))["data"]
        assert [p["pid"] for p in one["processes"]] == [400]
        assert {t["tid"]: t["cpu_seconds"] for t in one["processes"][0]["threads"]} == {
            400: 0.1,
            401: 3.0,
            402: 0.05,
        }
        assert one["processes"][0]["log_codes"] == [
            {"buffer_set": "worker", "code": 0, "entries": 2, "last_epoch_ms": 1767225602000}
        ]
        lf.set_task(backend.filesystem, 400, "worker", 401, "R", "0", 450)
        backend.results[Command.JOURNAL] = CommandResult(
            lf.journal_text(
                [
                    {
                        "__REALTIME_TIMESTAMP": "1767225609000000",
                        "MESSAGE": "tick",
                        "PRIORITY": "6",
                        "_PID": "400",
                        "SYSLOG_IDENTIFIER": "worker",
                    },
                    *lf.JOURNAL,
                ]
            )
        )
        two = body(await client.call_tool("capture_snapshot", {"names": ["worker"]}))["data"]
        connections = backend.connections
        compared = body(
            await client.call_tool(
                "compare_snapshots", {"snapshot_ids": [one["snapshot_id"], two["snapshot_id"]]}
            )
        )["data"]
        waits = body(await client.call_tool("analyze_waits", {"snapshot_id": two["snapshot_id"]}))[
            "data"
        ]
        assert backend.connections == connections  # both answered from the workspace
        fresh = body(await client.call_tool("analyze_waits", {"pid": 400}))
    delta = compared["processes"][0]
    cpu = {t["tid"]: t["cpu_advanced"] for t in delta["threads"]}
    assert cpu == {400: False, 401: True, 402: False}
    assert [c["code"] for c in delta["log_codes_advanced"]] == [0]
    assert "advanced: cpu_time, log_codes" in delta["summary"]
    assert [(r["pid"], r["tid"]) for r in waits["roots"]] == [(400, 400), (400, 402)]
    assert [c["stop"] for c in waits["chains"]] == ["mutex_owner_not_reported", "end_of_waits"]
    assert {e["basis"] for e in waits["edges"]} == {"possible"}
    assert waits["cycles"] == []
    assert fresh["data"]["source"] == "fresh_read" and len(fresh["data"]["chains"]) == 2
    no_qnx_commands(backend)


async def test_qnx_only_tools_are_refused_on_linux_before_connecting(linux):
    backend, profile, audit = linux
    async with Client(create_server(profile, audit, backend)) as client:
        for tool, args in (
            ("cpu_usage", {}),
            ("memory_usage", {}),
            ("list_mounts", {}),
            ("list_core_dumps", {}),
            ("thread_locations", {"pid": 400}),
            ("compare_artifacts", {"path": "/data/demo/app.log"}),
        ):
            result = await client.call_tool(tool, args)
            assert error_code(result) == "unsupported_on_target"
            assert "network_status" in result.structured_content["message"]
    assert not backend.connections


async def test_read_file_works_and_proc_stays_denied(linux):
    page = body(await call(linux, "read_file", {"path": "/data/demo/app.log"}))["data"]
    assert page["content"] == "line one\nline two\n"
    assert error_code(await call(linux, "read_file", {"path": "/proc/400/environ"})) == (
        "path_denied"
    )


async def test_target_set_routes_linux_and_describes_it(tmp_path):
    profiles = {
        "qnx": TargetProfile(target_id="qnx-a", read_roots=("/data/demo",)),
        "linux": linux_profile(),
    }
    linux_backend = LinuxBackend()
    audit = AuditLog(tmp_path / "audit" / "set.jsonl")
    from .fakes import FakeBackend

    server = create_server(
        TargetSet.bind(profiles), audit, {"qnx": FakeBackend(), "linux": linux_backend}
    )
    async with Client(server) as client:
        info = body(await client.call_tool("system_info", {"target": "linux"}))["data"]
        qnx = body(await client.call_tool("system_info", {"target": "qnx"}))["data"]
        text = client.instructions
    assert info["os"] == "Linux" and qnx["os"] == "QNX"
    assert LINUX_GUIDE in text


def test_commands_stay_on_their_os():
    linux = linux_profile()
    qnx = TargetProfile()
    assert linux.utilities.uname == "/usr/bin/uname"
    assert command_line(linux, Command.LINUX_UNAME) == "LC_ALL=C /usr/bin/uname -srm"
    journal = command_line(linux, Command.JOURNAL)
    assert journal.startswith("LC_ALL=C /usr/bin/journalctl -o json --no-pager -q -r -n 5000 ")
    for profile, command in ((linux, Command.PROCESSES), (qnx, Command.JOURNAL)):
        with pytest.raises(ToolFailure) as caught:
            command_line(profile, command)
        assert caught.value.code == "internal_error"
    custom = TargetProfile.model_validate(
        {"os": "linux", "user": "diag", "utilities": {"journalctl": "/bin/journalctl"}}
    )
    assert (custom.utilities.uname, custom.utilities.journalctl) == (
        "/usr/bin/uname",
        "/bin/journalctl",
    )
    assert qnx.utilities.uname == "/system/bin/uname"


def test_linux_parsers():
    stat = parse_stat(lf.stat_line(42, "a) b (c", "D", ticks=250, prio=-51, policy=1))
    assert (stat.tid, stat.comm, stat.state, stat.cpu_seconds) == (42, "a) b (c", "D", 2.5)
    assert (stat.priority, stat.policy) == (-51, "fifo")
    with pytest.raises(ValueError):
        parse_stat("garbage")
    assert parse_uname("Linux 6.8.0 aarch64\n") == ("6.8.0", "aarch64", "aarch64")
    with pytest.raises(ToolFailure):
        parse_uname("QNX 8.0.0 x86pc\n")
    assert blocked_on("S", "0").availability == "unknown"
    assert blocked_on("Z", "do_exit").kind == "none"
    assert endpoint("0F0200C0:0016", v6=False) == "192.0.2.15:22"
    entries, notes = parse_journal('not json\n{"MESSAGE": "no time"}\n')
    assert entries == [] and notes == Counter(
        {"journal lines not parsed": 1, "journal entries without a timestamp skipped": 1}
    )
