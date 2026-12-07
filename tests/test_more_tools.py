"""The second tool set through the MCP boundary, on the fake backend and fake host tools."""

import json
import os
import stat
from pathlib import Path

import pytest
from mcp import Client
from pydantic import ValidationError

from qnx_mcp import observe
from qnx_mcp.audit import AuditLog
from qnx_mcp.config import SymbolConfig, TargetProfile, TargetSet
from qnx_mcp.errors import ToolFailure
from qnx_mcp.server import create_server
from qnx_mcp.transport import Command, CommandResult, command_line

from . import synthetic_reports as sr
from .fakes import FakeBackend

BASE_TOOLS = {
    "system_info",
    "list_processes",
    "read_system_log",
    "read_file",
    "cpu_usage",
    "memory_usage",
    "process_detail",
    "network_status",
    "list_core_dumps",
    "list_mounts",
    "thread_locations",
    "capture_snapshot",
    "compare_snapshots",
    "analyze_waits",
    "query_events",
    "compare_artifacts",
}


def error_code(result):
    assert result.is_error, result.structured_content
    return result.structured_content["code"]


def data(result):
    assert not result.is_error, result.structured_content
    return result.structured_content["data"]


@pytest.fixture
def setup(tmp_path):
    return (
        FakeBackend(),
        TargetProfile(read_roots=("/data/demo",)),
        AuditLog(tmp_path / "audit" / "more.jsonl"),
    )


def script(path: Path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.fixture
def symbols(tmp_path):
    """A symbols dir holding `client`, and fake addr2line/gdb that log their argv."""
    directory = tmp_path / "symbols"
    directory.mkdir()
    (directory / "client").write_bytes(b"synthetic ELF stand-in")
    log = tmp_path / "host-tools.log"
    gdb_out = tmp_path / "gdb.out"
    gdb_out.write_text(sr.GDB)
    addr2line = script(
        tmp_path / "addr2line",
        f'echo "$@" >> {log}\n'
        'for a in "$@"; do case "$a" in\n'
        '  0xab4) printf "spin_inner\\n/src/demo/client.c:42\\n";;\n'
        '  0x*) printf "??\\n??:0\\n";;\n'
        "esac; done\n",
    )
    gdb = script(
        tmp_path / "gdb",
        f'for a in "$@"; do echo "$a" >> {log}; done\n'
        f'for a in "$@"; do case "$a" in "core-file "*) ls "${{a#core-file }}" >> {log};; '
        f"esac; done\ncat {gdb_out}\n",
    )
    config = SymbolConfig(dirs=(str(directory),), addr2line=addr2line, gdb=gdb)
    return config, log


def debug_profile(config: SymbolConfig, **extra) -> TargetProfile:
    return TargetProfile(
        read_roots=("/data/demo",),
        symbols=config,
        **extra,
    )


async def test_listing_advertises_gated_tools_only_when_enabled(setup, symbols):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert names == BASE_TOOLS
        assert error_code(await client.call_tool("snapshot_backtrace", {"pid": 701})) == (
            "unknown_tool"
        )
    enabled = debug_profile(symbols[0], allow_snapshots=True, snapshot_dir="/data/demo/cores")
    async with Client(create_server(enabled, audit, backend)) as client:
        listed = (await client.list_tools()).tools
    assert {t.name for t in listed} == BASE_TOOLS | {
        "analyze_core",
        "core_frame_variables",
        "snapshot_backtrace",
    }
    assert not any(t.annotations.destructive_hint for t in listed)
    writers = {t.name for t in listed if not t.annotations.read_only_hint}
    assert writers == {"snapshot_backtrace"}
    snapshot = next(t for t in listed if t.name == "snapshot_backtrace")
    assert snapshot.description.startswith("SIDE EFFECTS")
    assert not backend.connections


async def test_cpu_usage_shows_a_hog_and_a_starved_ready_thread(setup, monkeypatch):
    backend, profile, audit = setup
    ticks = iter([100.0, 102.0])
    monkeypatch.setattr(observe, "clock", lambda: next(ticks))

    async def no_wait(_):
        return None

    monkeypatch.setattr(observe, "pause", no_wait)
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("cpu_usage", {"duration_s": 2, "limit": 2})
    cpu = data(result)
    assert cpu["window_s"] == 2.0 and cpu["cpu_count"] == 2
    top = cpu["processes"][0]
    assert (top["pid"], top["cpu_seconds"], top["percent_of_one_cpu"]) == (701, 1.902, 95.1)
    assert top["percent_of_system"] == 47.5 and top["threads"] == 2
    assert [(t["pid"], t["tid"]) for t in cpu["threads"]] == [(701, 1), (900, 1)]
    assert cpu["ready_without_cpu"] == [{"pid": 804, "tid": 1}]
    assert cpu["started_or_exited"] == 2 and cpu["threads_seen"] == 5
    assert result.structured_content["truncated"]
    assert backend.commands[:2] == [Command.THREAD_TIMES, Command.THREAD_TIMES]


async def test_cpu_usage_validates_its_window_and_filters_by_pid(setup, monkeypatch):
    backend, profile, audit = setup

    async def no_wait(_):
        return None

    monkeypatch.setattr(observe, "pause", no_wait)
    async with Client(create_server(profile, audit, backend)) as client:
        for bad in ({"duration_s": 6}, {"duration_s": 0}, {"duration_s": "2"}, {"limit": 0}):
            assert error_code(await client.call_tool("cpu_usage", bad)) == "invalid_arguments"
        assert not backend.connections
        result = await client.call_tool("cpu_usage", {"pid": 804, "duration_s": 1})
    assert [p["pid"] for p in data(result)["processes"]] == [804]


async def test_memory_usage_sorts_filters_and_reports_system_memory(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        by_data = data(await client.call_tool("memory_usage", {}))
        by_code = data(await client.call_tool("memory_usage", {"sort": "code", "limit": 1}))
        one = data(await client.call_tool("memory_usage", {"pid": 701}))
        bad = await client.call_tool("memory_usage", {"sort": "rss"})
    assert [p["pid"] for p in by_data["processes"]] == [900, 804, 701]
    assert by_data["system"]["total_bytes"] == 512 * 1024**2
    assert [p["pid"] for p in by_code["processes"]] == [804]
    assert one["processes"][0]["threads"] == 2 and one["processes"][0]["stack_bytes"] == 2**20
    assert error_code(bad) == "invalid_arguments"


async def test_process_detail_and_its_refusals(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        detail = data(await client.call_tool("process_detail", {"pid": 701}))
        denied = await client.call_tool("process_detail", {"pid": 1})
        missing = await client.call_tool("process_detail", {"pid": 5})
        for bad in ({}, {"pid": 0}, {"pid": "701"}, {"pid": 701, "env": True}):
            assert error_code(await client.call_tool("process_detail", bad)) == (
                "invalid_arguments"
            )
    assert detail["arguments"] == "--mode demo --rate 5"
    assert [t["state"] for t in detail["threads"]] == ["REPLY", "NANOSLEEP"]
    side = [f for f in detail["fds"] if f["side_channel"]]
    assert [(f["server_pid"], f["channel_id"]) for f in side] == [(1, 1), (900, 1)]
    assert any("environment" in n for n in detail["not_collected"])
    assert error_code(denied) == "permission_denied"
    assert error_code(missing) == "process_not_found"
    assert set(backend.pids) - {None} == {701, 1, 5}
    events = [json.loads(line) for line in audit.path.read_text().splitlines()]
    assert {e.get("pid") for e in events if e["event"] == "command"} == {701, 1, 5}


async def test_network_status_and_a_missing_utility(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        net = data(await client.call_tool("network_status", {"include_unix": True}))
        backend.results[Command.INTERFACES] = CommandResult("", "ifconfig: not found", 127)
        partial = await client.call_tool("network_status", {})
    assert [i["name"] for i in net["interfaces"]] == ["lo0", "vtnet0", "pflog0"]
    assert net["listening"] == 1 and net["unix_sockets"] == 2 and len(net["routes"]) == 3
    assert partial.structured_content["status"] == "partial"
    assert partial.structured_content["data"]["interfaces"] == []
    assert partial.structured_content["data"]["unix_sockets"] is None
    assert any("unavailable" in w for w in partial.structured_content["warnings"])


async def test_list_core_dumps_newest_first_and_unreadable_directories(setup):
    backend, profile, audit = setup
    files = backend.filesystem
    async with Client(create_server(profile, audit, backend)) as client:
        empty = await client.call_tool("list_core_dumps", {})
        files.add("/var/dumps/old.core", b"x" * 10, mtime=1_700_000_000)
        files.add("/var/dumps/new-42.core", b"y" * 20, mtime=1_700_000_500)
        listed = data(await client.call_tool("list_core_dumps", {"limit": 1}))
        files.denied.add("/var/dumps")
        denied = await client.call_tool("list_core_dumps", {})
    elsewhere = TargetProfile(read_roots=("/data/demo",), dump_dir="/var/nowhere")
    async with Client(create_server(elsewhere, audit, backend)) as client:
        absent = await client.call_tool("list_core_dumps", {})
    assert data(empty)["files"] == [] and empty.structured_content["status"] == "partial"
    assert listed["files"] == [
        {"name": "new-42.core", "type": "file", "size": 20, "mtime_epoch_s": 1_700_000_500}
    ]
    assert listed["total_entries"] == 2
    assert not data(denied)["readable"] and not data(absent)["readable"]
    assert not files.reads


async def test_list_mounts_with_and_without_dev(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        full = data(await client.call_tool("list_mounts", {}))
        bare = data(await client.call_tool("list_mounts", {"include_dev": False}))
    assert [m["mount_point"] for m in full["mounts"]] == ["/", "/data", "/dev/shmem"]
    assert full["filesystems"][1]["capacity_percent"] == 9
    assert [e["name"] for e in full["dev_entries"]] == ["ser1", "shmem"]
    assert bare["dev_entries"] is None


async def test_list_processes_sampling_reports_stable_and_changed_waits(setup):
    backend, profile, audit = setup
    changed = sr.THREADS_701.replace("REPLY | server(900) 3s-1-2", "READY | ")
    backend.results[Command.PROCESSES] = CommandResult(sr.THREADS_701)
    backend.second[Command.PROCESSES] = CommandResult(changed)
    async with Client(create_server(profile, audit, backend)) as client:
        moved = data(await client.call_tool("list_processes", {"samples": 2, "interval_ms": 100}))
        del backend.second[Command.PROCESSES]
        held = data(await client.call_tool("list_processes", {"samples": 3, "interval_ms": 100}))
        once = data(await client.call_tool("list_processes", {}))
        bad = await client.call_tool("list_processes", {"samples": 6})
    assert (moved["stable_waits"], moved["changed_waits"]) == ([], 1)
    assert held["stable_waits"] == [
        {"pid": 701, "tid": 1, "state": "REPLY", "blocked": "server(900) 3s-1-2"}
    ]
    assert held["samples"] == 3 and held["changed_waits"] == 0
    assert once["stable_waits"] is None
    assert error_code(bad) == "invalid_arguments"


async def test_thread_locations_symbolize_on_the_host(setup, symbols):
    backend, _, audit = setup
    config, log = symbols
    backend.results[Command.PROCESSES] = CommandResult(sr.THREADS_701)
    async with Client(create_server(debug_profile(config), audit, backend)) as client:
        by_name = data(await client.call_tool("thread_locations", {"name": "client"}))
        both = await client.call_tool("thread_locations", {"pid": 701, "name": "client"})
        shell = await client.call_tool("thread_locations", {"name": "client;reboot"})
    first, second = by_name["threads"]
    assert (first["module"], first["module_offset"], first["function"]) == (
        "libc.so.6",
        "0x49aa",
        None,
    )
    assert (second["module"], second["function"], second["line"]) == ("client", "spin_inner", 42)
    assert second["state"] == "NANOSLEEP" and by_name["symbolized"]
    assert error_code(both) == "invalid_arguments" and error_code(shell) == "invalid_arguments"
    assert "-e" in log.read_text() and "libc" not in log.read_text()


async def test_thread_locations_without_symbols_and_name_errors(setup):
    backend, profile, audit = setup
    twice = sr.THREADS_701 + "702 | 1 | 10r | READY | | /other/client\n"
    backend.results[Command.PROCESSES] = CommandResult(twice)
    async with Client(create_server(profile, audit, backend)) as client:
        raw = await client.call_tool("thread_locations", {"pid": 701})
        ambiguous = await client.call_tool("thread_locations", {"name": "client"})
        missing = await client.call_tool("thread_locations", {"name": "absent"})
        hidden = await client.call_tool("thread_locations", {"pid": 1})
    located = data(raw)
    assert not located["symbolized"] and located["threads"][1]["module_offset"] == "0xab4"
    assert any("No host symbolization" in w for w in raw.structured_content["warnings"])
    assert error_code(ambiguous) == "ambiguous_name"
    assert error_code(missing) == "process_not_found"
    assert error_code(hidden) == "permission_denied"


async def test_analyze_core_runs_a_fixed_gdb_batch_and_deletes_the_copy(setup, symbols):
    backend, _, audit = setup
    config, log = symbols
    backend.filesystem.add("/var/dumps/client-701.core", b"SYNTHETIC-CORE")
    async with Client(create_server(debug_profile(config), audit, backend)) as client:
        result = await client.call_tool("analyze_core", {"core": "client-701.core"})
        traversal = await client.call_tool("analyze_core", {"core": "../client.core"})
        missing = await client.call_tool("analyze_core", {"core": "absent.core"})
        no_dir = await client.call_tool(
            "analyze_core", {"core": "client-701.core", "location": "snapshots"}
        )
    core = data(result)
    assert core["signal"] == "SIGSEGV, Segmentation fault" and core["symbol_file"] == "client"
    assert core["core_bytes"] == 14 and [t["thread"] for t in core["threads"]] == [2, 1]
    assert len(core["threads"][0]["frames"]) == 2
    assert any("frames dropped" in w for w in result.structured_content["warnings"])
    argv = log.read_text().splitlines()
    assert "-nx" in argv and "set auto-load off" in argv and "thread apply all bt 32" in argv
    assert any(a.startswith("file ") and a.endswith("/client") for a in argv)
    copied = next(a.removeprefix("core-file ") for a in argv if a.startswith("core-file "))
    assert not os.path.exists(copied)
    assert error_code(traversal) == "invalid_arguments"
    assert error_code(missing) == "file_unavailable"
    assert error_code(no_dir) == "configuration_error"


async def test_snapshot_backtrace_states_its_side_effects(setup, symbols):
    backend, _, audit = setup
    config, log = symbols
    profile = debug_profile(config, allow_snapshots=True, snapshot_dir="/data/demo/cores")
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("snapshot_backtrace", {"pid": 701})
        missing = await client.call_tool("snapshot_backtrace", {"pid": 5})
    snap = data(result)
    assert snap["core_path"] == "/data/demo/cores/client-701.core"
    assert any("paused" in s for s in snap["side_effects"])
    assert any("stays on the target" in s for s in snap["side_effects"])
    assert snap["threads"][0]["frames"][0]["function"] == "spin_inner"
    assert "add-symbol-file" in log.read_text() and "-o 0x3000000000" in log.read_text()
    assert error_code(missing) == "process_not_found"
    assert backend.commands.count(Command.SNAPSHOT) == 1


async def test_gated_tool_refused_on_a_target_that_does_not_enable_it(tmp_path, symbols):
    profiles = {
        "lab": debug_profile(
            symbols[0], target_id="lab", allow_snapshots=True, snapshot_dir="/data/demo/cores"
        ),
        "plain": TargetProfile(target_id="plain", read_roots=("/data/demo",)),
        "linux": TargetProfile(target_id="linux", os="linux"),
    }
    backends = {"lab": FakeBackend(), "plain": FakeBackend()}
    audit = AuditLog(tmp_path / "audit" / "set.jsonl")
    server = create_server(TargetSet.bind(profiles), audit, backends)
    async with Client(server) as client:
        plain = await client.call_tool("snapshot_backtrace", {"target": "plain", "pid": 701})
        linux = await client.call_tool("cpu_usage", {"target": "linux"})
        mounts = await client.call_tool("list_mounts", {"target": "linux"})
    assert error_code(plain) == "disabled_on_target"
    assert error_code(linux) == "unsupported_on_target"
    assert error_code(mounts) == "unsupported_on_target"
    assert not backends["plain"].connections


def test_profile_rules_for_snapshots_symbols_and_dump_dirs(tmp_path):
    config = SymbolConfig(dirs=(str(tmp_path),), gdb="/usr/bin/gdb")
    with pytest.raises(ValidationError):
        TargetProfile(allow_snapshots=True, symbols=config)
    with pytest.raises(ValidationError):
        TargetProfile(allow_snapshots=True, symbols=config, snapshot_dir="/data/other")
    with pytest.raises(ValidationError):
        TargetProfile(
            allow_snapshots=True,
            snapshot_dir="/data/home/qnxuser/qnx-mcp-demo/cores",
            symbols=SymbolConfig(dirs=(str(tmp_path),)),
        )
    for bad in ("/dev/dumps", "/", "relative", "/var/../etc"):
        with pytest.raises(ValidationError):
            TargetProfile(dump_dir=bad)
    with pytest.raises(ValidationError):
        SymbolConfig(dirs=("/a:/b",))
    ok = TargetProfile(
        allow_snapshots=True,
        snapshot_dir="/data/home/qnxuser/qnx-mcp-demo/cores",
        symbols=SymbolConfig(dirs=("syms",), gdb="tools/gdb"),
    ).local_paths(tmp_path)
    assert ok.symbols.dirs == (str(tmp_path / "syms"),)
    assert ok.symbols.gdb == str(tmp_path / "tools/gdb")


def test_command_lines_are_fixed_and_take_only_an_integer_pid():
    profile = TargetProfile()
    assert command_line(profile, Command.PROCESS_REGS, 701) == (
        "LC_ALL=C /proc/boot/pidin -p 701 regs"
    )
    assert command_line(profile, Command.ROUTES) == "LC_ALL=C /system/bin/netstat -rn"
    for command, pid in (
        (Command.PROCESS_REGS, None),
        (Command.ROUTES, 7),
        (Command.PROCESS_FDS, True),
        (Command.PROCESS_FDS, 0),
        (Command.PROCESS_FDS, 2**31),
    ):
        with pytest.raises(ToolFailure):
            command_line(profile, command, pid)
    with pytest.raises(ToolFailure) as caught:
        command_line(profile, Command.SNAPSHOT, 701)
    assert caught.value.code == "snapshots_disabled"
    enabled = TargetProfile(
        allow_snapshots=True,
        snapshot_dir="/data/home/qnxuser/qnx-mcp-demo/cores",
        symbols=SymbolConfig(dirs=("/opt/syms",), gdb="/opt/gdb"),
    )
    assert command_line(enabled, Command.SNAPSHOT, 42) == (
        "LC_ALL=C /system/bin/dumper -I -p 42 -d /data/home/qnxuser/qnx-mcp-demo/cores"
    )


def test_host_tools_get_a_minimal_environment(monkeypatch, tmp_path):
    from qnx_mcp.debug import find_binary, host_env

    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "never-passed")
    monkeypatch.setenv("QNX_TARGET", "/sdk/target")
    config = SymbolConfig(dirs=(str(tmp_path),), qnx_host="/sdk/host")
    env = host_env(config, "/scratch")
    assert env == {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "HOME": "/scratch",
        "XDG_CACHE_HOME": "/scratch",
        "QNX_HOST": "/sdk/host",
        "QNX_TARGET": "/sdk/target",
    }
    (tmp_path / "client").write_bytes(b"x")
    (tmp_path / "sub").mkdir()
    assert find_binary(config, "client") == (tmp_path / "client").resolve()
    for name in ("sub", "client;rm", "", None, ".."):
        assert find_binary(config, name) is None
    # Only the base name of a target-reported module is ever looked up.
    assert find_binary(config, "/proc/boot/../client") == (tmp_path / "client").resolve()
