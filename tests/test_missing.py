"""Every tool tells apart what the target does not support, what the account may not see, what
was cut (with a way to continue) and what was searched and not found."""

import pytest
from mcp import Client

from qnx_mcp.audit import AuditLog
from qnx_mcp.config import TargetProfile
from qnx_mcp.server import create_server
from qnx_mcp.transport import Command, CommandResult

from . import synthetic_reports as sr
from .fakes import FakeBackend
from .test_more_tools import data


def gaps(result) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for item in result.structured_content["missing"]:
        out.setdefault(item["reason"], []).append(item)
    return out


@pytest.fixture
def setup(tmp_path):
    return (
        FakeBackend(),
        TargetProfile(read_roots=("/data/demo",)),
        AuditLog(tmp_path / "audit.jsonl"),
    )


async def test_permission_cut_and_not_found_are_separate_in_list_processes(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        cut = await client.call_tool("list_processes", {"limit": 1})
        nothing = await client.call_tool("list_processes", {"name": "no-such-program"})
    first = gaps(cut)
    assert "1 refused by the target" in first["permission_denied"][0]["scope"]
    assert first["truncated"][0]["scope"].startswith("threads beyond limit")
    assert "not_found" not in first
    assert data(nothing)["processes"] == []
    assert gaps(nothing)["not_found"][0]["scope"].endswith("matching the name")


async def test_process_detail_names_what_the_account_cannot_read(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("process_detail", {"pid": 701})
    denied = gaps(result)["permission_denied"]
    assert any("/proc/PID/as" in g["scope"] for g in denied)


async def test_a_missing_utility_is_unsupported_not_denied(setup):
    backend, profile, audit = setup
    backend.results[Command.INTERFACES] = CommandResult("", "ifconfig: not found", 127)
    backend.results[Command.DISK] = CommandResult("", "df: Permission denied", 1)
    async with Client(create_server(profile, audit, backend)) as client:
        net = await client.call_tool("network_status", {})
        mounts = await client.call_tool("list_mounts", {"include_dev": False})
    assert gaps(net)["unsupported_on_target"][0]["scope"].startswith("ifconfig")
    assert "permission_denied" not in gaps(net)
    assert gaps(mounts)["permission_denied"][0]["scope"].startswith("filesystem usage")


async def test_core_dump_listing_separates_denied_absent_and_empty(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        empty = await client.call_tool("list_core_dumps", {})
        backend.filesystem.denied.add("/var/dumps")
        denied = await client.call_tool("list_core_dumps", {})
    absent_profile = TargetProfile(read_roots=("/data/demo",), dump_dir="/var/nowhere")
    async with Client(create_server(absent_profile, audit, backend)) as client:
        absent = await client.call_tool("list_core_dumps", {})
    assert (
        list(gaps(empty)) == ["not_found"] and "core files" in gaps(empty)["not_found"][0]["scope"]
    )
    assert list(gaps(denied)) == ["permission_denied"]
    assert list(gaps(absent)) == ["not_found"]
    assert "dump directory" in gaps(absent)["not_found"][0]["scope"]


async def test_read_file_pages_carry_a_next_cursor(setup):
    backend, profile, audit = setup
    backend.filesystem.add("/data/demo/long.txt", b"line\n" * 10)
    async with Client(create_server(profile, audit, backend)) as client:
        page = await client.call_tool("read_file", {"path": "/data/demo/long.txt", "max_bytes": 8})
        rest = await client.call_tool(
            "read_file", {"path": "/data/demo/long.txt", "offset": 48, "max_bytes": 8}
        )
    cut = gaps(page)["truncated"][0]
    assert cut["next_cursor"] == str(data(page)["next_offset"]) == "8"
    assert rest.structured_content["missing"] == []


async def test_logs_and_cpu_say_when_the_filter_found_nothing(setup, monkeypatch):
    from qnx_mcp import observe

    backend, profile, audit = setup

    async def no_wait(_):
        return None

    monkeypatch.setattr(observe, "pause", no_wait)
    async with Client(create_server(profile, audit, backend)) as client:
        log = await client.call_tool("read_system_log", {"buffer_set": "absent"})
        cpu = await client.call_tool("cpu_usage", {"pid": 4242, "duration_s": 1})
        memory = await client.call_tool("memory_usage", {"pid": 4242})
    assert data(log)["entries"] == []
    assert "this buffer set was not among them" in gaps(log)["not_found"][0]["scope"]
    assert log.structured_content["status"] == "ok"
    assert gaps(cpu)["not_found"][0]["scope"].startswith("threads of this PID")
    assert gaps(memory)["not_found"][0]["scope"].startswith("an account-visible process")


async def test_thread_locations_without_registers_is_a_permission_gap(setup):
    backend, profile, audit = setup
    backend.pid_results[Command.PROCESS_REGS] = sr.REGS_701.split("\n", 1)[0] + "\n"
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("thread_locations", {"pid": 701})
    assert gaps(result)["permission_denied"][0]["scope"].startswith("registers")
