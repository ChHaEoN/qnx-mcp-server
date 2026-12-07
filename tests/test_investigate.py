"""The investigation tools on the fake backend: snapshots and their comparison, the wait-for
graph, event search across buffer sets, artifact comparison, frame variables and resources."""

import json
import struct

import pytest
from mcp import Client
from mcp.shared.exceptions import MCPError

from qnx_mcp import workspace as ws
from qnx_mcp.artifacts import Malformed, parse_elf
from qnx_mcp.audit import AuditLog
from qnx_mcp.config import SymbolConfig, TargetProfile, TargetSet
from qnx_mcp.server import create_server
from qnx_mcp.transport import Command, CommandResult

from .fakes import FakeBackend
from .test_more_tools import data, error_code, script

# An imaginary frozen cockpit: the display waits on fusion, whose request thread waits on a
# mutex while its radar thread waits on radar, which idles. Invented PIDs and names.
TABLE = (
    "pid | tid | prio | STATE | Blocked | name\n"
    "1001 | 1 | 10r | JOIN | 2 | ./display\n"
    "1001 | 2 | 10r | REPLY | fusion(1002) 3s-2-9s | ./display\n"
    "1002 | 1 | 10r | MUTEX | 1002-02 #1 | ./fusion\n"
    "1002 | 2 | 10r | REPLY | radar(1003) 4s-1-5s | ./fusion\n"
    "1002 | 3 | 10r | NANOSLEEP | | ./fusion\n"
    "1003 | 1 | 10r | RECEIVE | 2 | ./radar\n"
    "1003 | 2 | 10r | CONDVAR | 80bc4 | ./radar\n"
    "1004 | 1 | 10r | REPLY | io-sock(5) 3s-1-1s | ./uplink\n"
    "1004 | 2 | 10r | SEND | hidden(4242) 3s-1-1s | ./uplink\n"
    "5 | 1 | 21r | RECEIVE | 1 | io-sock\n"
)
TIMES = (
    "     pid|tid|prio|STATE         |sutime|cpu|name\n"
    "    1001|  1| 10r|JOIN          | 0.010|  0|./display\n"
    "    1001|  2| 10r|REPLY         | 0.020|  0|./display\n"
    "    1002|  1| 10r|MUTEX         | 0.030|  0|./fusion\n"
    "    1002|  2| 10r|REPLY         | 0.040|  0|./fusion\n"
    "    1002|  3| 10r|NANOSLEEP     | {hb}|  1|./fusion\n"
    "    1003|  1| 10r|RECEIVE       | 0.050|  0|./radar\n"
    "    1003|  2| 10r|CONDVAR       | 0.060|  0|./radar\n"
)


def log_lines(heartbeats: int) -> str:
    lines = [
        "1700000800.100   disp.1001   phase   2   10   5   panel request 1001 sent",
        "1700000800.150   fus.1002   phase   1   40   5   panel request 1001 received",
        "1700000800.120   diag.1005   phase   3   60   5   diag frame 1 from ecu 0x10",
    ]
    lines += [
        f"1700000801.{n:03d}   beat.1002   heartbeat   3   50   5   heartbeat {n}"
        for n in range(1, heartbeats + 1)
    ]
    return "\n".join(lines) + "\n"


@pytest.fixture
def lab(tmp_path):
    backend = FakeBackend()
    backend.results[Command.PROCESSES] = CommandResult(TABLE)
    backend.results[Command.THREAD_TIMES] = CommandResult(TIMES.format(hb="0.100"))
    backend.results[Command.LOG] = CommandResult(log_lines(2))
    backend.second.clear()
    return backend, TargetProfile(read_roots=("/data/demo",)), AuditLog(tmp_path / "a.jsonl")


async def test_two_snapshots_compare_by_evidence_not_by_state(lab):
    backend, profile, audit = lab
    async with Client(create_server(profile, audit, backend)) as client:
        first = await client.call_tool(
            "capture_snapshot", {"names": ["display", "fusion", "absent"], "label": "t0"}
        )
        backend.results[Command.THREAD_TIMES] = CommandResult(TIMES.format(hb="0.130"))
        backend.results[Command.LOG] = CommandResult(log_lines(4))
        second = await client.call_tool("capture_snapshot", {"names": ["display", "fusion"]})
        connections = backend.connections
        ids = [data(first)["snapshot_id"], data(second)["snapshot_id"]]
        compared = await client.call_tool("compare_snapshots", {"snapshot_ids": ids})
        backwards = await client.call_tool("compare_snapshots", {"snapshot_ids": ids[::-1]})
        unknown = await client.call_tool(
            "compare_snapshots", {"snapshot_ids": [ids[0], "snapshot-00000000"]}
        )
    snap = data(first)
    assert [p["pid"] for p in snap["processes"]] == [1001, 1002]
    assert snap["selected"] == "names" and snap["label"] == "t0"
    fusion = snap["processes"][1]
    assert {(c["buffer_set"], c["code"], c["entries"]) for c in fusion["log_codes"]} == {
        ("fus", 40, 1),
        ("beat", 50, 2),
    }
    assert fusion["threads"][2]["cpu_seconds"] == 0.1
    assert {"reason": "not_found", "scope": "name absent: no account-visible process"} in [
        {k: m[k] for k in ("reason", "scope")} for m in first.structured_content["missing"]
    ]
    # Comparing reads nothing from the target.
    assert backend.connections == connections
    result = data(compared)
    display, fus = result["processes"]
    assert not any(t["state_changed"] or t["cpu_advanced"] for t in display["threads"])
    assert display["log_codes_advanced"] == []
    assert [c["code"] for c in display["log_codes_not_advanced"]] == [10]
    assert "do not show a lack of progress" in display["summary"]
    assert "no progress" not in display["summary"].lower()
    assert [(c["buffer_set"], c["code"]) for c in fus["log_codes_advanced"]] == [("beat", 50)]
    assert fus["threads"][2]["cpu_advanced"] and fus["threads"][2]["cpu_seconds_delta"] == 0.03
    assert "advanced: cpu_time, log_codes" in fus["summary"]
    assert error_code(backwards) == "invalid_arguments"
    assert error_code(unknown) == "snapshot_not_found"


async def test_snapshot_ids_belong_to_their_target(lab):
    backend, profile, audit = lab
    other = FakeBackend()
    targets = TargetSet.bind(
        {
            "a": profile.model_copy(update={"target_id": "a"}),
            "b": profile.model_copy(update={"target_id": "b"}),
        }
    )
    async with Client(create_server(targets, audit, {"a": backend, "b": other})) as client:
        snap = await client.call_tool("capture_snapshot", {"target": "a", "pids": [1002]})
        sid = data(snap)["snapshot_id"]
        crossed = await client.call_tool("analyze_waits", {"target": "b", "snapshot_id": sid})
    assert error_code(crossed) == "snapshot_not_found"
    assert not other.connections


async def test_analyze_waits_labels_edges_and_says_why_chains_stop(lab):
    backend, profile, audit = lab
    async with Client(create_server(profile, audit, backend)) as client:
        snap = data(await client.call_tool("capture_snapshot", {"pids": [1001, 1004]}))
        before = backend.connections
        result = await client.call_tool(
            "analyze_waits", {"snapshot_id": snap["snapshot_id"], "max_depth": 4}
        )
        offline = backend.connections == before
        fresh = await client.call_tool("analyze_waits", {"pid": 1001, "max_depth": 1})
        idle = await client.call_tool("analyze_waits", {"pid": 5})
        absent = await client.call_tool("analyze_waits", {"pid": 77})
    assert offline
    graph = data(result)
    assert graph["source"] == "snapshot"
    stops = {(tuple(c["processes"]), c["stop"]) for c in graph["chains"]}
    assert (("display", "fusion", "radar"), "end_of_waits") in stops
    assert (("display", "fusion"), "mutex_owner_not_reported") in stops
    assert (("uplink", "io-sock"), "crosses_network") in stops
    assert (("uplink",), "process_not_visible") in stops
    to_radar = next(c for c in graph["chains"] if c["processes"] == ["display", "fusion", "radar"])
    assert to_radar["basis"] == "possible"
    assert "CONDVAR" in to_radar["stop_detail"]
    observed = [e for e in graph["edges"] if e["basis"] == "observed"]
    assert any(e["target"] == {"pid": 1002, "tid": None} for e in observed)
    assert all(e["reason"] for e in graph["edges"])
    mutex = [e for e in graph["edges"] if e["relation"] == "mutex"]
    assert mutex and all(e["basis"] == "possible" for e in mutex)
    assert not any(c["basis"] == "observed" and c["level"] == "thread" for c in graph["cycles"])
    shallow = data(fresh)
    assert shallow["source"] == "fresh_read"
    assert {c["stop"] for c in shallow["chains"]} >= {"depth_limit"}
    assert data(idle)["chains"] == []
    assert idle.structured_content["missing"][0]["reason"] == "not_found"
    assert error_code(absent) == "process_not_found"


async def test_process_level_cycle_is_observed_and_thread_cycle_is_not(lab):
    backend, profile, audit = lab
    backend.results[Command.PROCESSES] = CommandResult(
        "pid | tid | prio | STATE | Blocked | name\n"
        "701 | 1 | 12r | REPLY | b(804) 901s-3-47s | /d/a\n"
        "804 | 1 | 9f | SEND | a(701) 902s-2-56s | /d/b\n"
    )
    async with Client(create_server(profile, audit, backend)) as client:
        graph = data(await client.call_tool("analyze_waits", {}))
    levels = {(c["level"], c["basis"]) for c in graph["cycles"]}
    assert ("process", "observed") in levels and ("thread", "inferred") in levels
    assert {c["stop"] for c in graph["chains"]} == {"cycle"}


async def test_query_events_merges_buffer_sets_by_time_and_pages(lab):
    backend, profile, audit = lab
    backend.results[Command.LOG] = CommandResult(log_lines(5))
    query = {"buffer_sets": ["beat", "disp", "diag", "nowhere"], "limit": 3}
    async with Client(create_server(profile, audit, backend)) as client:
        first = await client.call_tool("query_events", query)
        cursor = data(first)["next_cursor"]
        second = await client.call_tool("query_events", {**query, "cursor": cursor})
        third = await client.call_tool(
            "query_events", {**query, "cursor": data(second)["next_cursor"]}
        )
        other = await client.call_tool("query_events", {**query, "limit": 2, "cursor": cursor})
        changed = await client.call_tool("query_events", {**query, "codes": [50], "cursor": cursor})
        nothing = await client.call_tool(
            "query_events", {"buffer_sets": ["beat"], "contains": "panic"}
        )
        bad = await client.call_tool("query_events", {"buffer_sets": ["beat"], "cursor": "x!"})
        link = next(c for c in first.content if c.type == "resource_link")
        page = await client.read_resource(link.uri)
        listed = await client.list_resources()
    one = data(first)
    assert [e["code"] for e in one["entries"]] == [10, 60, 50]
    assert one["searched"]["buffer_sets_not_seen"] == ["nowhere"]
    assert one["searched"]["entries_matched"] == 7
    assert first.structured_content["truncated"]
    gaps = first.structured_content["missing"]
    assert any(m["reason"] == "truncated" and m["next_cursor"] == cursor for m in gaps)
    assert any(m["reason"] == "not_found" and "nowhere" in m["scope"] for m in gaps)
    assert [e["message"] for e in data(second)["entries"]] == [
        "heartbeat 2",
        "heartbeat 3",
        "heartbeat 4",
    ]
    assert [e["message"] for e in data(third)["entries"]] == ["heartbeat 5"]
    assert data(third)["next_cursor"] is None
    assert len(data(other)["entries"]) == 2
    assert error_code(changed) == "invalid_arguments"
    empty = data(nothing)
    assert empty["entries"] == [] and empty["searched"]["buffer_sets_seen"] == ["beat"]
    assert nothing.structured_content["status"] == "ok"
    assert nothing.structured_content["missing"][0]["reason"] == "not_found"
    assert "contains" in nothing.structured_content["missing"][0]["scope"]
    assert error_code(bad) == "invalid_arguments"
    body = json.loads(page.contents[0].text)
    assert body["items_total"] == 7 and body["pages"] == 1 and body["next_uri"] is None
    assert link.uri in {r.uri for r in listed.resources}
    # The search text reached neither the target nor the audit log.
    assert "panic" not in audit.path.read_text()


async def test_query_events_never_passes_text_to_the_target(lab):
    backend, profile, audit = lab
    backend.profile = profile
    async with Client(create_server(profile, audit, backend)) as client:
        await client.call_tool("query_events", {"buffer_sets": ["a;reboot"], "contains": "$(x)"})
    assert backend.commands == [Command.LOG]
    from qnx_mcp.transport import command_line

    line = command_line(profile, Command.LOG)
    assert line.endswith("slog2info -f -s -t")
    assert not any(flag in line.split() for flag in ("-c", "-V", "-w"))


async def test_resources_are_paged_bounded_and_unknown_ids_refused(lab, monkeypatch):
    backend, profile, audit = lab
    monkeypatch.setattr(ws, "PAGE_ITEMS", 2)
    backend.results[Command.LOG] = CommandResult(log_lines(6))
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("read_system_log", {"buffer_set": "beat", "limit": 2})
        uri = result.structured_content["resource_uri"]
        pages = [json.loads((await client.read_resource(uri)).contents[0].text)]
        while pages[-1]["next_uri"]:
            pages.append(
                json.loads((await client.read_resource(pages[-1]["next_uri"])).contents[0].text)
            )
        with pytest.raises(MCPError):
            await client.read_resource("runtimelens://events/00000000/1")
        with pytest.raises(MCPError):
            await client.read_resource("file:///etc/passwd")
    assert [len(p["items"]) for p in pages] == [2, 2, 2]
    assert [item["message"] for p in pages for item in p["items"]][-1] == "heartbeat 6"
    gaps = result.structured_content["missing"]
    assert gaps[0]["reason"] == "truncated" and gaps[0]["resource_uri"] == uri
    store = ws.Workspace()
    for n in range(ws.MAX_RESOURCES + 2):
        store.store("events", "t", str(n), [n])
    assert len(store.listing()) == ws.MAX_RESOURCES


def elf64(
    *, build_id: bytes | None = b"\x12\x34\x56\x78", symtab: bool = True, extra: bytes = b""
) -> bytes:
    """A tiny little-endian ELF64 x86_64 DYN image with an interpreter, a GNU build-ID note,
    DT_NEEDED entries and (optionally) a .symtab section. Built by hand for the tests."""
    interp = b"/usr/lib/ldqnx-64.so.2\0"
    strtab = b"\0libc.so.6\0libm.so.3\0libdemo.so\0"
    note = b""
    if build_id is not None:
        note = struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    shstr = b"\0.symtab\0.shstrtab\0.debug_info\0"
    header, phsize, shsize = 64, 56, 64
    phnum = 5
    data_at = header + phnum * phsize
    interp_at = data_at
    note_at = interp_at + len(interp)
    note_at += (-note_at) % 4
    strtab_at = note_at + len(note)
    dyn_at = strtab_at + len(strtab)
    dyn_at += (-dyn_at) % 8
    dynamic = struct.pack(
        "<qQqQqQqQqQ", 1, 1, 1, 11, 5, strtab_at + 0x1000, 14, 21, 0, 0
    )  # NEEDED libc, NEEDED libm, STRTAB, SONAME libdemo, NULL
    shstr_at = dyn_at + len(dynamic)
    body_end = shstr_at + len(shstr) + len(extra)
    sh_at = body_end + (-body_end) % 8
    sections = [
        (0, 0, 0, 0),
        (1 if symtab else 19, 2 if symtab else 1, 0, 0),
        (9, 3, shstr_at, len(shstr)),
    ]
    shnum = len(sections)
    out = bytearray(sh_at + shnum * shsize)
    struct.pack_into(
        "<4sBBBBB7sHHIQQQIHHHHHH",
        out,
        0,
        b"\x7fELF",
        2,
        1,
        1,
        0,
        0,
        b"\0" * 7,
        3,
        62,
        1,
        0x1040,
        header,
        sh_at,
        0,
        header,
        phsize,
        phnum,
        shsize,
        shnum,
        2,
    )
    segments = [
        (1, 0, 0x1000, sh_at),  # PT_LOAD maps the file at 0x1000
        (3, interp_at, 0, len(interp)),
        (4, note_at, 0, len(note)),
        (2, dyn_at, 0, len(dynamic)),
        (0, 0, 0, 0),
    ]
    for i, (kind, offset, vaddr, size) in enumerate(segments):
        struct.pack_into(
            "<IIQQQQQQ", out, header + i * phsize, kind, 4, offset, vaddr, 0, size, size, 4
        )
    out[interp_at : interp_at + len(interp)] = interp
    out[note_at : note_at + len(note)] = note
    out[strtab_at : strtab_at + len(strtab)] = strtab
    out[dyn_at : dyn_at + len(dynamic)] = dynamic
    out[shstr_at : shstr_at + len(shstr)] = shstr
    out[shstr_at + len(shstr) : body_end] = extra
    for i, (name, kind, offset, size) in enumerate(sections):
        struct.pack_into(
            "<IIQQQQIIQQ", out, sh_at + i * shsize, name, kind, 0, 0, offset, size, 0, 0, 1, 0
        )
    return bytes(out)


def test_parse_elf_reads_header_build_id_interpreter_and_needed():
    info = parse_elf(elf64())
    assert info is not None
    assert (info.elf_class, info.endian, info.type, info.machine) == (
        "ELF64",
        "little",
        "DYN",
        "x86_64",
    )
    assert info.interpreter == "/usr/lib/ldqnx-64.so.2"
    assert info.needed == ["libc.so.6", "libm.so.3"] and info.soname == "libdemo.so"
    assert info.build_id == "12345678" and info.has_symtab and not info.has_debug_info
    assert parse_elf(b"#!/bin/sh\n" + b"x" * 64) is None
    broken = bytearray(elf64())
    struct.pack_into("<Q", broken, 32, 10**9)  # e_phoff past the end of the file
    with pytest.raises(Malformed):
        parse_elf(bytes(broken))


@pytest.fixture
def built(tmp_path):
    directory = tmp_path / "build"
    directory.mkdir()
    (directory / "svc").write_bytes(elf64())
    (directory / "other").write_bytes(elf64(build_id=b"\x99\x99\x99\x99"))
    (directory / "nobuildid").write_bytes(elf64(build_id=None, extra=b"x"))
    return SymbolConfig(dirs=(str(directory),))


async def test_compare_artifacts_matches_strips_and_mismatches(lab, built):
    backend, _, audit = lab
    profile = TargetProfile(read_roots=("/data/demo",), symbols=built)
    files = backend.filesystem
    files.add("/data/demo/svc", elf64())
    files.add("/data/demo/svc.stripped", elf64(symtab=False))
    files.add("/data/demo/plain", b"not an executable\n")
    files.add("/data/demo/nobuildid", elf64(build_id=None))
    async with Client(create_server(profile, audit, backend)) as client:
        same = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/svc", "host_file": "svc"}
        )
        stripped = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/svc.stripped", "host_file": "svc"}
        )
        other = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/svc", "host_file": "other"}
        )
        unknown = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/nobuildid", "host_file": "nobuildid"}
        )
        alone = await client.call_tool("compare_artifacts", {"path": "/data/demo/plain"})
        outside = await client.call_tool("compare_artifacts", {"path": "/etc/passwd"})
        no_host = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/svc", "host_file": "absent"}
        )
        traversal = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/svc", "host_file": "../svc"}
        )
    assert data(same)["comparison"] == "identical"
    assert data(same)["target"]["elf"]["build_id"] == "12345678"
    assert data(stripped)["comparison"] == "same_build_id"
    assert "stripped" in data(stripped)["explanation"]
    assert data(other)["comparison"] == "different_build"
    assert data(unknown)["comparison"] == "different_bytes"
    assert data(alone)["target"]["elf"] is None and data(alone)["host"] is None
    assert error_code(outside) == "path_denied"
    assert error_code(no_host) == "host_file_not_found"
    assert error_code(traversal) == "invalid_arguments"


async def test_compare_artifacts_without_symbols_and_with_a_symlink(lab):
    backend, profile, audit = lab
    backend.filesystem.entries["/data/demo/link"] = ws_entry("symlink")
    async with Client(create_server(profile, audit, backend)) as client:
        no_symbols = await client.call_tool(
            "compare_artifacts", {"path": "/data/demo/probe.txt", "host_file": "svc"}
        )
        link = await client.call_tool("compare_artifacts", {"path": "/data/demo/link"})
    assert error_code(no_symbols) == "configuration_error"
    assert error_code(link) == "path_denied"


def ws_entry(kind):
    from qnx_mcp.transport import Entry

    return Entry(kind)


GDB_FRAME = (
    "Core was generated by `diag'.\n"
    "Program terminated with signal SIGSEGV, Segmentation fault.\n"
    "@@RL-FRAME@@\n"
    "#1  0x0000000000401234 in record_dtc (n=7, frame=0x7ffe00) at diag.c:40\n"
    "40\t    struct dtc_entry *entry = &dtc_catalogue[frame->dtc];\n"
    "@@RL-ARGS@@\n"
    "n = 7\n"
    "frame = 0x7ffe00\n"
    "@@RL-LOCALS@@\n"
    "entry = {text = 0x0, \n"
    "  count = 3}\n"
    "buf = <error: Cannot access memory at address 0x7ffd00>\n"
    "@@RL-STACK@@\n"
    "0x7ffe00:\t0x0000000000000007\t0x00007ffe00001234\n"
    "@@RL-END@@\n"
)


async def test_core_frame_variables_runs_a_fixed_batch(lab, tmp_path):
    backend, _, audit = lab
    log = tmp_path / "gdb.log"
    out = tmp_path / "gdb.out"
    out.write_text(GDB_FRAME)
    gdb = script(tmp_path / "gdb", f'for a in "$@"; do echo "$a" >> {log}; done\ncat {out}\n')
    symbols_dir = tmp_path / "sym"
    symbols_dir.mkdir()
    (symbols_dir / "diag").write_bytes(b"stand-in")
    config = SymbolConfig(dirs=(str(symbols_dir),), gdb=gdb)
    profile = TargetProfile(read_roots=("/data/demo",), symbols=config)
    backend.filesystem.add("/var/dumps/diag-77.core", b"SYNTHETIC-CORE")
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool(
            "core_frame_variables", {"core": "diag-77.core", "frame": 1, "thread": 2}
        )
        bad = await client.call_tool(
            "core_frame_variables", {"core": "diag-77.core", "frame": "1; shell"}
        )
        deep = await client.call_tool("core_frame_variables", {"core": "diag-77.core", "frame": 64})
    frame = data(result)
    assert frame["frame_line"].startswith("#1  0x0000000000401234 in record_dtc")
    assert frame["arguments"] == [
        {"name": "n", "value": "7"},
        {"name": "frame", "value": "0x7ffe00"},
    ]
    assert frame["locals"][0] == {"name": "entry", "value": "{text = 0x0,  count = 3}"}
    assert any("not readable" in w for w in result.structured_content["warnings"])
    assert frame["gdb_notes"] == [] and frame["stack_readable"] is True
    argv = log.read_text().splitlines()
    assert {"-nx", "-nh", "-batch", "set auto-load off", "set debuginfod enabled off"} <= set(argv)
    assert "thread 2" in argv and "frame 1" in argv and "info locals" in argv
    assert error_code(bad) == "invalid_arguments" and error_code(deep) == "invalid_arguments"


async def test_core_frame_variables_reports_missing_symbols(lab, tmp_path):
    backend, _, audit = lab
    out = tmp_path / "gdb.out"
    out.write_text(
        "@@RL-FRAME@@\n#0  0x1 in ?? ()\n@@RL-ARGS@@\nNo symbol table info available.\n"
        "@@RL-LOCALS@@\nNo symbol table info available.\n@@RL-STACK@@\n@@RL-END@@\n"
    )
    gdb = script(tmp_path / "gdb", f"cat {out}\n")
    config = SymbolConfig(dirs=(str(tmp_path),), gdb=gdb)
    profile = TargetProfile(read_roots=("/data/demo",), symbols=config)
    backend.filesystem.add("/var/dumps/x.core", b"CORE")
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("core_frame_variables", {"core": "x.core", "frame": 0})
    frame = data(result)
    assert frame["arguments"] is None and frame["locals"] is None
    reasons = {m["reason"] for m in result.structured_content["missing"]}
    assert reasons == {"unsupported_on_target"}


FILL_STACK = (
    "@@RL-FRAME@@\n#0  0x26 in spin (unused=0xffffffffffffffff) at d.c:9\n"
    "@@RL-ARGS@@\nunused = 0xffffffffffffffff\n@@RL-LOCALS@@\ni = 18446744073709551615\n"
    "@@RL-STACK@@\n0x7ffe00:\t0xffffffffffffffff\t0xffffffffffffffff\n"
    "0x7ffe10:\t0xffffffffffffffff\t0xffffffffffffffff\n@@RL-END@@\n"
)


async def test_frame_variables_flag_a_fill_stack_and_refuse_a_missing_thread(lab, tmp_path):
    """A snapshot core of a running PID uses its load bases; stack fill bytes are flagged;
    gdb's fallback to the current thread or frame is never reported as the asked-for one."""
    backend, _, audit = lab
    log = tmp_path / "gdb.log"
    out = tmp_path / "gdb.out"
    out.write_text(FILL_STACK)
    gdb = script(tmp_path / "gdb", f'for a in "$@"; do echo "$a" >> {log}; done\ncat {out}\n')
    (tmp_path / "client").write_bytes(b"stand-in")
    config = SymbolConfig(dirs=(str(tmp_path),), gdb=gdb)
    profile = TargetProfile(
        read_roots=("/data/demo",), symbols=config, snapshot_dir="/data/demo/cores"
    )
    backend.filesystem.entries["/data/demo/cores"] = ws_entry("directory")
    backend.filesystem.add("/data/demo/cores/client-701.core", b"CORE")
    call = {"core": "client-701.core", "location": "snapshots", "frame": 0}
    lost_frame = FILL_STACK.replace(
        "#0  0x26 in spin (unused=0xffffffffffffffff) at d.c:9", "No frame at level 5."
    )
    async with Client(create_server(profile, audit, backend)) as client:
        filled = await client.call_tool("core_frame_variables", call)
        out.write_text("Unknown thread 9.\n" + FILL_STACK)
        no_thread = await client.call_tool("core_frame_variables", {**call, "thread": 9})
        out.write_text(lost_frame)
        no_frame = await client.call_tool("core_frame_variables", {**call, "frame": 5})
    frame = data(filled)
    assert frame["stack_readable"] is False
    assert any("fill bytes" in w for w in filled.structured_content["warnings"])
    argv = log.read_text().splitlines()
    assert any(a.startswith("add-symbol-file ") and a.endswith(" -o 0x3000000000") for a in argv)
    assert "x/4gx $sp" in argv
    assert error_code(no_thread) == "thread_not_found"
    lost = data(no_frame)
    assert lost["frame_line"] is None and lost["arguments"] is None and lost["locals"] is None
    assert no_frame.structured_content["missing"][0]["reason"] == "not_found"


async def test_new_tools_are_read_only_and_list_values_are_hashed_in_audit(lab):
    backend, profile, audit = lab
    async with Client(create_server(profile, audit, backend)) as client:
        listed = {t.name: t for t in (await client.list_tools()).tools}
        await client.call_tool("capture_snapshot", {"names": ["secretname"]})
    for name in (
        "capture_snapshot",
        "compare_snapshots",
        "analyze_waits",
        "query_events",
        "compare_artifacts",
    ):
        assert listed[name].annotations.read_only_hint
        assert not listed[name].annotations.destructive_hint
    assert "secretname" not in audit.path.read_text()
