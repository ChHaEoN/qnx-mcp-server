"""The opt-in control tier through the MCP boundary, on the fake backend. No real target."""

import json

import pytest
from mcp import Client
from pydantic import ValidationError

from qnx_mcp import control
from qnx_mcp.audit import AuditLog
from qnx_mcp.config import ControlAction, ControlConfig, TargetProfile, TargetSet, load_profile
from qnx_mcp.errors import ToolFailure
from qnx_mcp.server import create_server
from qnx_mcp.transport import Command, CommandResult, Control, Signal, command_line

from . import synthetic_reports as sr
from .fakes import FakeBackend

CONTROL_TOOLS = {"set_thread_priority", "set_thread_runmask", "signal_process", "run_action"}
HEADER = sr.THREADS_701.split("\n", 1)[0] + "\n"


def error_code(result):
    assert result.is_error, result.structured_content
    return result.structured_content["code"]


def data(result):
    assert not result.is_error, result.structured_content
    return result.structured_content["data"]


def control_profile(**extra) -> TargetProfile:
    settings = {
        "enabled": True,
        "processes": ("client",),
        "actions": {
            "restart_client": ControlAction(argv=("./restart.sh", "--now"), cwd="/data/demo"),
            "start_client": ControlAction(
                argv=("./client", "--mode", "demo"), cwd="/data/demo", detach=True
            ),
        },
    }
    settings.update(extra)
    return TargetProfile(read_roots=("/data/demo",), control=ControlConfig(**settings))


@pytest.fixture
def setup(tmp_path):
    profile = control_profile()
    backend = FakeBackend()
    backend.profile = profile
    return backend, profile, AuditLog(tmp_path / "audit" / "control.jsonl")


def threads_with(tid: int, prio: str, state: str | None = None) -> str:
    """The 701 thread table with one thread's priority (and state) changed."""
    rows = sr.THREADS_701.split("\n")
    for i, row in enumerate(rows):
        cells = [c.strip() for c in row.split("|")]
        if len(cells) == 6 and cells[1] == str(tid):
            cells[2] = prio
            if state:
                cells[3] = state
            rows[i] = " | ".join(cells)
    return "\n".join(rows)


async def test_control_tools_are_listed_only_where_enabled_and_annotated(setup):
    backend, profile, audit = setup
    async with Client(create_server(TargetProfile(), audit, backend)) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        refused = await client.call_tool("signal_process", {"pid": 701, "signal": "TERM"})
        assert "control" not in (client.instructions or "")
    assert not names & CONTROL_TOOLS and error_code(refused) == "unknown_tool"
    async with Client(create_server(profile, audit, backend)) as client:
        listed = {t.name: t for t in (await client.list_tools()).tools}
        instructions = client.instructions or ""
    assert CONTROL_TOOLS <= set(listed)
    for name in CONTROL_TOOLS:
        hints = listed[name].annotations
        assert hints.read_only_hint is False and hints.open_world_hint is True
        assert listed[name].description.startswith("CHANGES THE TARGET")
    destructive = {n for n, t in listed.items() if t.annotations.destructive_hint}
    assert destructive == {"signal_process", "run_action"}
    assert listed["set_thread_priority"].annotations.idempotent_hint is True
    assert listed["run_action"].annotations.idempotent_hint is False
    assert "control enabled" in instructions and "applied" in instructions
    assert not backend.connections


async def test_set_thread_priority_reads_the_change_back(setup):
    backend, profile, audit = setup

    def apply(command, pid, c):
        backend.pid_results[Command.PROCESS_THREADS] = threads_with(2, "8r")
        # QNX slay exits with the number of processes it acted on.
        return CommandResult("", exit_code=1)

    backend.on_control = apply
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool(
            "set_thread_priority", {"pid": 701, "tid": 2, "priority": 8, "policy": "rr"}
        )
    out = data(result)
    assert out["applied"] and out["requested"] == "8r" and out["executable"] == "/data/demo/client"
    assert out["slay_matched"] == 1
    assert out["command"] == "LC_ALL=C /system/bin/slay -f -m pid -T 2 -P 8r 701"
    assert backend.lines == [out["command"]]
    second = next(t for t in out["threads"] if t["tid"] == 2)
    assert (second["priority_before"], second["priority_after"]) == (10, 8)
    assert out["side_effects"]
    assert backend.commands == [
        Command.PROCESS_THREADS,
        Command.SET_PRIORITY,
        Command.PROCESS_THREADS,
    ]


async def test_set_thread_priority_reports_a_change_that_did_not_apply(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("set_thread_priority", {"pid": 701, "priority": 30})
    out = data(result)
    assert not out["applied"] and out["slay_matched"] == 0
    assert out["command"] == "LC_ALL=C /system/bin/slay -f -m pid -P 30 701"
    assert result.structured_content["status"] == "partial"
    assert any(
        "slay exits 0 when it matches no" in w for w in result.structured_content["warnings"]
    )


@pytest.mark.parametrize(
    ("exit_code", "stderr", "code"),
    [(2, "", "target_error"), (1, "slay: Operation not permitted", "permission_denied")],
)
async def test_slay_exit_codes_other_than_its_match_count_fail(setup, exit_code, stderr, code):
    backend, profile, audit = setup
    backend.on_control = lambda command, pid, c: CommandResult("", stderr, exit_code)
    async with Client(create_server(profile, audit, backend)) as client:
        result = await client.call_tool("set_thread_runmask", {"pid": 701, "runmask": 1})
    assert error_code(result) == code


async def test_the_allowlist_is_checked_right_before_every_action(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        first = await client.call_tool("signal_process", {"pid": 701, "signal": "STOP"})
        # The same PID now runs another executable: the next call is refused.
        backend.pid_results[Command.PROCESS_THREADS] = sr.THREADS_701.replace(
            "/data/demo/client", "/data/demo/other"
        )
        changed = await client.call_tool("signal_process", {"pid": 701, "signal": "CONT"})
        hidden = await client.call_tool("set_thread_priority", {"pid": 1, "priority": 9})
        missing = await client.call_tool("set_thread_runmask", {"pid": 5, "runmask": 1})
    assert not first.is_error
    assert error_code(changed) == "process_not_allowed"
    assert error_code(hidden) == "permission_denied"
    assert error_code(missing) == "process_not_found"
    assert [c[2].signal for c in backend.controls] == [Signal.STOP]
    other = control_profile(processes=("server",))
    async with Client(create_server(other, audit, FakeBackend())) as client:
        refused = await client.call_tool("set_thread_priority", {"pid": 701, "priority": 9})
        no_thread = await client.call_tool(
            "set_thread_priority", {"pid": 701, "tid": 9, "priority": 9}
        )
    assert error_code(refused) == "process_not_allowed"
    assert error_code(no_thread) == "process_not_allowed"
    async with Client(create_server(profile, audit, FakeBackend())) as client:
        no_thread = await client.call_tool(
            "set_thread_priority", {"pid": 701, "tid": 9, "priority": 9}
        )
    assert error_code(no_thread) == "thread_not_found"
    events = [json.loads(line) for line in audit.path.read_text().splitlines()]
    assert any(e["event"] == "control_refused" and e["pid"] == 701 for e in events)


async def test_control_arguments_are_validated_before_any_connection(setup):
    backend, profile, audit = setup
    bad_calls = [
        ("set_thread_priority", {"pid": 701, "priority": 0}),
        ("set_thread_priority", {"pid": 701, "priority": 64}),
        ("set_thread_priority", {"pid": 701, "priority": "8"}),
        ("set_thread_priority", {"pid": 701, "priority": True}),
        ("set_thread_priority", {"pid": 701, "priority": 8, "policy": "sporadic"}),
        ("set_thread_priority", {"pid": 701, "tid": 0, "priority": 8}),
        ("set_thread_priority", {"pid": "701; reboot", "priority": 8}),
        ("set_thread_runmask", {"pid": 701, "runmask": 0}),
        ("set_thread_runmask", {"pid": 701, "runmask": 2**32}),
        ("set_thread_runmask", {"pid": 701, "runmask": "0x1"}),
        ("signal_process", {"pid": 701, "signal": "SEGV"}),
        ("signal_process", {"pid": 701, "signal": "SIGTERM"}),
        ("signal_process", {"pid": 701, "signal": 15}),
        ("signal_process", {"pid": 701}),
        ("run_action", {"name": "../restart"}),
        ("run_action", {"name": "restart_client", "argv": ["sh"]}),
    ]
    async with Client(create_server(profile, audit, backend)) as client:
        for name, arguments in bad_calls:
            assert error_code(await client.call_tool(name, arguments)) == "invalid_arguments"
        unknown = await client.call_tool("run_action", {"name": "format_disk"})
    assert error_code(unknown) == "unknown_action"
    assert not backend.connections


async def test_set_thread_runmask_reads_back_only_what_the_account_sees(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        hidden = await client.call_tool("set_thread_runmask", {"pid": 701, "tid": 2, "runmask": 1})

        def apply(command, pid, c):
            backend.pid_results[Command.PROCESS_RUNMASK] = (
                "     pid|tid|runmask|name\n"
                "     701|  1|0x00000003 0x00000003|/data/demo/client\n"
                "     701|  2|0x00000001 0x00000003|/data/demo/client\n"
            )
            return CommandResult("")

        backend.on_control = apply
        shown = await client.call_tool("set_thread_runmask", {"pid": 701, "tid": 2, "runmask": 1})
    first, second = data(hidden), data(shown)
    assert first["applied"] is None and first["read_back"][0]["runmask"] is None
    assert any("no run mask" in w for w in hidden.structured_content["warnings"])
    assert first["command"] == "LC_ALL=C /system/bin/slay -f -m pid -T 2 -R 0x1 701"
    assert second["applied"] is True
    assert second["read_back"][1] == {"tid": 2, "runmask": "0x1", "inherit_mask": "0x3"}


async def test_signal_process_reports_whether_the_process_remains(setup, monkeypatch):
    backend, profile, audit = setup
    monkeypatch.setattr(control, "EXIT_CHECK_INTERVAL_S", 0)

    def stop(command, pid, c):
        backend.pid_results[Command.PROCESS_THREADS] = threads_with(1, "10r", "STOPPED")
        return CommandResult("")

    backend.on_control = stop
    async with Client(create_server(profile, audit, backend)) as client:
        stopped = data(await client.call_tool("signal_process", {"pid": 701, "signal": "STOP"}))

        def end(command, pid, c):
            backend.pid_results[Command.PROCESS_THREADS] = HEADER
            return CommandResult("")

        backend.on_control = end
        ended = data(await client.call_tool("signal_process", {"pid": 701, "signal": "TERM"}))
    assert stopped["still_exists"] and stopped["threads_after"][0]["state"] == "STOPPED"
    assert stopped["command"] == "LC_ALL=C kill -STOP 701"
    assert any("stopped" in s for s in stopped["side_effects"])
    assert ended["delivered"] and not ended["still_exists"] and ended["signal"] == "SIGTERM"
    assert backend.lines == ["LC_ALL=C kill -STOP 701", "LC_ALL=C kill -TERM 701"]


async def test_signal_refusals_and_a_process_that_keeps_running(setup, monkeypatch):
    backend, profile, audit = setup
    monkeypatch.setattr(control, "EXIT_CHECK_INTERVAL_S", 0)
    async with Client(create_server(profile, audit, backend)) as client:
        kept = await client.call_tool("signal_process", {"pid": 701, "signal": "HUP"})
        backend.on_control = lambda *_: CommandResult(
            "", "sh: kill: 701: Operation not permitted\n", 1
        )
        denied = await client.call_tool("signal_process", {"pid": 701, "signal": "KILL"})
        backend.on_control = lambda *_: CommandResult("", "sh: kill: 701: No such process\n", 1)
        gone = await client.call_tool("signal_process", {"pid": 701, "signal": "KILL"})
    assert data(kept)["still_exists"]
    assert any("still existed" in w for w in kept.structured_content["warnings"])
    # HUP may end the process, so its existence is read several times.
    assert backend.commands[: 1 + 1 + control.EXIT_CHECKS].count(Command.PROCESS_THREADS) == 5
    assert error_code(denied) == "permission_denied"
    assert error_code(gone) == "process_not_found"


async def test_run_action_runs_the_profile_command_as_written(setup):
    backend, profile, audit = setup
    backend.on_control = lambda *_: CommandResult("restarted\x1b[31m\n")
    async with Client(create_server(profile, audit, backend)) as client:
        ran = data(await client.call_tool("run_action", {"name": "restart_client"}))
        backend.on_control = lambda *_: CommandResult("4242\n")
        started = data(await client.call_tool("run_action", {"name": "start_client"}))
        backend.on_control = lambda *_: CommandResult("", "", 3)
        failed = await client.call_tool("run_action", {"name": "restart_client"})
    assert backend.lines[:2] == [
        "cd /data/demo && ./restart.sh --now",
        "cd /data/demo && (./client --mode demo </dev/null >/dev/null 2>&1 & echo $!)",
    ]
    assert ran["stdout"] == "restarted\\u001b[31m\n" and ran["argv"] == ["./restart.sh", "--now"]
    assert started["started_pid"] == 4242 and started["detach"]
    assert data(failed)["exit_code"] == 3
    assert any("non-zero" in w for w in failed.structured_content["warnings"])


async def test_control_audit_records_numbers_and_hashes_strings(setup):
    backend, profile, audit = setup
    async with Client(create_server(profile, audit, backend)) as client:
        await client.call_tool(
            "set_thread_priority", {"pid": 701, "tid": 2, "priority": 8, "policy": "fifo"}
        )
        await client.call_tool("run_action", {"name": "restart_client"})
    text = audit.path.read_text()
    events = [json.loads(line) for line in text.splitlines()]
    validated = [e for e in events if e["event"] == "validated"]
    assert validated[0]["arguments"]["priority"] == 8 and validated[0]["arguments"]["tid"] == 2
    assert set(validated[0]["arguments"]["policy"]) == {"sha256"}
    assert "restart_client" not in text and "fifo" not in text and "restart.sh" not in text
    commands = [e for e in events if e["event"] == "control_command"]
    assert commands[0]["command"] == "slay_priority" and commands[0]["priority"] == 8
    assert commands[1]["command"] == "profile_action"


async def test_control_is_refused_on_targets_that_do_not_enable_it(tmp_path):
    profiles = {
        "lab": control_profile().model_copy(update={"target_id": "lab"}),
        "plain": TargetProfile(target_id="plain", read_roots=("/data/demo",)),
        "linux": TargetProfile(
            target_id="linux", os="linux", control=ControlConfig(enabled=True, processes=("x",))
        ),
    }
    backends = {"lab": FakeBackend(), "plain": FakeBackend()}
    audit = AuditLog(tmp_path / "audit" / "set.jsonl")
    async with Client(create_server(TargetSet.bind(profiles), audit, backends)) as client:
        listed = {t.name for t in (await client.list_tools()).tools}
        plain = await client.call_tool(
            "signal_process", {"target": "plain", "pid": 701, "signal": "TERM"}
        )
        linux = await client.call_tool("run_action", {"target": "linux", "name": "x"})
        lab = await client.call_tool(
            "signal_process", {"target": "lab", "pid": 701, "signal": "CONT"}
        )
        instructions = client.instructions or ""
    assert CONTROL_TOOLS <= listed
    assert error_code(plain) == "disabled_on_target"
    assert error_code(linux) == "unsupported_on_target"
    assert not lab.is_error
    assert not backends["plain"].connections
    assert "lab (qnx, x86_64, control enabled)" in instructions
    assert "plain (qnx, x86_64)" in instructions


def test_control_command_lines_take_only_validated_values():
    profile = control_profile()
    assert command_line(
        profile, Command.SET_PRIORITY, 42, Control(priority=63, policy="other")
    ) == ("LC_ALL=C /system/bin/slay -f -m pid -P 63o 42")
    assert command_line(profile, Command.SET_RUNMASK, 42, Control(runmask=2**32 - 1)) == (
        "LC_ALL=C /system/bin/slay -f -m pid -R 0xffffffff 42"
    )
    for command, pid, values in (
        (Command.SET_PRIORITY, 42, Control(priority=64)),
        (Command.SET_PRIORITY, 42, Control(priority=True)),
        (Command.SET_PRIORITY, 42, Control(priority=8, tid=0)),
        (Command.SET_RUNMASK, 42, Control(runmask=0)),
        (Command.SIGNAL, 42, Control(signal="TERM; reboot")),  # type: ignore[arg-type]
        (Command.SIGNAL, 0, Control(signal=Signal.TERM)),
    ):
        with pytest.raises(ToolFailure) as caught:
            command_line(profile, command, pid, values)
        assert caught.value.code == "invalid_arguments"
    for command, pid, values in (
        (Command.SIGNAL, 42, None),
        (Command.PROCESS_THREADS, 42, Control()),
        (Command.ACTION, 42, Control(action="restart_client")),
    ):
        with pytest.raises(ToolFailure) as caught:
            command_line(profile, command, pid, values)
        assert caught.value.code == "internal_error"
    with pytest.raises(ToolFailure) as caught:
        command_line(TargetProfile(), Command.SIGNAL, 42, Control(signal=Signal.KILL))
    assert caught.value.code == "disabled_on_target"
    with pytest.raises(ToolFailure) as caught:
        command_line(profile, Command.ACTION, None, Control(action="absent"))
    assert caught.value.code == "unknown_action"
    quoted = control_profile(
        actions={"odd": ControlAction(argv=("./run", "a b", "$(reboot)"), cwd="/data/my app")}
    )
    assert command_line(quoted, Command.ACTION, None, Control(action="odd")) == (
        "cd '/data/my app' && ./run 'a b' '$(reboot)'"
    )


def test_control_profile_rules(tmp_path):
    for bad in (
        {"processes": ("bin/client",)},
        {"processes": ("client; reboot",)},
        {"actions": {"Bad Name": ControlAction(argv=("x",))}},
        {"unknown": True},
    ):
        with pytest.raises(ValidationError):
            ControlConfig(**bad)
    for bad_action in (
        {"argv": ()},
        {"argv": ("echo", "line\nbreak")},
        {"argv": ("x",), "cwd": "relative"},
        {"argv": ("x",), "cwd": "/proc/1"},
        {"argv": ("x",), "cwd": "/"},
    ):
        with pytest.raises(ValidationError):
            ControlAction(**bad_action)
    assert not TargetProfile().control.enabled
    path = tmp_path / "control.yaml"
    path.write_text(
        "control:\n"
        "  enabled: true\n"
        "  processes: [diag_svc, cluster_display]\n"
        "  actions:\n"
        "    restart_cockpit:\n"
        "      argv: [./cockpit_launch, --starve-fixed]\n"
        "      cwd: /data/home/qnxuser/qnx-mcp-demo/cluster-dev\n"
        "      detach: true\n"
    )
    loaded = load_profile(path)
    assert loaded.control.processes == ("diag_svc", "cluster_display")
    assert loaded.control.actions["restart_cockpit"].argv == ("./cockpit_launch", "--starve-fixed")


async def test_schema_errors_name_the_offending_field(tmp_path):
    backend = FakeBackend()
    audit = AuditLog(tmp_path / "audit" / "schema.jsonl")
    profile = TargetProfile(read_roots=("/data/demo",))
    async with Client(create_server(profile, audit, backend)) as client:
        extra = await client.call_tool("read_file", {"path": "/data/demo/x", "limit": 5})
        odd = await client.call_tool("read_file", {"path": "/data/demo/x", "a b": 1})
        missing = await client.call_tool("read_file", {})
    message = extra.structured_content["message"]
    assert "unknown argument 'limit'" in message and "target" not in message
    assert "unknown argument a field" in odd.structured_content["message"]
    assert "'path' (missing)" in missing.structured_content["message"]
    bound = TargetSet.bind({"lab": TargetProfile(target_id="lab", read_roots=("/data/demo",))})
    async with Client(create_server(bound, audit, {"lab": backend})) as client:
        extra = await client.call_tool(
            "read_file", {"target": "lab", "path": "/data/demo/x", "limit": 5}
        )
        wrong = await client.call_tool("read_file", {"target": "elsewhere", "path": "/data/x"})
    assert "unknown argument 'limit'" in extra.structured_content["message"]
    assert "target must be one of" not in extra.structured_content["message"]
    assert "target must be one of the bound target names" in wrong.structured_content["message"]
    assert not backend.connections
