"""Named target sets: startup validation, routing and per-target capability denials.

All targets and outputs are synthetic; no host here is a real QNX system.
"""

import json
from pathlib import Path

import pytest
from mcp import Client

from qnx_mcp.audit import AuditLog
from qnx_mcp.config import Endpoint, TargetProfile, TargetSet, load_target_set
from qnx_mcp.server import create_server
from qnx_mcp.transport import Command, CommandResult

from .fakes import FakeBackend, fixture

REPO = Path(__file__).parents[1]


def profiles() -> dict[str, TargetProfile]:
    return {
        "hv-host": TargetProfile(target_id="hv-host-a", arch="aarch64", read_roots=("/data/demo",)),
        "qnx-guest": TargetProfile(
            target_id="guest-a", host="198.51.100.7", arch="aarch64", read_roots=("/data/demo",)
        ),
        "linux-guest": TargetProfile(target_id="linux-a", os="linux", host="198.51.100.8"),
    }


@pytest.fixture
def bound(tmp_path):
    targets = TargetSet.bind(
        profiles(),
        {"qnx-guest": "hv-host"},
        (
            Endpoint(
                name="cockpit-link",
                from_target="qnx-guest",
                to_target="linux-guest",
                transport="virtio-net TCP",
            ),
        ),
    )
    backends = {"hv-host": FakeBackend("aarch64"), "qnx-guest": FakeBackend("aarch64")}
    return targets, backends, AuditLog(tmp_path / "audit" / "set.jsonl")


def error_code(result):
    assert result.is_error
    return result.structured_content["code"]


async def test_every_tool_requires_a_bound_target_enum(bound):
    targets, backends, audit = bound
    async with Client(create_server(targets, audit, backends)) as client:
        listed = (await client.list_tools()).tools
        for tool in listed:
            schema = tool.input_schema
            assert "target" in schema["required"]
            assert schema["properties"]["target"]["enum"] == [
                "hv-host",
                "qnx-guest",
                "linux-guest",
            ]
        assert error_code(await client.call_tool("system_info")) == "invalid_arguments"
        unknown = await client.call_tool("system_info", {"target": "203.0.113.9"})
        assert error_code(unknown) == "invalid_arguments"
        extra = await client.call_tool("system_info", {"target": "hv-host", "host": "x"})
        assert error_code(extra) == "invalid_arguments"
    assert not any(b.connections for b in backends.values())


async def test_calls_route_to_their_own_backend_and_namespace(bound):
    targets, backends, audit = bound
    backends["hv-host"].results[Command.PROCESSES] = CommandResult(fixture("pidin_aarch64.txt"))
    async with Client(create_server(targets, audit, backends)) as client:
        host = await client.call_tool("list_processes", {"target": "hv-host"})
        guest = await client.call_tool("list_processes", {"target": "qnx-guest", "pid": 701})
        info = await client.call_tool("system_info", {"target": "qnx-guest"})
    assert host.structured_content["target_id"] == "hv-host-a"
    assert guest.structured_content["target_id"] == "guest-a"
    assert info.structured_content["target_id"] == "guest-a"
    assert backends["hv-host"].commands == [Command.PROCESSES]
    assert backends["qnx-guest"].commands == [
        Command.PROCESSES,
        Command.UNAME,
        Command.PROCESSOR,
        Command.INFO,
    ]
    # The guest's PID 701 exists only in the guest's snapshot; the host never answers for it.
    host_pids = {p["pid"] for p in host.structured_content["data"]["processes"]}
    guest_pids = {p["pid"] for p in guest.structured_content["data"]["processes"]}
    assert 701 in guest_pids and 701 not in host_pids
    events = [json.loads(line) for line in audit.path.read_text().splitlines()]
    assert {e["target_id"] for e in events if e["event"] == "connected"} == {
        "hv-host-a",
        "guest-a",
    }
    assert all("target" not in e.get("arguments", {}) for e in events)


async def test_linux_target_refuses_qnx_tools_before_connecting(bound):
    targets, backends, audit = bound
    linux = FakeBackend()
    backends["linux-guest"] = linux
    async with Client(create_server(targets, audit, backends)) as client:
        for tool, args in (
            ("system_info", {}),
            ("list_processes", {}),
            ("read_system_log", {}),
            ("read_file", {"path": "/data/demo/probe.txt"}),
        ):
            result = await client.call_tool(tool, {"target": "linux-guest", **args})
            assert error_code(result) == "unsupported_on_target"
    assert not linux.connections and not linux.commands


async def test_read_roots_are_per_target(tmp_path):
    host = TargetProfile(target_id="h", read_roots=("/data/host",))
    guest = TargetProfile(target_id="g", read_roots=("/data/demo",))
    targets = TargetSet.bind({"hv-host": host, "qnx-guest": guest})
    backends = {"hv-host": FakeBackend(), "qnx-guest": FakeBackend()}
    audit = AuditLog(tmp_path / "a.jsonl")
    async with Client(create_server(targets, audit, backends)) as client:
        denied = await client.call_tool(
            "read_file", {"target": "hv-host", "path": "/data/demo/probe.txt"}
        )
        allowed = await client.call_tool(
            "read_file", {"target": "qnx-guest", "path": "/data/demo/probe.txt"}
        )
    assert error_code(denied) == "path_denied"
    assert allowed.structured_content["data"]["content"] == "original synthetic marker\n"
    assert not backends["hv-host"].connections


async def test_instructions_name_targets_jump_and_endpoint_as_configuration(bound):
    targets, backends, audit = bound
    async with Client(create_server(targets, audit, backends)) as client:
        text = client.instructions
    assert "qnx-guest (qnx, aarch64, reached through hv-host-a)" in text
    assert "linux-guest (linux" in text
    assert "Endpoint cockpit-link: qnx-guest -> linux-guest over virtio-net TCP" in text
    assert "198.51.100" not in text


def test_single_profile_server_keeps_the_november_schema(tmp_path):
    server = create_server(TargetProfile(), AuditLog(tmp_path / "a.jsonl"), FakeBackend())
    assert server is not None
    with pytest.raises(ValueError):
        create_server(TargetProfile(), AuditLog(tmp_path / "a.jsonl"), {"x": FakeBackend()})


@pytest.mark.parametrize(
    ("jumps", "endpoint_to", "message"),
    [
        ({"qnx-guest": "qnx-guest"}, "hv-host", "another bound target"),
        ({"qnx-guest": "missing"}, "hv-host", "another bound target"),
        ({"qnx-guest": "hv-host", "hv-host": "qnx-guest"}, "hv-host", "one hop"),
        ({"hv-host": "linux-guest"}, "hv-host", "Only a QNX target"),
        ({}, "unbound", "bound targets"),
    ],
)
def test_bad_routes_and_endpoints_fail_at_startup(jumps, endpoint_to, message):
    endpoint = Endpoint(name="e", from_target="hv-host", to_target=endpoint_to, transport="t")
    with pytest.raises(ValueError, match=message):
        TargetSet.bind(profiles(), jumps, (endpoint,))


def test_duplicate_target_ids_and_bad_names_fail():
    same = profiles()
    same["qnx-guest"] = same["hv-host"]
    with pytest.raises(ValueError, match="own target_id"):
        TargetSet.bind(same)
    with pytest.raises(ValueError):
        TargetSet.bind({"Host One": TargetProfile()})


def write_set(tmp_path: Path, body: str) -> Path:
    for name, os in (("host", "qnx"), ("guest", "qnx")):
        (tmp_path / f"{name}.yaml").write_text(
            f"target_id: {name}\nos: {os}\nhost: 192.0.2.10\narch: aarch64\n"
            "key_path: key\nknown_hosts: known\nread_roots: [/data/demo]\n",
            encoding="utf-8",
        )
    path = tmp_path / "set.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def test_load_target_set_resolves_profiles_beside_the_set(tmp_path):
    path = write_set(
        tmp_path,
        "targets:\n  hv-host: {profile: host.yaml}\n"
        "  qnx-guest: {profile: guest.yaml, jump: hv-host}\n",
    )
    loaded = load_target_set(path)
    guest = loaded.targets["qnx-guest"]
    assert guest.jump is not None and guest.jump.target_id == "host"
    assert guest.profile.key_path == str(tmp_path / "key")
    with pytest.raises(TypeError):
        loaded.targets["other"] = guest  # type: ignore[index]


@pytest.mark.parametrize(
    "body",
    [
        "targets: {}\n",
        "targets:\n  hv-host: {profile: host.yaml, host: 192.0.2.1}\n",
        "targets:\n  hv-host: {profile: host.yaml}\n  hv-host: {profile: guest.yaml}\n",
        "targets:\n  hv-host: {profile: host.yaml}\nextra: 1\n",
        "targets:\n  hv-host: &a {profile: host.yaml}\n  qnx-guest: *a\n",
    ],
)
def test_load_target_set_rejects_unknown_keys_duplicates_and_aliases(tmp_path, body):
    with pytest.raises(ValueError):
        load_target_set(write_set(tmp_path, body))


def test_example_target_set_validates():
    loaded = load_target_set(REPO / "targets/cloud.example.yaml")
    assert set(loaded.targets) == {"hv-host", "qnx-guest", "linux-guest"}
    assert loaded.targets["qnx-guest"].jump is not None
    assert loaded.targets["linux-guest"].profile.os == "linux"


async def test_ssh_backend_relays_one_fixed_hop(tmp_path, monkeypatch):
    from contextlib import asynccontextmanager

    from qnx_mcp import transport

    for name in ("hk", "hn", "gk", "gn"):
        (tmp_path / name).write_text("synthetic", encoding="utf-8")
    host = TargetProfile(
        target_id="h",
        host="192.0.2.10",
        key_path=str(tmp_path / "hk"),
        known_hosts=str(tmp_path / "hn"),
    )
    guest = TargetProfile(
        target_id="g",
        host="198.51.100.2",
        key_path=str(tmp_path / "gk"),
        known_hosts=str(tmp_path / "gn"),
    )
    calls = []

    @asynccontextmanager
    async def fake_connect(address, **options):
        calls.append((address, options))
        yield f"conn:{address}"

    monkeypatch.setattr(transport.asyncssh, "connect", fake_connect)
    async with transport.SSHBackend(guest, host).connect() as session:
        assert session.profile is guest
    (hop_address, hop), (guest_address, direct) = calls
    assert (hop_address, guest_address) == ("192.0.2.10", "198.51.100.2")
    assert hop["known_hosts"] == str(tmp_path / "hn") and "tunnel" not in hop
    assert direct["tunnel"] == "conn:192.0.2.10"
    assert direct["known_hosts"] == str(tmp_path / "gn")
    assert not direct["agent_forwarding"] and not hop["agent_forwarding"]
