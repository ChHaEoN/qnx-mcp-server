from pathlib import Path

import pytest
from pydantic import ValidationError

from qnx_mcp.config import TargetProfile, load_profile
from qnx_mcp.errors import ToolFailure
from qnx_mcp.policy import require_read_path
from qnx_mcp.transport import Command, command_line


@pytest.mark.parametrize(
    "path",
    [
        "/data/demo-else/a",
        "/data/demo/../a",
        "/data/demo/a\x00",
        "/proc/boot/pidin",
        "relative.txt",
    ],
)
def test_read_path_lexical_denial(path):
    with pytest.raises(ToolFailure, match="path|directory"):
        require_read_path(path, ("/data/demo",))


def test_approved_root_itself_is_allowed_only_when_asked():
    with pytest.raises(ToolFailure, match="approved"):
        require_read_path("/data/demo", ("/data/demo",))
    allowed = require_read_path("/data/demo", ("/data/demo",), allow_root=True)
    assert str(allowed) == "/data/demo"
    with pytest.raises(ToolFailure, match="approved"):
        require_read_path("/data", ("/data/demo",), allow_root=True)


def test_config_rejects_ambiguous_or_broad_policy(tmp_path: Path):
    profile = tmp_path / "invalid.yaml"
    profile.write_text("port: 22\nport: 22222\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate"):
        load_profile(profile)
    with pytest.raises(ValidationError, match="extra"):
        TargetProfile.model_validate({"enable_mutations": True})
    with pytest.raises(ValidationError, match="forbidden"):
        TargetProfile.model_validate({"read_roots": ["/proc"]})
    with pytest.raises(ValidationError, match="non-root"):
        TargetProfile(user="root")


def test_root_login_needs_lab_privileged_and_the_control_tier():
    control = {"enabled": True, "processes": ["diag_svc"]}
    with pytest.raises(ValidationError, match="non-root"):
        TargetProfile.model_validate({"user": "Root", "control": control})
    with pytest.raises(ValidationError, match="control.enabled"):
        TargetProfile.model_validate({"user": "root", "lab_privileged": True})
    with pytest.raises(ValidationError, match="root login"):
        TargetProfile.model_validate({"lab_privileged": True, "control": control})
    with pytest.raises(ValidationError, match="bool"):
        TargetProfile.model_validate({"user": "root", "lab_privileged": "yes", "control": control})
    lab = TargetProfile.model_validate({"user": "root", "lab_privileged": True, "control": control})
    assert lab.user == "root" and lab.lab_privileged and lab.control.enabled


def test_sample_profiles_load_for_both_architectures():
    targets = Path(__file__).resolve().parents[1] / "targets"
    profiles = {p.name: load_profile(p) for p in sorted(targets.glob("qemu*.yaml"))}
    assert {name: p.arch for name, p in profiles.items()} == {
        "qemu-aarch64.yaml": "aarch64",
        "qemu.yaml": "x86_64",
    }
    assert len({p.port for p in profiles.values()}) == len(profiles)


def test_command_template_quotes_format_and_trusted_utility_path():
    p = TargetProfile.model_validate({"utilities": {"pidin": "/an absolute/command;name"}})
    assert command_line(p, Command.PROCESSES) == (
        "LC_ALL=C '/an absolute/command;name' -v -F '%a|%b|%p|%J|%80B|%n'"
    )
    assert command_line(p, Command.UNAME) == "LC_ALL=C /system/bin/uname -srm"
    assert command_line(p, Command.PROCESSOR) == "LC_ALL=C /system/bin/uname -p"
