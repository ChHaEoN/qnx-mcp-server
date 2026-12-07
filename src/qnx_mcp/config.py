"""Developer-selected target profiles, bound for the process lifetime.

One process serves either a single profile (the November API) or an immutable named target
set: a few profiles under fixed names, an optional fixed SSH jump route per target and a
manually verified endpoint map. Tools can only pick one of the bound names.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .policy import DENIED_ROOTS, remote_path


class UtilityPaths(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    uname: str = "/system/bin/uname"
    pidin: str = "/proc/boot/pidin"
    slog2info: str = "/proc/boot/slog2info"
    ifconfig: str = "/system/bin/ifconfig"
    netstat: str = "/system/bin/netstat"
    mount: str = "/proc/boot/mount"
    df: str = "/system/bin/df"
    dumper: str = "/system/bin/dumper"
    # Control tier only (control.enabled); kill is the target shell's builtin.
    slay: str = "/system/bin/slay"
    # Linux targets only (os: linux); their uname default is LINUX_UTILITIES's.
    journalctl: str = "/usr/bin/journalctl"

    @field_validator("*")
    @classmethod
    def absolute_utility(cls, value: str) -> str:
        path = remote_path(value)
        if path == PurePosixPath("/") or len(value) > 256:
            raise ValueError("Expected a short absolute utility path")
        return str(path)


# Utility defaults a Linux profile starts from; its own utilities entries override them.
LINUX_UTILITIES = {"uname": "/usr/bin/uname", "journalctl": "/usr/bin/journalctl"}

HostPath = Annotated[str, Field(min_length=1, max_length=1024, pattern=r"^[^\x00-\x1f\x7f:]*$")]


class SymbolConfig(BaseModel):
    """Host-side symbolization: directories of unstripped target binaries and the SDK tools.

    Every path is on the MCP host, chosen by the owner; nothing here reaches the target."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    dirs: Annotated[tuple[HostPath, ...], Field(min_length=1, max_length=8)]
    addr2line: HostPath | None = None
    gdb: HostPath | None = None
    # The SDK's gdb refuses to start without these; default: the server's own environment.
    qnx_host: HostPath | None = None
    qnx_target: HostPath | None = None

    @field_validator("dirs", mode="before")
    @classmethod
    def dirs_from_yaml(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value


def target_dir(value: str) -> str:
    path = remote_path(value)
    if (
        len(path.parts) < 2
        or len(value) > 1024
        or any(path.is_relative_to(denied) for denied in DENIED_ROOTS)
    ):
        raise ValueError("Use an application directory; /, /dev and /proc are forbidden")
    return str(path)


# A process basename as pidin prints it: no path, no spaces, no shell characters.
ProcessBasename = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$")]
ActionName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]
ActionWord = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[^\x00-\x1f\x7f]*$")]


class ControlAction(BaseModel):
    """One owner-written target command. It runs exactly as written; no client text joins it."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    argv: Annotated[tuple[ActionWord, ...], Field(min_length=1, max_length=32)]
    # The directory it runs in; default: the account's login directory.
    cwd: str | None = None
    # Start it in the background and return its PID instead of waiting for it to end.
    detach: bool = False

    @field_validator("argv", mode="before")
    @classmethod
    def argv_from_yaml(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("cwd")
    @classmethod
    def valid_cwd(cls, value: str | None) -> str | None:
        return None if value is None else target_dir(value)


class ControlConfig(BaseModel):
    """The opt-in control tier: tools that change the target. Off unless enabled here."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    enabled: bool = False
    # Executable basenames whose processes the control tools may act on; nothing else.
    processes: Annotated[tuple[ProcessBasename, ...], Field(max_length=64)] = ()
    actions: Annotated[dict[ActionName, ControlAction], Field(max_length=32)] = Field(
        default_factory=dict
    )

    @field_validator("processes", mode="before")
    @classmethod
    def processes_from_yaml(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value


class TargetProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    target_id: str = Field(default="qemu", pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    # A Linux target runs only the tools with a Linux adapter (server.TOOLS[...].linux).
    os: Literal["qnx", "linux"] = "qnx"
    host: str = Field(default="127.0.0.1", pattern=r"^[A-Za-z0-9:][A-Za-z0-9_.:-]{0,252}$")
    port: int = Field(default=22222, ge=1, le=65535)
    user: str = Field(default="qnxuser", pattern=r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
    key_path: str = Field(default="~/.config/qnx-mcp/qemu/client_ed25519", min_length=1)
    known_hosts: str = Field(default="~/.config/qnx-mcp/qemu/known_hosts", min_length=1)
    arch: Literal["x86_64", "aarch64"] = "x86_64"
    read_roots: Annotated[tuple[str, ...], Field(min_length=1, max_length=16)] = (
        "/data/home/qnxuser/qnx-mcp-demo",
    )
    utilities: UtilityPaths = Field(default_factory=UtilityPaths)
    # Where dumper writes crash cores on this target; listed by name, size and time only.
    dump_dir: str = "/var/dumps"
    symbols: SymbolConfig | None = None
    # snapshot_backtrace is off unless the owner sets both: dumper writes a core of a live
    # process into snapshot_dir, which must lie inside a read root so SFTP can fetch it.
    allow_snapshots: bool = False
    snapshot_dir: str | None = None
    control: ControlConfig = Field(default_factory=ControlConfig)
    # Lab targets only: allow `user: root` for the control tier, which QNX 8 refuses to a
    # non-root account. Needs control.enabled; every tool then runs as root on this target.
    lab_privileged: bool = False

    @model_validator(mode="before")
    @classmethod
    def linux_utility_defaults(cls, data: object) -> object:
        if isinstance(data, dict) and data.get("os") == "linux":
            given = data.get("utilities")
            if given is None or isinstance(given, dict):
                data = {**data, "utilities": {**LINUX_UTILITIES, **(given or {})}}
        return data

    @field_validator("dump_dir", "snapshot_dir")
    @classmethod
    def valid_target_dir(cls, value: str | None) -> str | None:
        return None if value is None else target_dir(value)

    @model_validator(mode="after")
    def snapshot_settings(self) -> "TargetProfile":
        if self.allow_snapshots:
            if self.snapshot_dir is None:
                raise ValueError("allow_snapshots needs a snapshot_dir")
            path = PurePosixPath(self.snapshot_dir)
            if not any(path.is_relative_to(root) for root in self.read_roots):
                raise ValueError("snapshot_dir must lie inside a read root")
            if self.symbols is None or self.symbols.gdb is None:
                raise ValueError("allow_snapshots needs symbols.gdb on the host")
        return self

    @model_validator(mode="after")
    def root_only_for_lab_control(self) -> "TargetProfile":
        is_root = self.user.lower() == "root"
        if self.lab_privileged:
            if not is_root:
                raise ValueError("lab_privileged is for a root login; remove it for other accounts")
            if not self.control.enabled:
                raise ValueError("lab_privileged needs control.enabled")
        elif is_root:
            raise ValueError(
                "Use a dedicated non-root SSH account (lab_privileged: true allows root on a lab "
                "target with the control tier enabled)"
            )
        return self

    @field_validator("read_roots", mode="before")
    @classmethod
    def roots_from_yaml(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("read_roots")
    @classmethod
    def narrow_roots(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        roots = tuple(remote_path(x) for x in values)
        if any(
            len(p.parts) < 2
            or len(str(p)) > 1024
            or any(p.is_relative_to(denied) for denied in DENIED_ROOTS)
            for p in roots
        ):
            raise ValueError("Use application directories; /, /dev and /proc are forbidden")
        return tuple(str(p) for p in roots)

    def local_paths(self, directory: Path) -> "TargetProfile":
        def absolute(value: str) -> str:
            path = Path(value).expanduser()
            return str(path if path.is_absolute() else directory / path)

        update: dict[str, object] = {
            "key_path": absolute(self.key_path),
            "known_hosts": absolute(self.known_hosts),
        }
        if self.symbols is not None:
            s = self.symbols
            update["symbols"] = s.model_copy(
                update={
                    "dirs": tuple(absolute(d) for d in s.dirs),
                    "addr2line": absolute(s.addr2line) if s.addr2line else None,
                    "gdb": absolute(s.gdb) if s.gdb else None,
                    "qnx_host": absolute(s.qnx_host) if s.qnx_host else None,
                    "qnx_target": absolute(s.qnx_target) if s.qnx_target else None,
                }
            )
        return self.model_copy(update=update)


class ProfileLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are not allowed in target profiles")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError("Duplicate keys are not allowed in target profiles")
        return mapping


def read_yaml(path: Path) -> object:
    with path.open("rb") as source:
        raw = source.read(65_537)
    if len(raw) > 65_536:
        raise ValueError("Target file exceeds 64 KiB")
    return yaml.load(raw, Loader=ProfileLoader)


def load_profile(path: Path | None) -> TargetProfile:
    if path is None:
        return TargetProfile().local_paths(Path.cwd())
    path = path.expanduser().resolve()
    return TargetProfile.model_validate(read_yaml(path)).local_paths(path.parent)


TargetName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
ShortText = Annotated[str, Field(min_length=1, max_length=256, pattern=r"^[^\x00-\x1f\x7f]*$")]


class TargetEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    profile: str = Field(min_length=1, max_length=1024)
    jump: TargetName | None = None


class Endpoint(BaseModel):
    """A manually verified cross-partition link. It documents, it never routes a tool call."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    name: TargetName
    from_target: TargetName
    to_target: TargetName
    transport: ShortText
    description: ShortText | None = None


class TargetSetFile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    targets: Annotated[dict[TargetName, TargetEntry], Field(min_length=1, max_length=8)]
    endpoints: Annotated[tuple[Endpoint, ...], Field(max_length=16)] = ()

    @field_validator("endpoints", mode="before")
    @classmethod
    def endpoints_from_yaml(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def closed_references(self) -> "TargetSetFile":
        names = set(self.targets)
        for name, entry in self.targets.items():
            if entry.jump is None:
                continue
            if entry.jump == name or entry.jump not in names:
                raise ValueError("A jump route must name another bound target")
            if self.targets[entry.jump].jump is not None:
                raise ValueError("Jump routes are one hop; a jump target cannot jump itself")
        if len({e.name for e in self.endpoints}) != len(self.endpoints):
            raise ValueError("Endpoint names must be unique")
        for endpoint in self.endpoints:
            if {endpoint.from_target, endpoint.to_target} - names:
                raise ValueError("Endpoints must connect bound targets")
        return self


@dataclass(frozen=True)
class BoundTarget:
    name: str
    profile: TargetProfile
    jump: TargetProfile | None = None


@dataclass(frozen=True)
class TargetSet:
    targets: Mapping[str, BoundTarget]
    endpoints: tuple[Endpoint, ...] = ()

    @classmethod
    def bind(
        cls,
        profiles: Mapping[str, TargetProfile],
        jumps: Mapping[str, str] | None = None,
        endpoints: tuple[Endpoint, ...] = (),
    ) -> "TargetSet":
        """Validate and freeze a set built in memory (tests) or from files (startup)."""
        jumps = dict(jumps or {})
        spec = TargetSetFile.model_validate(
            {
                "targets": {n: TargetEntry(profile=n, jump=jumps.get(n)) for n in profiles},
                "endpoints": endpoints,
            }
        )
        ids = [p.target_id for p in profiles.values()]
        if len(set(ids)) != len(ids):
            raise ValueError("Each bound profile needs its own target_id")
        for name, entry in spec.targets.items():
            if entry.jump and profiles[entry.jump].os != "qnx":
                raise ValueError("Only a QNX target can serve as a jump route")
        bound = {
            name: BoundTarget(name, profiles[name], profiles[entry.jump] if entry.jump else None)
            for name, entry in spec.targets.items()
        }
        return cls(MappingProxyType(bound), spec.endpoints)


def load_target_set(path: Path) -> TargetSet:
    path = path.expanduser().resolve()
    spec = TargetSetFile.model_validate(read_yaml(path))
    profiles = {
        name: load_profile(
            Path(entry.profile).expanduser()
            if Path(entry.profile).expanduser().is_absolute()
            else path.parent / entry.profile
        )
        for name, entry in spec.targets.items()
    }
    return TargetSet.bind(
        profiles,
        {n: e.jump for n, e in spec.targets.items() if e.jump},
        spec.endpoints,
    )
