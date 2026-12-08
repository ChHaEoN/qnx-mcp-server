"""Explicit input and output schemas for every tool."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SystemArgs(Input):
    pass


class ProcessArgs(Input):
    pid: int | None = Field(default=None, ge=1, le=2**31 - 1)
    name: str | None = Field(default=None, min_length=1, max_length=256)
    limit: int = Field(default=200, ge=1, le=1000, description="Maximum number of thread rows")
    samples: int = Field(
        default=1,
        ge=1,
        le=5,
        description="Thread-table readings; more than one reports waits that held in every reading",
    )
    interval_ms: int = Field(default=500, ge=100, le=2000, description="Pause between readings")


EpochMillis = Annotated[int, Field(ge=0, le=253_402_300_799_999)]


class LogArgs(Input):
    buffer_set: str | None = Field(default=None, min_length=1, max_length=128)
    pid: int | None = Field(default=None, ge=1, le=2**31 - 1)
    severity_max: int | None = Field(default=None, ge=0, le=7)
    since_epoch_ms: EpochMillis | None = None
    until_epoch_ms: EpochMillis | None = None
    limit: int = Field(default=100, ge=1, le=500)

    @model_validator(mode="after")
    def valid_window(self) -> "LogArgs":
        if (
            self.since_epoch_ms is not None
            and self.until_epoch_ms is not None
            and self.since_epoch_ms > self.until_epoch_ms
        ):
            raise ValueError("since_epoch_ms must not exceed until_epoch_ms")
        return self


class FileArgs(Input):
    path: str = Field(min_length=1, max_length=1024)
    offset: int = Field(
        default=0,
        ge=0,
        le=2**53 - 1,
        description="Byte offset for a file; entry index for a directory listing",
    )
    max_bytes: int = Field(default=16_384, ge=4, le=65_536, description="File pages only")
    line_numbers: bool = Field(
        default=False,
        description="Prefix each returned file line with its number, like cat -n; "
        "the default returns the exact text",
    )


Pid = Annotated[int, Field(ge=1, le=2**31 - 1)]
# A process name as pidin prints its basename: no path, no spaces, no shell characters.
ProcessName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}$")]


class CpuArgs(Input):
    duration_s: int = Field(default=2, ge=1, le=5, description="Sampling window in seconds")
    pid: Pid | None = None
    limit: int = Field(default=20, ge=1, le=200, description="Top N processes and threads")


class MemoryArgs(Input):
    pid: Pid | None = None
    sort: Literal["data", "code", "stack", "total"] = "data"
    limit: int = Field(default=30, ge=1, le=500)


class ProcessDetailArgs(Input):
    pid: Pid


class NetworkArgs(Input):
    include_unix: bool = Field(default=False, description="Also count UNIX domain sockets")


class CoreDumpArgs(Input):
    limit: int = Field(default=100, ge=1, le=500)


class MountArgs(Input):
    include_dev: bool = Field(default=True, description="List the names registered under /dev")


class ThreadLocationArgs(Input):
    pid: Pid | None = None
    name: ProcessName | None = Field(
        default=None, description="Exact process basename; must match exactly one process"
    )

    @model_validator(mode="after")
    def one_selector(self) -> "ThreadLocationArgs":
        if (self.pid is None) == (self.name is None):
            raise ValueError("Give exactly one of pid or name")
        return self


class SnapshotArgs(Input):
    pid: Pid


# A core file name as dumper writes it: `name.core` or `name-PID.core`, no directory part.
CoreName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,122}\.core$")]


class CoreAnalysisArgs(Input):
    core: CoreName
    location: Literal["dumps", "snapshots"] = "dumps"
    executable: ProcessName | None = Field(
        default=None,
        description="Binary name in the symbols directories; default: from the core name",
    )


Tid = Annotated[int, Field(ge=1, le=2**31 - 1)]


class PriorityArgs(Input):
    pid: Pid
    tid: Tid | None = Field(default=None, description="One thread; default: slay's own choice")
    priority: int = Field(ge=1, le=63)
    policy: Literal["fifo", "rr", "other"] | None = Field(
        default=None, description="Scheduling policy; default: keep the current one"
    )


class RunmaskArgs(Input):
    pid: Pid
    tid: Tid | None = None
    runmask: int = Field(ge=1, le=2**32 - 1, description="CPU bit mask; bit 0 is CPU 0")


class SignalArgs(Input):
    pid: Pid
    signal: Literal["TERM", "KILL", "INT", "HUP", "USR1", "USR2", "STOP", "CONT"]


class ActionArgs(Input):
    name: str = Field(
        pattern=r"^[a-z][a-z0-9_-]{0,47}$", description="An action this target's profile defines"
    )


class Memory(BaseModel):
    free_bytes: int | None = None
    total_bytes: int | None = None
    approximate: bool = True


class Capabilities(BaseModel):
    pidin: bool | None
    slog2info: bool | None
    sftp: bool
    # Configured utility paths seen as regular files over SFTP (None: not checked/unknown).
    utilities: dict[str, bool | None] = Field(default_factory=dict)
    snapshots_enabled: bool = False
    symbolization: bool = False


class SystemData(BaseModel):
    os: Literal["QNX", "Linux"] = "QNX"
    release: str
    machine: str
    arch: Literal["x86_64", "aarch64"]
    cpu_count: int | None = None
    cpu_model: str | None = None
    memory: Memory
    capabilities: Capabilities


class BlockedOn(BaseModel):
    kind: Literal["peer", "channel", "thread", "other", "none"]
    availability: Literal["observed", "unknown", "not_applicable"]
    peer_pid: int | None = None
    peer_tid: int | None = None
    channel_id: int | None = None
    coid: int | None = None
    scoid: int | None = None
    raw: str = ""


class Thread(BaseModel):
    tid: int
    state: str
    priority: int | None
    policy: str | None
    blocked_on: BlockedOn


class Process(BaseModel):
    pid: int
    executable: str
    threads: list[Thread]


class ThreadRef(BaseModel):
    pid: int
    tid: int | None = None


Basis = Literal["observed", "inferred", "possible"]


class WaitEdge(BaseModel):
    """One thread's wait: the target process from pidin plus the threads that could release it."""

    source: ThreadRef
    relation: Literal["send", "reply", "mutex", "join"]
    target_pid: int
    target_tid: int | None = None
    target_visible: bool
    channel_id: int | None = None
    candidates: list[int] = Field(default_factory=list)
    candidate_basis: Basis | None = None


class WaitEnd(BaseModel):
    """A wait that the analysis cannot follow further, ranked by how many waits lead to it."""

    thread: ThreadRef
    executable: str | None = None
    state: str | None = None
    blocked: str = ""
    kind: Literal["untimed_wait", "self_resolving", "not_visible", "unresolved"]
    dependents: int
    reached_without_possible: bool


class WaitGroup(BaseModel):
    threads: list[ThreadRef]
    basis: Basis


class WaitAnalysis(BaseModel):
    blocked_threads: int = 0
    edges: list[WaitEdge] = Field(default_factory=list)
    ends: list[WaitEnd] = Field(default_factory=list)
    cycles: list[WaitGroup] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    truncated: bool = False


class StableWait(BaseModel):
    """A returned thread that showed the same blocked state and endpoint in every reading."""

    pid: int
    tid: int
    state: str
    blocked: str


class ProcessData(BaseModel):
    processes: list[Process]
    returned_threads: int
    visibility: Literal["account_limited"] = "account_limited"
    permission_denied: int = 0
    wait_analysis: WaitAnalysis = Field(default_factory=WaitAnalysis)
    samples: int = 1
    stable_waits: list[StableWait] | None = None
    changed_waits: int | None = None


class LogEntry(BaseModel):
    timestamp: str
    epoch_ms: int
    pid: int | None
    tid: int
    buffer_set: str
    buffer: str
    oldest: bool = False
    severity: int
    code: int
    message: str


class LogData(BaseModel):
    clock_basis: Literal["unix_epoch"] = "unix_epoch"
    visibility: Literal["account_limited"] = "account_limited"
    entries: list[LogEntry]


class DirectoryEntry(BaseModel):
    name: str
    type: Literal["file", "directory", "symlink", "other"]
    size: int | None = None


class FileData(BaseModel):
    """A file page, or one page of a sorted directory listing when kind is "directory"."""

    path: str
    kind: Literal["file", "directory"] = "file"
    content: str
    encoding: Literal["utf-8"] = "utf-8"
    bytes_read: int
    first_line: int | None = None
    numbered: bool = False
    next_offset: int | None
    eof: bool
    entries: list[DirectoryEntry] | None = None
    total_entries: int | None = None


class ThreadCpu(BaseModel):
    pid: int
    tid: int
    executable: str
    state: str
    priority: int | None
    last_cpu: int | None
    cpu_seconds: float
    percent_of_one_cpu: float


class ProcessCpu(BaseModel):
    pid: int
    executable: str
    threads: int
    cpu_seconds: float
    percent_of_one_cpu: float
    percent_of_system: float | None


class CpuData(BaseModel):
    visibility: Literal["account_limited"] = "account_limited"
    window_s: float
    cpu_count: int | None
    resolution_s: float = 0.001
    processes: list[ProcessCpu]
    threads: list[ThreadCpu]
    ready_without_cpu: list[ThreadRef] = Field(
        default_factory=list,
        description="Threads READY at the end of the window that got under 1% of a CPU in it",
    )
    threads_seen: int
    started_or_exited: int = 0


class ProcessMemory(BaseModel):
    pid: int
    executable: str
    threads: int
    code_bytes: int | None
    data_bytes: int | None
    stack_bytes: int | None
    approximate: bool = True


class MemoryData(BaseModel):
    visibility: Literal["account_limited"] = "account_limited"
    system: Memory
    sort: str
    processes: list[ProcessMemory]
    processes_seen: int


class FileDescriptor(BaseModel):
    fd: int
    side_channel: bool
    server_pid: int | None
    server: str
    channel_id: int | None = None
    raw: str


class ProcessDetailData(BaseModel):
    pid: int
    executable: str
    arguments: str | None
    threads: list[Thread]
    fds: list[FileDescriptor]
    not_collected: list[str] = Field(default_factory=list)


class InterfaceAddress(BaseModel):
    family: Literal["inet", "inet6"]
    address: str
    netmask: str | None = None
    prefixlen: int | None = None


class Interface(BaseModel):
    name: str
    flags: list[str]
    up: bool
    mtu: int | None
    mac: str | None = None
    addresses: list[InterfaceAddress] = Field(default_factory=list)
    status: str | None = None


class Route(BaseModel):
    family: Literal["inet", "inet6"]
    destination: str
    gateway: str
    flags: str
    interface: str | None


class Socket(BaseModel):
    proto: str
    recv_q: int
    send_q: int
    local: str
    foreign: str
    state: str | None


class NetworkData(BaseModel):
    interfaces: list[Interface]
    routes: list[Route]
    sockets: list[Socket]
    listening: int
    unix_sockets: int | None = None


class CoreFile(BaseModel):
    name: str
    type: Literal["file", "directory", "symlink", "other"]
    size: int | None
    mtime_epoch_s: int | None


class CoreDumpData(BaseModel):
    directory: str
    readable: bool
    files: list[CoreFile]
    total_entries: int | None


class Mount(BaseModel):
    device: str
    mount_point: str
    type: str | None


class FilesystemUsage(BaseModel):
    filesystem: str
    blocks_512: int
    used_512: int
    available_512: int
    capacity_percent: int | None
    mounted_on: str | None


class MountData(BaseModel):
    mounts: list[Mount]
    filesystems: list[FilesystemUsage]
    dev_entries: list[DirectoryEntry] | None = None


class ThreadLocation(BaseModel):
    tid: int
    state: str | None = None
    priority: int | None = None
    ip: str
    sp: str | None
    module: str | None = None
    module_base: str | None = None
    module_offset: str | None = None
    function: str | None = None
    source: str | None = None
    line: int | None = None


class LocationData(BaseModel):
    pid: int
    executable: str
    threads: list[ThreadLocation]
    symbolized: bool
    note: str = (
        "ip is where each thread stood when pidin read it; a thread blocked in a kernel call "
        "stands in libc. snapshot_backtrace, when enabled, gives the full call chain."
    )


class Frame(BaseModel):
    index: int
    address: str | None
    function: str | None
    source: str | None = None
    line: int | None = None
    module: str | None = None


class ThreadBacktrace(BaseModel):
    thread: int
    tid: int | None
    frames: list[Frame]


class SnapshotData(BaseModel):
    pid: int
    executable: str
    core_path: str
    core_bytes: int
    side_effects: list[str]
    symbol_file: str | None
    threads: list[ThreadBacktrace]


class CoreAnalysisData(BaseModel):
    core: str
    core_bytes: int
    executable: str | None
    symbol_file: str | None
    signal: str | None
    threads: list[ThreadBacktrace]


class ThreadChange(BaseModel):
    tid: int
    state: str | None
    priority_before: int | None
    policy_before: str | None
    priority_after: int | None
    policy_after: str | None


class PriorityData(BaseModel):
    pid: int
    executable: str
    tid: int | None
    requested: str
    command: str
    # slay's exit status is the number of processes it changed, not an error code.
    slay_matched: int | None = Field(
        description="Processes slay changed (its exit status): 1 is the target, 0 is none"
    )
    applied: bool
    threads: list[ThreadChange]
    side_effects: list[str]


class ThreadMask(BaseModel):
    tid: int
    runmask: str | None
    inherit_mask: str | None


class RunmaskData(BaseModel):
    pid: int
    executable: str
    tid: int | None
    requested: str
    command: str
    # slay's exit status is the number of processes it changed, not an error code.
    slay_matched: int | None = Field(
        description="Processes slay changed (its exit status): 1 is the target, 0 is none"
    )
    # None when the account cannot read run masks back.
    applied: bool | None
    read_back: list[ThreadMask]
    side_effects: list[str]


class ThreadState(BaseModel):
    tid: int
    state: str


class SignalData(BaseModel):
    pid: int
    executable: str
    signal: str
    command: str
    delivered: bool
    still_exists: bool
    threads_after: list[ThreadState]
    side_effects: list[str]


class ActionData(BaseModel):
    name: str
    argv: list[str]
    cwd: str | None
    detach: bool
    exit_code: int | None
    started_pid: int | None
    stdout: str
    stderr: str
    side_effects: list[str]


# Investigation tools: snapshots, comparisons, the wait-for graph, events and artifacts.

SnapshotId = Annotated[str, Field(pattern=r"^snapshot-[0-9a-f]{8}$")]
Label = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9 ._:+-]{0,63}$")]
BufferSet = Annotated[str, Field(min_length=1, max_length=128)]


class CaptureArgs(Input):
    pids: list[Pid] | None = Field(default=None, min_length=1, max_length=32)
    names: list[ProcessName] | None = Field(
        default=None,
        min_length=1,
        max_length=16,
        description="Exact process basenames; every visible process with that name is taken",
    )
    label: Label | None = Field(default=None, description="A short note kept with the snapshot")

    @model_validator(mode="after")
    def one_selector(self) -> "CaptureArgs":
        if self.pids is not None and self.names is not None:
            raise ValueError("Give pids or names, not both")
        return self


class CompareArgs(Input):
    snapshot_ids: list[SnapshotId] = Field(
        min_length=2, max_length=8, description="Snapshot ids in the order they were taken"
    )


class WaitGraphArgs(Input):
    snapshot_id: SnapshotId | None = Field(
        default=None, description="Analyze a stored snapshot; default: a fresh pidin read"
    )
    pid: Pid | None = Field(default=None, description="Start only from this process's threads")
    max_depth: int = Field(default=8, ge=1, le=16, description="Process hops per chain")


Cursor = Annotated[str, Field(min_length=1, max_length=512, pattern=r"^[A-Za-z0-9_=-]+$")]


class EventArgs(Input):
    buffer_sets: list[BufferSet] = Field(min_length=1, max_length=16)
    contains: str | None = Field(
        default=None,
        min_length=1,
        max_length=256,
        description="Case-sensitive substring of the message; matched on the host",
    )
    codes: list[Annotated[int, Field(ge=0, le=2**32 - 1)]] | None = Field(
        default=None, min_length=1, max_length=32
    )
    pid: Pid | None = None
    since_epoch_ms: EpochMillis | None = None
    until_epoch_ms: EpochMillis | None = None
    limit: int = Field(default=100, ge=1, le=500)
    cursor: Cursor | None = Field(default=None, description="next_cursor of the previous page")

    @model_validator(mode="after")
    def valid_window(self) -> "EventArgs":
        if (
            self.since_epoch_ms is not None
            and self.until_epoch_ms is not None
            and self.since_epoch_ms > self.until_epoch_ms
        ):
            raise ValueError("since_epoch_ms must not exceed until_epoch_ms")
        return self


class ArtifactArgs(Input):
    path: str = Field(min_length=1, max_length=1024, description="A file inside a read root")
    host_file: ProcessName | None = Field(
        default=None, description="Base name of a file directly inside a symbols directory"
    )


class FrameVariablesArgs(Input):
    core: CoreName
    location: Literal["dumps", "snapshots"] = "dumps"
    frame: int = Field(ge=0, le=63, description="Frame number as analyze_core lists it")
    thread: int | None = Field(
        default=None, ge=1, le=65535, description="gdb thread number from analyze_core"
    )
    executable: ProcessName | None = None


class SnapshotThread(BaseModel):
    tid: int
    state: str
    priority: int | None
    policy: str | None
    blocked: str
    cpu_seconds: float | None


class LogCount(BaseModel):
    buffer_set: str
    code: int
    entries: int
    last_epoch_ms: int


class SnapshotProcess(BaseModel):
    pid: int
    executable: str
    threads: list[SnapshotThread]
    log_codes: list[LogCount]


class CaptureData(BaseModel):
    snapshot_id: str
    label: str | None
    taken_at: datetime
    processes: list[SnapshotProcess]
    selected: Literal["pids", "names", "all_visible"]
    log_entries_scanned: int
    snapshots_held: int
    evicted: str | None = None
    note: str = (
        "pidin thread table, pidin thread times and slog2info are three reads made one after "
        "the other; a state can change between them"
    )


class ThreadDelta(BaseModel):
    tid: int
    states: list[str | None]
    state_changed: bool
    blocked_changed: bool
    priority_changed: bool
    cpu_seconds_delta: float | None
    cpu_advanced: bool | None


class CodeDelta(BaseModel):
    buffer_set: str
    code: int
    entries: list[int]
    last_epoch_ms: list[int | None]
    advanced: bool


class Evidence(BaseModel):
    kind: Literal["thread_state", "cpu_time", "log_codes"]
    available: bool
    advanced: bool | None
    detail: str


class ProcessDelta(BaseModel):
    pid: int
    executable: str
    present: list[bool]
    threads: list[ThreadDelta]
    log_codes_advanced: list[CodeDelta]
    log_codes_not_advanced: list[CodeDelta]
    evidence: list[Evidence]
    summary: str


class CompareData(BaseModel):
    snapshot_ids: list[str]
    labels: list[str | None]
    taken_at: list[datetime]
    interval_s: float
    processes: list[ProcessDelta]
    note: str = (
        "A thread state that did not change is not proof of no progress: a thread can leave and "
        "re-enter the same state between snapshots. CPU time and log codes are the progress "
        "evidence; each process says which of them advanced."
    )


class GraphEdge(BaseModel):
    source: ThreadRef
    relation: Literal["send", "reply", "mutex", "join"]
    target: ThreadRef
    basis: Basis
    reason: str
    channel_id: int | None = None


class ChainStep(BaseModel):
    pid: int
    tid: int | None
    executable: str
    state: str | None
    blocked: str = ""
    # How this step was reached from the previous one; None for the first step.
    via: Basis | None = None


StopReason = Literal[
    "end_of_waits",
    "process_not_visible",
    "mutex_owner_not_reported",
    "crosses_network",
    "depth_limit",
    "cycle",
    "peer_not_reported",
]


class Chain(BaseModel):
    steps: list[ChainStep]
    processes: list[str]
    basis: Basis
    stop: StopReason
    stop_detail: str


class GraphCycle(BaseModel):
    level: Literal["process", "thread"]
    members: list[ThreadRef]
    basis: Basis
    note: str


class WaitGraphData(BaseModel):
    source: Literal["snapshot", "fresh_read"]
    snapshot_id: str | None
    roots: list[ThreadRef]
    edges: list[GraphEdge]
    chains: list[Chain]
    cycles: list[GraphCycle]
    limitations: list[str]


class EventScope(BaseModel):
    buffer_sets: list[str]
    buffer_sets_seen: list[str]
    buffer_sets_not_seen: list[str]
    filters: list[str]
    entries_scanned: int
    entries_matched: int


class EventData(BaseModel):
    clock_basis: Literal["unix_epoch"] = "unix_epoch"
    visibility: Literal["account_limited"] = "account_limited"
    entries: list[LogEntry]
    searched: EventScope
    next_cursor: str | None


class ElfInfo(BaseModel):
    elf_class: Literal["ELF32", "ELF64"]
    endian: Literal["little", "big"]
    type: str
    machine: str
    entry: str
    interpreter: str | None
    needed: list[str]
    soname: str | None
    build_id: str | None
    has_symtab: bool
    has_debug_info: bool


class ArtifactSide(BaseModel):
    name: str
    size: int
    sha256: str
    elf: ElfInfo | None


class ArtifactData(BaseModel):
    target: ArtifactSide
    host: ArtifactSide | None
    comparison: Literal["identical", "same_build_id", "different_build", "different_bytes"] | None
    explanation: str


class Variable(BaseModel):
    name: str
    value: str


class FrameVariablesData(BaseModel):
    core: str
    executable: str | None
    symbol_file: str | None
    thread: int | None
    frame: int
    frame_line: str | None
    arguments: list[Variable] | None
    locals: list[Variable] | None
    # False: the stack at this frame reads as fill bytes, so stack-held values are not real.
    stack_readable: bool | None = None
    gdb_notes: list[str]


class Missing(BaseModel):
    """Evidence a result does not hold, and why. `not_found` means the scope was searched and
    held nothing; the other reasons mean evidence may exist but was not returned."""

    reason: Literal["unsupported_on_target", "permission_denied", "truncated", "not_found"]
    scope: str
    next_cursor: str | None = None
    resource_uri: str | None = None


class Envelope[T: BaseModel](BaseModel):
    schema_version: Literal["1.3"] = "1.3"
    target_id: str
    observed_at: datetime
    status: Literal["ok", "partial"]
    data: T
    warnings: list[str] = Field(default_factory=list)
    truncated: bool = False
    missing: list[Missing] = Field(default_factory=list)
    # A runtimelens:// resource holding the full result when this one is cut.
    resource_uri: str | None = None


class ErrorDetail(BaseModel):
    code: str
    message: str
    retryable: bool
