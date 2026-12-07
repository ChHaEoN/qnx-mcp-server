"""Per-server memory for investigations: snapshots, and full results kept as MCP resources.

Nothing here touches a target. Both stores are bounded and drop their oldest entry first.
Each entry belongs to the target that produced it; ids from one target are refused on another.
Resources are read page by page under runtimelens://<kind>/<id>/<page>."""

import json
import re
import secrets
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .errors import ToolFailure
from .schemas import Process

MAX_SNAPSHOTS = 16
MAX_RESOURCES = 16
MAX_RESOURCE_ITEMS = 5000
PAGE_ITEMS = 100
SCHEME = "runtimelens"
_URI = re.compile(rf"^{SCHEME}://([a-z]{{1,16}})/([0-9a-f]{{8}})/(\d{{1,4}})$")


@dataclass(frozen=True)
class LogKey:
    buffer_set: str
    code: int


@dataclass
class LogTally:
    entries: int = 0
    last_epoch_ms: int = 0


@dataclass
class Snapshot:
    id: str
    target_id: str
    label: str | None
    taken_at: datetime
    # The whole account-visible thread table, so waits can be followed past the selection.
    processes: list[Process]
    selected: list[int]
    cpu_seconds: dict[tuple[int, int], float]
    logs: dict[int, dict[LogKey, LogTally]]
    # Where the log tallies came from: "slog2" on QNX, "journald" on Linux.
    log_source: str = "slog2"


@dataclass
class Stored:
    kind: str
    target_id: str
    description: str
    items: list[object]
    created: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def pages(self) -> int:
        return max(1, -(-len(self.items) // PAGE_ITEMS))


def new_id() -> str:
    return secrets.token_hex(4)


class Workspace:
    def __init__(self) -> None:
        self.snapshots: OrderedDict[str, Snapshot] = OrderedDict()
        self.results: OrderedDict[str, Stored] = OrderedDict()

    def add_snapshot(self, snapshot: Snapshot) -> str | None:
        """Keep the snapshot; return the id it evicted, if any."""
        self.snapshots[snapshot.id] = snapshot
        if len(self.snapshots) > MAX_SNAPSHOTS:
            return self.snapshots.popitem(last=False)[0]
        return None

    def snapshot(self, snapshot_id: str, target_id: str) -> Snapshot:
        found = self.snapshots.get(snapshot_id)
        if found is None or found.target_id != target_id:
            raise ToolFailure(
                "snapshot_not_found",
                "No snapshot with this id is held for this target; ids are dropped oldest first "
                f"after {MAX_SNAPSHOTS} and when the server restarts",
            )
        return found

    def store(self, kind: str, target_id: str, description: str, items: list[object]) -> str:
        """Keep a full result and return the URI of its first page."""
        rid = new_id()
        self.results[rid] = Stored(kind, target_id, description, items[:MAX_RESOURCE_ITEMS])
        if len(self.results) > MAX_RESOURCES:
            self.results.popitem(last=False)
        return uri(kind, rid, 1)

    def listing(self) -> list[tuple[str, Stored]]:
        return [(uri(s.kind, rid, 1), s) for rid, s in self.results.items()]

    def read(self, address: str) -> str:
        m = _URI.fullmatch(address)
        stored = self.results.get(m[2]) if m else None
        if m is None or stored is None or stored.kind != m[1]:
            raise ToolFailure("resource_not_found", "Unknown or expired resource")
        page = int(m[3])
        if not 1 <= page <= stored.pages:
            raise ToolFailure("resource_not_found", "No such page")
        start = (page - 1) * PAGE_ITEMS
        return json.dumps(
            {
                "uri": address,
                "kind": stored.kind,
                "target_id": stored.target_id,
                "description": stored.description,
                "page": page,
                "pages": stored.pages,
                "items_total": len(stored.items),
                "items": stored.items[start : start + PAGE_ITEMS],
                "next_uri": uri(stored.kind, m[2], page + 1) if page < stored.pages else None,
            },
            separators=(",", ":"),
            default=str,
        )


def uri(kind: str, rid: str, page: int) -> str:
    return f"{SCHEME}://{kind}/{rid}/{page}"
