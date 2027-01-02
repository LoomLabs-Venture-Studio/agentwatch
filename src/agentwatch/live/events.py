"""The one event shape every live collector emits (schema 1, fields only added).

Redaction happens when an Event is built, so no consumer can show a raw string.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from agentwatch.detectors.security.secret_scanner import one_line

SCHEMA = 1
KINDS = ("changed", "read", "sent", "traffic", "gap")
# "process": the connection belongs to the agent's process tree (traffic only).
MATCHES = ("pending", "tool", "command", "none", "log", "process")
TONES = ("ok", "warn", "bad", "neutral")

PATH_LIMIT = 300
TEXT_LIMIT = 200
_LIMITS = {"path": PATH_LIMIT}


def iso(ts: float) -> str:
    """*ts* (epoch seconds) as UTC ISO 8601 with milliseconds."""
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def under(path: str, root: str) -> bool:
    """True when *path* is *root* or inside it (both absolute)."""
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def show_path(path: str, root: str | None = None) -> str:
    """*path* as shown: relative to *root* when inside it, else home as ``~``;
    forward slashes, one line, secrets redacted."""
    home = os.path.expanduser("~")
    if root and path != root and under(path, root):
        path = path[len(root.rstrip(os.sep)) + 1:]
    elif home != "~" and under(path, home):
        path = "~" + path[len(home.rstrip(os.sep)):]
    return one_line(path.replace(os.sep, "/"), PATH_LIMIT)


@dataclass
class Event:
    """One row of the live page. Re-emitting the same *key* replaces the row."""

    key: str
    ts: str
    kind: str
    op: str
    path: str | None = None
    project: str | None = None
    agent: str | None = None
    session: str | None = None
    match: str = "none"
    tone: str = "neutral"
    count: int = 1
    # None means unknown (bytes on macOS); leave a key out if it does not apply.
    detail: dict[str, str | int | float | None] = field(default_factory=dict)
    id: int | None = None  # set by the hub

    def __post_init__(self) -> None:
        try:  # a real time needs no redaction, half the cost of a row
            datetime.fromisoformat(self.ts)
        except ValueError:
            self.ts = one_line(self.ts, TEXT_LIMIT)
        for name in ("key", "kind", "op", "path", "project", "agent", "session",
                     "match", "tone"):
            value = getattr(self, name)
            if value is not None:
                setattr(self, name, one_line(value, _LIMITS.get(name, TEXT_LIMIT)))
        self.detail = {
            k: v if v is None or isinstance(v, (int, float)) else one_line(v, TEXT_LIMIT)
            for k, v in self.detail.items()
        }

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready, `id` first."""
        data = asdict(self)
        return {"id": data.pop("id"), **data}
