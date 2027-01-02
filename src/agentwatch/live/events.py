"""The one event shape every live collector emits (schema 1, fields only added).

Redaction happens when an Event is built, so no consumer can show a raw string.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from agentwatch.detectors.security.secret_scanner import one_line
from agentwatch.path_encoding import encode_path_for_claude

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
    if root and path != root and under(path, root):
        path = path[len(root.rstrip(os.sep)) + 1:]
    else:
        path = _tilde(path)
    return one_line(path.replace(os.sep, "/"), PATH_LIMIT)


@lru_cache(maxsize=8)
def _homes(home: str) -> tuple[str, ...]:
    """*home* as set and with links resolved (watched paths are resolved)."""
    if not os.path.isabs(home) or os.path.dirname(home) == home:
        return ()
    return tuple(dict.fromkeys((home.rstrip(os.sep), os.path.realpath(home))))


def _tilde(path: str) -> str:
    for home in _homes(os.path.expanduser("~")):
        if under(path, home):
            return "~" + path[len(home):]
    return path


def show_location(path: str) -> str:
    """The full *path* as shown: home as ``~``, a folder named after the user
    as ``<user>`` (/media/<user>/disk), secrets redacted. A long one is cut in
    the middle, so the file name stays."""
    parts = _tilde(path).replace(os.sep, "/").split("/")
    for home in _homes(os.path.expanduser("~")):
        user = os.path.normcase(os.path.basename(home))
        # Claude Code names a project's log folder after its path: -home-ann-app.
        coded = encode_path_for_claude(Path(home))
        for i, part in enumerate(parts[:-1]):
            if os.path.normcase(part) == user:
                parts[i] = "<user>"
            elif part == coded or part.startswith(coded + "-"):
                parts[i] = "~" + part[len(coded):]
    return _fit("/".join(parts))


def _fit(text: str) -> str:
    """*text* redacted, then cut in the middle to PATH_LIMIT: the last part of
    the path stays whole."""
    text = one_line(text, 2 * len(text) + TEXT_LIMIT)  # the whole text is scanned
    if len(text) <= PATH_LIMIT:
        return text
    name = len(text) - text.rstrip("/").rfind("/")  # with the "/" before it
    tail = min(max(name, PATH_LIMIT // 2), PATH_LIMIT - 1)
    return text[:PATH_LIMIT - 1 - tail] + "…" + text[-tail:]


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
    location: str | None = None  # the file's full path, from show_location()
    # A change: is it outside the project folder of the session that made it?
    outside_project: bool | None = None  # None: not known, or not a change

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
        if self.location is not None:
            self.location = _fit(self.location)
        self.detail = {
            k: v if v is None or isinstance(v, (int, float))
            else _fit(v) if k == "old_location" else one_line(v, TEXT_LIMIT)
            for k, v in self.detail.items()
        }

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready, `id` first."""
        data = asdict(self)
        return {"id": data.pop("id"), **data}
