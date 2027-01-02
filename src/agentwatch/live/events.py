"""The live watch event (schema 1, fields only added).

Contract: docs/superpowers/specs/2027-01-02-live-file-watch-design.md, section 8.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any

from agentwatch.detectors.security.secret_scanner import one_line

TEXT_LIMIT = 300


@dataclass
class Event:
    """One row of the live page. The hub sets *id*; a later event with the
    same *key* replaces the row."""

    key: str
    ts: str  # UTC ISO 8601, ms
    kind: str  # changed | read | sent | traffic | gap
    op: str | None = None
    path: str | None = None
    project: str | None = None
    agent: str | None = None
    session: str | None = None
    match: str = "none"
    tone: str = "neutral"
    count: int = 1
    detail: dict[str, Any] = field(default_factory=dict)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready dict; every string redacted and on one line."""
        return {f.name: _safe(getattr(self, f.name)) for f in fields(self)}


def _safe(value: Any) -> Any:
    if isinstance(value, str):
        return one_line(value, TEXT_LIMIT)
    if isinstance(value, dict):
        return {k: _safe(v) for k, v in value.items()}
    return value
