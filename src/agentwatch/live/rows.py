"""The hub's memory: the current version of each row, and the totals.

Rows are kept by key and never read from a collector again. Ids only grow, so a
client is one number: the last id it has. Rows are dropped oldest first when
there are too many; the totals (overall and per session) still count them, and
a client that had not seen them is told how many.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict, deque
from typing import Any

from .events import Event

# Held for a page that loads or reconnects. Changes and reads on one side,
# rows a page sums bytes from (sent, traffic) and gaps on the other.
MAX_ROWS = 5_000
# What a row added to the totals is remembered longer than the row, because a
# late log record can still change it: more than the 20,000 rows that the file
# and the read/sent collectors can send again. Per kind.
MAX_COUNTED = 25_000
MAX_DROPPED = 50_000  # ids of dropped rows, to count what a client missed

MAX_SESSIONS = 200  # with totals of their own, those with the newest rows
COUNTED = ("changed", "read", "sent", "unexplained", "alerts", "bytes_sent", "bytes_received")
_BYTES = {"bytes_sent", "bytes_received"}


def _adds(event: Event) -> dict[str, int]:
    """What the row adds to the totals. A size nobody knows is left out."""
    out = {"alerts": int(event.tone == "bad")}
    if event.kind in ("changed", "read", "sent"):
        out[event.kind] = event.count
    if event.kind == "changed" and event.match == "none":
        out["unexplained"] = event.count
    if event.kind == "traffic":  # read and sent rows never have a size
        out |= {name: event.detail[name] for name in COUNTED
                if name in _BYTES and event.detail.get(name) is not None}
    return out


def _sum(into: dict[str, int | None], adds: dict[str, int], sign: int) -> None:
    for name, n in adds.items():
        into[name] = (into[name] or 0) + sign * n


def _nothing() -> dict[str, int | None]:
    return {name: None if name in _BYTES else 0 for name in COUNTED}


class Rows:
    """Thread-safe. *changed* is notified on every new row and by close()."""

    def __init__(self, base: int = 0, limit: int = MAX_ROWS) -> None:
        self.changed = threading.Condition()
        self.closed = False
        self.base = self.last_id = base
        self.missed = 0  # rows dropped so far
        self._limit = limit
        self._files: OrderedDict[str, tuple[int, bytes]] = OrderedDict()
        self._other: OrderedDict[str, tuple[int, bytes]] = OrderedDict()
        self._dropped: deque[int] = deque(maxlen=MAX_DROPPED)
        self._last_dropped = base
        self._counted: dict[str, OrderedDict[str, tuple[tuple, dict[str, int]]]] = {}
        self._totals = _nothing()
        # By (agent, session); (None, None) is what nobody is named for.
        self._sessions: OrderedDict[tuple, dict[str, int | None]] = OrderedDict()

    def add(self, event: Event) -> None:
        with self.changed:
            self.last_id += 1
            event.id = self.last_id
            held = self._files if event.kind in ("changed", "read") else self._other
            held[event.key] = (event.id, json.dumps(event.to_dict()).encode())
            held.move_to_end(event.key)
            if len(held) > self._limit:
                _, (gone, _) = held.popitem(last=False)
                self._dropped.append(gone)
                self._last_dropped = max(self._last_dropped, gone)
                self.missed += 1
            self._count(event)
            self.changed.notify_all()

    def _count(self, event: Event) -> None:
        # One row sums up a noise folder for as long as it is watched: it must
        # not be forgotten because many single files changed meanwhile.
        kind = "folder" if event.key.startswith("folder-") else event.kind
        known = self._counted.setdefault(kind, OrderedDict())
        who, adds = (event.agent, event.session), _adds(event)
        before, was = known.pop(event.key, (who, {}))
        known[event.key] = who, adds
        if len(known) > MAX_COUNTED:
            known.popitem(last=False)
        _sum(self._totals, was, -1)
        _sum(self._totals, adds, 1)
        # A change can get its session later, or lose it.
        if before in self._sessions:
            _sum(self._sessions[before], was, -1)
        _sum(self._sessions.setdefault(who, _nothing()), adds, 1)
        self._sessions.move_to_end(who)
        if len(self._sessions) > MAX_SESSIONS:
            self._sessions.popitem(last=False)

    def totals(self) -> dict[str, Any]:
        with self.changed:
            return self._all_totals()

    def _all_totals(self) -> dict[str, Any]:
        return {**self._totals, "by_session": [
            {"agent": agent, "session": session, **sums}
            for (agent, session), sums in self._sessions.items()]}

    def snapshot(self) -> tuple[int, list[bytes], dict[str, Any], int]:
        """(last id, the rows held as JSON, oldest first, totals, rows dropped)."""
        with self.changed:
            rows = sorted([*self._files.values(), *self._other.values()])
            return self.last_id, [data for _, data in rows], self._all_totals(), self.missed

    def after(self, cursor: int, wait: float = 0.0) -> tuple[list[tuple[int, bytes]], int]:
        """(rows newer than *cursor*, oldest first; rows it can no longer get),
        waiting up to *wait* seconds for one. 0 is a client that has nothing."""
        with self.changed:
            if cursor > self.last_id or 0 < cursor < self.base:
                return [], 1  # an id of another run: how many it missed is unknown
            self.changed.wait_for(lambda: self.closed or self.last_id > cursor, wait)
            if self._last_dropped > cursor:
                lost = sum(i > cursor for i in self._dropped)
                if lost:
                    return [], lost
            rows = []
            for held in (self._files, self._other):
                for row in reversed(held.values()):
                    if row[0] <= cursor:
                        break
                    rows.append(row)
            return sorted(rows), 0

    def close(self) -> None:
        with self.changed:
            self.closed = True
            self.changed.notify_all()
