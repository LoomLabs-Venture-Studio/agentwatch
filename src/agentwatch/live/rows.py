"""The hub's memory: the current version of each row, and the totals.

Rows are kept by key and never read from a collector again. Ids only grow, so a
client is one number: the last id it has. Rows are dropped oldest first when
there are too many; the totals still count them, and a client that had not
seen them is told how many.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict, deque

from .events import Event

# Held for a page that loads or reconnects. Changes and reads on one side,
# rows a page sums bytes from (sent, traffic) and gaps on the other.
MAX_ROWS = 5_000
# What a row added to the totals is remembered longer than the row, because a
# late log record can still change it: more than the 20,000 rows that the file
# and the read/sent collectors can send again. Per kind.
MAX_COUNTED = 25_000
MAX_DROPPED = 50_000  # ids of dropped rows, to count what a client missed

NOTHING = (0, 0, 0)  # count, unexplained, alerts


def _adds(event: Event) -> tuple[int, int, int]:
    return (event.count if event.kind in ("changed", "read", "sent") else 0,
            event.count if event.kind == "changed" and event.match == "none" else 0,
            int(event.tone == "bad"))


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
        self._counted: dict[str, OrderedDict[str, tuple[int, int, int]]] = {}
        self._totals = dict.fromkeys(("changed", "read", "sent", "unexplained", "alerts"), 0)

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
        was, now = known.pop(event.key, NOTHING), _adds(event)
        known[event.key] = now
        if len(known) > MAX_COUNTED:
            known.popitem(last=False)
        if event.kind in self._totals:
            self._totals[event.kind] += now[0] - was[0]
        self._totals["unexplained"] += now[1] - was[1]
        self._totals["alerts"] += now[2] - was[2]

    def totals(self) -> dict[str, int]:
        with self.changed:
            return dict(self._totals)

    def snapshot(self) -> tuple[int, list[bytes], dict[str, int], int]:
        """(last id, the rows held as JSON, oldest first, totals, rows dropped)."""
        with self.changed:
            rows = sorted([*self._files.values(), *self._other.values()])
            return self.last_id, [data for _, data in rows], dict(self._totals), self.missed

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
