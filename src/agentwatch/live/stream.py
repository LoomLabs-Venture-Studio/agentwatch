"""What the server holds of the live hub (Live), and one browser's server-sent
events, on that request's own thread.

A client is a cursor into the hub's rows. A slow one only falls behind: it
holds no lock while it writes, and when rows it has not seen are gone it gets
`missed` and has to load /api/live again.
"""

from __future__ import annotations

import select
import socket
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .hub import Hub

PING_S = 15.0
WAIT_S = 1.0
SEND_S = 20.0  # a client that takes nothing for this long is dropped
BATCH = 500


class Live:
    """The server's hub: made when first asked for, and again after it
    stopped because nobody was looking."""

    def __init__(self, make: Callable[[int], Hub] | None = None) -> None:
        self._make = make
        self._lock = threading.Lock()
        self._hub: Hub | None = None
        self._ended = False

    def hub(self) -> Hub | None:
        """None once the server stops."""
        with self._lock:
            if self._ended:
                return None
            if self._hub is None or self._hub.closed:
                make = self._make
                if make is None:
                    from .hub import Hub

                    make = Hub
                # Ids go on, so that an id of the old hub is known as such.
                hub = make(self._hub.rows.last_id + 1 if self._hub else 0)
                hub.start()
                self._hub = hub
            return self._hub

    def stop(self) -> None:
        with self._lock:
            self._ended = True
            hub = self._hub
        if hub is not None:
            hub.stop()


def cursor(header: str | None, query: str | None) -> int:
    """The last id the client has; the Last-Event-ID header wins."""
    for text in (header, query):
        if text and len(text) <= 18 and text.isascii() and text.isdigit():
            return int(text)
    return 0


def serve(handler: BaseHTTPRequestHandler, hub: Hub, after: int) -> None:
    """Send rows newer than *after* until the client or the hub is gone. The
    response headers are already out."""
    connection = handler.connection
    try:
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.settimeout(SEND_S)
        _send_all(handler, hub, after)
    except OSError:  # gone, or stuck for SEND_S
        pass


def _send_all(handler: BaseHTTPRequestHandler, hub: Hub, after: int) -> None:
    write = handler.wfile.write
    write(b": ping\n\n")
    told, status = time.monotonic(), None
    while not hub.closed:
        rows, lost = hub.rows.after(after, WAIT_S)
        if lost:
            write(b'event: missed\ndata: {"count": %d}\n\n' % lost)
            return
        out = []
        for id_, data in rows[:BATCH]:
            out.append(b"event: row\nid: %d\ndata: %b\n\n" % (id_, data))
            after = id_
        now = hub.status()
        late = time.monotonic() - told >= PING_S
        if now is not status or late:  # a page cannot see a comment, only an event
            out.append((b": ping\n\n" if late else b"") + b"event: status\ndata: %b\n\n" % now)
            status, told = now, time.monotonic()
        if out:
            write(b"".join(out))
        elif _hung_up(handler.connection):
            return


def _hung_up(connection: socket.socket) -> bool:
    """Has the client closed its side? It never sends anything more."""
    try:
        ready, _, _ = select.select([connection], [], [], 0)
        return bool(ready) and connection.recv(1, socket.MSG_PEEK) == b""
    except ValueError:  # too many open files for select(): the next write tells
        return False
