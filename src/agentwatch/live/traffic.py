"""Live traffic collector: which hosts each running agent and desktop app
talks to, and how many bytes (Sprint 52).

Sockets come from net.tree_sockets, names from net.Namer. Byte counts come
from `ss` (iproute2, Linux, no root). It is joined on the connection's
addresses, so `ss -p` (twice the cost) is not needed.

What the numbers mean:
- sent = bytes_sent - bytes_retrans: each byte once. bytes_acked is not used
  because it also counts the SYN and FIN and lags behind the data in flight;
  it is only the fallback for kernels before 4.19 (up to 2 bytes too many).
- Totals count from the first sample. A connection already open then starts
  at 0 and what it carried earlier is not reported. A connection absent from
  that sample was opened later and counts in full.
- Totals are a lower bound: connections, and the last bytes of one, that
  come and go between two polls are missed.
- A connection found under a newly discovered agent inside an app's (or another
  agent's) process tree moves to that agent; earlier bytes stay where counted.
- null means unknown; 0 is only shown when it was read.

Which file or text was sent is never known here, and never claimed.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import NamedTuple
from urllib.parse import urlsplit

import psutil

from agentwatch.agents.base import folder_name
from agentwatch.ai_detect import _PROC_ERRORS
from agentwatch.claude_desktop_discovery import _APP_EXE_RE
from agentwatch.detectors.security.network import KNOWN_AGENT_HOSTS, _flaggable
from agentwatch.detectors.security.secret_scanner import one_line
from agentwatch.discovery import AgentProcess, match_process_adapter
from agentwatch.live.events import Event
from agentwatch.net import Namer, SocketInfo, Target, _accepted, _is_lan, tree_sockets
from agentwatch.posture import _environ_value
from agentwatch.proc_snapshot import snapshot

logger = logging.getLogger(__name__)

POLL_S = 1.0
SS_TIMEOUT_S = 2.0
SS_RETRY_S = 30.0  # after a failure
HEARTBEAT_S = 10.0  # re-emit an open row when only last_seen moved
RENAME_S = 30.0  # ask again for an IP that got no name (slow reverse DNS)
RENAME_TRIES = 4
MAX_ROWS = 2000
MAX_NAMED = 2000  # names asked of one Namer, whose caches never shrink
MISSES = 3  # polls a vanished socket is remembered: one dump can skip a row
JOIN_S = 3.0

APP_NOTE = "app traffic, not tied to a session"
SHARED_NOTE = "one process serves several sessions, not tied to one"
TEXT_LIMIT = 200  # as in live/events.py
PROXY_LABEL = "via local proxy, final destination not seen"
UNREADABLE = "it runs as another user or is protected, so its connections cannot be read"
AGENT_MATCH = "process"  # the socket belongs to the agent's process tree
_BASE_URLS = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL")

# Topmost matching process = the app; everything below it is its traffic.
# Linux path: the claude-desktop .deb. The OpenAI paths are those of the
# unified ChatGPT/Codex app (docs/superpowers/specs/2026-10-09-chatgpt-...).
_LINUX_CLAUDE = "/usr/lib/claude-desktop/claude-desktop"
_OPENAI_APP_RE = re.compile(
    r"[\\/]ChatGPT\.exe$"
    r"|[\\/]OpenAI[\\/]Codex[\\/]bin[\\/][^\\/]+[\\/]codex\.exe$"
    r"|/(ChatGPT|Codex)\.app/Contents/",
    re.IGNORECASE,
)

LIMITS = (
    "Totals are a lower bound, counted since watching began; what an already open "
    "connection carried before that is not included.",
    "Connections shorter than one poll, and the last bytes before a close, can be missed.",
    "UDP (QUIC, HTTP/3) connections are listed without byte counts.",
    "Names are guessed from the IP, so a shared (CDN) IP can carry another site's name.",
    "Contents are encrypted: which file or text was sent is not known.",
    "Loopback (except the agent's own model endpoint), link-local and multicast "
    "addresses are not listed. Another local proxy (HTTPS_PROXY), or a model endpoint "
    "set in a settings file, is not recognised.",
    "Processes of other users cannot be read.",
)


# --- ss ---------------------------------------------------------------------

class SsRow(NamedTuple):
    ident: str | None  # socket cookie, else inode: tells a reused 4-tuple apart
    sent: int | None
    received: int | None


def _ss_addr(text: str) -> tuple[str, int] | None:
    """`192.0.2.1:443`, `[2001:db8::1]:443`, `[fe80::1]%eth0:443`."""
    host, _, port = text.rpartition(":")
    host = host.partition("%")[0].strip("[]").removeprefix("::ffff:")
    return (host, int(port)) if host and port.isdecimal() else None


def _tokens(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for word in text.split():
        name, colon, value = word.partition(":")
        if colon:
            out.setdefault(name, value)
    return out


def _bytes(state: str, info: dict[str, str]) -> tuple[int | None, int | None]:
    """(sent, received) payload bytes; None = unknown. `ss` leaves out fields
    that are zero, so a missing one is 0 only if the segment counters show
    that the kernel reports them and no data segment went that way."""
    n = {k: int(v) for k, v in info.items() if v.isdecimal()}
    reports = "segs_in" in n or "segs_out" in n
    if "bytes_sent" in n:
        sent = max(0, n["bytes_sent"] - n.get("bytes_retrans", 0))
    elif "data_segs_out" in n or n.get("bytes_acked", 0) > 2:
        sent = n.get("bytes_acked")
    else:
        sent = 0 if reports else None
    if "bytes_received" in n:
        # The peer's FIN counts as one byte.
        fin = state in ("CLOSE-WAIT", "LAST-ACK", "CLOSING")
        received = max(0, n["bytes_received"] - fin)
    else:
        received = 0 if reports and "data_segs_in" not in n else None
    return sent, received


def parse_ss(text: str) -> dict[tuple, SsRow]:
    """`ss -tineH` output (`-p` and a header line are tolerated) as
    {(local, remote): SsRow}; addresses are (ip, port), as in net.SocketInfo.

    A socket is one line plus an indented one with the counters. Counters are
    only read from the second: the first can hold text chosen by a program.
    """
    rows: dict[tuple, SsRow] = {}
    head: tuple | None = None

    def close(info: str = "") -> None:
        nonlocal head
        if head:
            key, state, ident = head
            rows[key] = SsRow(ident, *_bytes(state, _tokens(info)))
            head = None

    for line in text.split("\n"):
        if line[:1].isspace():
            close(line)
            continue
        close()
        part = line.split(None, 5)
        if len(part) < 5:
            continue
        local, remote = _ss_addr(part[3]), _ss_addr(part[4])
        if not local or not remote:
            continue
        rest = part[5] if len(part) > 5 else ""
        meta = _tokens(rest.rpartition(",fd=")[2])  # after the program names
        ino = meta.get("ino", "0")
        ident = f"sk:{meta['sk']}" if "sk" in meta else f"ino:{ino}" if ino != "0" else None
        head = ((local, remote), part[0], ident)
    close()
    return rows


def read_ss(run=subprocess.run, which=shutil.which,
            platform: str = sys.platform) -> tuple[dict[tuple, SsRow] | None, str | None]:
    """(rows, None), or (None, why there are no byte counts)."""
    if not platform.startswith("linux"):
        return None, "byte counts are only available on Linux"
    # Some distributions keep it in sbin, off a user's PATH.
    exe = which("ss", path=os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin"]))
    if not exe:
        return None, "ss (iproute2) is not installed"
    try:
        done = run([exe, "-tineH"], capture_output=True, text=True, errors="replace",
                   stdin=subprocess.DEVNULL, timeout=SS_TIMEOUT_S, check=False,
                   env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        return None, "ss timed out"
    except (OSError, subprocess.SubprocessError) as e:
        return None, f"ss failed ({type(e).__name__})"
    if done.returncode:
        return None, f"ss failed (exit {done.returncode})"
    return parse_ss(done.stdout or ""), None


# --- targets ----------------------------------------------------------------

@dataclass(frozen=True)
class TrafficTarget(Target):
    """A net.Target whose *runtime* is `agent:<type>` or `app:<name>`."""

    session: str | None = None
    project: str | None = None
    note: str | None = None

    @property
    def agent(self) -> str | None:
        kind, _, name = self.runtime.partition(":")
        return name if kind == "agent" else None

    @property
    def app(self) -> str | None:
        kind, _, name = self.runtime.partition(":")
        return name if kind == "app" else None


def _app_name(exe: str) -> str | None:
    if exe == _LINUX_CLAUDE or _APP_EXE_RE.search(exe):
        return "Claude Desktop"
    return "ChatGPT/Codex app" if _OPENAI_APP_RE.search(exe) else None


def _ancestors(pid: int, parent: dict[int, int | None]) -> Iterable[int]:
    seen = {pid}
    up = parent.get(pid)
    while up and up not in seen:
        yield up
        seen.add(up)
        up = parent.get(up)


def find_traffic_targets(
    agents: Iterable[AgentProcess], processes: list[dict] | None = None,
) -> tuple[list[TrafficTarget], list[str]]:
    """(targets, agent types that cannot be watched) for the agents discovery
    found plus the running desktop apps.

    net_sampler.attributable() leaves several agents out; here:
    - Aider: only its log's timestamps are unusable. Traffic has no need of
      them, so it is a normal target.
    - `opencode serve` / `kilo serve` / `codex app-server`: one process for
      many sessions. Watched, with no session.
    - Editor-hosted sessions (Cursor, Copilot in VS Code, Cline) have no
      process of their own: returned as unwatched.
    """
    if processes is None:
        processes = snapshot(["pid", "ppid", "name", "exe", "cmdline"])
    procs = {p["pid"]: p for p in processes}
    parent = {pid: p.get("ppid") for pid, p in procs.items()}

    def adapter(pid: int) -> str | None:
        p = procs.get(pid)
        found = p and match_process_adapter(p.get("cmdline") or [], p.get("name") or "")
        return found.name if found else None

    targets: dict[int, TrafficTarget] = {}
    synthetic: set[str] = set()
    for a in sorted(agents, key=lambda a: a.depth):  # a subagent shares its session's pid
        if a.pid in targets:
            continue
        if adapter(a.pid) != a.agent_type:  # synthetic pid, or the process is gone
            synthetic.add(a.agent_type)
            continue
        shared = "serve" in (procs[a.pid].get("cmdline") or [])[1:] and (
            a.agent_type in ("opencode", "kilo-code"))
        cwd = a.working_directory
        targets[a.pid] = TrafficTarget(
            a.pid, f"agent:{a.agent_type}", procs[a.pid].get("name") or "?",
            session=None if shared else a.session_id,
            project=None if shared or cwd is None else folder_name(str(cwd)),
            note=SHARED_NOTE if shared else None,
        )

    apps = {}
    for pid, p in procs.items():
        name = _app_name(p.get("exe") or (p.get("cmdline") or [""])[0])
        if name and pid not in targets:
            apps[pid] = name
    for pid, name in apps.items():
        if not any(apps.get(up) == name for up in _ancestors(pid, parent)):
            targets[pid] = TrafficTarget(pid, f"app:{name}", procs[pid].get("name") or "?",
                                         note=APP_NOTE)
    for pid, p in procs.items():  # an app-server outside the app, e.g. an IDE extension's
        if (pid not in targets and pid not in apps
                and "app-server" in (p.get("cmdline") or [])[1:] and adapter(pid) == "codex"
                and not any(up in apps for up in _ancestors(pid, parent))):
            targets[pid] = TrafficTarget(pid, "agent:codex", p.get("name") or "?",
                                         note=SHARED_NOTE)

    found = {t.runtime for t in targets.values()}
    if "app:Claude Desktop" in found:
        synthetic.discard("claude-desktop")
    if found & {"app:ChatGPT/Codex app", "agent:codex"}:
        synthetic.discard("codex")
    return sorted(targets.values(), key=lambda t: t.pid), sorted(synthetic)


def local_endpoint(url: str | None) -> tuple[str, int] | None:
    """(ip or "localhost", port) of a base URL on this computer, else None.
    User info, path and query are dropped."""
    try:
        parts = urlsplit(url or "")
        host = parts.hostname or ""
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        if host != "localhost":
            ip = ipaddress.ip_address(host)
            if ip.is_unspecified:  # connects to this computer
                host = "localhost"
            elif ip.is_loopback:
                host = str(ip)
            else:
                return None
    except ValueError:
        return None
    return (host, port) if port else None


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


# --- collector --------------------------------------------------------------

@dataclass
class _Tracked:
    target: TrafficTarget
    created: float | None  # create_time: never sample a reused pid
    proxies: frozenset[tuple[str, int]]

    def via_proxy(self, ip: str, port: int) -> bool:
        return _is_loopback(ip) and bool(self.proxies & {(ip, port), ("localhost", port)})


@dataclass
class _Row:
    """One (target, endpoint)."""

    key: str
    target: TrafficTarget
    kind: str
    ip: str
    port: int
    proxy: bool
    host: str
    first_seen: float
    last_seen: float
    host_source: str = "ip"
    provider: str | None = None
    connections: int = 0
    open: int = 0
    sent: int | None = None
    received: int | None = None
    asks: int = 0
    asked_at: float = 0.0
    shown: tuple = ()  # what the last event said
    shown_at: float = 0.0

    def label(self) -> str:
        if self.proxy:
            return PROXY_LABEL
        if self.provider:
            return f"AI provider: {self.provider}"
        if set(self.host.split("|")) & set(KNOWN_AGENT_HOSTS):
            return "known agent host"
        return "LAN" if _is_lan(self.ip) else "new this session"

    def state(self) -> tuple:
        return (self.target, self.host, self.provider, self.connections, self.open,
                self.sent, self.received)

    def event(self, now: float) -> Event:
        t = self.target
        detail = {
            "host": self.host, "host_source": self.host_source, "ip": self.ip,
            "port": self.port, "protocol": self.kind, "label": self.label(),
            "bytes_sent": self.sent, "bytes_received": self.received,
            "connections": self.connections, "open": self.open,
            "first_seen": _iso(self.first_seen), "last_seen": _iso(self.last_seen),
            "pid": t.pid,
            "evidence": f"connection of the {'app' if t.app else 'agent'}'s processes",
        }
        if t.app:
            detail["app"] = t.app
        if t.note:
            detail["note"] = t.note
        return Event(key=self.key, ts=_iso(now), kind="traffic", op=None, path=None,
                     project=t.project, agent=t.agent, session=t.session,
                     match=AGENT_MATCH if t.agent else "none", tone="neutral", count=1,
                     detail=detail)


@dataclass
class _Sock:
    """A live connection's last counters; its bytes are added to *row*."""

    row: _Row
    ident: str | None = None
    counted: bool = False  # sent/received hold a starting point
    sent: int | None = None
    received: int | None = None
    misses: int = 0


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds")


def _same(a: str | None, b: str | None) -> bool:
    return a is None or b is None or a == b


def _less(now: SsRow, sent: int | None, received: int | None) -> bool:
    """A counter went down: without a socket id, that is a new connection."""
    return any(c is not None and p is not None and c < p
               for c, p in ((now.sent, sent), (now.received, received)))


def _left_out(t: TrafficTarget, reason: str) -> dict:
    return {"agent": t.agent, "app": t.app, "pid": t.pid,
            "project": t.project and one_line(t.project, TEXT_LIMIT), "reason": reason}


def _unread_gap(t: TrafficTarget, now: float, over: bool = False) -> Event:
    name = t.agent or t.app
    return Event(
        key=f"traffic:gap:unread:{t.pid}", ts=_iso(now), kind="gap", op="unwatched", path=None,
        project=t.project, agent=None, session=None, match="none",
        tone="neutral" if over else "warn", count=1,
        detail={"pid": t.pid, "evidence": f"The traffic of {name} (process {t.pid}) was not measured"
                if over else f"The traffic of {name} (process {t.pid}) is not measured: "
                f"{UNREADABLE}"})


class TrafficCollector:
    """Polls the targets' sockets on one daemon thread and names their IPs on
    another (DNS can block for seconds), and emits one `traffic` row per
    (target, endpoint)."""

    def __init__(self, emit: Callable[[Event], None], *, interval: float = POLL_S,
                 clock=time.time, process=psutil.Process, sockets=tree_sockets,
                 ss=read_ss, namer: Namer | None = None):
        self._emit, self._interval, self._clock = emit, interval, clock
        self._process, self._sockets, self._ss = process, sockets, ss
        self._given_namer = namer
        self._namer: Namer | None = namer
        self._named = 0
        self._lock = threading.Lock()  # everything below
        self._targets: dict[int, _Tracked] = {}
        self._unwatched: list[str] = []
        self._gone: list[dict] = []  # targets that ended before they were watched
        self._unread: dict[int, TrafficTarget] = {}  # sockets not readable
        self._rows: dict[tuple, _Row] = {}
        self._socks: dict[tuple, _Sock] = {}
        # Ended ones, by address: `ss` can miss a live one for a while.
        self._ended: OrderedDict[tuple, _Sock] = OrderedDict()
        self._base: dict[tuple, SsRow] | None = None  # first ss sample: where totals start
        self._bytes_reason: str | None = "not sampled yet"
        self._ss_due = 0.0
        self._seq = 0
        self._dropped = 0
        self._errors = 0
        self._stop = threading.Event()
        self._wake = threading.Event()  # names wanted
        self._threads: list[threading.Thread] = []

    # -- public --

    def set_targets(self, targets: Iterable[TrafficTarget], unwatched: Iterable[str] = ()) -> None:
        """Replace the watched processes (see find_traffic_targets). Rows of a
        target no longer listed stay, and its open connections are followed
        until they close."""
        with self._lock:
            old = dict(self._targets)
        new: dict[int, _Tracked] = {}
        gone = []
        for t in targets:
            try:
                proc = self._process(t.pid)
                created = proc.create_time()
            except psutil.NoSuchProcess:
                gone.append(_left_out(t, "the process had already ended"))
                continue
            except _PROC_ERRORS:
                proc, created = None, None
            had = old.get(t.pid)
            if had and had.created == created:
                proxies = had.proxies
            elif t.agent and proc:
                urls = (_environ_value(proc, key) for key in _BASE_URLS)
                proxies = frozenset(filter(None, map(local_endpoint, urls)))
            else:
                proxies = frozenset()
            new[t.pid] = _Tracked(t, created, proxies)
        with self._lock:
            self._targets, self._unwatched, self._gone = new, sorted(unwatched), gone

    def start(self) -> None:
        if self._threads:
            return
        # A new event per run: a thread of the last one still stuck in a DNS
        # lookup must end, not resume.
        self._stop = stop = threading.Event()
        self._wake.clear()
        self._namer = self._given_namer
        self._threads = [
            threading.Thread(target=self._loop, args=(step, stop), name=name, daemon=True)
            for name, step in (("live-traffic", self._step),
                               ("live-traffic-names", self._name_step))
        ]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        # ponytail: a DNS lookup already in the resolver cannot be cancelled;
        # past JOIN_S its daemon thread ends when that lookup does.
        self._stop.set()
        self._wake.set()
        deadline = time.monotonic() + JOIN_S
        for t in self._threads:
            if t is not threading.current_thread():
                t.join(max(0.0, deadline - time.monotonic()))
        self._threads = []

    def snapshot(self) -> list[Event]:
        """The current event of every row, oldest first."""
        now = self._clock()
        with self._lock:
            return [r.event(now) for r in self._rows.values()]

    def coverage(self) -> dict:
        """What was and wasn't covered, in plain words."""
        with self._lock:
            reason = self._bytes_reason
            return {
                "running": any(t.is_alive() for t in self._threads),
                "targets": len(self._targets),
                "endpoints": len(self._rows),
                "bytes": "bytes not available" if reason else "available",
                "bytes_reason": reason,
                "unwatched": list(self._unwatched),  # agent types without a process
                "unwatched_processes": [
                    *(_left_out(t, UNREADABLE) for t in self._unread.values()), *self._gone],
                "dropped": self._dropped,
                "errors": self._errors,
                "limits": list(LIMITS),
            }

    # -- polling --

    def poll(self) -> None:
        """One sample of every target, then the events it caused."""
        with self._lock:
            tracked = [t for t in self._targets.values() if self._alive(t)]
            idle = not (tracked or self._socks or self._unread) and self._base is not None
        if idle:
            return
        # Oldest process first: a connection shared by two targets (inherited
        # by a nested agent) belongs to the one that opened it.
        tracked.sort(key=lambda t: t.created or 0.0)
        pids = {t.target.pid for t in tracked}
        trees, unread = [], {}
        for t in tracked:
            pid = t.target.pid
            try:
                sockets = self._sockets(pid, exclude=pids - {pid}, process=self._process)
                denied = not any(s.pid == pid for s in sockets) and self._denied(pid)
            except psutil.AccessDenied:
                sockets, denied = [], True
            except psutil.NoSuchProcess:
                continue
            trees.append((t, sockets))
            if denied:
                unread[pid] = t.target
        stats = self._read_bytes()
        now = self._clock()
        with self._lock:
            events = self._merge(trees, stats, now)
            before, self._unread = self._unread, unread
            events += [_unread_gap(t, now) for pid, t in unread.items() if pid not in before]
            events += [_unread_gap(t, now, over=True) for pid, t in before.items()
                       if pid not in unread]
        failed: Exception | None = None
        for event in events:
            try:
                self._emit(event)
            except Exception as e:
                failed = e
                with self._lock:  # say it again at the next poll
                    for row in self._rows.values():
                        if row.key == event.key:
                            row.shown = ()
        if failed:
            raise failed

    def _denied(self, pid: int) -> bool:
        """tree_sockets() skips a process it may not read: is *pid* one?"""
        try:
            proc = self._process(pid)
            read = getattr(proc, "net_connections", None) or getattr(proc, "connections", None)
            if read:
                read(kind="inet")
        except psutil.AccessDenied:
            return True
        except _PROC_ERRORS:
            pass
        return False

    def _alive(self, t: _Tracked) -> bool:
        try:
            return t.created is None or self._process(t.target.pid).create_time() == t.created
        except _PROC_ERRORS:
            return False

    def _read_bytes(self) -> dict[tuple, SsRow] | None:
        if time.monotonic() < self._ss_due:
            return None
        rows, reason = self._ss()
        if rows is None:
            self._ss_due = time.monotonic() + SS_RETRY_S
            # Start again from the next good sample rather than count twice.
            self._base = None
        elif self._base is None:
            self._base = rows
        self._bytes_reason = reason
        return rows

    def _merge(self, trees: list[tuple[_Tracked, list[SocketInfo]]],
               stats: dict[tuple, SsRow] | None, now: float) -> list[Event]:
        seen: set[tuple] = set()
        dropped = self._dropped
        holders: dict[tuple, set[int]] = {}
        for t, sockets in trees:
            for s in sockets:
                holders.setdefault((s.kind, s.laddr, s.raddr), set()).add(t.target.pid)
        polled = {t.target.pid for t, _ in trees}
        for t, sockets in trees:
            listening = {s.laddr for s in sockets
                         if s.status == psutil.CONN_LISTEN and s.kind == "tcp" and s.laddr}
            for s in sockets:
                if s.status == psutil.CONN_LISTEN or not s.raddr or not s.laddr:
                    continue
                if s.kind == "tcp" and _accepted(s.laddr, listening):
                    continue  # incoming
                proxy = s.kind == "tcp" and t.via_proxy(*s.raddr)
                key = (s.kind, s.laddr, s.raddr)
                if key in seen or not (proxy or _flaggable(s.raddr[0])):
                    continue
                stat = self._stat(stats, key)
                sock = self._socks.get(key)
                new = sock is None or (stat and not _same(sock.ident, stat.ident))
                # Its target is still polled but no longer holds it: a target
                # found later, nested in that one, does.
                if new or sock.row.target.pid in polled - holders[key]:
                    row = self._row(t, s, proxy, now)
                    row.open += 1  # recounted below; an open row is never dropped
                    back = self._ended.pop(key, None) if sock is None else None
                    if back and not self._goes_on(back, stat):
                        back = None
                    if back is None or back.row is not row:
                        row.connections += 1
                    if new:
                        sock = self._socks[key] = back or _Sock(row)
                    sock.row = row
                seen.add(key)
                sock.row.last_seen = now
                if sock.row.target.pid == t.target.pid:
                    sock.row.target = t.target  # its session id may be known only now
        for key, sock in list(self._socks.items()):
            stat = self._stat(stats, key)
            if stat and _same(sock.ident, stat.ident):
                self._count(key, sock, stat)
                sock.row.last_seen = now  # closing, or handed to another process
            elif key not in seen:
                sock.misses += 1
                if sock.misses >= MISSES:
                    self._ended[key] = self._socks.pop(key)
                    self._ended.move_to_end(key)
                    while len(self._ended) > MAX_ROWS:
                        self._ended.popitem(last=False)
                continue
            sock.misses = 0
        return self._changed(now, dropped)

    @staticmethod
    def _stat(stats: dict[tuple, SsRow] | None, key: tuple) -> SsRow | None:
        return stats.get(key[1:]) if stats and key[0] == "tcp" else None

    @staticmethod
    def _goes_on(old: _Sock, stat: SsRow | None) -> bool:
        """Is a socket found at the address of *old* that same one?"""
        if stat is None:
            return True  # if not, its id will tell at the next sample
        if old.ident and stat.ident:
            return old.ident == stat.ident
        return not _less(stat, old.sent, old.received)

    def _count(self, key: tuple, sock: _Sock, stat: SsRow) -> None:
        """Add what *sock* carried since its last counters to its row."""
        if not sock.counted:
            sock.counted, sock.sent, sock.received = True, 0, 0
            base = (self._base or {}).get(key[1:])
            if (base and _same(base.ident, stat.ident)
                    and (base.ident or not _less(stat, base.sent, base.received))):
                sock.sent, sock.received = base.sent, base.received
        elif not (sock.ident and stat.ident) and _less(stat, sock.sent, sock.received):
            sock.sent = sock.received = 0
            sock.row.connections += 1
        sock.ident = stat.ident or sock.ident
        for field in ("sent", "received"):
            value, last = getattr(stat, field), getattr(sock, field)
            if value is None:
                continue
            last = value if last is None else last
            setattr(sock.row, field, (getattr(sock.row, field) or 0) + max(0, value - last))
            setattr(sock, field, max(value, last))

    def _row(self, t: _Tracked, s: SocketInfo, proxy: bool, now: float) -> _Row:
        ip, port = s.raddr
        key = (t.target.pid, t.created, s.kind, ip, port)
        row = self._rows.get(key)
        if row is None:
            # Ended rows make room, oldest first; open ones always stay.
            ended = sorted((k for k, r in self._rows.items() if not r.open),
                           key=lambda k: self._rows[k].last_seen
                           ) if len(self._rows) >= MAX_ROWS else []
            for old in ended[:len(self._rows) - MAX_ROWS + 1]:
                del self._rows[old]
                self._dropped += 1
            # The number keeps a dropped row's total from being replaced by a
            # smaller one if the endpoint comes back.
            self._seq += 1
            row = self._rows[key] = _Row(
                f"traffic:{t.target.pid}:{s.kind}:{ip}:{port}:{self._seq}", t.target, s.kind,
                ip, port, proxy, ip, now, now, host_source="local" if proxy else "ip")
            self._wake.set()
        return row

    def _changed(self, now: float, dropped: int) -> list[Event]:
        is_open = Counter(id(s.row) for s in self._socks.values() if not s.misses)
        events = []
        for row in self._rows.values():
            row.open = is_open[id(row)]
            if row.state() != row.shown or (
                row.open and now - row.shown_at >= HEARTBEAT_S
            ):
                row.shown, row.shown_at = row.state(), now
                events.append(row.event(now))
        if self._dropped != dropped:
            events.append(self._gap("overflow", self._dropped, now,
                                    "too many endpoints; the oldest ended ones were dropped"))
        return events

    @staticmethod
    def _gap(op: str, count: int, now: float, evidence: str) -> Event:
        return Event(key=f"traffic:gap:{op}", ts=_iso(now), kind="gap", op=op, path=None,
                     project=None, agent=None, session=None, match="none", tone="warn",
                     count=count, detail={"evidence": evidence})

    # -- naming --

    def name_pending(self) -> None:
        """Name the IPs that have no name yet; the next poll emits them."""
        now = time.monotonic()
        with self._lock:
            rows = [r for r in self._rows.values() if r.host_source == "ip" and (
                not r.asks or (r.asks < RENAME_TRIES and now - r.asked_at >= RENAME_S))]
            for r in rows:
                r.asks, r.asked_at = r.asks + 1, now
        ips = {r.ip for r in rows}
        if not ips:
            return
        self._named += len(ips)
        if self._namer is None or (self._named > MAX_NAMED and not self._given_namer):
            self._namer = Namer(rdns=self._unless_stopped(socket.gethostbyaddr),
                                resolve=self._unless_stopped(socket.getaddrinfo))
            self._named = len(ips)
        names = self._namer.name_many(sorted(ips))
        providers = {ip: self._namer.providers(ip) for ip in ips}
        with self._lock:
            for r in rows:
                r.host, r.host_source = names[r.ip]
                r.provider = providers[r.ip]

    def _unless_stopped(self, lookup):
        stop = self._stop

        def run(*args):
            if stop.is_set():
                raise OSError("stopped")
            return lookup(*args)
        return run

    # -- threads --

    def _step(self, stop: threading.Event) -> None:
        self.poll()
        stop.wait(self._interval)

    def _name_step(self, stop: threading.Event) -> None:
        self._wake.wait(RENAME_S)
        if not stop.is_set():
            self._wake.clear()
            self.name_pending()

    def _loop(self, step: Callable[[threading.Event], None], stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                step(stop)
            except Exception as e:
                self._failed(e)
                stop.wait(self._interval)

    def _failed(self, error: Exception) -> None:
        """One `gap` row, re-emitted at 1, 2, 4, 8, ... errors. The type only:
        a message can hold an address or a path."""
        logger.debug("live traffic step failed", exc_info=True)
        with self._lock:
            self._errors += 1
            n = self._errors
        if n & (n - 1) == 0:
            try:
                self._emit(self._gap("error", n, self._clock(),
                                     f"traffic sampling failed: {type(error).__name__}"))
            except Exception:
                logger.debug("live traffic emit failed", exc_info=True)
