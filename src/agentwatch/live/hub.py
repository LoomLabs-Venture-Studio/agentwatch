"""The live hub: one per server, started by the first client that asks.

It owns the collectors (files.py, traffic.py, sent.py), finds the running
agents (scout.py), follows their logs (tails.py) and keeps the rows (rows.py)
that stream.py hands to the browsers. Each collector is on its own: one that
fails is reported in the coverage while the others go on.

Threads: a scout (agents, folders, processes), one for the logs, one worker
for the read/sent collector (it has no locks, and the shell parser is slow),
and the file and traffic collectors' own. Everything is in memory only.

An agent's log is read from its start, so that the coverage can say how many of
its calls were checked. Rows and totals start when watching began: a call that
had ended before that is checked and not shown.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import socket
import threading
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from contextlib import contextmanager
from datetime import timezone
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from agentwatch import ledger
from agentwatch.agents import display_name
from agentwatch.detectors.security.secret_scanner import one_line
from agentwatch.parser.models import is_tool_call
from agentwatch.subagents import session_of

from .events import Event, iso, show_location
from .files import FileCollector
from .match import _LOGS_START, _NO_TIMES, OPEN_MAX_S
from .rows import Rows
from .scout import QUICK_S, Scout
from .sent import SentCollector, call_key
from .tails import Tails
from .traffic import TrafficCollector

if TYPE_CHECKING:
    from agentwatch.discovery import AgentProcess
    from agentwatch.parser.models import Action

logger = logging.getLogger(__name__)

SCHEMA = 1
STATUS_S = 1.0
MAX_CLIENTS = 16
IDLE_S = 300.0  # with no client for this long, everything stops
STOP_S = 6.0
MAX_WAITING = 50_000  # logged calls waiting for the read/sent collector
MAX_KEYS = 50_000  # calls remembered, so that none is counted twice
MAX_LOGS = 200  # sessions listed in the coverage, newest last
MAX_PROBLEMS = 20
# Every other parser records the working folder on each call, and a missing
# one means it is not known.
_LOGS_CWD = frozenset({"claude-code", "claude-desktop", "codex"})

LIMITS = (
    "A file that a program reads or sends without the agent's log saying so is not seen.",
    "Outside the watched folders, a change is known only if an agent's log shows it: a file "
    "tool's own file, or one that a command that succeeded names. Not seen there: what a "
    "program writes by itself, names the shell works out, and what a failed command changed.",
    "Calls that had ended before watching began are checked, but not shown or counted.",
    "An agent that has just started is found within about ten seconds; what it changed "
    "before that is missed.",
)


def _remember(store: OrderedDict, key: Any, value: Any) -> None:
    store[key] = value
    while len(store) > MAX_KEYS:
        store.popitem(last=False)


@lru_cache(maxsize=4_096)
def _line(text: str) -> str:
    return one_line(text, 400)


def _clean(value: Any) -> Any:
    """Every string in *value* redacted, on one line. The collectors' reasons
    can quote an error message."""
    if isinstance(value, str):
        return _line(value)
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    return [_clean(v) for v in value] if isinstance(value, (list, tuple)) else value


def _ended(a: Action) -> float:
    """When *a* ended, as far as its log says (epoch seconds)."""
    at = a.completed_at or a.timestamp
    if at is None:
        return float("inf")
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    return at.timestamp() + (0 if a.completed_at else max(0, a.duration_ms) / 1000)


class Hub:
    """Use once: start(), then stop(). *base*: the last id of the hub before it."""

    def __init__(self, base: int = 0, *, scout: Scout | None = None,
                 files: Callable = FileCollector, traffic: Callable = TrafficCollector,
                 sent: Callable = SentCollector, clock: Callable[[], float] = time.time,
                 idle: float = IDLE_S) -> None:
        self.rows = Rows(base)
        self.started = clock()
        self._clock, self._idle = clock, idle
        self._stop = threading.Event()
        self._stop_lock = threading.Lock()
        self._broken: dict[str, str] = {}  # part -> what is wrong with it now
        self._gaps: dict[str, Event] = {}  # gap rows that still hold
        self._looked = False  # the first look for agents is done
        self._clients: set[socket.socket] = set()
        self._clients_gone = threading.Condition()
        self._asked_at = time.monotonic()
        self._status_lock = threading.Lock()
        self._status: tuple[float, bytes] = (float("-inf"), b"")
        # Read/sent worker. Live calls go before what the logs already held.
        self._jobs = threading.Condition()
        self._live: deque[tuple] = deque()
        self._old: deque[tuple] = deque()
        self._muted = False  # worker only: the call is from before the start
        self._scanned: dict[tuple, dict] = {}  # replaced as a whole by the worker
        # Logs thread only, but _calls is read by others.
        self._keys: OrderedDict[str, None] = OrderedDict()
        self._calls: dict[tuple, int] = {}
        self._projects: dict[tuple, str | None] = {}
        self._scout = scout or Scout()
        self._roots: list[str] = []
        self._sent = self._try("sent", lambda: sent(self._emit_sent, clock=clock))
        self._files = self._try("files", lambda: files([], self._emit, clock=clock))
        self._traffic = self._try("traffic", lambda: traffic(self._emit))
        if self._sent is not None:
            self._sent.on_change = self._changed
        self._parts: list = []  # to stop
        # Each session's project folder. Scout and logs threads, under the lock.
        self._folders_lock = threading.Lock()
        self._log_folders: dict[Path, tuple[str | None, bool]] = {}  # and: from the log?
        self._folders: OrderedDict[tuple, str | None] = OrderedDict()
        self._told: tuple | None = None
        self._tails = Tails(self._deliver)
        self._threads = [
            threading.Thread(target=self._find, name="agentwatch-live-scout", daemon=True),
            threading.Thread(target=self._work, name="agentwatch-live-sent", daemon=True)]

    # --- life ---------------------------------------------------------------

    @property
    def closed(self) -> bool:
        return self._stop.is_set()

    def start(self) -> None:
        for name in ("files", "traffic"):
            part = getattr(self, f"_{name}")
            if part is not None:
                self._parts.append(part)
                self._try(name, part.start)
                if name in self._broken:
                    setattr(self, f"_{name}", None)  # and it stays reported
        self._tails.start()
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        """Stop everything and wait for it, at most STOP_S."""
        with self._stop_lock:
            if self._stop.is_set():
                return
            self._stop.set()
        end = time.monotonic() + STOP_S
        self.rows.close()
        with self._jobs:
            self._jobs.notify_all()
        self._tails.stop()
        for part in self._parts:
            try:
                part.stop()
            except Exception:
                logger.debug("live collector did not stop", exc_info=True)
        with self._clients_gone:
            for client in self._clients:  # one that is stuck in a write
                try:
                    client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            self._clients_gone.wait_for(
                lambda: not self._clients, max(0.0, end - time.monotonic()))
        for thread in (self._tails.thread, *self._threads):
            if thread is not threading.current_thread() and thread.ident is not None:
                thread.join(max(0.0, end - time.monotonic()))

    def _try(self, name: str, call: Callable, *args: Any) -> Any:
        """*call*'s result, or None and a reported problem when it fails."""
        try:
            result = call(*args)
        except Exception as exc:
            logger.debug("live %s failed", name, exc_info=True)
            self._broke(name, type(exc).__name__)  # a message can hold a path
            return None
        self._works(name)
        return result

    _PARTS = {
        "files": "File changes are not watched",
        "sent": "Files read into the model or sent by a command are not listed",
        "traffic": "Traffic is not measured",
        "scout": "Running agents cannot be looked up",
        "roots": "The watched folders cannot be changed",
        "targets": "The processes to measure traffic of cannot be looked up",
        "match": "Logged calls cannot be matched to file changes",
        "projects": "Which changes are outside a project folder cannot be told",
    }

    def _broke(self, name: str, why: str) -> None:
        said = f"{self._PARTS[name]} ({why})"
        if self._broken.get(name) != said:
            self._broken[name] = said
            self._say(name, "warn", said)

    def _works(self, name: str) -> None:
        if self._broken.pop(name, None):
            self._say(name, "neutral", "This failed for a while and works again")

    def _say(self, name: str, tone: str, evidence: str) -> None:
        self._emit(Event(key=f"hub:gap:{name}", ts=iso(self._clock()), kind="gap", op="error",
                         tone=tone, detail={"evidence": evidence}))

    # --- rows ---------------------------------------------------------------

    def _emit(self, event: Event) -> None:
        if self.closed:
            return
        if event.kind == "changed" and event.match in ("none", "pending"):
            event.agent = event.session = None  # never a guess
        if event.kind == "gap":
            if event.tone == "warn":
                self._gaps[event.key] = event
            else:
                self._gaps.pop(event.key, None)
        self.rows.add(event)

    def _emit_sent(self, event: Event) -> None:
        if not self._muted or event.kind == "gap":
            self._emit(event)

    # --- agents -------------------------------------------------------------

    def _find(self) -> None:
        targets: list = []
        while not self.closed:
            scout = self._scout
            self._try("scout", scout.look)
            self._find_folders()
            self._tails.follow(scout.logs)
            if self._files is not None and scout.roots != self._roots:
                # Only when they differ: each call says again what is refused.
                self._roots = list(scout.roots)
                self._try("roots", self._files.set_roots, self._roots)
            if self._traffic is not None:
                found = self._try("targets", scout.targets, self._session_of)
                if found is not None and found != targets:
                    self._try("targets", self._traffic.set_targets, found, scout.unwatched)
                    targets = found
            self._looked = True
            if self._clients:
                self._asked_at = time.monotonic()
            elif time.monotonic() - self._asked_at > self._idle:
                self.stop()
            self._stop.wait(QUICK_S)

    def _find_folders(self) -> None:
        """Scout thread: the project folder of each log's session: what the log
        records (ledger.session_cwd), else the process's working folder."""
        logs = self._scout.logs
        for log, a in logs.items():
            if self._log_folders.get(log, (None, False))[1]:
                continue
            asked = SimpleNamespace(session_id=a.session_id, raw=None)
            found = ledger.session_cwd(session_of(log), [asked], a.agent_type)
            own = str(a.working_directory) if a.working_directory else None
            self._log_folders[log] = (found or own, found is not None)
        for log in self._log_folders.keys() - logs.keys():
            del self._log_folders[log]
        self._tell_folders()

    def _tell_folders(self) -> None:
        """Pass on which session works where, when that changed."""
        scout = self._scout
        with self._folders_lock:
            running: list[str | None] = [
                str(a.working_directory) if a.working_directory else None
                for a in scout.agents if a.log_file is None]
            for log, a in scout.logs.items():
                folder = self._log_folders.get(log, (None, False))[0]
                running.append(folder)
                if session := self._session_of(a):
                    _remember(self._folders, (a.agent_type, session), folder)
            told = (dict(self._folders), sorted(set(running), key=str))
            if told == self._told:
                return
            self._told = told
        if self._files is not None:
            self._try("projects", self._files.set_projects, *told)

    def _session_of(self, proc: AgentProcess) -> str | None:
        """The id the events of *proc*'s log carry, else discovery's."""
        return self._tails.sessions.get(proc.log_file) or proc.session_id

    # --- logged calls -------------------------------------------------------

    def _deliver(self, proc: AgentProcess, actions: list[Action], first: bool) -> None:
        """Logs thread: hand calls to the matcher and, as copies, to the
        read/sent worker. The parser changes an Action when its result lands."""
        agent = proc.agent_type
        cwd = None if agent in _LOGS_CWD else proc.working_directory
        new = {a.session_id for a in actions if a.session_id} - {
            session for name, session in list(self._folders) if name == agent}
        if new:  # before the calls: a change is judged by its session's folder
            with self._folders_lock:
                for session in new:
                    _remember(self._folders, (agent, session),
                              self._log_folders.get(proc.log_file, (None, False))[0])
            self._tell_folders()
        calls, old = [], []
        for a in actions:
            if not is_tool_call(a):
                continue
            a = copy.copy(a)
            a.session_id = a.session_id or proc.session_id
            (old if first and _ended(a) < self.started else calls).append(a)
            key, who = call_key(agent, a), (agent, a.session_id)
            if key not in self._keys:
                self._keys[key] = None
                if len(self._keys) > MAX_KEYS:
                    self._keys.popitem(last=False)
                self._calls[who] = self._calls.get(who, 0) + 1
                self._projects.setdefault(who, proc.project_name or None)
        with self._jobs:
            for a in old:
                self._old.append((agent, a, cwd, True))
            for a in calls:
                self._live.append((agent, a, cwd, False))
            while len(self._old) + len(self._live) > MAX_WAITING:
                (self._old or self._live).popleft()  # stays counted as not scanned
            self._jobs.notify()
        if agent in _LOGS_START:  # may still be running
            calls += [a for a in old if a.completed_at is None
                      and _ended(a) > self.started - OPEN_MAX_S]
        if calls and self._files is not None:
            self._try("match", self._files.on_actions, agent, calls, cwd)

    def _changed(self, agent: str, action: Action, changes: list, sure: bool) -> None:
        """Worker thread: a logged call that changed files."""
        if not self._muted and self._files is not None:
            self._try("match", self._files.on_logged, agent, action, changes, sure)

    def _work(self) -> None:
        if self._sent is None:
            return
        shown_at, stale = 0.0, False
        while not self.closed:
            with self._jobs:
                if not self._live and not self._old:
                    self._jobs.wait(1.0)
                queue = self._live or self._old
                job = queue.popleft() if queue else None
            if job is not None:
                agent, action, cwd, self._muted = job
                self._try("sent", self._sent.on_actions, agent, [action], cwd)
                stale = True
            if stale and (job is None or time.monotonic() - shown_at > 0.5
                          or not (self._live or self._old)):
                sessions = (self._try("sent", self._sent.coverage) or {}).get("sessions", [])
                self._scanned = {(s["agent"], s["session"]): s for s in sessions}
                shown_at, stale = time.monotonic(), False

    # --- coverage -----------------------------------------------------------

    def _logs(self) -> list[dict[str, Any]]:
        """Per session: the tool calls its log holds and those read in full."""
        scanned, out = self._scanned, []
        for who, calls in list(self._calls.items())[-MAX_LOGS:]:
            agent, session = who[0], one_line(who[1], 200) if who[1] else None
            known = scanned.get((agent, session), {})
            out.append({"agent": agent, "project": known.get("project") or self._projects.get(who),
                        "session": session, "calls": calls,
                        "scanned": min(calls, known.get("scanned", 0))})
        return out

    def coverage(self) -> dict[str, Any]:
        """What is watched, and in plain words what is not."""
        empty_files = {"roots": [], "unwatched": [], "files": 0, "missed": 0, "ignored": 0}
        empty_traffic = {"running": False, "targets": 0, "endpoints": 0,
                         "bytes": "bytes not available", "bytes_reason": None, "unwatched": [],
                         "dropped": 0, "errors": 0, "limits": []}
        files = (self._files and self._try("files", self._files.coverage)) or empty_files
        traffic = (self._traffic and self._try("traffic", self._traffic.coverage)) or empty_traffic
        logs = self._logs()
        scout = self._scout
        problems = [] if self._looked else ["Still looking for running agents"]
        problems += list(self._broken.values())
        for a in scout.agents:
            if a.working_directory is None:
                problems.append(f"The folder {display_name(a.agent_type)} works in is not known, "
                                "so it is not watched")
        problems += [f"{u['path']} is not watched: {u['reason']}" for u in files["unwatched"]]
        for r in files["roots"]:
            if r["state"] == "listing":
                problems.append(f"{r['path']} is still being listed")
        for name in traffic["unwatched"]:
            problems.append(f"The traffic of {display_name(name)} is not measured: it runs "
                            "inside another program")
        for log, a in scout.logs.items():
            why = self._tails.failing.get(log)
            if why or log not in self._tails.opened:
                problems.append(f"The log of {display_name(a.agent_type)} in "
                                f"{a.project_name or 'an unknown folder'} " + (
                                    f"cannot be read ({why})" if why else "is still being read"))
        calls, scanned = sum(x["calls"] for x in logs), sum(x["scanned"] for x in logs)
        if scanned < calls:
            waiting = len(self._live) + len(self._old)
            problems.append(f"{calls - scanned} of {calls} logged tool calls " + (
                "are not checked yet" if waiting else "could not be read in full"))
        problems += self._gap_problems({u["path"] for u in files["unwatched"]})
        problems = list(dict.fromkeys(problems))
        if len(problems) > MAX_PROBLEMS:
            more = len(problems) - MAX_PROBLEMS + 1
            problems[MAX_PROBLEMS - 1:] = [f"{more} more problems"]

        limits = list(LIMITS)
        kinds = Counter(a.agent_type for a in scout.agents)
        for name in sorted(kinds.keys() & _NO_TIMES):
            limits.append(f"{display_name(name)}'s log does not say when a call ran, so file "
                          "changes cannot be matched to it.")
        for a in scout.agents:
            if a.log_file is None:
                limits.append(f"{display_name(a.agent_type)} in {a.project_name or '?'} has no "
                              "session log yet; its calls are seen once it has one.")
        if traffic["bytes_reason"]:
            limits.append(f"Sizes of traffic are not known: {traffic['bytes_reason']}.")
        return _clean({
            "complete": not problems, "problems": problems, "agents": len(scout.agents),
            "files": files, "traffic": traffic, "logs": logs,
            "projects": [{"agent": agent, "session": session,
                          "folder": show_location(os.path.realpath(folder)) if folder else None}
                         for (agent, session), folder in list(self._folders.items())[-MAX_LOGS:]],
            "limits": list(dict.fromkeys(limits))})

    def _gap_problems(self, unwatched: set[str]) -> list[str]:
        """The gap rows that still hold, for folders that are still watched."""
        roots = {show_location(os.path.realpath(r)) for r in self._roots}
        out = []
        for e in list(self._gaps.values()):
            if e.key.startswith("hub:") or e.path in unwatched or (
                    e.location is not None and e.location not in roots):
                continue
            out.append(f"{e.path}: {e.detail['evidence']}" if e.path else e.detail["evidence"])
        return out

    # --- clients ------------------------------------------------------------

    def status(self) -> bytes:
        """{"coverage", "totals"} as JSON: the same object until it changes,
        looked at no more than once per STATUS_S whatever the number of clients."""
        with self._status_lock:
            at, body = self._status
            if time.monotonic() - at >= STATUS_S:
                now = json.dumps({"coverage": self.coverage(),
                                  "totals": self.rows.totals()}).encode()
                self._status = (time.monotonic(), body if now == body else now)
            return self._status[1]

    def live(self) -> bytes:
        """The body of /api/live."""
        self._asked_at = time.monotonic()
        coverage = json.dumps(self.coverage())
        last, rows, totals, missed = self.rows.snapshot()
        head = json.dumps({"schema": SCHEMA, "last_id": last, "started": iso(self.started),
                           "totals": totals, "missed": missed})
        return (f'{head[:-1]}, "coverage": {coverage}, "events": ['.encode()
                + b", ".join(rows) + b"]}")

    @contextmanager
    def client(self, connection: socket.socket):
        """Yields False when there are MAX_CLIENTS already."""
        with self._clients_gone:
            fits = not self.closed and len(self._clients) < MAX_CLIENTS
            if fits:
                self._clients.add(connection)
        try:
            yield fits
        finally:
            with self._clients_gone:
                self._asked_at = time.monotonic()
                self._clients.discard(connection)
                self._clients_gone.notify_all()
