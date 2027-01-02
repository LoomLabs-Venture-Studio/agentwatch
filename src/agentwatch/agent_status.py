"""Per-agent live status for `agentwatch visual`: what each running agent is
doing now (last tool call), its own health and its own cost.

Each agent's log is scored like `check`: health from the health findings,
in the request. Its security score and verdict (as `check --security`: after
the ignore.toml suppressions, floored as the exit code is) come from a
background thread fed the same parsed actions, so a cold call costs what a
health scan does: until it lands the row has the last verdict (or none) with
`pending: true`. Both are cached per (log path, size, mtime_ns), so a 5 s
poll re-parses only logs that changed.
Tokens are the billed tokens `check` and `history` report for the log; null,
never 0, when it holds no counts. `sessions` are the ids in the log itself,
the ones live events carry.
A call's target is a file's base name, or only the program a command runs
(never its arguments); results and error text are never read here. Agents with
no readable log still get a row, with the log-derived fields null.
"""

from __future__ import annotations

import atexit
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentwatch.cli import _kept, _security_tier, _suppress_step, json_project
from agentwatch.detectors import create_registry
from agentwatch.detectors.security.secret_scanner import one_line
from agentwatch.discovery import AgentProcess
from agentwatch.health.score import (
    calculate_efficiency,
    calculate_health,
    calculate_security_score,
)
from agentwatch.history import _base
from agentwatch.parser import parse_file
from agentwatch.parser.models import ActionBuffer, is_tool_call

SCHEMA = 1
ACTIVE_S = 120  # written to in the last 2 minutes = active
TARGET_LIMIT = 40
SESSIONS_MAX = 50  # newest session ids kept per log
# Agents whose sessions live in one database, not in a log file per session.
NO_SESSION_LOG = {"cursor", "opencode", "kilo-code"}
# log -> ((size, mtime_ns), scored fields); pruned to the logs still running.
_LOCK = threading.Lock()  # visual's server threads call build() concurrently
_CACHE: dict[Path, tuple[tuple[int, int], dict[str, Any]]] = {}
# Security, off the request path: log -> (key, verdict dict or None), and the
# newest unscanned (key, actions) per log (one per log: memory stays bounded).
_SECURITY: dict[Path, tuple[tuple[int, int], dict[str, Any] | None]] = {}
_JOBS: dict[Path, tuple[tuple[int, int], list]] = {}
_WORKER: threading.Thread | None = None
_IDLE = threading.Event()
_IDLE.set()
_EXITING = threading.Event()  # interpreter exit: a scan stops at its next action


class _StoppedError(Exception):
    pass


def _until_stop(actions: list):
    for action in actions:
        if _EXITING.is_set():
            raise _StoppedError
        yield action


@atexit.register
def _shutdown() -> None:
    """Stop and join the worker: a daemon thread still inside a C extension
    at interpreter teardown aborts the process (seen: exit 134)."""
    _EXITING.set()
    worker = _WORKER
    if worker is not None:
        worker.join(5)


_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=[^\s;&|<>()$`'\"]*")
_STOP = re.compile(r"[;&|<>()$`'\"]")
_NAME = re.compile(r"[A-Za-z0-9._+-]{1,40}")
_OTHER = "a command"


def _program(command: str) -> str:
    """The program a shell command runs, by allow-list: skip leading VAR=value
    words, cut the next word at the first shell operator or quote, keep its
    base name (after / or \\) only if it is a plain name. Anything else is
    "a command", so no argument text can come out."""
    words = command.split()
    while words and _ASSIGN.fullmatch(words[0]):
        words.pop(0)
    if not words:
        return ""
    word = _STOP.split(words[0], maxsplit=1)[0]
    name = re.split(r"[/\\]", word)[-1]
    # a name the secret scanner would redact (token-shaped) is not shown
    return name if _NAME.fullmatch(name) and one_line(name, 40) == name else _OTHER


def _target(action) -> str:
    text = _base(action.file_path) if action.file_path else _program(action.command or "")
    return one_line(text, TARGET_LIMIT)


def _security(log: Path, actions: list) -> dict[str, Any]:
    """`check --security`'s security result for one log's parsed *actions*."""
    warnings = create_registry(mode="security").scan(_until_stop(actions), ActionBuffer())
    try:  # check --security's own suppression step (ignore.toml, floor)
        _supp, outcome = _suppress_step(log, actions, warnings, False)
        kept, floor = outcome.kept, outcome.floor
    except Exception:  # noqa: BLE001 - every finding counts
        kept, floor = warnings, 0
    score = calculate_security_score(kept)
    return {"score": score, "verdict": _security_tier(score, floor),
            "findings": sum(1 for w in kept if w.is_security)}


def _work() -> None:
    """Scan queued logs, newest actions per log, until none are left."""
    global _WORKER
    while True:
        with _LOCK:
            if not _JOBS or _EXITING.is_set():
                _WORKER = None
                _IDLE.set()
                return
            log = next(iter(_JOBS))
            key, actions = _JOBS.pop(log)
        try:
            result = _security(log, actions)
        except _StoppedError:
            continue  # exiting: the loop ends at its next check
        except Exception:  # noqa: BLE001 - no verdict, never a crash
            result = None
        del actions
        with _LOCK:
            _SECURITY[log] = (key, result)


def _start_worker() -> None:
    global _WORKER
    with _LOCK:
        if _WORKER is not None or not _JOBS or _EXITING.is_set():
            return
        _IDLE.clear()
        _WORKER = threading.Thread(target=_work, name="agentwatch-security", daemon=True)
        _WORKER.start()


def wait_security(timeout: float | None = None) -> bool:
    """Block until queued security scans are done (tests, benchmarks)."""
    _start_worker()
    return _IDLE.wait(timeout)


def _security_row(log: Path, key: tuple[int, int]) -> dict[str, Any] | None:
    """The row's `security`: this key's verdict, else the last one known (or
    nulls) marked pending while a scan is queued or running."""
    with _LOCK:
        known = _SECURITY.get(log)
        queued = log in _JOBS
    if known is not None and known[0] == key and not queued:
        return None if known[1] is None else {**known[1], "pending": False}
    last = known[1] if known is not None and known[1] is not None else dict.fromkeys(
        ("score", "verdict", "findings"))
    return {**last, "pending": True}


def _score(log: Path, key: tuple[int, int]) -> dict[str, Any]:
    out: dict[str, Any] = {"last": None, "health": None, "cost_usd": None,
                           "tokens": None, "cache_read_tokens": None, "sessions": []}
    buffer = ActionBuffer()
    actions: list = []
    try:
        warnings = create_registry(mode="health").scan(_kept(parse_file(log), actions), buffer)
    except Exception:  # noqa: BLE001 - one unreadable log never hides the rest
        return out
    if not len(buffer):
        return out
    report = calculate_health(warnings, include_security=False)
    out["health"] = {"score": report.overall_score, "label": report.status}
    with _LOCK:
        _JOBS[log] = (key, actions)  # replaces an older queued copy of this log
    out["cost_usd"] = calculate_efficiency(warnings, buffer).cost_total
    if buffer.stats.billed_tokens:
        out["tokens"] = buffer.stats.billed_tokens
        out["cache_read_tokens"] = buffer.stats.total_cache_read
    newest = dict.fromkeys(a.session_id for a in reversed(actions) if a.session_id)
    out["sessions"] = list(newest)[:SESSIONS_MAX]
    call = next((a for a in reversed(buffer.actions) if is_tool_call(a)), None)
    if call is not None:
        out["last"] = {"tool": one_line(call.tool_name, TARGET_LIMIT), "target": _target(call),
                       "ok": call.success, "at": call.timestamp}
    return out


def _scored(log: Path, key: tuple[int, int]) -> dict[str, Any]:
    with _LOCK:
        cached = _CACHE.get(log)
    if cached is None or cached[0] != key:
        cached = (key, _score(log, key))  # parsed outside the lock; a race just parses twice
        with _LOCK:
            _CACHE[log] = cached
    return cached[1]


def _age(at: datetime | None, now: float) -> int | None:
    if at is None:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return max(0, round(now - at.timestamp()))


def build(agents: list[AgentProcess]) -> dict[str, Any]:
    now = time.time()
    rows, live = [], set()
    for a in agents:
        row: dict[str, Any] = {
            "pid": a.pid, "agent_type": a.agent_type, "project": json_project(a),
            "last_action": None, "health": None, "security": None, "cost_usd": None,
            "tokens": None, "cache_read_tokens": None, "sessions": [], "active": None,
            "log_expected": a.agent_type not in NO_SESSION_LOG,
        }
        try:
            st = a.log_file.stat() if a.log_file else None
        except OSError:
            st = None
        if st is not None and a.log_file is not None:
            live.add(a.log_file)
            s = _scored(a.log_file, (st.st_size, st.st_mtime_ns))
            last = s["last"]
            row.update(
                health=s["health"], cost_usd=s["cost_usd"], tokens=s["tokens"],
                cache_read_tokens=s["cache_read_tokens"], sessions=s["sessions"],
                security=_security_row(a.log_file, (st.st_size, st.st_mtime_ns))
                if s["health"] is not None else None,
                active=now - st.st_mtime < ACTIVE_S,
                last_action=None if last is None else {
                    "tool": last["tool"], "target": last["target"],
                    "age_s": _age(last["at"], now), "ok": last["ok"]})
        rows.append(row)
    with _LOCK:
        for cache in (_CACHE, _SECURITY, _JOBS):
            for log in [k for k in cache if k not in live]:
                cache.pop(log, None)
    _start_worker()  # after the health pass: the scans never slow this response
    return {"schema": SCHEMA, "agents": rows}
