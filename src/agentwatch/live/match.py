"""Which logged agent call explains a file change.

Pure functions over (change, calls), so a verdict can be worked out again when
a log record arrives late, lands a result, or turns out to have failed. The
rule that matters most: with no evidence the answer is "none" and no agent.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from agentwatch._regex import compile_linear

from .events import under
from .hide import hide_secrets

if TYPE_CHECKING:
    from agentwatch.parser.models import Action

# A file is changed at least 49 ms after Claude Code logs the call and its
# result is logged 10-55 ms after the change (13 real Write/Edit calls), and
# an event reaches us up to ~60 ms after the change.
LEAD_S = 0.1
SLACK_S = 0.5
# With a result in the log, a write happened at most this long before it: the
# 10-55 ms above plus hooks that run first. The call itself can be minutes
# older, waiting for the user's permission.
WRITE_S = 5.0
# When the end is only known as "delivered by now": LogWatcher's delay on top.
DELIVERY_S = 3.0
# Claude Code's longest foreground Bash timeout: a call with no result for
# longer than this was killed, not running.
OPEN_MAX_S = 600.0
# Calls logged closer together than this were made in parallel.
PARALLEL_S = 0.5

# These log a call before it runs and its result later. Every other parser
# hands over a call only once it is finished.
_LOGS_START = frozenset({"claude-code", "claude-desktop"})
# Aider: made-up per-turn times. Cursor: no tool calls in its store.
_NO_TIMES = frozenset({"aider", "cursor"})
# The time is the chat request's, not the command's: no window to trust.
_NO_COMMAND_TIMES = frozenset({"copilot-vscode"})

# A failed Claude Code command that ran says so first. Anything else is a
# refusal: the user's, the permission system's, or a hook's reason in its own
# words. Checked 2027-01-02 on 438 failed commands in real logs: the 42
# without one of these had all been refused, blocked or skipped.
_RAN = compile_linear(
    r"Exit code |Command timed out|\[Request interrupted|<error>Command|Command was aborted")
_REFUSED = compile_linear(
    r"(?:rejected|denied|declined) (?:by (?:the )?user|this operation|permission)"
    r"|user (?:has )?(?:rejected|denied|declined)|doesn't want to proceed"
    r"|did not allow|(?:tool|call) (?:use |call )?(?:was )?(?:rejected|denied)", re.IGNORECASE)
_EXITED = compile_linear(r"\s*exit(?: code| status)?[:\s]+-?\d", re.IGNORECASE)

_DELETES = compile_linear(r"delete|remove", re.IGNORECASE)
_PATCH_PATH = compile_linear(
    r"(?m)^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$")


@dataclass(frozen=True)
class Call:
    """What matching needs from one Action, copied: the parser changes Actions
    in place, from another thread, when a result lands."""

    key: tuple
    agent: str
    session: str | None
    tool: str
    start: float
    end: float | None  # None: no result logged yet
    ok: bool
    cwd: str | None = None
    paths: frozenset[str] = frozenset()  # files it writes
    deletes: frozenset[str] = frozenset()  # files it may delete
    command: str | None = None  # shown text; None: not a command
    ran: bool = True  # False: refused, or stopped before it began

    @property
    def last(self) -> float:
        return (self.start + OPEN_MAX_S if self.end is None else self.end) + SLACK_S

    def covers(self, first: float, last: float) -> bool:
        return self.ran and self.start - LEAD_S <= first and last <= self.last


@dataclass(frozen=True)
class Verdict:
    match: str = "none"
    agent: str | None = None
    session: str | None = None
    tool: str | None = None
    command: str | None = None
    evidence: str | None = None
    # Only calls without a result explain it: one may be waiting for approval.
    open: bool = False


PENDING = Verdict("pending")
NONE = Verdict()


def _epoch(ts: datetime) -> float:
    # Parsers strip the zone from UTC times.
    return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).timestamp()


def _end_epoch(ts: datetime) -> float:
    # A log with whole seconds rounds down: the call ended within that second.
    return _epoch(ts) + (0.0 if ts.microsecond else 1.0)


def norm(path: str) -> str:
    """The form paths are compared in."""
    return os.path.normcase(path)


def _resolve(path: object, cwd: str | None) -> str | None:
    if not isinstance(path, str) or not path or "\0" in path:
        return None
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        if not cwd:
            return None  # never guess which project a relative path is in
        path = os.path.join(cwd, path)
    return norm(os.path.realpath(path))


def shown_command(command: str) -> str:
    """The first line of *command* without passwords and typed-in data
    (hide_secrets), signed URLs and the home dir: later lines can be a heredoc,
    which is file contents."""
    from agentwatch.ledger import scrub_urls

    first, *rest = command.strip().split("\n", 1)
    first = scrub_urls(hide_secrets(first[:4000]))
    home = os.path.expanduser("~")
    if len(home) > 1:
        first = first.replace(home + os.sep, "~" + os.sep)
    return first + (" …" if rest else "")


def _ran(agent: str, a: Action) -> bool:
    """Did this command run at all, as far as its result says?"""
    text = (a.incoming_message or a.error_message or "")[:200]
    if a.success or not text or text == "Tool error":
        return True
    if agent in _LOGS_START:
        return _RAN.match(text.lstrip()) is not None
    return _EXITED.match(text) is not None or _REFUSED.search(text) is None


def to_calls(agent: str, actions: Iterable[Action], now: float, since: float,
             cwds: dict[tuple[str, str | None], str]) -> list[Call]:
    """The calls in *actions*, without those of unknown end from before *since*.

    *cwds* remembers each session's last known working directory.
    """
    from agentwatch.parser.models import ToolType, is_tool_call

    if agent in _NO_TIMES:
        return []
    actions = list(actions)
    starts = sorted(_epoch(a.timestamp) for a in actions if a.timestamp is not None)
    calls = []
    for a in actions:
        who = (agent, a.session_id)
        if a.cwd:
            cwds[who] = a.cwd
        if a.timestamp is None or not is_tool_call(a):
            continue
        start = logged = _epoch(a.timestamp)
        lag = 0.0
        if a.completed_at is not None:
            end = _end_epoch(a.completed_at)
        elif agent in _LOGS_START:
            end = None
        elif start < since:
            continue  # replayed history: when it ended is unknown
        elif a.duration_ms > 0 and agent not in _NO_COMMAND_TIMES:
            end = start + a.duration_ms / 1000
        else:
            # Finished by now, and before the session's next call.
            later = next((s for s in starts if s > start + PARALLEL_S), now)
            end = max(min(now, later), start)
            lag = DELIVERY_S
        if end is not None and a.tool_type is not ToolType.BASH:
            start = max(start, end - WRITE_S - lag)
        cwd = a.cwd or cwds.get(who)
        is_command = (a.tool_type is ToolType.BASH and bool(a.command)
                      and agent not in _NO_COMMAND_TIMES)
        raw_input = a.raw.get("input") if isinstance(a.raw, dict) else None
        target = a.file_path or (
            raw_input.get("notebook_path") if isinstance(raw_input, dict) else None)
        named = [target] if target else []
        patched = []
        if a.tool_type is ToolType.EDIT and a.command and "*** " in a.command:
            patched = [m.group(1).strip() for m in _PATCH_PATH.finditer(a.command)]
        found = frozenset(p for p in (_resolve(x, cwd) for x in named + patched) if p)
        can_delete = _DELETES.search(a.tool_name) is not None
        # Codex lists a deleted file as one more file of the same edit.
        may_delete = can_delete or bool(patched) or (
            agent == "codex" and a.tool_type is ToolType.EDIT)
        calls.append(Call(
            key=(agent, a.session_id, logged, a.tool_name, a.file_path, hash(a.command),
                 str(a.raw.get("id")) if isinstance(a.raw, dict) else None),
            agent=agent, session=a.session_id, tool=a.tool_name, start=start, end=end,
            ok=a.success, cwd=os.path.realpath(cwd) if cwd else None,
            paths=found if a.is_file_edit else frozenset(),
            deletes=found if may_delete else frozenset(),
            command=shown_command(a.command) if is_command else None,
            ran=not is_command or _ran(agent, a),
        ))
    return calls


def explain(paths: Iterable[str], deleted: bool, first: float, last: float,
            calls: Iterable[Call], root_of: Callable[[str], str | None]) -> Verdict:
    """The verdict for a change of *paths* (norm()ed) between *first* and *last*.

    A finished call that wrote exactly this path wins over a command that was
    running. One without a result proves nothing yet: it may still be waiting
    for permission while somebody else writes the file. So it is never named,
    but while it is open no command of another session is named either.
    Two sessions that could both explain it: no agent is named.
    """
    near = [c for c in calls if c.covers(first, last)]
    if not near:
        return NONE
    paths = list(paths)
    writers: list[Call] = []
    for path in paths:
        hits = [c for c in near if c.ok and c.end is not None
                and path in (c.deletes if deleted else c.paths)]
        if not hits:
            writers = []
            break
        writers += hits
    if writers:
        return _verdict("tool", writers)
    running = []
    for c in near:
        root = root_of(c.cwd) if c.command is not None and c.cwd else None
        if root and all(under(p, root) for p in paths):
            running.append(c)
    if not running:
        return NONE
    waiting = [c for c in near if c.end is None and c.command is None
               and not (c.deletes if deleted else c.paths).isdisjoint(paths)]
    return _verdict("command", running + waiting)


def _verdict(match: str, calls: list[Call]) -> Verdict:
    who = {(c.agent, c.session) for c in calls}
    unfinished = match == "command" and all(c.end is None for c in calls)
    if len(who) > 1:
        what = ("wrote this path" if match == "tool" else "were running commands here"
                if all(c.command is not None for c in calls) else "had calls open that fit")
        return Verdict(match, open=unfinished, evidence=(
            f"{len(who)} agent sessions {what} at that time; "
            "which one made the change is unknown"))
    call = max(calls, key=lambda c: c.start)
    if match == "tool":
        evidence = "the log has a call on this path at that time"
    elif len(calls) > 1:
        # Claude Code logs calls made together at once and runs them in turn.
        what = "commands" if all(c.command is not None for c in calls) else "calls"
        return Verdict(match, call.agent, call.session, open=unfinished, evidence=(
            f"{len(calls)} {what} of this agent were open in the log at that time; "
            "which one made the change is unknown"
            + ("; none has a result yet" if unfinished else "")))
    elif unfinished:
        evidence = ("this command has no result in the log yet: it may be running or still "
                    "waiting for approval, so this is not certain")
    else:
        evidence = "changed while this command was running"
    tool = call.tool if len({c.tool for c in calls}) == 1 else None
    return Verdict(match, call.agent, call.session, tool, call.command, evidence, unfinished)
