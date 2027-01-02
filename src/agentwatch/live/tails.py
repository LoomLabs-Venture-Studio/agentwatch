"""Follows the running agents' logs with the agents' own watchers.

One thread, one asyncio loop: a log's parser changes an Action when its result
is logged, so that is also where changed Actions are noticed. A watcher hands
over each Action once; a call whose result came later is delivered again.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from agentwatch.agents import get
from agentwatch.parser.models import is_tool_call

from .match import _LOGS_START

if TYPE_CHECKING:
    from agentwatch.discovery import AgentProcess
    from agentwatch.parser.models import Action

logger = logging.getLogger(__name__)

TICK_S = 0.1
RETRY_S = 5.0
MAX_OPEN = 2_000  # calls without a result remembered per log; killed ones never get one
# One session per file, whatever id the process is known by: read it all.
_WHOLE_FILE = frozenset({"claude-code", "claude-desktop"})

Deliver = Callable[["AgentProcess", list["Action"], bool], None]


@dataclass
class _Tail:
    proc: AgentProcess
    fresh: list[Action] = field(default_factory=list)
    open: dict[int, Action] = field(default_factory=dict)  # calls with no result yet
    first: bool = True  # nothing delivered yet
    task: asyncio.Task | None = None


class Tails:
    """*deliver*(process, actions, first) is called on the tailing thread;
    *first* marks what a log already held when it was opened."""

    def __init__(self, deliver: Deliver) -> None:
        self._deliver = deliver
        # Replaced as a whole by another thread, read by this one.
        self._want: dict[Path, AgentProcess] = {}
        self.failing: dict[Path, str] = {}  # log -> why it cannot be followed now
        self.opened: set[Path] = set()  # logs whose text so far was delivered
        self.sessions: dict[Path, str] = {}  # log -> the session id it last named
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="agentwatch-live-logs", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()

    def follow(self, processes: dict[Path, AgentProcess]) -> None:
        """Follow these logs, by their key, and no others."""
        self._want = dict(processes)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                asyncio.run(self._main())
            except Exception:  # never die: start again
                logger.debug("live log tails failed", exc_info=True)
                self._stop.wait(RETRY_S)

    async def _main(self) -> None:
        tails: dict[Path, _Tail] = {}
        try:
            while not self._stop.is_set():
                want = self._want
                for log in [x for x in tails if x not in want]:
                    self._sweep(log, tails[log])
                    tails.pop(log).task.cancel()
                    self.failing.pop(log, None)
                    self.sessions.pop(log, None)
                    self.opened.discard(log)
                for log, tail in tails.items():
                    self._sweep(log, tail)
                    self.opened.add(log)  # its task ran since the last tick
                for log, proc in want.items():
                    if log not in tails:
                        tails[log] = tail = _Tail(proc)
                        tail.task = asyncio.create_task(self._follow(log, tail))
                    tails[log].proc = proc
                await asyncio.sleep(TICK_S)
        finally:
            for tail in tails.values():
                tail.task.cancel()
            await asyncio.gather(*(t.task for t in tails.values()), return_exceptions=True)

    async def _follow(self, log: Path, tail: _Tail) -> None:
        while True:
            try:
                adapter = get(tail.proc.agent_type)
                whole = tail.proc.agent_type in _WHOLE_FILE
                watcher = adapter.make_watcher(
                    tail.proc, None if whole else tail.proc.session_id)
                self.failing.pop(log, None)
                tail.first = True
                async for action in watcher.watch():
                    tail.fresh.append(action)
                why = "it stopped"
            except Exception as exc:
                logger.debug("live tail failed", exc_info=True)
                why = type(exc).__name__  # the message can hold a path
            self.failing[log] = why
            await asyncio.sleep(RETRY_S)

    def _sweep(self, log: Path, tail: _Tail) -> None:
        """Deliver what the watcher appended and the calls that changed."""
        fresh, tail.fresh = tail.fresh, []
        landed = [a for a in tail.open.values() if a.result_revision]
        for a in landed:
            del tail.open[id(a)]
        for a in fresh:
            if a.session_id:
                self.sessions[log] = a.session_id
            if (not a.result_revision and tail.proc.agent_type in _LOGS_START
                    and is_tool_call(a)):
                tail.open[id(a)] = a
        while len(tail.open) > MAX_OPEN:
            del tail.open[next(iter(tail.open))]
        for actions, first in ((landed, False), (fresh, tail.first)):
            if actions:
                try:
                    self._deliver(tail.proc, actions, first)
                except Exception:  # the receiver reports its own trouble
                    logger.debug("live deliver failed", exc_info=True)
        if fresh:
            tail.first = False
