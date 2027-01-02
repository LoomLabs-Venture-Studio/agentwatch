"""Which agents run now, and so what to watch: their logs, project folders,
config folders and processes.

A full look at the process table costs 0.1-0.2 s of CPU (and seconds on
Windows), so it runs every FULL_S. In between, a cheap look at the list of
pids notices an agent that started or ended.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import psutil

from agentwatch.ai_detect import _PROC_ERRORS
from agentwatch.discovery import DiscoveryCache, find_running_agents, match_process_adapter
from agentwatch.parser.watcher import _has_live_log
from agentwatch.subagents import with_subagents

from .traffic import TrafficTarget, _app_name, find_traffic_targets

if TYPE_CHECKING:
    from agentwatch.discovery import AgentProcess

QUICK_S = 1.0
FULL_S = 10.0
TARGETS_S = 30.0  # desktop apps: another look at every process
# An agent that is gone is watched this much longer: its last changes and log
# lines are still on their way, and discovery can miss it once.
GONE_S = 30.0


def config_dir(proc: AgentProcess) -> Path | None:
    """The folder *proc* reads its settings, hooks and instructions from."""
    from agentwatch import discovery
    from agentwatch.agents import agy, copilot, gemini
    from agentwatch.agents.cline import cline_sessions_dir

    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    kind = proc.agent_type
    if kind == "claude-code":
        for up in (proc.log_file.parents if proc.log_file else ()):
            if up.name == "projects":
                return up.parent
        return discovery._claude_home(proc.pid)
    found = {
        "codex": lambda: discovery._codex_sessions_root().parent,
        "gemini": gemini._gemini_dir,
        "copilot": lambda: copilot._sessions_root().parent,
        "agy": lambda: agy.AGY_HOME,
        "opencode": lambda: xdg / "opencode",
        "kilo-code": lambda: xdg / "kilo",
        "cursor": lambda: Path.home() / ".cursor",
        "cline": lambda: cline_sessions_dir().parent.parent,
    }.get(kind)
    return found() if found else None


class Scout:
    """Not thread-safe: one thread calls look()."""

    def __init__(self, find: Callable[..., list[AgentProcess]] = find_running_agents,
                 targets: Callable = find_traffic_targets,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._find, self._find_targets, self._clock = find, targets, clock
        self._cache = DiscoveryCache()
        self._due = float("-inf")
        self._pids: set[int] = set()
        self._new: set[int] = set()
        self._agent_pids: set[int] = set()
        self._last_logs: dict[Path, tuple[AgentProcess, float]] = {}
        self._last_roots: dict[str, float] = {}
        self._targets: list[TrafficTarget] = []
        self._targets_due = float("-inf")
        self.agents: list[AgentProcess] = []  # without subagents
        self.unwatched: list[str] = []  # agent types whose traffic cannot be told apart
        self.logs: dict[Path, AgentProcess] = {}
        self.roots: list[str] = []

    def look(self) -> None:
        """Update agents, logs and roots."""
        now = self._clock()
        started = self._changed()
        if started or now >= self._due:
            self._due = now + FULL_S
            was = {(a.pid, a.log_file, a.working_directory) for a in self.agents}
            self.agents = self._find(self._cache)
            self._agent_pids = {a.pid for a in self.agents} & self._pids
            if started or was != {(a.pid, a.log_file, a.working_directory) for a in self.agents}:
                self._targets_due = now
        for a in with_subagents(self.agents):
            if a.log_file is not None and _has_live_log(a):
                self._last_logs[a.log_file] = (a, now)
        for a in self.agents:
            for folder in (a.working_directory, config_dir(a)):
                if folder is not None and (folder == a.working_directory or folder.is_dir()):
                    self._last_roots[str(folder)] = now
        for known, when in ((self._last_logs, lambda v: v[1]), (self._last_roots, lambda v: v)):
            for key in [k for k, v in known.items() if now - when(v) > GONE_S]:
                del known[key]
        self.logs = {log: a for log, (a, _) in self._last_logs.items()}
        self.roots = sorted(self._last_roots)

    def targets(self, session_of: Callable[[AgentProcess], str | None]) -> list[TrafficTarget]:
        """The processes whose traffic is watched, each with the session id
        *session_of* gives now: a log can name its session later than it opens."""
        now = self._clock()
        if now >= self._targets_due:
            self._targets_due = now + TARGETS_S
            self._targets, self.unwatched = self._find_targets(self.agents)
        by_pid = {a.pid: a for a in reversed(self.agents)}
        # A target with a note is an app or serves several sessions: it has none.
        return [replace(t, session=session_of(by_pid[t.pid]))
                if t.agent and not t.note and t.pid in by_pid else t for t in self._targets]

    def _changed(self) -> bool:
        """Has an agent or a desktop app started, or an agent ended, since the
        last look?"""
        pids = set(psutil.pids())
        # A new process is looked at twice: it may not be running its program yet.
        new, self._new = self._new | (pids - self._pids), pids - self._pids
        self._pids = pids
        if self._agent_pids - pids:
            return True
        for pid in (new & pids) - self._agent_pids:
            try:
                p = psutil.Process(pid)
                line = p.cmdline()
                if match_process_adapter(line, p.name()) or _app_name(line[0] if line else ""):
                    return True
            except _PROC_ERRORS:
                continue
        return False
