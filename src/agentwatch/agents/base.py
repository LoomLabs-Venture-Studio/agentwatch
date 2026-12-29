"""Agent adapter protocol and defaults.

Each supported coding agent is described by one adapter. Core modules
(discovery, watchers, TUI, one-shot parse) dispatch through
``agentwatch.agents`` instead of naming agents.

Import rule: nothing from agentwatch.discovery / cursor_discovery / parser at
module level -- those import this package, so imports happen inside methods.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from agentwatch.safe_text import json_loads

if TYPE_CHECKING:
    from agentwatch.discovery import AgentProcess
    from agentwatch.parser.models import Action


@runtime_checkable
class Watcher(Protocol):
    def watch(self) -> AsyncIterator[Action]: ...


class AgentAdapter(Protocol):
    name: str
    kind: Literal["process", "editor"]
    process_pattern: str | None
    process_exclude: str | None
    process_exclude_args: frozenset[str]

    def resolve_log(self, cwd: Path, pid: int | None) -> tuple[Path | None, str | None]: ...
    def discover(self) -> list[AgentProcess]: ...
    def claims(self, path: Path) -> bool: ...
    def make_watcher(self, source: AgentProcess | Path, session_id: str | None) -> Watcher: ...
    def parse_file(
        self, path: Path, session_id: str | None = None, **opts: Any
    ) -> Iterator[Action]: ...
    def is_live(self, proc: AgentProcess) -> bool: ...
    def history_logs(self) -> Iterator[Path]: ...
    def history_meta(self, path: Path) -> tuple[str, str | None]: ...


class BaseAdapter:
    """Defaults shared by all adapters. Subclasses override what they need."""

    name: str = ""
    kind: Literal["process", "editor"] = "process"
    process_pattern: str | None = None
    process_exclude: str | None = None
    # Exact args that mark a non-session mode of the agent's binary.
    process_exclude_args: frozenset[str] = frozenset()

    def resolve_log(self, cwd: Path, pid: int | None) -> tuple[Path | None, str | None]:
        return None, None

    def discover(self) -> list[AgentProcess]:
        return []

    def claims(self, path: Path) -> bool:
        return False

    def make_watcher(self, source: AgentProcess | Path, session_id: str | None) -> Watcher:
        raise NotImplementedError(f"{self.name} adapter has no watcher")

    def parse_file(
        self, path: Path, session_id: str | None = None, **opts: Any
    ) -> Iterator[Action]:
        raise NotImplementedError(f"{self.name} adapter has no one-shot parser")

    def is_live(self, proc: AgentProcess) -> bool:
        return proc.log_file is not None and proc.log_file.exists()

    def history_logs(self) -> Iterator[Path]:
        """Every session log this agent keeps on disk, one session per file,
        for `agentwatch history`. None by default (DB stores, Aider)."""
        return iter(())

    def history_meta(self, path: Path) -> tuple[str, str | None]:
        """(session id, project folder name or None) of a history_logs() file."""
        return path.stem, None

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name!r}>"


def folder_name(cwd: Any) -> str | None:
    """Project name of a recorded working directory (last component, "~" for
    the home dir; never the path), or None."""
    from agentwatch.cc_stats import project_name

    return project_name(cwd) if isinstance(cwd, str) else None


def source_path(source: AgentProcess | Path) -> Path:
    """The log path of a watcher source (a Path, or an AgentProcess's log_file)."""
    if isinstance(source, Path):
        return source
    assert source.log_file is not None
    return source.log_file


def sniff_jsonl_format(path: Path) -> str | None:
    """Return the format parse_file() would lock for this JSONL file.

    Uses the same FormatSniffer as the parser and LogWatcher: the first
    recognised entry decides, "skip" entries and up to FORMAT_SNIFF_LINES
    unrecognised ones are passed over. "unknown" for binary files, for files
    that use up that window, and for files that end with only unrecognised
    entries. None when the file is missing/unreadable, empty, or holds only
    "skip" entries -- so claims() never disagrees with the parser.
    """
    from agentwatch.parser.logs import FormatSniffer, is_binary_file

    if is_binary_file(path):
        return "unknown"

    sniffer = FormatSniffer()
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json_loads(line)
                except (ValueError, RecursionError):  # as _parse_jsonl
                    continue
                if not isinstance(entry, dict):
                    continue
                fmt = sniffer.feed(entry)
                if fmt is not None:
                    return fmt
    except OSError:
        return None
    return sniffer.finish()
