"""Log parsing utilities for AI agent monitoring.

Every public name loads on first access (PEP 562): `agentwatch.parser.logs`
and `.models` are on the hook's path (`agentwatch hook`, run on every Claude
Code tool call), and an eager import here pulled in the watchers (asyncio,
watchfiles, psutil via the agent adapters) and the Cursor reader (sqlite3).
"""

_EXPORTS = {
    "agentwatch.parser.aider": (
        "AiderSession",
        "parse_aider_analytics",
        "parse_aider_log",
        "parse_aider_markdown",
        "parse_aider_sessions",
    ),
    "agentwatch.parser.codex": ("CodexParser", "classify_codex_tool"),
    "agentwatch.parser.cursor_source": (
        "bubble_to_action",
        "classify_cursor_tool",
        "fetch_bubbles",
        "fetch_checkpoint",
        "fetch_composer_headers",
        "open_readonly",
        "parse_cursor_session",
        "select_latest_agent_composer",
    ),
    "agentwatch.parser.logs": (
        "SENSITIVE_PATH_REGEX",
        "find_latest_session",
        "find_log_files",
        "is_sensitive_path",
        "parse_file",
    ),
    "agentwatch.parser.models": ("Action", "ActionBuffer", "SessionStats", "ToolType"),
    "agentwatch.parser.watcher": (
        "AiderLogWatcher",
        "CursorWatcher",
        "LogWatcher",
        "MultiLogWatcher",
    ),
    # Discovery re-exports, for convenience. cursor_discovery imports
    # parser.cursor_source, so an eager import here would also be circular.
    "agentwatch.discovery": ("AgentProcess", "find_running_agents"),
    "agentwatch.cursor_discovery": ("find_cursor_agents",),
}
_MODULE_OF = {name: module for module, names in _EXPORTS.items() for name in names}


def __getattr__(name: str):
    import importlib

    module = _MODULE_OF.get(name)
    if module is not None:
        value = getattr(importlib.import_module(module), name)
        if not module.startswith("agentwatch.parser."):
            # Discovery names stayed unbound before: tests patch them at
            # their own module, and a cached copy here would hide that.
            return value
        globals()[name] = value
        return value
    if not name.startswith("_"):
        # A submodule (parser.watcher, .aider, ...): the eager imports used to
        # make these attributes as a side effect.
        try:
            return importlib.import_module(f"{__name__}.{name}")
        except ModuleNotFoundError as e:
            if e.name != f"{__name__}.{name}":
                raise
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_MODULE_OF))


__all__ = [
    "Action",
    "ActionBuffer",
    "SessionStats",
    "ToolType",
    "CodexParser",
    "classify_codex_tool",
    "AiderLogWatcher",
    "CursorWatcher",
    "bubble_to_action",
    "classify_cursor_tool",
    "fetch_bubbles",
    "fetch_checkpoint",
    "fetch_composer_headers",
    "open_readonly",
    "parse_cursor_session",
    "select_latest_agent_composer",
    "LogWatcher",
    "MultiLogWatcher",
    "find_latest_session",
    "find_log_files",
    "is_sensitive_path",
    "parse_file",
    "AiderSession",
    "parse_aider_analytics",
    "parse_aider_log",
    "parse_aider_markdown",
    "parse_aider_sessions",
    "SENSITIVE_PATH_REGEX",
    "AgentProcess",
    "find_running_agents",
    "find_cursor_agents",
]
