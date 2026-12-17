"""Does the agentwatch Claude Code plugin's hook look installed? (read only)

`agentwatch guard` and `agentwatch notify` change settings that only the
plugin's hook reads, so they say whether that hook looks installed. Read
from each Claude Code config dir (``claude_config.config_dirs()``):
``plugins/installed_plugins.json`` (the plugin's id, ``agentwatch@<market>``),
``settings.json`` ``enabledPlugins`` (``false`` = turned off) and its
``hooks`` (an ``agentwatch hook`` command added by hand). Project-scope
settings are not read, so anything short of a positive match is "could not
confirm", never "not installed". Never raises. Stdlib only.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

PLUGIN = "agentwatch"
INSTALL = "/plugin install agentwatch@agentwatch"
_MAX_BYTES = 4 << 20  # a settings file larger than this is not read


def _load(path: Path) -> Any:
    """Parsed JSON, None when the file is absent; raises on any other problem."""
    try:
        if path.stat().st_size > _MAX_BYTES:
            raise ValueError("too large")
    except FileNotFoundError:
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _hook_commands(hooks: Any):
    """Every command string in a settings.json ``hooks`` value."""
    if not isinstance(hooks, dict):
        return
    for groups in hooks.values():
        for group in groups if isinstance(groups, list) else ():
            inner = group.get("hooks") if isinstance(group, dict) else None
            for h in inner if isinstance(inner, list) else ():
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    yield h["command"]


def _show(path: Path) -> str:
    try:
        return "~/" + path.relative_to(Path.home()).as_posix()
    except (ValueError, RuntimeError):
        return str(path)


def _ours(plugin_id: Any) -> bool:
    return isinstance(plugin_id, str) and plugin_id.split("@", 1)[0] == PLUGIN


def hook_status() -> str:
    """One line: whether the plugin's hook looks installed."""
    try:
        return _hook_status()
    except Exception:
        return "Claude Code hook: could not confirm (Claude Code settings unreadable)"


def _hook_status() -> str:
    from agentwatch.claude_config import config_dirs

    dirs = config_dirs()
    if not dirs:
        return f"Claude Code hook: could not confirm (no Claude Code config dir); {INSTALL}"
    unreadable: list[Path] = []
    for base in dirs:
        loaded = []
        for path in (base / "plugins" / "installed_plugins.json", base / "settings.json"):
            try:
                loaded.append(_load(path))
            except (OSError, ValueError):  # unreadable, too large or not JSON
                unreadable.append(path)
                loaded.append(None)
        installed, settings = loaded
        plugins = installed.get("plugins") if isinstance(installed, dict) else None
        ids = [p for p in (plugins if isinstance(plugins, dict) else ()) if _ours(p)]
        enabled = settings.get("enabledPlugins") if isinstance(settings, dict) else None
        enabled = enabled if isinstance(enabled, dict) else {}
        on = [p for p in ids if enabled.get(p) is not False]
        if on:
            return f"Claude Code hook: plugin {on[0]} installed ({_show(base)})"
        hooks = settings.get("hooks") if isinstance(settings, dict) else None
        if any("agentwatch hook" in c for c in _hook_commands(hooks)):
            return f"Claude Code hook: installed ({_show(base / 'settings.json')} hooks)"
        if ids:
            return (f"Claude Code hook: plugin {ids[0]} installed but turned off "
                    f"(enabledPlugins in {_show(base / 'settings.json')})")
    where = ", ".join(_show(d) for d in dirs)
    why = (f"could not read {_show(unreadable[0])}" if unreadable
           else f"no agentwatch plugin in {where}")
    return f"Claude Code hook: could not confirm ({why}); to install: {INSTALL}"


def path_warning() -> str | None:
    """The hook runs the `agentwatch` command: a warning when it is not on PATH."""
    try:
        if shutil.which("agentwatch") is None:
            return ("Warning: `agentwatch` is not on PATH, so the plugin's hook cannot run "
                    "(pipx install agentwatch-monitor)")
    except Exception:
        pass
    return None


def status_lines() -> list[str]:
    """`hook_status()`, plus the PATH warning when there is one."""
    warning = path_warning()
    return [hook_status(), *([warning] if warning else [])]
