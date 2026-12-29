"""Does the agentwatch Claude Code plugin's hook look installed? (read only)

`agentwatch guard` and `agentwatch notify` change settings that only the
plugin's hook reads, so they say whether that hook looks installed for a
Claude Code session started in the current folder. Read from each Claude Code
config dir (``claude_config.config_dirs()``): ``plugins/installed_plugins.json``
(the plugin's id, ``agentwatch@<market>``; an entry counts when its scope is
``user``, or ``project`` / ``local`` with an absolute ``projectPath`` naming
this folder) and
``settings.json``; plus this folder's ``.claude/settings.json`` and
``.claude/settings.local.json``. From the settings: ``enabledPlugins``
(``false`` = turned off), ``disableAllHooks`` (``true`` = hooks disabled) and
``hooks`` (an ``agentwatch hook`` command added by hand), local over project
over user. Managed settings are not read, so anything short of a positive
match (an install for another project, an unknown scope, an unreadable
settings file) is "could not confirm", never "not installed". Never raises.
Stdlib only.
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


def _cwd() -> Path | None:
    try:
        return Path.cwd().resolve()
    except (OSError, RuntimeError):
        return None


def _same_dir(path: Any, cwd: Path | None) -> bool:
    """*path* is absolute and names *cwd* (a relative one names no folder)."""
    if cwd is None or not isinstance(path, str) or not path:
        return False
    try:
        path = Path(path).expanduser()
        return path.is_absolute() and path.resolve() == cwd
    except (OSError, RuntimeError, ValueError):
        return False


def _layered(layers: list[tuple[Path, Any]], get) -> tuple[Any, Path | None]:
    """The first explicit bool *get* finds, highest-precedence layer first."""
    for path, settings in layers:
        value = get(settings) if isinstance(settings, dict) else None
        if isinstance(value, bool):
            return value, path
    return None, None


def _scopes(entries: Any, cwd: Path | None) -> tuple[bool, list[str]]:
    """(installed for this folder, why not when not: one reason per entry)."""
    if not isinstance(entries, list):
        return False, ["an install of unknown scope"]
    why = []
    for entry in entries:
        scope = entry.get("scope") if isinstance(entry, dict) else None
        if scope == "user":
            return True, []
        if scope in ("project", "local"):
            if _same_dir(entry.get("projectPath"), cwd):
                return True, []
            where = entry.get("projectPath")
            where = _show(Path(where)) if isinstance(where, str) and where else "?"
            why.append(f"installed with {scope} scope for {where}, not this folder")
        else:
            why.append("an install of unknown scope")
    return False, why or ["no install entry"]


def _hook_status() -> str:
    from agentwatch.claude_config import config_dirs

    dirs = config_dirs()
    if not dirs:
        return f"Claude Code hook: could not confirm (no Claude Code config dir); {INSTALL}"
    cwd = _cwd()
    unreadable: list[Path] = []

    def read(path: Path) -> Any:
        try:
            return _load(path)
        except (OSError, ValueError):  # unreadable, too large or not JSON
            unreadable.append(path)
            return None

    # This folder's local and project settings (highest precedence first),
    # read once: they apply whichever config dir Claude Code uses.
    project = ([] if cwd is None else
               [(path, read(path)) for path in (cwd / ".claude" / "settings.local.json",
                                                cwd / ".claude" / "settings.json")])
    reasons: list[str] = []
    for base in dirs:
        installed = read(base / "plugins" / "installed_plugins.json")
        layers = [*project, (base / "settings.json", read(base / "settings.json"))]
        plugins = installed.get("plugins") if isinstance(installed, dict) else None
        here = []
        for plugin_id in [p for p in (plugins if isinstance(plugins, dict) else ()) if _ours(p)]:
            ok, why = _scopes(plugins[plugin_id], cwd)
            if ok:
                here.append(plugin_id)
            reasons += [f"{plugin_id} {w}" for w in why]
        hooks_in = next((path for path, st in layers if isinstance(st, dict) and any(
            "agentwatch hook" in c for c in _hook_commands(st.get("hooks")))), None)
        if not here and hooks_in is None:
            continue
        disabled, where = _layered(layers, lambda st: st.get("disableAllHooks"))
        if disabled:
            return f"Claude Code hook: hooks disabled (disableAllHooks in {_show(where)})"

        def enabled(plugin_id: str, layers=layers) -> tuple[Any, Path | None]:
            def get(st: dict) -> Any:
                flags = st.get("enabledPlugins")
                return flags.get(plugin_id) if isinstance(flags, dict) else None
            return _layered(layers, get)

        on = [p for p in here if enabled(p)[0] is not False]
        if on:
            what = f"plugin {on[0]} installed ({_show(base)})"
        elif hooks_in is not None:
            what = f"installed ({_show(hooks_in)} hooks)"
        else:
            what = None
        # A settings file we could not read may turn the hooks off.
        blind = [p for p, _ in layers if p in unreadable]
        if what and blind:
            return (f"Claude Code hook: could not confirm ({what}, but could not read "
                    f"{_show(blind[0])})")
        if what:
            return f"Claude Code hook: {what}"
        return (f"Claude Code hook: plugin {here[0]} installed but turned off "
                f"(enabledPlugins in {_show(enabled(here[0])[1])})")
    where = ", ".join(_show(d) for d in dirs)
    why = (f"could not read {_show(unreadable[0])}" if unreadable
           else "; ".join(dict.fromkeys(reasons)) if reasons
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
