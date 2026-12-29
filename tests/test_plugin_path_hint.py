"""The plugin without `agentwatch` on PATH says so (QA sweep C bug 3), and
`guard` / `notify` say whether the plugin's hook looks installed."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest
from click.testing import CliRunner

from agentwatch import claude_plugin
from agentwatch.cli import cli

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin"
HOOKS = json.loads((PLUGIN / "hooks" / "hooks.json").read_text("utf-8"))["hooks"]


def test_tool_hooks_unchanged_and_session_start_is_synchronous():
    # The tool hooks must stay a bare `agentwatch hook; exit 0` (Git Bash and
    # PowerShell both parse it); only SessionStart runs the hint script.
    for event in ("PreToolUse", "PostToolUse", "PostToolUseFailure", "Notification", "Stop"):
        assert HOOKS[event][0]["hooks"][0]["command"] == "agentwatch hook; exit 0"
    (group,) = HOOKS["SessionStart"]
    (h,) = group["hooks"]
    assert h["command"] == 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/path-hint.sh"; exit 0'
    assert "async" not in h  # an async hook's systemMessage is never shown
    assert (PLUGIN / "hooks" / "path-hint.sh").is_file()


# --- the SessionStart script ----------------------------------------------

needs_sh = pytest.mark.skipif(
    os.name != "posix" or not all(map(shutil.which, ("sh", "bash", "date", "cat", "mkdir"))),
    reason="POSIX sh and coreutils")


def _bin(tmp_path: Path, with_agentwatch: bool) -> Path:
    """A PATH dir with sh and the tools the script uses, and maybe a fake agentwatch."""
    d = tmp_path / ("bin-aw" if with_agentwatch else "bin")
    d.mkdir(exist_ok=True)
    for tool in ("sh", "date", "cat", "mkdir"):
        if not (d / tool).exists():
            (d / tool).symlink_to(shutil.which(tool))
    if with_agentwatch:
        (d / "agentwatch").write_text("#!/bin/sh\nexit 0\n")
        (d / "agentwatch").chmod(0o755)
    return d


def _run(shell: str, path: Path, data: Path | None) -> subprocess.CompletedProcess:
    env = {"PATH": str(path), "CLAUDE_PLUGIN_ROOT": str(PLUGIN)}
    if data is not None:
        env["CLAUDE_PLUGIN_DATA"] = str(data)
    command = HOOKS["SessionStart"][0]["hooks"][0]["command"]
    return subprocess.run([shutil.which(shell), "-c", command], env=env,
                          capture_output=True, text=True, timeout=30)


@needs_sh
@pytest.mark.parametrize("shell", ["sh", "bash"])
def test_hint_once_a_day_when_agentwatch_missing(tmp_path, shell):
    data = tmp_path / "plugin-data" / "agentwatch-agentwatch"  # not created yet
    first = _run(shell, _bin(tmp_path, False), data)
    assert first.returncode == 0 and first.stderr == ""
    message = json.loads(first.stdout)["systemMessage"]  # exactly one JSON object
    assert "not on PATH" in message and "pipx install agentwatch-monitor" in message
    assert (data / "path-hint").read_text().strip() == date.today().isoformat()
    again = _run(shell, _bin(tmp_path, False), data)
    assert (again.returncode, again.stdout) == (0, "")

    (data / "path-hint").write_text("2000-01-01\n")  # another day: shown again
    assert "systemMessage" in _run(shell, _bin(tmp_path, False), data).stdout


@needs_sh
@pytest.mark.parametrize("shell", ["sh", "bash"])
def test_silent_when_agentwatch_on_path(tmp_path, shell):
    data = tmp_path / "data"
    res = _run(shell, _bin(tmp_path, True), data)
    assert (res.returncode, res.stdout, res.stderr) == (0, "", "")
    assert not data.exists()


@needs_sh
def test_silent_without_plugin_data_or_a_writable_marker(tmp_path):
    res = _run("sh", _bin(tmp_path, False), None)
    assert (res.returncode, res.stdout) == (0, "")
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("running as root: the dir stays writable")
        res = _run("sh", _bin(tmp_path, False), ro)
        assert (res.returncode, res.stdout, res.stderr) == (0, "", "")
    finally:
        ro.chmod(0o700)


@needs_sh
def test_no_sh_on_path_is_a_silent_exit_0(tmp_path):
    """What PowerShell without Git Bash amounts to: `sh` not found, `exit 0`."""
    empty = tmp_path / "empty"
    empty.mkdir()
    env = {"PATH": str(empty), "CLAUDE_PLUGIN_ROOT": str(PLUGIN),
           "CLAUDE_PLUGIN_DATA": str(tmp_path / "d")}
    command = HOOKS["SessionStart"][0]["hooks"][0]["command"]
    res = subprocess.run([shutil.which("sh"), "-c", command], env=env,
                         capture_output=True, text=True, timeout=30)
    assert (res.returncode, res.stdout) == (0, "")


# --- `guard` / `notify`: does the hook look installed? ----------------------

@pytest.fixture
def claude_dir(tmp_path, monkeypatch):
    """An empty Claude Code config dir as the only one; user state in tmp;
    the current folder an empty project, tmp/proj."""
    home = tmp_path / "home"
    home.mkdir()
    (tmp_path / "proj").mkdir()
    monkeypatch.chdir(tmp_path / "proj")
    for var in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    config = home / ".claude"
    (config / "plugins").mkdir(parents=True)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    return config


def _put(path: Path, data) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _install(config: Path, enabled=True) -> None:
    _put(config / "plugins" / "installed_plugins.json", {"version": 2, "plugins": {
        "other@x": [{"scope": "user", "installPath": "/p"}],
        "agentwatch@agentwatch": [{"scope": "user", "installPath": "/q", "version": "0.2.2"}],
    }})
    if enabled is not None:
        _put(config / "settings.json", {"enabledPlugins": {"agentwatch@agentwatch": enabled}})


def test_status_installed(claude_dir):
    _install(claude_dir)
    assert claude_plugin.hook_status() == (
        "Claude Code hook: plugin agentwatch@agentwatch installed (~/.claude)")


def test_status_installed_with_no_enabled_entry(claude_dir):
    _install(claude_dir, enabled=None)
    assert "installed (~/.claude)" in claude_plugin.hook_status()


def test_status_turned_off(claude_dir):
    _install(claude_dir, enabled=False)
    assert "installed but turned off" in claude_plugin.hook_status()


def test_status_hook_added_by_hand(claude_dir):
    _put(claude_dir / "settings.json", {"hooks": {"PreToolUse": [
        {"hooks": [{"type": "command", "command": "agentwatch hook"}]}]}})
    assert claude_plugin.hook_status() == (
        "Claude Code hook: installed (~/.claude/settings.json hooks)")


def test_status_not_found_is_could_not_confirm(claude_dir):
    _put(claude_dir / "plugins" / "installed_plugins.json", {"plugins": {"other@x": []}})
    status = claude_plugin.hook_status()
    assert status.startswith("Claude Code hook: could not confirm (no agentwatch plugin")
    assert "/plugin install agentwatch@agentwatch" in status


@pytest.mark.parametrize("content", ["{oops", "[1, 2]", "null", '{"plugins": "x"}'])
def test_status_bad_files_never_raise(claude_dir, content):
    (claude_dir / "plugins" / "installed_plugins.json").write_text(content, encoding="utf-8")
    (claude_dir / "settings.json").write_text(content, encoding="utf-8")
    status = claude_plugin.hook_status()
    assert status.startswith("Claude Code hook: could not confirm")
    if content == "{oops":  # not JSON: the file is named
        assert "could not read ~/.claude/plugins/installed_plugins.json" in status


def test_status_malformed_settings_named_but_plugin_still_found(claude_dir):
    _install(claude_dir, enabled=None)
    (claude_dir / "settings.json").write_text("{oops", encoding="utf-8")
    # It could hold disableAllHooks or enabledPlugins false: not confirmed.
    assert claude_plugin.hook_status() == (
        "Claude Code hook: could not confirm (plugin agentwatch@agentwatch installed "
        "(~/.claude), but could not read ~/.claude/settings.json)")
    (claude_dir / "plugins" / "installed_plugins.json").write_text("{oops", encoding="utf-8")
    status = claude_plugin.hook_status()
    assert "could not read ~/.claude/plugins/installed_plugins.json" in status
    assert "unreadable" not in status


def test_status_any_error_is_could_not_confirm(claude_dir, monkeypatch):
    def boom():
        raise RuntimeError("x")

    monkeypatch.setattr("agentwatch.claude_config.config_dirs", boom)
    assert claude_plugin.hook_status().startswith("Claude Code hook: could not confirm")


def _entries(config: Path, *entries) -> None:
    _put(config / "plugins" / "installed_plugins.json",
         {"version": 2, "plugins": {"agentwatch@agentwatch": list(entries)}})


HAND_HOOK = {"hooks": {"PreToolUse": [
    {"hooks": [{"type": "command", "command": "agentwatch hook"}]}]}}


@pytest.mark.parametrize("scope", ["project", "local"])
def test_status_project_install_elsewhere_is_could_not_confirm(claude_dir, scope):
    """Round-2 L2: an install for another project said "installed"."""
    _entries(claude_dir, {"scope": scope, "projectPath": "/home/u/otherproj"})
    status = claude_plugin.hook_status()
    assert status.startswith("Claude Code hook: could not confirm (agentwatch@agentwatch "
                             f"installed with {scope} scope for /home/u/otherproj, not this "
                             "folder)")


@pytest.mark.parametrize("scope", ["project", "local"])
def test_status_project_install_here(claude_dir, scope):
    _entries(claude_dir, {"scope": scope, "projectPath": "/home/u/otherproj"},
             {"scope": scope, "projectPath": str(Path.cwd())})
    assert claude_plugin.hook_status() == (
        "Claude Code hook: plugin agentwatch@agentwatch installed (~/.claude)")


@pytest.mark.parametrize("where", [".", "proj", "./"])
def test_status_relative_project_path_is_could_not_confirm(claude_dir, where):
    """A relative projectPath names no folder: never "installed" from cwd."""
    _entries(claude_dir, {"scope": "project", "projectPath": where})
    status = claude_plugin.hook_status()
    assert status.startswith("Claude Code hook: could not confirm (agentwatch@agentwatch "
                             "installed with project scope for ")


@pytest.mark.parametrize("plugins", [
    {"agentwatch@agentwatch": [{"installPath": "/q"}]},  # no scope
    {"agentwatch@agentwatch": [{"scope": "galaxy"}]},
    {"agentwatch@agentwatch": {"installPath": "/q"}},  # not a list of installs
])
def test_status_unknown_scope_is_could_not_confirm(claude_dir, plugins):
    _put(claude_dir / "plugins" / "installed_plugins.json", {"version": 2, "plugins": plugins})
    assert "could not confirm (agentwatch@agentwatch an install of unknown scope)" in (
        claude_plugin.hook_status())


def test_status_disable_all_hooks(claude_dir):
    """Round-2 L2: disableAllHooks with the hook added by hand said "installed"."""
    _put(claude_dir / "settings.json", {"disableAllHooks": True, **HAND_HOOK})
    assert claude_plugin.hook_status() == (
        "Claude Code hook: hooks disabled (disableAllHooks in ~/.claude/settings.json)")
    _install(claude_dir)
    _put(claude_dir / "settings.json", {"disableAllHooks": True})
    assert "hooks disabled" in claude_plugin.hook_status()


def test_status_project_settings_override_user(claude_dir):
    _install(claude_dir)
    project = Path.cwd() / ".claude"
    project.mkdir()
    _put(project / "settings.json", {"disableAllHooks": True})
    assert claude_plugin.hook_status() == (
        "Claude Code hook: hooks disabled (disableAllHooks in "
        f"{project / 'settings.json'})")
    _put(project / "settings.local.json", {"disableAllHooks": False})  # local wins
    assert "plugin agentwatch@agentwatch installed" in claude_plugin.hook_status()
    _put(project / "settings.json", {"enabledPlugins": {"agentwatch@agentwatch": False}})
    assert "installed but turned off" in claude_plugin.hook_status()
    (project / "settings.local.json").write_text("{oops", encoding="utf-8")
    _put(project / "settings.json", HAND_HOOK)
    assert claude_plugin.hook_status().startswith("Claude Code hook: could not confirm")


def test_status_hook_added_by_hand_in_project_settings(claude_dir):
    project = Path.cwd() / ".claude"
    project.mkdir()
    _put(project / "settings.local.json", HAND_HOOK)
    assert claude_plugin.hook_status() == (
        f"Claude Code hook: installed ({project / 'settings.local.json'} hooks)")


def test_path_warning(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert "not on PATH" in claude_plugin.path_warning()
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/agentwatch")
    assert claude_plugin.path_warning() is None


def test_guard_on_and_status_show_the_hook_off_does_not(claude_dir):
    _install(claude_dir)
    runner = CliRunner()
    for args in (["guard"], ["guard", "on"], ["guard", "status"]):
        res = runner.invoke(cli, args)
        assert res.exit_code == 0 and "plugin agentwatch@agentwatch installed" in res.output
    res = runner.invoke(cli, ["guard", "off"])
    assert res.exit_code == 0 and "Claude Code hook" not in res.output


def test_notify_on_and_status_show_the_hook_off_does_not(claude_dir):
    runner = CliRunner()
    res = runner.invoke(cli, ["notify", "status"])  # off: still says where the hook is
    assert res.exit_code == 0 and "Claude Code hook: could not confirm" in res.output
    res = runner.invoke(cli, ["notify", "on"])
    assert res.exit_code == 0 and "Claude Code hook: could not confirm" in res.output
    res = runner.invoke(cli, ["notify", "off"])
    assert res.output.strip() == "agentwatch notify: off"


def test_cli_never_fails_on_a_broken_check(claude_dir, monkeypatch):
    monkeypatch.setattr(claude_plugin, "_hook_status", lambda: 1 / 0)
    res = CliRunner().invoke(cli, ["guard", "status"])
    assert res.exit_code == 0 and "could not confirm" in res.output
