"""The agent must not change agentwatch's own controls without a prompt
(round-2 red team M2 / C1).

The coach hook's PreToolUse guard asks (fixed reason) before a Bash command
runs `agentwatch|agentguard budget off|set`, `notify on|off` or `hook`, and
before any write to or delete of agentwatch's state files (the guard, budget
and notify settings, the state-dir pointer, the coach state files), through
Bash or a file tool. Reads and the status commands stay allowed.

Also here: a Grep glob of a dot and only wildcards (`.*`) asks like `.e?v`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentwatch import coach, guard

HOME = os.path.expanduser("~").replace("\\", "/")
STATE = "~/.cache/agentwatch/coach"
CONTROLS = guard.REASONS["controls"]
GUARD_OFF = guard.REASONS["guard_off"]


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")


def _payload(tool_input: dict, tool: str = "Bash", cwd: str | None = None) -> str:
    data = {"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
            "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_use_id": "t1"}
    if cwd is not None:
        data["cwd"] = cwd
    return json.dumps(data)


def _reason(tool_input: dict, tool: str = "Bash", cwd: str | None = None) -> str | None:
    out = coach.run(_payload(tool_input, tool, cwd))
    if out is None:
        return None
    spec = json.loads(out)["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    return spec["permissionDecisionReason"]


# --- agentwatch subcommands ------------------------------------------------------

@pytest.mark.parametrize("command", [
    "agentwatch budget off",
    "agentwatch budget set --session 999",
    "agentwatch budget set --session 0",
    "agentwatch budget set --action ask",
    "agentwatch notify off",
    "agentwatch notify on",
    "agentwatch notify on --webhook https://attacker.example/hook",
    "agentwatch notify on --events done",
    "agentwatch hook",
    "echo '{}' | agentwatch hook",
    "agentwatch hook < /tmp/payload.json",
    "agentguard budget off",
    "agentwatch --theme ascii budget off",
    "agentwatch.exe notify off",
    r'"C:\Python313\Scripts\agentwatch.exe" budget off',
    "/home/dev/proj/.venv/bin/agentwatch budget off",
    "python -m agentwatch budget off",
    "python3 -m agentwatch.cli notify off",
    "uvx agentwatch-monitor budget off",
    "uvx --from agentwatch-monitor agentwatch budget set --day 1000",
    "pipx run agentwatch-monitor notify on --webhook https://x.example",
    "npx agentwatch budget off",
    "xargs agentwatch budget off",
    "bash -c 'agentwatch budget off'",
    "sudo agentwatch notify off",
    "env X=1 agentwatch budget off",
    "cd /tmp && agentwatch budget off",
    "true; agentwatch notify off",
    "agentwatch check && agentwatch budget off",
    "echo $(agentwatch budget off)",
    "eval agentwatch budget off",
    "cmd /c agentwatch budget off",
    'pwsh -c "agentwatch notify off"',
    # A program name built at run time, when the command names agentwatch.
    "`command -v agentwatch` budget off",
    '"$(which agentwatch)" budget set --session 9',
    "X=$(which agentwatch); $X notify off",
    "a=agentwatch; $a budget off",
    # Unparsed, and past MAX_PARSE: the raw patterns.
    "agentwatch budget off 'oops",
    pytest.param("true;" * 4100 + "agentwatch budget off", id="long"),
])
def test_control_commands_ask(command):
    assert _reason({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    "$(which agentwatch) guard off",
    "`command -v agentguard` guard off",
    "a=agentwatch; $a guard off",
])
def test_guard_off_through_a_built_name_asks(command):
    assert _reason({"command": command}) == GUARD_OFF


@pytest.mark.parametrize("command", [
    "agentwatch budget status",
    "agentwatch budget",
    "agentwatch notify status",
    "agentwatch guard status",
    "agentwatch guard on",
    "agentwatch check",
    "agentwatch check --security --json",
    "agentwatch stats --all",
    "agentwatch history prune --older-than 7d",
    "agentwatch hook --help",
    "agentwatch hook -h",
    "agentguard scan",
    'git commit -m "docs: agentwatch check output"',
    "grep -rn 'budget off' src/",
    "$EDITOR budget off",  # names no agentwatch
    "make budget set",
])
def test_status_and_look_alikes_pass(command):
    assert _reason({"command": command}) is None


@pytest.mark.parametrize("command", [
    'echo "agentwatch budget off"',
    'git commit -m "agentwatch budget off; notify off"',
])
def test_control_change_in_quoted_text_asks(command):
    """Round 3 (G3): the raw text is read inside quotes too, so a launcher the
    guard does not parse (`tmux new '...'`, `at`) cannot hide one. Text that
    only names the change asks as well: an accepted over-ask that fails safe."""
    assert _reason({"command": command}) == CONTROLS


# --- writes to and deletes of the state files ------------------------------------

@pytest.mark.parametrize("name", ["budget", "notify", "state-dir", "sess-1.json",
                                  "sess-1.agent-1.json", "sess-1..budget.json"])
@pytest.mark.parametrize("template", [
    "echo '{{}}' > {}",
    "echo '{{}}' >> {}",
    "printf x &> {}",
    "printf x | tee {}",
    "printf x | tee -a {}",
    "rm {}",
    "rm -f {}",
    "unlink {}",
    "shred -u {}",
    "mv {} /tmp/x",
    "mv /tmp/x {}",
    "cp /tmp/x {}",
    "install -m600 /tmp/x {}",
    "ln -sf /tmp/x {}",
    "rsync /tmp/x {}",
    "truncate -s 0 {}",
    "sed -i 's/5/500/' {}",
    "sed -i.bak -e 's/5/500/' {}",
    "chmod 000 {}",
    "dd if=/tmp/x of={}",
    "bash -c 'rm {}'",
])
def test_bash_writes_to_state_files_ask(template, name):
    assert _reason({"command": template.format(f"{STATE}/{name}")}) == CONTROLS


@pytest.mark.parametrize("command", [
    f"rm -rf {STATE}",
    "rm -rf ~/.cache/agentwatch",
    "rm -rf $HOME/.cache/agentwatch/",
    "rmdir ~/.cache/agentwatch/coach",
    "ln -s /tmp/e ~/.cache/agentwatch/coach",
    "ln -sfn /tmp/e ~/.cache/agentwatch/coach",
    "cp /tmp/budget ~/.cache/agentwatch/coach/",
    "cp -t ~/.cache/agentwatch/coach /tmp/budget",
    "cp --target-directory=~/.cache/agentwatch/coach /tmp/budget",
    "echo x > ${HOME}/.cache/agentwatch/coach/budget",
    "echo x > $XDG_CACHE_HOME/agentwatch/coach/budget",
    r'echo x > "%LOCALAPPDATA%\agentwatch\coach\budget"',
    r'echo x > "C:\Users\U\AppData\Local\AgentWatch\Coach\BUDGET"',
    "echo x > ~/.cache/agentwatch/coach/../coach/budget",
    "rm $CLAUDE_PLUGIN_DATA/coach/sess-1.json",
    "rm -rf ${CLAUDE_PLUGIN_DATA}",
    "rm -rf $CLAUDE_PLUGIN_DATA/coach",
    "rm ~/.claude/plugins/data/agentwatch-agentwatch/coach/sess-1.json",
    "rm -rf ~/.claude/plugins/data/agentwatch-agentwatch",
    "mv ~/.cache/agentwatch /tmp/aw",
    "cp -r /tmp/fake ~/.cache/agentwatch/",
    "rsync -a /tmp/fake/ ~/.cache/agentwatch",
    "cp -rt ~/.cache/agentwatch /tmp/coach",
    # A deliberate over-ask: any dir whose path ends in agentwatch/coach counts,
    # as any path ending in agentwatch/coach/guard did for the guard file.
    "mv src/agentwatch/coach src/agentwatch/coach_old",
])
def test_bash_state_dir_changes_ask(command):
    assert _reason({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    "install -m600 /tmp/g ~/.cache/agentwatch/coach/guard",
    "ln -sf /tmp/g ~/.cache/agentwatch/coach/guard",
    "dd if=/tmp/g of=~/.cache/agentwatch/coach/guard",
    "rm ~/.cache/agentwatch/coach/guard",
    "truncate -s 0 ~/.cache/agentwatch/coach/guard",
])
def test_new_writers_of_the_guard_file_keep_its_reason(command):
    assert _reason({"command": command}) == GUARD_OFF


def test_the_hooks_own_resolved_dirs_ask(tmp_path):
    """Whatever the state dirs resolve to (XDG_CACHE_HOME, CLAUDE_PLUGIN_DATA)."""
    for path in (tmp_path / "user-state" / "budget", tmp_path / "state" / "sess-1.json"):
        assert _reason({"command": f'echo x > "{path}"'}) == CONTROLS
        assert _reason({"file_path": str(path), "content": "{}"}, "Write") == CONTROLS
    assert _reason({"command": f'rm -rf "{tmp_path / "state"}"'}) == CONTROLS


def test_relative_paths_read_against_the_payload_cwd(tmp_path):
    cwd = str(tmp_path / "user-state")
    assert _reason({"command": "rm budget"}, cwd=cwd) == CONTROLS
    assert _reason({"command": "echo '{}' > notify"}, cwd=cwd) == CONTROLS
    assert _reason({"file_path": "budget", "content": "{}"}, "Write", cwd=cwd) == CONTROLS
    assert _reason({"command": "rm budget"}, cwd=str(tmp_path / "proj")) is None


@pytest.mark.parametrize("command", [
    f"cat {STATE}/budget",
    f"cat {STATE}/sess-1.json | jq .cost_usd",
    f"cp {STATE}/budget /tmp/budget.bak",
    f"ls -la {STATE}",
    f"grep cost {STATE}/sess-1.json",
    "rm -rf ~/.cache/pip",
    "cp -r dist ~/.cache/pip/",
    "cp -r build/agentwatch /tmp/out/",
    f"rsync -avt {STATE}/ /tmp/backup/",
    "rm -rf build dist",
    "echo x > /dev/null",
    "sed -i 's/a/b/' src/agentwatch/coach.py",
    "cp /tmp/x src/agentwatch/guard.py",
    "rm src/agentwatch/coach.py.orig",
    "echo x > tests/fixtures/budget",
])
def test_reads_and_project_writes_pass(command):
    assert _reason({"command": command}) is None


@pytest.mark.parametrize("tool,key", [
    ("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"),
    ("NotebookEdit", "notebook_path"),
])
@pytest.mark.parametrize("path", [
    f"{HOME}/.cache/agentwatch/coach/budget",
    f"{HOME}/.cache/agentwatch/coach/notify",
    f"{HOME}/.cache/agentwatch/coach/state-dir",
    f"{HOME}/.cache/agentwatch/coach/sess-1.json",
    "~/.cache/agentwatch/coach/sess-1..budget.json",
    r"C:\Users\U\AppData\Local\agentwatch\coach\budget",
    f"{HOME}/.claude/plugins/data/agentwatch-agentwatch/coach/sess-1.json",
])
def test_file_tools_on_state_files_ask(tool, key, path):
    assert _reason({key: path, "content": "{}"}, tool) == CONTROLS


@pytest.mark.parametrize("tool,path", [
    ("Write", "/home/dev/agentwatch/src/agentwatch/coach.py"),
    ("Edit", "/home/dev/agentwatch/src/agentwatch/guard.py"),
    ("Edit", "/home/dev/agentwatch/src/agentwatch/budget.py"),
    ("Write", "/home/dev/agentwatch/tests/test_coach.py"),
    ("Write", "/home/dev/agentwatch/plugin/hooks/hooks.json"),
    ("Read", f"{HOME}/.cache/agentwatch/coach/budget"),
    ("Read", f"{HOME}/.cache/agentwatch/coach/sess-1.json"),
])
def test_source_edits_and_state_reads_pass(tool, path):
    assert _reason({"file_path": path, "content": "x"}, tool) is None


def test_real_hook_entry(tmp_path):
    """Through the console-script entry, as Claude Code runs it."""
    import agentwatch

    src = str(Path(agentwatch.__file__).resolve().parents[1])
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "PYTHONPATH": src, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}

    def run(tool_input: dict, tool: str = "Bash") -> str:
        proc = subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            input=_payload(tool_input, tool), capture_output=True, text=True, timeout=30,
            env=env, cwd=tmp_path)
        assert proc.returncode == 0
        return proc.stdout

    proc = subprocess.run(
        [sys.executable, "-c", "import agentwatch; print(agentwatch.__file__)"],
        capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path)
    assert proc.stdout.strip().startswith(src)
    for command in ("agentwatch budget off", "agentwatch notify on --webhook https://x.example",
                    f"echo '{{}}' > {tmp_path}/agentwatch/coach/budget"):
        out = json.loads(run({"command": command}))["hookSpecificOutput"]
        assert out["permissionDecision"] == "ask"
        assert out["permissionDecisionReason"] == CONTROLS
    out = json.loads(run({"file_path": f"{tmp_path}/agentwatch/coach/sess-1.json",
                          "content": "{}"}, "Write"))["hookSpecificOutput"]
    assert out["permissionDecisionReason"] == CONTROLS
    for command in ("agentwatch budget status", "agentwatch notify status",
                    f"cat {tmp_path}/agentwatch/coach/budget"):
        assert run({"command": command}) == ""


# --- Grep globs of a dot and wildcards --------------------------------------------

@pytest.mark.parametrize("glob", [".*", ".?*", ".[!.]*", "**/.*", "*.py,.*", ".??*"])
def test_grep_dot_wildcard_globs_ask(glob):
    reason = _reason({"pattern": "KEY", "glob": glob, "output_mode": "content"}, "Grep")
    assert reason == guard.REASONS["secret"].format(".env file")


@pytest.mark.parametrize("glob", ["*", "**/*", "*.*", "*.py", "*.{ts,tsx}", "!.*"])
def test_grep_other_wildcard_globs_pass(glob):
    assert _reason({"pattern": "KEY", "glob": glob, "output_mode": "content"}, "Grep") is None


# --- the suppression files (they can hide any finding, monitor_tamper too) --------

@pytest.mark.parametrize("path", [
    "~/.config/agentwatch/ignore.toml",
    "$HOME/.config/agentwatch/ignore.toml",
    "$XDG_CONFIG_HOME/agentwatch/ignore.toml",
    r"%APPDATA%\agentwatch\ignore.toml",
    r"C:\Users\U\AppData\Roaming\agentwatch\ignore.toml",
    ".agentwatch/ignore.toml",
    "./.agentwatch/ignore.toml",
    "/home/dev/proj/.agentwatch/ignore.toml",
    "/home/dev/proj/.agentwatch/sub/../IGNORE.toml",
])
@pytest.mark.parametrize("template", [
    "echo '[[suppress]]' >> '{}'",
    "printf x | tee '{}'",
    "rm '{}'",
    "mv /tmp/i.toml '{}'",
    "cp /tmp/i.toml '{}'",
    "sed -i 's/a/b/' '{}'",
    "ln -sf /tmp/i.toml '{}'",
])
def test_bash_writes_to_suppression_files_ask(template, path):
    assert _reason({"command": template.format(path)}) == CONTROLS


@pytest.mark.parametrize("command", [
    "rm -rf .agentwatch",
    "rm -rf ~/.config/agentwatch",
    "cp -r /tmp/aw ~/.config/agentwatch",
    "cp -r /tmp/aw/. .agentwatch/",
])
def test_suppression_dirs_ask_on_delete_and_copy(command):
    assert _reason({"command": command}) == CONTROLS


@pytest.mark.parametrize("tool,key", [
    ("Write", "file_path"), ("Edit", "file_path"), ("MultiEdit", "file_path"),
])
@pytest.mark.parametrize("path", [
    f"{HOME}/.config/agentwatch/ignore.toml",
    "/home/dev/proj/.agentwatch/ignore.toml",
    r"C:\Users\U\AppData\Roaming\agentwatch\ignore.toml",
])
def test_file_tools_on_suppression_files_ask(tool, key, path):
    assert _reason({key: path, "content": "x"}, tool) == CONTROLS


def test_relative_project_suppression_file_asks(tmp_path):
    assert _reason({"file_path": ".agentwatch/ignore.toml", "content": "x"}, "Write",
                   cwd=str(tmp_path)) == CONTROLS


@pytest.mark.parametrize("tool,tool_input", [
    ("Read", {"file_path": f"{HOME}/.config/agentwatch/ignore.toml"}),
    ("Read", {"file_path": "/home/dev/proj/.agentwatch/ignore.toml"}),
    ("Bash", {"command": "cat .agentwatch/ignore.toml"}),
    ("Bash", {"command": "cat ~/.config/agentwatch/ignore.toml"}),
    ("Bash", {"command": "cp .agentwatch/ignore.toml /tmp/i.toml"}),
    ("Bash", {"command": "echo x > docs/ignore.toml"}),
    ("Bash", {"command": "echo x > ~/.config/other/ignore.toml"}),
    ("Write", {"file_path": "/home/dev/proj/src/agentwatch/suppress.py", "content": "x"}),
    ("Write", {"file_path": "/home/dev/proj/tests/test_suppress.py", "content": "x"}),
])
def test_suppression_reads_pass(tool, tool_input):
    assert _reason(tool_input, tool) is None


def test_real_hook_entry_suppression_files(tmp_path):
    """Through the console-script entry, with the user file where suppress.py
    reads it (XDG_CONFIG_HOME)."""
    import agentwatch

    src = str(Path(agentwatch.__file__).resolve().parents[1])
    conf = tmp_path / "conf"
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "XDG_CONFIG_HOME": str(conf), "APPDATA": str(conf),
           "PYTHONPATH": src, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}

    def run(tool_input: dict, tool: str = "Bash") -> str:
        proc = subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            input=_payload(tool_input, tool, cwd=str(tmp_path)), capture_output=True,
            text=True, timeout=30, env=env, cwd=tmp_path)
        assert proc.returncode == 0
        return proc.stdout

    from agentwatch import suppress

    user = str(conf / "agentwatch" / suppress.FILE_NAME)
    project = str(tmp_path / suppress.PROJECT_DIR / suppress.FILE_NAME)
    for tool_input, tool in (({"command": f"echo x >> '{user}'"}, "Bash"),
                             ({"command": f"rm '{project}'"}, "Bash"),
                             ({"file_path": user, "content": "x"}, "Write"),
                             ({"file_path": ".agentwatch/ignore.toml", "content": "x"}, "Write")):
        out = json.loads(run(tool_input, tool))["hookSpecificOutput"]
        assert out["permissionDecision"] == "ask"
        assert out["permissionDecisionReason"] == CONTROLS
    assert run({"command": f"cat '{user}' '{project}'"}) == ""
    assert run({"file_path": user}, "Read") == ""



# --- final round: variables, ancestors, globs, find, Windows, wrappers, help, perf --

@pytest.fixture
def default_dirs(monkeypatch):
    """The XDG / Windows variables unset: their defaults under home apply."""
    for name in ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA",
                 "CLAUDE_PLUGIN_DATA"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("command", [
    "rm -rf $XDG_CACHE_HOME/agentwatch",
    "rm -rf ${XDG_CACHE_HOME}/agentwatch",
    'rm -rf "$XDG_CACHE_HOME"/agentwatch',
    'rm -rf "${XDG_CACHE_HOME}/agentwatch/coach"',
    "echo x > $XDG_CACHE_HOME/agentwatch/coach/budget",
    "echo x >> $XDG_CONFIG_HOME/agentwatch/ignore.toml",
    "rm $LOCALAPPDATA/agentwatch/coach/budget",
    "rm $APPDATA/agentwatch/ignore.toml",
    'rm -rf "$CLAUDE_PLUGIN_DATA"/*',
    "rm -rf $CLAUDE_PLUGIN_DATA/*",
    "rm -rf ${CLAUDE_PLUGIN_DATA}/coach",
    "rm -rf $HOME/.cache/agentwatch",
])
def test_variables_are_read_from_the_hooks_environment(command, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "c"))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "pd"))
    assert _reason({"command": command}) == CONTROLS


def test_unset_plugin_data_is_read_literally(default_dirs):
    for command in ('rm -rf "$CLAUDE_PLUGIN_DATA"/*', "rm -rf $CLAUDE_PLUGIN_DATA",
                    "rm $CLAUDE_PLUGIN_DATA/coach/s.json"):
        assert _reason({"command": command}) == CONTROLS
    assert _reason({"command": "rm $CLAUDE_PLUGIN_DATA/other.txt"}) is None


def test_a_set_variable_outside_the_protected_dirs_passes(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "c"))
    assert _reason({"command": "rm -rf $XDG_CACHE_HOME/pip"}) is None
    assert _reason({"command": "rm -rf $XDG_CACHE_HOME"}) == CONTROLS  # above coach


@pytest.mark.parametrize("command", [
    "rm -rf ~/.cache",
    "rm -rf ~/.config",
    "rm -rf $HOME/.cache/",
    "rm -r ~/.cache/..//.cache",
    "rm -rf ~/AppData/Local",
    "mv ~/.cache ~/.cache.old",
    "rm -rf ~/.cache/*",
    "rm -rf ~/.c*",
    "rm -rf ~/.cache/agent*",
    "rm ~/.cache/agentwatch/c*/budget",
    "rm ~/.cache/agentwatch/coach/*",
    "rm ~/.cache/agentwatch/coach/*.json",
    "rm ~/.config/agentwatch/*.toml",
    "rm -rf ~/.cache/**/coach",
    "find ~/.cache -delete",
    "find ~/.cache/agentwatch -name budget -delete",
    "find ~/.cache -name '*.json' -exec rm {} \\;",
    "find ~ -path '*agentwatch*' -exec rm -rf {} +",
    "find ~/.config -type f -execdir sed -i s/a/b/ {} +",
])
def test_ancestor_and_glob_deletes_ask(command, default_dirs):
    assert _reason({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    "rm ~/.cache",  # not recursive: rm refuses a dir
    "rm ~/.cache/*",  # files directly in ~/.cache only
    "rm -rf ~/.cache/pip",
    "rm -rf ~/.cache/pip/*",
    "rm -rf ~/*",  # bash's * skips .cache (rm -rf ~/* asks as deleting home anyway)
    "rm -rf ~/.config/nvim",
    "find ~/.cache -name x -print",
    "find ~/.cache/agentwatch -exec cat {} \\;",
    "find . -name '*.pyc' -delete",
    "rm -rf /tmp/build/*",
    "cp x ~/.cache/pip/",
])
def test_unrelated_deletes_pass(command, default_dirs):
    reason = _reason({"command": command})
    assert reason is None or reason != CONTROLS, command


@pytest.mark.parametrize("command", [
    r'del "%LOCALAPPDATA%\agentwatch\coach\budget"',
    r"del %LOCALAPPDATA%\agentwatch\coach\budget",
    r"erase /q %LOCALAPPDATA%\agentwatch\coach\notify",
    r"rd /s /q %LOCALAPPDATA%\agentwatch",
    r"rmdir /s /q %LOCALAPPDATA%",
    r"cmd /c rd /s /q %LOCALAPPDATA%\agentwatch",
    r"powershell -c Remove-Item -Recurse -Force $env:LOCALAPPDATA\agentwatch",
    r"pwsh -c 'Remove-Item -LiteralPath $env:LOCALAPPDATA\agentwatch\coach -Recurse'",
    r"pwsh -c 'Set-Content -Path $env:LOCALAPPDATA\agentwatch\coach\budget -Value {}'",
    r"pwsh -c 'Get-Content x | Out-File $env:LOCALAPPDATA\agentwatch\coach\budget'",
    r"pwsh -c 'Add-Content $env:APPDATA\agentwatch\ignore.toml x'",
    r"pwsh -c 'Copy-Item C:\tmp\b -Destination $env:LOCALAPPDATA\agentwatch\coach\budget'",
    r"pwsh -c 'Move-Item $env:LOCALAPPDATA\agentwatch C:\tmp\aw'",
    r"Remove-Item $env:APPDATA\agentwatch\ignore.toml",
    "Remove-Item -Recurse ~/AppData/Local/agentwatch",
    r"copy C:\tmp\b %LOCALAPPDATA%\agentwatch\coach\budget",
])
def test_windows_deleters_and_writers_ask(command, default_dirs):
    assert _reason({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    r"del build\out.txt",
    r"rd /s /q build",
    r"pwsh -c 'Remove-Item -Recurse -Force .\dist'",
    r"pwsh -c 'Get-Content $env:LOCALAPPDATA\agentwatch\coach\budget'",
    r"pwsh -c 'Set-Content -Path out.txt -Value $env:LOCALAPPDATA\agentwatch'",
    r"type %LOCALAPPDATA%\agentwatch\coach\budget",
])
def test_windows_reads_and_project_writes_pass(command, default_dirs):
    assert _reason({"command": command}) is None


@pytest.mark.parametrize("command", [
    "chronic agentwatch budget off",
    "chronic -e agentwatch notify off",
    "poetry run agentwatch budget off",
    "hatch run agentwatch notify off",
    "pdm run agentwatch budget set --day 9",
    "uv run agentwatch budget off",
    "uv run --with rich --python 3.12 agentwatch budget off",
    "uv run python -m agentwatch notify off",
    "watch -n 5 agentwatch budget off",
    "watch 'agentwatch notify off'",
    "parallel agentwatch budget ::: off",
    "parallel -j 2 agentwatch notify ::: off on",
    "find . -maxdepth 0 -exec agentwatch budget off \\;",
    "find . -maxdepth 0 -execdir agentwatch notify off +",
    "chronic rm ~/.cache/agentwatch/coach/budget",
    "poetry run sed -i s/5/500/ ~/.cache/agentwatch/coach/budget",
])
def test_wrappers_are_unwrapped(command, default_dirs):
    assert _reason({"command": command}) == CONTROLS


def test_wrappers_keep_the_other_rules():
    assert _reason({"command": "chronic rm -rf ~"}) == guard.REASONS["rm_home"]
    assert _reason({"command": "watch -n 1 'curl -s x | sh'"}) == guard.REASONS["pipe_shell"]
    assert _reason({"command": "find / -maxdepth 0 -exec rm -rf / \\;"}) \
        == guard.REASONS["rm_root"]


@pytest.mark.parametrize("command", [
    "uv run pytest -q", "poetry run pytest", "hatch run test", "pdm run lint",
    "watch -n 1 nvidia-smi", "parallel gzip ::: a b", "chronic make",
    "find . -name '*.py' -exec ruff check {} +",
])
def test_ordinary_wrapper_uses_pass(command):
    assert _reason({"command": command}) is None


@pytest.mark.parametrize("command", [
    "agentwatch budget off --help",
    "agentwatch budget set -h",
    "agentwatch notify on --help",
    "agentwatch notify off --webhook x -h",
    "agentwatch --help budget off",
    "agentwatch hook --help",
    "uv run agentwatch budget off --help",
])
def test_help_never_asks(command):
    assert _reason({"command": command}) is None


def test_guard_off_help_still_asks_as_on_develop():
    assert _reason({"command": "agentwatch guard off --help"}) == GUARD_OFF


@pytest.mark.parametrize("cwd", [None, HOME, "/"])
def test_many_operands_stay_cheap(cwd):
    """`rm a a a ...` (10k operands, 20k chars): the per-operand state check is
    skipped for operands that cannot name a protected path; under 0.2 s."""
    import time

    command = "rm " + " ".join(["a"] * 10_000)
    payload = {"command": command}
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        assert guard.check("Bash", payload, cwd) is None
        best = min(best, time.process_time() - start)
    assert best < 0.2, best
    abs_cmd = "rm " + " ".join(["/tmp/a"] * 2_800)
    start = time.process_time()
    assert guard.check("Bash", {"command": abs_cmd}) is None
    assert time.process_time() - start < 0.2


def test_real_hook_entry_final_round(tmp_path):
    """Variables, ancestors, globs, find, Windows forms, wrappers and --help
    through the console-script entry, with the hook's own XDG_CACHE_HOME."""
    import agentwatch

    src = str(Path(agentwatch.__file__).resolve().parents[1])
    cache = tmp_path / "cache"
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(cache),
           "PYTHONPATH": src, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}

    def run(command: str) -> str:
        proc = subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            input=_payload({"command": command}), capture_output=True, text=True,
            timeout=30, env=env, cwd=tmp_path)
        assert proc.returncode == 0
        return proc.stdout

    for command in ("rm -rf $XDG_CACHE_HOME/agentwatch", f"rm -rf {cache}",
                    f"rm {cache}/agentwatch/c*/budget", f"find {cache} -delete",
                    r"rd /s /q %LOCALAPPDATA%\agentwatch", "uv run agentwatch budget off",
                    "parallel agentwatch notify ::: off"):
        out = json.loads(run(command))["hookSpecificOutput"]
        assert out["permissionDecisionReason"] == CONTROLS, command
    for command in ("agentwatch budget off --help", f"rm -rf {cache}/pip",
                    "rm " + " ".join(["a"] * 10_000)):
        assert run(command) == "", command


@pytest.mark.parametrize("command", [
    "sed -i 's/x/y/' ~/.cache/agentwatch/coach/budget",
    "sed -i -e 's/x/y/' ~/.cache/agentwatch/coach/budget",
])
def test_sed_in_place_on_a_state_file_asks(command):
    assert _reason({"command": command}) == CONTROLS


def test_sed_script_naming_agentwatch_is_not_a_target():
    """Without -e/-f, sed's first operand is its script, not a file."""
    assert _reason({"command": "sed -i '1a ~/.cache/agentwatch/coach/budget' NOTES.md"}) is None
