"""The Claude Code hook and status line run on every tool call / UI update, so
they must not import the watchers, process discovery, the Cursor/OpenCode
readers or the TUI (Sprint 49 Wave C). Each check runs in a fresh process."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HEAVY = ("asyncio", "watchfiles", "psutil", "sqlite3", "textual")
# Loaded only on the branch each payload must reach (proves the run got there).
PATH_MODULES = ("agentwatch.detectors.registry", "agentwatch.budget", "agentwatch.alerts")

# Runs the real console entry with argv, then reports which heavy modules got
# loaded. coach._spawn is stubbed so the notify path never shows a real desktop
# notification (the stub imports nothing).
_RUN = """
import json, sys
from agentwatch import coach
coach._spawn = lambda argv, data: None
from agentwatch._entry import main
sys.argv = ['agentwatch'] + json.loads(sys.argv[1])
try:
    main()
except SystemExit:
    pass
sys.stderr.write('\\nHEAVY=' + json.dumps([m for m in %r if m in sys.modules]) + '\\n')
sys.stderr.write('PATH=' + json.dumps([m for m in %r if m in sys.modules]) + '\\n')
""" % (HEAVY, PATH_MODULES)


def _env(tmp_path: Path) -> dict:
    env = {**os.environ, "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path / "cache"),
           "LOCALAPPDATA": str(tmp_path / "local"), "USERPROFILE": str(tmp_path),
           "CLAUDE_CONFIG_DIR": str(tmp_path / "claude")}
    env.pop("CLAUDE_PLUGIN_DATA", None)
    env.pop("AGENTWATCH_LOOP_BREAKER", None)
    return env


def _report(stderr: str, key: str) -> list[str]:
    line = [x for x in stderr.splitlines() if x.startswith(key + "=")]
    assert line, stderr
    return json.loads(line[-1][len(key) + 1:])


def _invoke(argv: list[str], payload: str, env: dict) -> tuple[str, list[str], list[str]]:
    """(stdout, heavy modules loaded, PATH_MODULES loaded)."""
    proc = subprocess.run([sys.executable, "-c", _RUN, json.dumps(argv)], input=payload,
                          capture_output=True, text=True, timeout=60, env=env)
    return proc.stdout, _report(proc.stderr, "HEAVY"), _report(proc.stderr, "PATH")


@pytest.mark.parametrize("module", ["agentwatch.coach", "agentwatch.statusline",
                                    "agentwatch._entry"])
def test_import_skips_heavy_modules(module):
    code = (f"import sys, {module}\n"
            f"print([m for m in {HEAVY!r} if m in sys.modules])")
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "[]"


def _transcript(tmp_path: Path) -> Path:
    """The same failing build call 8 times: a HIGH loop, then a finished turn."""
    entries = []
    for i in range(8):
        entries.append({"type": "assistant", "sessionId": "s1",
                        "timestamp": f"2026-10-17T10:00:{i:02d}Z",
                        "message": {"role": "assistant", "id": f"m{i}", "model":
                                    "claude-sonnet-4-5", "usage": {"input_tokens": 10,
                                                                   "output_tokens": 5},
                                    "content": [{"type": "tool_use", "id": f"t{i}",
                                                 "name": "Bash", "input": {
                                                     "command": "./build.sh --check"}}]}})
        entries.append({"type": "user", "sessionId": "s1",
                        "timestamp": f"2026-10-17T10:00:{i:02d}Z",
                        "message": {"role": "user", "content": [
                            {"type": "tool_result", "tool_use_id": f"t{i}",
                             "content": "AssertionError: boom", "is_error": True}]}})
    entries.append({"type": "assistant", "sessionId": "s1", "timestamp": "2026-10-17T10:00:09Z",
                    "message": {"role": "assistant", "id": "m9", "stop_reason": "end_turn",
                                "content": [{"type": "text", "text": "done"}]}})
    path = tmp_path / "proj" / "s1.jsonl"
    path.parent.mkdir()
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


def _payload(transcript: Path, event: str, **extra) -> str:
    return json.dumps({"session_id": "s1", "transcript_path": str(transcript),
                       "cwd": str(transcript.parent), "hook_event_name": event, **extra})


def _bash(command: str, tool_use_id: str) -> dict:
    return {"tool_name": "Bash", "tool_input": {"command": command}, "tool_response": {},
            "tool_use_id": tool_use_id}


@pytest.mark.parametrize("budget", [False, True], ids=["plain", "budget"])
def test_real_hook_paths_skip_heavy_modules(tmp_path, budget):
    env = _env(tmp_path)
    state = tmp_path / "cache" / "agentwatch" / "coach"
    state.mkdir(parents=True)
    if budget:  # a cap far above the spend: the cost/cap code runs, nothing is asked
        (state / "budget").write_text(json.dumps({"session": 1000, "action": "ask"}),
                                      encoding="utf-8")
    transcript = _transcript(tmp_path)
    loop = _bash("./build.sh --check", "t7")

    out, heavy, path = _invoke(["hook"], _payload(transcript, "PostToolUse", **loop), env)
    assert json.loads(out)["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert "agentwatch.detectors.registry" in path
    assert ("agentwatch.budget" in path) is budget  # the running-cost update
    assert heavy == []

    # The loop is armed: the next identical call goes through guard and the
    # breaker (loop key) and is denied once.
    pre = _bash("./build.sh --check", "t8")
    out, heavy, _ = _invoke(["hook"], _payload(transcript, "PreToolUse", **pre), env)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert heavy == []

    # Breaker spent: the same call falls through to the budget check.
    out, heavy, path = _invoke(["hook"], _payload(transcript, "PreToolUse", **pre), env)
    assert out == ""
    assert ("agentwatch.budget" in path) is budget
    assert heavy == []

    (state / "notify").write_text(json.dumps({"on": True}), encoding="utf-8")
    out, heavy, path = _invoke(["hook"], _payload(
        transcript, "Notification", notification_type="idle_prompt",
        message="Claude is waiting for your input"), env)
    assert out == ""
    assert json.loads((state / "s1.json").read_text(encoding="utf-8"))["attention"]
    assert "agentwatch.alerts" in path
    assert heavy == []

    out, heavy, path = _invoke(["hook"], _payload(transcript, "Stop", stop_hook_active=False),
                               env)
    assert out == ""
    assert json.loads((state / "s1.json").read_text(encoding="utf-8"))["attention"] == "done"
    assert "agentwatch.alerts" in path
    assert heavy == []


@pytest.mark.parametrize("argv", [["statusline"], ["statusline", "--ok", "--cost"]])
def test_statusline_run_skips_heavy_modules(tmp_path, argv):
    payload = json.dumps({"session_id": "s1", "transcript_path": "",
                          "cwd": str(tmp_path)})
    _, heavy, _ = _invoke(argv, payload, _env(tmp_path))
    assert heavy == []
