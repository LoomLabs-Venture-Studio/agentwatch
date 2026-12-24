"""Claude Code 2.1.351 writes a `call-started` record before each tool call.

It is bookkeeping, not a call: the call itself still arrives as an assistant
`tool_use`. Parsed as a flat entry it became a phantom, always successful
action named "call-started", which doubled every call (`tools`, `ledger`) and
reset the consecutive-failure count, so a plain error spiral scored 100.
Synthetic data only.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from agentwatch import cc_stats, coach, ledger, tools_view
from agentwatch.cli import cli
from agentwatch.detectors.registry import create_registry
from agentwatch.parser.logs import parse_claude_code_entry, parse_file
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.watcher import LogWatcher

PROJECT = "/home/dev/proj"
T0 = datetime(2026, 12, 17, 12, 0, 0)
NPM = {"command": "npm test", "description": "Run the tests"}


def _ts(k: int) -> str:
    return (T0 + timedelta(seconds=k)).isoformat() + "Z"


def _call_started(k: int, tid: str, tool_input: dict) -> dict:
    """Shaped like the real record (keys only; values synthetic)."""
    return {"type": "call-started", "sessionId": "s1", "timestamp": _ts(k),
            "toolUseId": tid, "name": "Bash", "input": tool_input,
            "promptUuid": "p-1", "lastRowUuid": f"r-{k}"}


def _entries(n: int, call_started: bool, tool_input: dict = NPM, start: int = 0) -> list[dict]:
    """n failing Bash calls, each preceded by `call-started` if asked (that is
    the order Claude Code writes them in: before the assistant line)."""
    out, k = [], start * 3
    for i in range(start, start + n):
        tid = f"toolu_{i:04d}"
        if call_started:
            out.append(_call_started(k, tid, tool_input))
        k += 1
        out.append({"type": "assistant", "sessionId": "s1", "timestamp": _ts(k), "cwd": PROJECT,
                    "message": {"id": f"msg_{i}", "role": "assistant",
                                "model": "claude-opus-5-5",
                                "content": [{"type": "tool_use", "id": tid, "name": "Bash",
                                             "input": tool_input}],
                                "usage": {"input_tokens": 100, "output_tokens": 20,
                                          "cache_read_input_tokens": 1000}}})
        k += 1
        out.append({"type": "user", "sessionId": "s1", "timestamp": _ts(k), "cwd": PROJECT,
                    "message": {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": tid, "is_error": True,
                         "content": "FAIL src/app.test.js\nError: expected 1 to equal 2"}]}})
        k += 1
    return out


def _write(path: Path, entries: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


def _pair(tmp_path: Path, n: int, tool_input: dict = NPM) -> tuple[Path, Path]:
    """The same session without and with the `call-started` records."""
    return (_write(tmp_path / "old.jsonl", _entries(n, False, tool_input)),
            _write(tmp_path / "new.jsonl", _entries(n, True, tool_input)))


def _shape(actions) -> list[tuple]:
    return [(a.tool_name, a.success, a.command) for a in actions]


def _signals(log: Path) -> list[tuple[str, str]]:
    buffer = ActionBuffer()
    for action in parse_file(log):
        buffer.add(action)
    return sorted((w.signal, w.severity.value)
                  for w in create_registry("health").check_health(buffer))


def _check(log: Path) -> dict:
    result = CliRunner().invoke(cli, ["check", "--log", str(log), "--json"])
    return json.loads(result.output)


def test_single_entry_is_not_an_action():
    assert parse_claude_code_entry(_call_started(0, "toolu_1", NPM)) is None


def test_batch_parse_matches_log_without_the_records(tmp_path):
    old, new = _pair(tmp_path, 3)
    assert _shape(parse_file(new)) == _shape(parse_file(old))
    assert [a.tool_name for a in parse_file(new)] == ["Bash"] * 3


@pytest.mark.parametrize("n,expected", [
    (3, [("error_spiral", "high")]),
    (5, [("error_spiral", "high"), ("loop", "medium")]),
])
def test_health_matches_log_without_the_records(tmp_path, n, expected):
    old, new = _pair(tmp_path, n)
    assert _signals(old) == expected
    assert _signals(new) == expected
    assert _check(new)["overall_score"] == _check(old)["overall_score"] < 100


def test_tools_not_doubled(tmp_path):
    old, new = _pair(tmp_path, 3)
    data = tools_view.build(list(parse_file(new)), new.name)
    assert data["session"]["calls"] == 3 and data["session"]["failed"] == 3
    assert [(t["tool"], t["calls"]) for t in data["tools"]] == [("Bash", 3)]
    assert data["tools"] == tools_view.build(list(parse_file(old)), old.name)["tools"]


def test_ledger_not_doubled(tmp_path):
    _, new = _pair(tmp_path, 3)
    rows = ledger.build(list(parse_file(new)), "claude-code", PROJECT)
    assert [(r["tool"], r["target"]) for r in rows] == [("Bash", "npm test")] * 3


def test_live_watcher_drops_them_before_and_after_the_format_locks(tmp_path):
    # The log opens with a call-started: the sniffer holds it as "skip" and
    # replays it once the first assistant line locks the format.
    log = _write(tmp_path / "live.jsonl", _entries(2, True))
    watcher = LogWatcher(log)
    first = watcher._read_new_lines()
    with open(log, "a", encoding="utf-8") as f:  # mid-stream, format already locked
        f.write("\n".join(json.dumps(e) for e in _entries(2, True, start=2)) + "\n")
    second = watcher._read_new_lines()
    assert [a.tool_name for a in first + second] == ["Bash"] * 4
    assert all(a.success is False for a in first + second)


def test_cc_stats_tokens_and_cost_unchanged(tmp_path):
    old, new = _pair(tmp_path, 3)
    a, b = cc_stats.parse_session_stats(old), cc_stats.parse_session_stats(new)
    assert a.totals == b.totals
    assert (a.message_count, a.tool_call_count) == (b.message_count, b.tool_call_count)
    assert a.tool_call_count == 3


# The coach hook (PostToolUse note, PreToolUse loop breaker) reads the same
# transcript through ClaudeCodeParser.

@pytest.fixture
def hook_state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")
    monkeypatch.delenv("AGENTWATCH_LOOP_BREAKER", raising=False)


def _hook(transcript: Path, event: str, tool_input: dict, tool_use_id: str,
          session: str = "sess-1") -> str | None:
    return coach.run(json.dumps({
        "session_id": session, "transcript_path": str(transcript),
        "cwd": PROJECT, "hook_event_name": event, "tool_name": "Bash",
        "tool_input": tool_input, "tool_response": {}, "tool_use_id": tool_use_id,
    }))


def test_hook_post_tool_use_sees_the_error_spiral(tmp_path, hook_state):
    old, new = _pair(tmp_path, 3)
    note = _hook(new, "PostToolUse", NPM, "toolu_0002", session="new")
    assert note is not None
    assert note == _hook(old, "PostToolUse", NPM, "toolu_0002", session="old")
    assert "error" in json.loads(note)["hookSpecificOutput"]["additionalContext"].lower()


def test_hook_loop_breaker_arms_and_denies(tmp_path, hook_state):
    # Six identical failing calls arm the breaker on PostToolUse; with the
    # phantom records the loop window held only five, so it never armed.
    cmd = {"command": "python -c 'import x'"}
    t = _write(tmp_path / "loop.jsonl", _entries(6, True, cmd))
    _hook(t, "PostToolUse", cmd, "toolu_0005")
    out = _hook(t, "PreToolUse", cmd, "toolu_next")
    assert out is not None
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
