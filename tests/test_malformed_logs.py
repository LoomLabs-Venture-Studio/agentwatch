"""Wrong JSON types in a log: an unsupported file gets the usual clear error, a
supported one is still scanned, without its malformed lines."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_agy_parser import SESSION as AGY
from test_copilot_parser import SESSION as COPILOT
from test_copilot_parser import USAGE_SESSION
from test_gemini import LINES as GEMINI

from agentwatch.cli import cli
from agentwatch.detectors import create_registry
from agentwatch.parser import ActionBuffer, parse_file
from agentwatch.parser.logs import detect_log_format
from agentwatch.parser.models import Action, ToolType
from agentwatch.parser.watcher import LogWatcher

TS = "2026-01-01T00:00:0{}Z"
# The shape of a Cursor agent transcript (synthetic).
CURSOR = [
    {"role": "user", "message": {"content": [{"type": "text", "text": "fix the bug"}]}},
    {"role": "assistant", "message": {"content": [
        {"type": "text", "text": "ok"},
        {"type": "tool_use", "name": "Shell", "input": {"command": "ls"}}]}},
]
CLAUDE = [
    {"type": "assistant", "sessionId": "s", "timestamp": TS.format(i), "cwd": "/p", "message": {
        "role": "assistant", "id": f"m{i}", "model": "claude-sonnet-4-5",
        "usage": {"input_tokens": 5, "output_tokens": 2},
        "content": [{"type": "tool_use", "id": f"t{i}", "name": "Bash",
                     "input": {"command": "sudo rm -rf /etc", "path": "a.py"}}]}}
    for i in range(3)
]
FLAT = [{"type": "tool_use", "sessionId": "s", "timestamp": TS.format(i), "tool": "Bash",
         "command": "ls", "file": "a", "costUSD": 0.1, "tokens_in": 1} for i in range(3)]
MOLTBOT = [{"skill": "n", "role": "user", "timestamp": TS.format(i), "content": "hi",
            "tool_call": {"name": "bash", "input": {"command": "ls", "path": "a", "host": "h.io"}}}
           for i in range(3)]
CODEX = [
    {"timestamp": TS.format(0), "type": "session_meta", "payload": {"id": "s", "cwd": "/p"}},
    {"timestamp": TS.format(1), "type": "response_item", "payload": {
        "type": "function_call", "name": "exec_command", "arguments": '{"cmd": "ls"}',
        "call_id": "c1"}},
    {"timestamp": TS.format(2), "type": "response_item", "payload": {
        "type": "function_call_output", "call_id": "c1", "output": "ok"}},
    {"timestamp": TS.format(3), "type": "event_msg", "payload": {"type": "token_count", "info": {
        "last_token_usage": {"input_tokens": 5, "output_tokens": 2}}}},
]
VSCODE = Path(__file__).parent / "fixtures" / "copilot_vscode" / "session.jsonl"
WRONG = [None, True, 7, 10**400, "x", [1], ["a"], [{"text": 3}], {"a": 1}]


def _write(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


def _paths(node, prefix=()):
    items = node.items() if isinstance(node, dict) else (
        enumerate(node) if isinstance(node, list) else ())
    for key, value in items:
        yield (*prefix, key)
        yield from _paths(value, (*prefix, key))


@pytest.mark.parametrize("command", [
    ["check"], ["check", "--security"], ["security-scan"], ["tools"], ["ledger"], ["watch"]])
def test_cursor_transcript_is_an_unsupported_format(tmp_path, command):
    log = _write(tmp_path / "t.jsonl", CURSOR * 3)
    unknown = _write(tmp_path / "u.jsonl", [{"format": "other", "v": 3}])
    res, other = (CliRunner().invoke(cli, [*command, "--log", str(p)]) for p in (log, unknown))
    assert "unsupported log format" in res.output and "Traceback" not in res.output
    assert isinstance(res.exception, SystemExit) and res.exit_code == other.exit_code


def test_subagents_treats_it_like_any_unsupported_log(tmp_path):
    results = []
    for rows in (CURSOR, [{"format": "other", "v": 3}]):
        log = _write(tmp_path / "t.jsonl", rows)
        results.append(CliRunner().invoke(cli, ["subagents", "--log", str(log)]))
    assert results[0].exception is None
    assert results[0].output == results[1].output


def test_plain_text_role_lines_are_still_moltbot():
    assert detect_log_format({"role": "user", "content": "hi"}) == "moltbot"
    assert detect_log_format({"role": "user", "skill": "n", "message": {}}) == "moltbot"
    assert detect_log_format(CURSOR[0]) == "unknown"


@pytest.mark.parametrize("rows", [CLAUDE, FLAT, MOLTBOT, CODEX, GEMINI, AGY, COPILOT,
                                  USAGE_SESSION], ids=[
    "claude", "claude-flat", "moltbot", "codex", "gemini", "agy", "copilot", "copilot-usage"])
def test_wrong_types_never_crash_a_scan(tmp_path, rows):
    log = tmp_path / "s.jsonl"
    registry = create_registry(mode="all")
    for i, row in enumerate(rows):
        for path in _paths(row):
            for wrong in WRONG:
                bad = copy.deepcopy(row)
                node = bad
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = wrong
                _write(log, [*rows[:i], bad, *rows[i + 1:]])
                registry.scan(parse_file(log), ActionBuffer())


@pytest.mark.parametrize("bad", [
    {"type": [1]}, {"message": {**CLAUDE[1]["message"], "usage": [1]}}, {"message": 3}])
def test_only_the_malformed_line_is_skipped(tmp_path, bad):
    rows = [CLAUDE[0], {**CLAUDE[1], **bad}, CLAUDE[2]]
    log = _write(tmp_path / "s.jsonl", rows)
    for actions in (list(parse_file(log)), LogWatcher(log)._read_new_lines()):
        assert [a.message_id for a in actions if a.command] == ["m0", "m2"]
    res = CliRunner().invoke(cli, ["security-scan", "--log", str(log)])
    assert res.exit_code == 1 and "[privilege_escalation]" in res.output


@pytest.mark.parametrize("line", ["[" * 200_000 + "]" * 200_000, '{"a": ' + "9" * 5000 + "}"])
def test_a_line_json_refuses_is_skipped(tmp_path, line):
    log = tmp_path / "s.jsonl"
    log.write_text("\n".join([json.dumps(CLAUDE[0]), line, json.dumps(CLAUDE[1])]) + "\n")
    assert [a.message_id for a in parse_file(log)] == ["m0", "m1"]
    for command in ("check", "security-scan", "tools", "ledger", "subagents"):
        res = CliRunner().invoke(cli, [command, "--log", str(log)])
        assert res.exception is None or isinstance(res.exception, SystemExit), command
    vscode = tmp_path / "chatSessions" / "v.jsonl"
    vscode.parent.mkdir()
    lines = VSCODE.read_text(encoding="utf-8").splitlines()
    vscode.write_text("\n".join([lines[0], line, *lines[1:]]) + "\n", encoding="utf-8")
    assert len(list(parse_file(vscode))) == len(list(parse_file(VSCODE)))


def test_action_field_types():
    action = Action(None, "Bash", ToolType.BASH, True, command=["rm", "-rf", "/"],
                    file_path=["a"], incoming_message={"text": "hi"}, tokens_in="5",
                    cost_usd=float("nan"), session_id=3)
    assert action.command == "rm -rf /"  # content is kept as text for the detectors
    assert action.incoming_message == '{"text": "hi"}'
    assert (action.file_path, action.session_id) == (None, None)
    assert (action.tokens_in, action.cost_usd) == (0, 0)
