"""Malformed values in transcripts and agent stores (#338): `stats` and `audit`
skip the line, Cline, Cursor and OpenCode sessions are still read, and what
could not be read is counted. MCP `paths` are checked like a `path`.

The attack strings are test data: nothing here is ever run."""

from __future__ import annotations

import copy
import json
import os
import shutil
import sqlite3

import pytest
from click.testing import CliRunner
from test_copilot_parser import SESSION as COPILOT
from test_cursor_source import build_fixture_db
from test_malformed_logs import CLAUDE, WRONG, _paths, _write
from test_opencode import BOARD
from test_opencode import FIXTURE as OPENCODE
from test_shapes_matrix import TS, _claude, _codex, _gemini, _moltbot, _scan
from test_visual import _get, sandbox, server  # noqa: F401 -- fixtures

from agentwatch.cc_stats import _usage_by_message, parse_session_stats
from agentwatch.cli import cli
from agentwatch.detectors import create_registry
from agentwatch.detectors.security.secret_scanner import audit_log_file
from agentwatch.parser import ActionBuffer, cline, copilot_vscode, opencode, parse_file
from agentwatch.parser.agy import AgyParser
from agentwatch.parser.copilot import CopilotParser
from agentwatch.parser.cursor_source import parse_cursor_session
from agentwatch.parser.logs import UNREADABLE, parse_claude_code_entry
from agentwatch.parser.watcher import CursorWatcher, OpencodeWatcher

KEY = "ghp_" + "Zq8wXv3Lk9Pm2Rt7Yb4Nc6Hd1Fg5Js0Ae8Ui3"  # fake
WRONG = [*WRONG, float("inf"), float("nan"), -1.5, {"text": [1]}, [[1]]]


def _set(root, path, value):
    out = copy.deepcopy(root)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return out


@pytest.fixture
def unreadable():
    token = UNREADABLE.set([])
    yield UNREADABLE.get()
    UNREADABLE.reset(token)


# --- stats / audit ---------------------------------------------------------

def _big(digits):
    return json.dumps(CLAUDE[1]).replace('"input_tokens": 5', '"input_tokens": ' + "9" * digits)


BAD_LINES = {
    "deep": '{"type": "user", "a": ' + "[" * 200_000 + "]" * 200_000 + "}",
    "400 digits": _big(400), "5000 digits": _big(5000), "not an object": "[1]",
    "text count": json.dumps(CLAUDE[1]).replace('"input_tokens": 5', '"input_tokens": "x"'),
    "year 9999": json.dumps({**CLAUDE[1], "timestamp": "9999-12-31T23:59:59Z"}),
}


@pytest.mark.parametrize("bad", BAD_LINES)
def test_stats_and_audit_skip_the_line_and_read_the_rest(sandbox, bad):  # noqa: F811
    for old in sandbox.glob("*.jsonl"):
        old.unlink()
    leak = copy.deepcopy(CLAUDE[2])
    leak["message"]["content"][0]["input"] = {"command": f"export GH_TOKEN={KEY}"}
    lines = [json.dumps(CLAUDE[0]), BAD_LINES[bad], json.dumps(leak)]
    (sandbox / "a.jsonl").write_text("\n".join(lines) + "\n")
    other = copy.deepcopy(CLAUDE[0])
    other["message"]["id"] = "other"
    _write(sandbox / "b.jsonl", [other])

    def run(*args):
        res = CliRunner().invoke(cli, args)
        assert res.exception is None or isinstance(res.exception, SystemExit), args
        return res

    messages = json.loads(run("stats", "--all", "--json").stdout)["messages"]
    assert messages == (3 if bad in ("deep", "5000 digits", "not an object") else 4)
    blocks = json.loads(run("stats", "--blocks", "--json").stdout)["blocks"]
    assert sum(b["messages"] for b in blocks) >= 3
    res = run("audit", "--all", "--json")
    out = json.loads(res.stdout)
    assert out["total_findings"] and out["sessions_scanned"] == 2
    unread = int(bad in ("deep", "5000 digits"))
    assert out.get("unreadable_lines", 0) == unread
    assert ("could not be read" in res.stderr) == bool(unread)


@pytest.mark.parametrize("command", ["audit", "scrub"])
def test_a_too_deep_line_is_still_redacted(sandbox, command):  # noqa: F811
    for old in sandbox.glob("*.jsonl"):
        old.unlink()
    log = sandbox / "a.jsonl"
    deep = f'{{"type": "user", "k": "{KEY}", "a": ' + "[" * 200_000 + "]" * 200_000 + "}"
    leak = json.dumps(_set(CLAUDE[0], ("message", "content", 0, "input"),
                           {"command": f"export GH_TOKEN={KEY}"}))
    log.write_text(f"{leak}\n{deep}\n{leak}\n")
    os.utime(log, (log.stat().st_mtime - 3600,) * 2)
    args = ["audit", "--all", "--redact"] if command == "audit" else ["scrub", "--in-place",
                                                                      str(log)]
    res = CliRunner().invoke(cli, args)
    assert res.exception is None or isinstance(res.exception, SystemExit)
    text = log.read_text()
    assert KEY not in text and len(text.splitlines()) == 3


def test_wrong_types_never_crash_stats_or_audit(tmp_path):
    user = {"type": "user", "uuid": "u", "timestamp": TS, "message": {"role": "user", "content": [
        {"type": "text", "text": "hi"},
        {"type": "tool_result", "tool_use_id": "t0", "content": [{"type": "text", "text": "x"}]}]}}
    assistant = {**CLAUDE[0], "parentUuid": "u"}
    assistant["message"] = {**assistant["message"], "usage": {
        "input_tokens": 5, "output_tokens": 2, "cache_read_input_tokens": 1,
        "cache_creation_input_tokens": 1, "cache_creation": {"ephemeral_1h_input_tokens": 1}}}
    log = tmp_path / "s.jsonl"
    for row in (user, assistant):
        for path in _paths(row):
            for wrong in WRONG:
                _write(log, [user, assistant, _set(row, path, wrong), CLAUDE[2]])
                assert parse_session_stats(log).message_count >= 2
                _usage_by_message([log])
                audit_log_file(log)


@pytest.mark.parametrize("depth", [300, 990, 3000, 9000])
@pytest.mark.parametrize("inner", ["[", '{"a":', '{"type":"tool_result","content":['])
def test_nesting_of_any_depth_is_read_or_skipped(tmp_path, depth, inner):
    close = {"[": "]", '{"a":': "}"}.get(inner, "]}")
    deep = inner * depth + '"x"' + close * depth
    for place in ('{"type": "user", "timestamp": "%s", "message": {"role": "user", '
                  '"content": [%s]}}',
                  '{"type": "assistant", "sessionId": "s", "timestamp": "%s", "message": {"role": '
                  '"assistant", "content": [{"type": "tool_use", "id": "t", "name": "Bash", '
                  '"input": {"command": "ls", "x": %s, "paths": [1]}}]}}'):
        log = tmp_path / "s.jsonl"
        log.write_text("\n".join([json.dumps(CLAUDE[0]), place % (TS, deep),
                                  json.dumps(CLAUDE[2])]) + "\n")
        assert parse_session_stats(log).message_count >= 2
        audit_log_file(log)
        for command in (["security-scan"], ["check", "--security"], ["ledger"], ["tools"]):
            res = CliRunner().invoke(cli, [*command, "--log", str(log)])
            assert isinstance(res.exception, (SystemExit, type(None))), command


# --- Cline -----------------------------------------------------------------

def _cline(result_id="t1"):
    use = {"type": "tool_use", "name": "execute_command",
           "input": {"command": "sudo rm -rf /etc"}}
    return [
        {"role": "assistant", "ts": 1, "content": [{**use, "id": "t1"}],
         "metrics": {"tokens": {"prompt": 5, "completion": 2}, "cost": 0.1}},
        {"role": "user", "ts": 2, "content": [
            {"type": "tool_result", "tool_use_id": result_id, "content": "ok"}]},
        {"role": "assistant", "ts": 3, "content": [{**use, "id": "t2"}]},
        {"role": "user", "ts": 4, "content": [
            {"type": "tool_result", "tool_use_id": "t2", "content": "ok"}]}]


def test_cline_list_tool_use_id(unreadable):
    assert [k for k, _ in cline.actions(_cline(), False)][-2:] == ["t1", "t2"]
    assert not unreadable
    keys = [k for k, _ in cline.actions(_cline(["t1"]), False)]
    assert keys[-1] == "t2" and "t1" not in keys
    assert len(unreadable) == 1


def test_cline_wrong_types_never_crash(tmp_path):
    messages = _cline()
    registry = create_registry(mode="all")
    for path in _paths(messages):
        for wrong in WRONG:
            bad = _set(messages, path, wrong)
            for sdk in (False, True):
                registry.scan([a for _, a in cline.actions(bad, sdk)], ActionBuffer())


# --- Cursor and OpenCode ---------------------------------------------------

def _cursor(path, bubble=None, raw=None):
    build_fixture_db(path)
    conn = sqlite3.connect(path)
    keys = [k for k, in conn.execute("SELECT key FROM cursorDiskKV WHERE key LIKE 'bubbleId%'")]
    if bubble is not None:
        value = json.loads(conn.execute("SELECT value FROM cursorDiskKV WHERE key = ?",
                                        (keys[0],)).fetchone()[0])
        conn.execute("UPDATE cursorDiskKV SET value = ? WHERE key = ?",
                     (json.dumps({**value, **bubble}), keys[0]))
    if raw is not None:
        conn.execute("UPDATE cursorDiskKV SET value = CAST(? AS TEXT) WHERE key = ?",
                     (raw, keys[0]))
    conn.commit()
    conn.close()
    return path


@pytest.mark.parametrize("field", ["checkpointId", "tokenCount", "turnDurationMs", "text", "type",
                                   "toolResults", "createdAt"])
def test_cursor_wrong_types_keep_every_bubble(tmp_path, field, unreadable):
    for i, wrong in enumerate(WRONG):
        shapes = [wrong]
        if field == "tokenCount":
            shapes.append({"inputTokens": wrong, "outputTokens": wrong})
        for j, value in enumerate(shapes):
            db = _cursor(tmp_path / f"{i}-{j}.vscdb", {field: value})
            unreadable.clear()
            actions = parse_cursor_session(db)
            assert len(actions) == 2
            assert len(CursorWatcher(db)._poll_once()) == 2
            assert bool(unreadable) == (
                field == "checkpointId" and bool(wrong) and not isinstance(wrong, str))
            create_registry(mode="all").scan(actions, ActionBuffer())


def test_cursor_undecodable_rows(tmp_path, unreadable):
    bad = _cursor(tmp_path / "a.vscdb", raw=b'{"type": 1, "text": "sudo \xff\xfe rm"}')
    assert "sudo \ufffd\ufffd rm" in [a.incoming_message for a in parse_cursor_session(bad)]
    assert not unreadable
    for i, raw in enumerate([b"\xff\xfe", b"[" * 200_000, b"[1]"]):
        db = _cursor(tmp_path / f"b{i}.vscdb", raw=raw)
        unreadable.clear()
        assert len(parse_cursor_session(db)) == 1 and len(unreadable) == 1


def test_cursor_header_of_the_wrong_type(tmp_path):
    db = _cursor(tmp_path / "a.vscdb")
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO composerHeaders (composerId, lastUpdatedAt, value) VALUES "
                 "('odd', 'soon', '{\"unifiedMode\": \"agent\"}')")
    conn.commit()
    conn.close()
    assert len(parse_cursor_session(db)) == 2
    assert len(CursorWatcher(db)._poll_once()) == 2


@pytest.mark.parametrize("table", ["message", "part"])
@pytest.mark.parametrize("raw", [b"\xff\xfe", b"[" * 200_000, b"9" * 5000, b"[1]"],
                         ids=["bytes", "deep", "digits", "list"])
def test_opencode_undecodable_rows(tmp_path, table, raw, unreadable):
    db = tmp_path / "opencode.db"
    shutil.copy(OPENCODE, db)
    before = [a.tool_name for a in parse_file(db, session_id=BOARD)]
    assert not unreadable
    conn = sqlite3.connect(db)
    rowid = conn.execute(
        f"SELECT rowid FROM {table} WHERE session_id = ? AND data LIKE ? LIMIT 1",
        (BOARD, '%"tool":"write"%' if table == "part" else '%"role":"user"%')).fetchone()[0]
    conn.execute(f"UPDATE {table} SET data = CAST(? AS TEXT) WHERE rowid = ?", (raw, rowid))
    conn.commit()
    conn.close()
    after = [a.tool_name for a in parse_file(db, session_id=BOARD)]
    assert len(unreadable) == 1
    assert "bash" in after and len(after) >= len(before) - 1
    assert len(OpencodeWatcher(db, BOARD)._poll_once()) == len(after)
    res = CliRunner().invoke(cli, ["security-scan", "--log", str(db)])
    assert res.exception is None or isinstance(res.exception, SystemExit)


@pytest.mark.parametrize("store", ["cursor", "opencode"])
def test_a_damaged_database_is_a_clear_error(tmp_path, store):
    db = tmp_path / ("a.vscdb" if store == "cursor" else "opencode.db")
    _cursor(db) if store == "cursor" else shutil.copy(OPENCODE, db)
    whole, codes = db.read_bytes(), set()
    for at in range(4096, len(whole), 4096):
        db.write_bytes(whole[:at] + b"\xff" * 4096 + whole[at + 4096:])
        for command in ("check", "security-scan", "tools", "ledger"):
            res = CliRunner().invoke(cli, [command, "--log", str(db)])
            assert res.exception is None or isinstance(res.exception, SystemExit), (command, at)
            codes.add("cannot read log" in res.output)
    assert codes == {True, False}


def test_opencode_wrong_types_keep_the_call():
    message = {"role": "assistant", "time": {"created": 1, "completed": 2}, "cost": 0.1,
               "finish": "stop", "tokens": {"input": 1, "output": 1, "reasoning": 1,
                                            "cache": {"read": 1, "write": 1}}}
    part = {"type": "tool", "tool": "bash", "callID": "c", "state": {
        "status": "completed", "input": {"command": "sudo rm -rf /etc"}, "output": "ok",
        "metadata": {"exit": 0}, "time": {"start": 1, "end": 2}}}
    registry = create_registry(mode="all")
    for path in _paths(message):
        for wrong in WRONG:
            if path == ("role",) and wrong == "user":
                continue
            actions = opencode.message_actions(_set(message, path, wrong), [part], "s")
            assert [a.command for a in actions] == ["sudo rm -rf /etc"], (path, wrong)
            registry.scan(actions, ActionBuffer())
    for path in _paths(part):
        for wrong in WRONG:
            registry.scan(opencode.message_actions(message, [_set(part, path, wrong)], "s"),
                          ActionBuffer())


# --- MCP `paths` -----------------------------------------------------------

SECRET, PLAIN = "/home/u/.ssh/id_rsa", ["/p/src/a.py", "/p/README.md"]
TOOL = "mcp__fs__read_multiple_files"


@pytest.mark.parametrize("fmt", [_claude, _moltbot, _gemini, _codex])
def test_paths_are_scanned_like_a_path(tmp_path, fmt):
    plain, plain_code = _scan(tmp_path, fmt("Read", {"path": SECRET}))
    assert plain_code
    for value in ([*PLAIN, SECRET], [SECRET], SECRET, [{"path": PLAIN[0]}, {"path": SECRET}],
                  json.dumps([*PLAIN, SECRET])):
        for extra in ({}, {"path": PLAIN[0]}):
            out, code = _scan(tmp_path, fmt("Read", {**extra, "paths": value}))
            assert (out["security_score"], code) == (plain["security_score"], plain_code), value
            assert SECRET in json.dumps(out)
    for ordinary in (PLAIN, PLAIN[0], [], None, 3, [None], {"a": 1}):
        out, code = _scan(tmp_path, fmt("Read", {"paths": ordinary}))
        assert out["security_score"] == 100 and code == 0 and "secret" not in str(
            [w["signal"] for w in out["warnings"]]), ordinary


def _others(args):
    agy = {"type": "PLANNER_RESPONSE", "created_at": TS, "tool_calls": [
        {"name": TOOL, "args": {k: json.dumps(v) for k, v in args.items()}}]}
    parser = AgyParser()
    parser.parse_line(agy)
    yield "agy", parser.flush()[0]
    parser = CopilotParser()
    for row in (COPILOT[0], {"type": "tool.execution_start", "timestamp": TS, "data": {
            "toolCallId": "c", "toolName": TOOL, "arguments": args}}):
        parser.parse_line(row)
    yield "copilot", parser.flush()[0]
    yield "opencode", opencode._tool_action(
        {"tool": TOOL, "state": {"status": "completed", "input": args}}, "s")
    yield "claude", parse_claude_code_entry(_claude(TOOL, args)[0])
    yield "claude-flat", parse_claude_code_entry(
        {"type": "tool_use", "timestamp": TS, "tool": TOOL, "input": args})
    yield "vscode", copilot_vscode._tool_action(
        {"toolId": TOOL, "toolSpecificData": {"kind": "input", "rawInput": args}}, {}, "s")
    for inner in (args, json.dumps(args)):
        yield "cline", cline._tool_action({"name": "use_mcp_tool", "input": {
            "server_name": "fs", "tool_name": "read", "arguments": inner}}, False, None, "s")
    yield "cline-sdk", cline._tool_action({"name": TOOL, "input": args}, True, None, "s")


def test_paths_in_every_other_parser():
    for name, action in _others({"paths": [*PLAIN, SECRET]}):
        assert action.file_path == SECRET, name
    for name, action in _others({"paths": PLAIN}):
        assert action.file_path is None, name
    for key in ("paths", "files", "file_paths"):
        action = cline._tool_action(
            {"name": "read_files", "input": {key: [*PLAIN, SECRET]}}, True, None, "s")
        assert action.file_path == SECRET
        action = cline._tool_action(
            {"name": "read_files", "input": {key: PLAIN}}, True, None, "s")
        assert action.file_path == PLAIN[0]


def test_different_ordinary_paths_are_not_a_loop(tmp_path):
    rows = [_set(_claude(TOOL, {"paths": [PLAIN[0], f"/p/{i}.py"]})[0],
                 ("message", "content", 0, "id"), f"t{i}") for i in range(8)]
    log = _write(tmp_path / "s.jsonl", rows)
    warnings = create_registry("health").scan(parse_file(log), ActionBuffer())
    assert "loop" not in [w.signal for w in warnings]
