"""Copilot CLI events.jsonl parsing + discovery.

Event shapes are copied from a live Copilot CLI 1.0.90 session (2026-10-01)
that read a file, edited it, ran a shell command and read a missing file.
"""

import json
import re

from agentwatch import agents
from agentwatch.agents.copilot import resolve_copilot_log as _resolve_copilot_log
from agentwatch.parser.logs import detect_log_format, parse_file
from agentwatch.parser.models import ToolType

SID = "a972b7b2-bccd-416f-bbbd-c2f4980ec53a"


def _ev(type_, data, ts):
    return {"type": type_, "data": data, "id": f"id-{ts}", "parentId": None,
            "timestamp": f"2026-10-01T12:21:{ts}Z"}


def _start(call_id, name, args, ts):
    return _ev("tool.execution_start",
               {"toolCallId": call_id, "toolName": name, "arguments": args, "turnId": "0"}, ts)


def _done(call_id, ts, success=True, content="ok", error=None):
    data = {"toolCallId": call_id, "turnId": "0", "success": success}
    if success:
        data["result"] = {"content": content}
    else:
        data["error"] = {"message": error, "code": "failure"}
    return _ev("tool.execution_complete", data, ts)


SESSION = [
    _ev("session.start", {"sessionId": SID, "producer": "copilot-agent",
                          "copilotVersion": "1.0.90",
                          "context": {"cwd": "/tmp/aw-test"}}, "50.257"),
    _ev("user.message", {"content": "Read notes.txt ..."}, "53.301"),
    _start("c1", "view", {"path": "/tmp/aw-test/notes.txt"}, "56.000"),
    _start("c2", "bash", {"command": "python3 --version", "mode": "sync"}, "56.100"),
    _done("c1", "56.500", content="hello\n"),
    _done("c2", "57.000", content="Python 3.14.6\n<shellId: 0 completed with exit code 0>"),
    _start("c3", "edit", {"path": "/tmp/aw-test/notes.txt", "old_str": "hello",
                          "new_str": "hello world"}, "57.300"),
    _done("c3", "58.700", content="File /tmp/aw-test/notes.txt updated with changes."),
    _start("c4", "view", {"path": "/tmp/aw-test/missing.txt"}, "59.000"),
    _done("c4", "59.900", success=False, error="Path does not exist"),
    _ev("session.shutdown", {"shutdownType": "routine"}, "59.950"),
]


def _write(path, entries):
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
    return path


def _tools(path):
    """Tool actions only; user prompts are emitted as separate user_message actions."""
    return [a for a in parse_file(path) if a.tool_name != "user_message"]


def test_detects_copilot_format(tmp_path):
    assert detect_log_format(SESSION[0]) == "copilot"
    # Claimed by the copilot adapter, not claude-code's JSONL catch-all.
    assert agents.adapter_for(_write(tmp_path / "events.jsonl", SESSION)).name == "copilot"


def test_parses_real_session_shape(tmp_path):
    actions = _tools(_write(tmp_path / "events.jsonl", SESSION))

    assert [(a.tool_name, a.tool_type, a.success) for a in actions] == [
        ("view", ToolType.READ, True),
        ("bash", ToolType.BASH, True),
        ("edit", ToolType.EDIT, True),
        ("view", ToolType.READ, False),
    ]
    view, bash, edit, missing = actions
    assert view.file_path == "/tmp/aw-test/notes.txt"
    assert view.raw["content"] == "hello\n"  # tool output, not incoming_message
    assert view.duration_ms == 500
    assert bash.command == "python3 --version"
    assert edit.file_path == "/tmp/aw-test/notes.txt"
    assert missing.error_message == "Path does not exist"
    assert all(a.session_id == SID for a in actions)


def test_uncompleted_call_flushed_at_eof(tmp_path):
    entries = SESSION[:1] + [_start("c9", "bash", {"command": "sleep 999"}, "56.000")]
    actions = list(parse_file(_write(tmp_path / "events.jsonl", entries)))
    assert [(a.command, a.success) for a in actions] == [("sleep 999", True)]
    assert actions[0].unpriced  # cost unknown, not $0.00


def test_process_pattern_skips_loader_and_vscode_extension():
    adapter = agents.get("copilot")

    def matches(cmd):
        return bool(re.search(adapter.process_pattern, cmd)) and not re.search(
            adapter.process_exclude, cmd
        )

    lib = "/home/u/.nvm/versions/node/v24/lib/node_modules/@github"
    assert matches(f"{lib}/copilot/node_modules/@github/copilot-linux-x64/copilot -p hi")
    assert not matches(f"node {lib}/copilot/npm-loader.js -p hi")
    assert not matches("node /home/u/.nvm/versions/node/v24/bin/copilot")  # seen live
    assert not matches("/usr/share/code/code --type=extensionHost github.copilot-chat-0.30")
    # Found live: VS Code's built-in runtime, and a shell command mentioning the word.
    assert not matches("/usr/share/code/resources/app/node_modules.asar.unpacked/@github/"
                       "copilot-sdk-linux-x64/prebuilds/linux-x64/copilot-runtime --headless")
    assert not matches("/bin/bash -c agentwatch ps | grep -iE 'copilot|TEAM'")
    assert matches(r"C:\Users\u\AppData\copilot-win32-x64\copilot.exe")


def test_resolve_log_prefers_cwd_match(tmp_path, monkeypatch):
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path))
    work = tmp_path / "work"
    work.mkdir()
    for sid, cwd in (("match", work), ("newer-other", tmp_path)):
        d = tmp_path / "session-state" / sid
        d.mkdir(parents=True)
        _write(d / "events.jsonl", [_ev("session.start", {"sessionId": sid,
                                                          "context": {"cwd": str(cwd)}}, "00")])

    log, sid = _resolve_copilot_log(work)
    assert sid == "match"
    assert log == tmp_path / "session-state" / "match" / "events.jsonl"


def test_resolve_log_uses_pid_lock_before_first_message(tmp_path, monkeypatch):
    # A fresh session has inuse.<pid>.lock but no events.jsonl yet; it must
    # not fall back to an older session in the same cwd.
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path))
    old = tmp_path / "session-state" / "old"
    old.mkdir(parents=True)
    _write(old / "events.jsonl", [_ev("session.start", {"sessionId": "old",
                                                        "context": {"cwd": str(tmp_path)}}, "00")])
    new = tmp_path / "session-state" / "new"
    new.mkdir()
    (new / "inuse.4242.lock").write_text("4242")

    assert _resolve_copilot_log(tmp_path, pid=4242) == (None, "new")
    _write(new / "events.jsonl", SESSION[:1])
    assert _resolve_copilot_log(tmp_path, pid=4242) == (new / "events.jsonl", "new")


def test_resolve_log_without_session_state(tmp_path, monkeypatch):
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path))
    assert _resolve_copilot_log(tmp_path) == (None, None)


# Built from pieces so no scanner flags this file itself.
FAKE_GH_TOKEN = "gh" + "p_" + "Zq7Lm2Xc9Vb4Nk8Rt1Yw6Pd3Hs5Jf0Ga2Ue7"


def _scan(actions):
    from agentwatch.detectors.security.secret_scanner import SecretLeakScanner
    from agentwatch.parser.models import ActionBuffer

    buf = ActionBuffer()
    for a in actions:
        buf.add(a)
    return SecretLeakScanner().check(buf)


def test_user_prompt_is_incoming_message_and_tool_output_is_not(tmp_path):
    actions = list(parse_file(_write(tmp_path / "events.jsonl", SESSION)))
    user = actions[0]
    assert (user.tool_name, user.incoming_message) == ("user_message", "Read notes.txt ...")
    assert [a.incoming_message for a in actions[1:]] == [None] * 4
    assert actions[1].raw["content"] == "hello\n"  # tool output, where Claude Code keeps it


def test_secret_in_tool_output_reported_on_tool_output_channel(tmp_path):
    entries = SESSION[:2] + [
        _start("c1", "view", {"path": "/tmp/aw-test/.env"}, "56.000"),
        _done("c1", "56.500", content=f"GITHUB_TOKEN={FAKE_GH_TOKEN}\n"),
    ]
    warning = _scan(parse_file(_write(tmp_path / "events.jsonl", entries)))
    assert warning is not None and warning.details["channel"] == "tool_output"


def test_secret_in_edit_and_create_is_detected(tmp_path):
    # Arg names from @github/copilot 1.0.0's tool schemas (edit: new_str, create: file_text).
    for name, args in (("edit", {"path": "/w/app.py", "old_str": "x", "new_str": None}),
                       ("create", {"path": "/w/app.py", "file_text": None})):
        key = "new_str" if name == "edit" else "file_text"
        args[key] = f'TOKEN = "{FAKE_GH_TOKEN}"\n'
        entries = SESSION[:2] + [_start("c1", name, args, "56.000"), _done("c1", "56.500")]
        warning = _scan(parse_file(_write(tmp_path / "events.jsonl", entries)))
        assert warning is not None and warning.details["channel"] == "file_write", name


def test_web_fetch_sets_hostname_only(tmp_path):
    url = "https://api.example.com:8443/v1/data?token=abc123&x=1"
    entries = SESSION[:2] + [_start("c1", "web_fetch", {"url": url}, "56.000"),
                             _done("c1", "56.500")]
    [fetch] = _tools(_write(tmp_path / "events.jsonl", entries))
    assert fetch.network_host == "api.example.com"


# --- token usage (Copilot CLI 1.0.103 session.usage_record) ------------------------
# Synthetic: field names from real 1.0.103-unstable events.jsonl files (2026-12-17),
# values made up. inputTokens includes cache read + cache write.

def _usage(model, inp, out, cache_read, cache_write, usage_id, ts, max_prompt=128000):
    return _ev("session.usage_record", {"usage": {
        "model": model, "modelDisplayName": model.upper(),
        "inputTokens": inp, "outputTokens": out, "cacheReadTokens": cache_read,
        "cacheWriteTokens": cache_write, "reasoningTokens": 40, "cost": 1.0,
        "maxPromptTokens": max_prompt, "initiator": "agent",
        "accounting": {"sourceSessionId": SID, "sequence": 1, "usageId": usage_id},
        "copilotUsage": {"tokenDetails": [], "totalNanoAiu": 561704000},
    }}, ts)


# Session totals Copilot also writes (1.0.90 and 1.0.103): never read, so a log
# with both kinds counts each call once.
_TOTALS = {"inputTokens": 999999, "outputTokens": 99999, "cacheReadTokens": 99999,
           "cacheWriteTokens": 9999}
USAGE_SESSION = [
    {**SESSION[0], "data": {**SESSION[0]["data"], "copilotVersion": "1.0.103-unstable"}},
    SESSION[1],
    _ev("model.model_call_success", {"modelCall": {"model": "router-mini"}, "responseChunk": {
        "usage": {"prompt_tokens": 158, "completion_tokens": 11, "total_tokens": 169}}},
        "53.500"),
    _usage("model-a", 1000, 50, 600, 100, "u1", "55.900"),
    SESSION[2], SESSION[4],
    _usage("model-b", 2000, 70, 1500, 0, "u2", "57.200", max_prompt=272000),
    _ev("session.usage_checkpoint", {"accountingSnapshot": {"tokenDetails": {
        "input": {"tokenCount": 5}}}, "totalNanoAiu": 1}, "59.000"),
    _ev("session.shutdown", {"shutdownType": "routine",
                             "modelMetrics": {"model-a": {"usage": _TOTALS}},
                             "tokenDetails": {"input": {"tokenCount": 77777}}}, "59.950"),
]


def _buffer(actions):
    from agentwatch.parser.models import ActionBuffer

    buffer = ActionBuffer()
    for a in actions:
        buffer.add(a)
    return buffer


def test_usage_record_tokens_counted_once(tmp_path):
    from agentwatch.parser.models import USAGE_RECORD, is_tool_call

    actions = list(parse_file(_write(tmp_path / "events.jsonl", USAGE_SESSION)))
    usage = [a for a in actions if a.tool_name == USAGE_RECORD]
    assert [(a.model, a.tokens_in, a.tokens_out, a.cache_read_tokens,
             a.cache_creation_tokens, a.context_window, a.message_id) for a in usage] == [
        ("model-a", 300, 50, 600, 100, 128000, "u1"),  # 1000 - 600 - 100 fresh
        ("model-b", 500, 70, 1500, 0, 272000, "u2"),
    ]
    assert not any(is_tool_call(a) for a in usage)
    assert [a.tool_name for a in actions if is_tool_call(a)] == ["view"]

    stats = _buffer(actions).stats
    assert (stats.total_input_tokens, stats.total_output_tokens) == (800, 120)
    assert (stats.total_cache_read, stats.total_cache_creation) == (2100, 100)
    assert stats.activity_count == 2  # user prompt + view; usage records are not activity
    assert stats.context_window == 272000
    # usage.cost is a premium-request multiplier, not USD: cost stays unknown.
    assert stats.estimated_cost is None


def test_cost_unknown_without_usage_records(tmp_path):
    # Copilot CLI 1.0.90 writes no per-call usage: unknown cost, never $0.00.
    actions = list(parse_file(_write(tmp_path / "events.jsonl", SESSION)))
    assert _buffer(actions).stats.estimated_cost is None
    assert all(a.unpriced for a in actions)


def test_usage_record_without_usage_is_skipped():
    from agentwatch.parser.copilot import CopilotParser

    parser = CopilotParser()
    assert parser.parse_line(_ev("session.usage_record", {}, "55.000")) == []
    assert parser.parse_line(_ev("session.usage_record", {"usage": "x"}, "55.000")) == []


# --- token usage from session.shutdown totals (Copilot CLI 1.0.90) -----------------
# Synthetic: field names from real 1.0.90 events.jsonl shutdowns (2026-12-17).

def _shutdown(models, ts="59.950"):
    return _ev("session.shutdown", {
        "shutdownType": "routine", "currentModel": next(iter(models)), "currentTokens": 9000,
        "tokenDetails": {"input": {"tokenCount": 1}},  # not read: modelMetrics is
        "modelMetrics": {m: {"requests": {"count": 3, "cost": 1},
                             "usage": {"inputTokens": i, "outputTokens": o,
                                       "cacheReadTokens": r, "cacheWriteTokens": w,
                                       "reasoningTokens": 5}}
                         for m, (i, o, r, w) in models.items()},
    }, ts)


def _totals(actions):
    s = _buffer(actions).stats
    return (s.total_input_tokens, s.total_output_tokens, s.total_cache_read,
            s.total_cache_creation)


def test_shutdown_totals_used_without_usage_records(tmp_path):
    from agentwatch.parser.models import USAGE_RECORD, is_tool_call

    log = SESSION[:-1] + [_shutdown({"model-a": (300000, 50, 200000, 90000),
                                     "model-b": (4000, 7, 1000, 0)})]
    actions = list(parse_file(_write(tmp_path / "events.jsonl", log)))
    usage = [a for a in actions if a.tool_name == USAGE_RECORD]
    assert [(a.model, a.tokens_in, a.session_total) for a in usage] == [
        ("model-a", 10000, True), ("model-b", 3000, True)]  # input minus cache parts
    assert not any(is_tool_call(a) for a in usage)
    assert _totals(actions) == (13000, 57, 201000, 90000)
    stats = _buffer(actions).stats
    assert stats.estimated_cost is None  # still unknown, never $0.00
    # A session total is not one call's prompt: no 300K "peak context", no 1M window guess.
    assert stats.peak_context_tokens == 0 and stats.last_context_tokens == 0


def test_shutdown_request_count_is_the_call_count(tmp_path):
    """Round-2 L6: `report` counted 1 call per model where the shutdown
    summary's requests.count said 2-4."""
    from agentwatch import history

    log = SESSION[:-1] + [_shutdown({"model-a": (300000, 50, 200000, 90000),
                                     "model-b": (4000, 7, 1000, 0)})]
    path = _write(tmp_path / "events.jsonl", log)
    models = history.scan_log("copilot", str(path))["models"]
    assert {m: v["calls"] for m, v in models.items()} == {"model-a": 3, "model-b": 3}
    assert models["model-a"]["input_tokens"] == 10000

    bare = json.loads(json.dumps(log[-1]))
    for per_model in bare["data"]["modelMetrics"].values():
        del per_model["requests"]  # no count: one call, as before
    (tmp_path / "bare").mkdir()
    path = _write(tmp_path / "bare" / "events.jsonl", SESSION[:-1] + [bare])
    assert [v["calls"] for v in history.scan_log("copilot", str(path))["models"].values()] == [
        1, 1]


def test_running_session_without_shutdown_has_no_tokens(tmp_path):
    actions = list(parse_file(_write(tmp_path / "events.jsonl", SESSION[:-1])))
    assert _totals(actions) == (0, 0, 0, 0)
    assert _buffer(actions).stats.estimated_cost is None


def test_shutdown_totals_ignored_when_usage_records_exist(tmp_path):
    # Mixed: per-call records and a shutdown whose totals cover the same calls.
    log = USAGE_SESSION[:-1] + [_shutdown({"model-a": (999999, 99999, 9999, 999)})]
    actions = list(parse_file(_write(tmp_path / "events.jsonl", log)))
    assert _totals(actions) == (800, 120, 2100, 100)  # the two usage records only
    assert not any(a.session_total for a in actions)
