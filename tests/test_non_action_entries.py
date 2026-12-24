"""#46: timestamped Claude Code bookkeeping entries are not actions."""

import json

import pytest

from agentwatch.parser.logs import _NON_ACTION_TYPES, parse_claude_code_entry, parse_file

TS = "2026-01-01T12:00:00Z"
SKIPPED = [
    {"type": "attachment", "attachment": {"type": "hook_additional_context"}},
    {"type": "pr-link", "prNumber": 1, "prUrl": "https://example.com/pr/1"},
    {"type": "file-history-delta", "trackingPath": "a.py"},
    {"type": "continued-in", "continuedInSessionId": "s2"},
    {"type": "api-request", "params": {"model": "claude-opus-5-5"}},
    {"type": "api-request-shape", "shapeHash": "ab12", "shape": {"system": []}},
    {"type": "api-request-blob", "hash": "cd34",
     "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}},
    {"type": "call-started", "toolUseId": "t1", "name": "Bash", "input": {"command": "ls"}},
    {"type": "user", "message": {"role": "user", "content": "fix the bug"}},
]
# Kept: detectors scan their top-level "content" (a real secret_leak came
# from one on the dev machine's logs).
KEPT = [
    {"type": "system", "subtype": "stop_hook_summary", "content": "hook output"},
    {"type": "queue-operation", "operation": "enqueue", "content": "queued prompt"},
]


@pytest.mark.parametrize("entry", SKIPPED, ids=lambda e: e["type"])
def test_skipped(entry):
    assert parse_claude_code_entry({**entry, "sessionId": "s1", "timestamp": TS}) is None


@pytest.mark.parametrize("entry", KEPT, ids=lambda e: e["type"])
def test_kept_for_scanning(entry):
    action = parse_claude_code_entry({**entry, "sessionId": "s1", "timestamp": TS})
    assert action is not None and action.raw["content"] == entry["content"]


def test_tool_calls_still_parse(tmp_path):
    tool_use = {
        "type": "assistant", "sessionId": "s1", "timestamp": TS,
        "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "a.py"}}]},
    }
    log = tmp_path / "s1.jsonl"
    lines = [{**e, "sessionId": "s1", "timestamp": TS} for e in SKIPPED] + [tool_use]
    log.write_text("\n".join(json.dumps(e) for e in lines) + "\n", encoding="utf-8")
    actions = list(parse_file(log))
    assert [a.tool_name for a in actions] == ["Read"]


# Canary: every top-level Claude Code record type the parser knows, and what
# it does with each (types seen in real 2.1.351 transcripts, 2026-12-17). A
# new type must be placed here on purpose: an unknown timestamped type falls
# through to the flat parser and becomes an action named after its type.
MESSAGE_TYPES = {"assistant", "user"}  # message.content -> calls, results, text
KEPT_FLAT_TYPES = {"system", "queue-operation"}  # actions; detectors scan "content"
IGNORED_TIMED_TYPES = {  # timestamped, dropped by _NON_ACTION_TYPES
    "attachment", "pr-link", "file-history-delta", "continued-in",
    "api-request", "api-request-shape", "api-request-blob", "call-started",
}
IGNORED_UNTIMED_TYPES = {  # no timestamp, so never an action
    "last-prompt", "mode", "atis-latch", "session-owner", "ai-title",
    "permission-mode", "agent-setting", "file-history-snapshot", "tools-used",
    "api-request-route", "cost-state", "data-flow-records", "data-flow-incomplete",
    "fork-context-ref", "agent-name", "custom-title", "summary", "config",
}
GROUPS = [MESSAGE_TYPES, KEPT_FLAT_TYPES, IGNORED_TIMED_TYPES, IGNORED_UNTIMED_TYPES]


def test_canary_denylist_is_the_known_timed_set():
    assert _NON_ACTION_TYPES == IGNORED_TIMED_TYPES


def test_canary_groups_are_disjoint():
    assert sum(map(len, GROUPS)) == len(set().union(*GROUPS))


@pytest.mark.parametrize("kind", sorted(IGNORED_TIMED_TYPES))
def test_canary_ignored_timed(kind):
    assert parse_claude_code_entry({"type": kind, "sessionId": "s1", "timestamp": TS}) is None


@pytest.mark.parametrize("kind", sorted(IGNORED_UNTIMED_TYPES))
def test_canary_ignored_untimed(kind):
    assert parse_claude_code_entry({"type": kind, "sessionId": "s1"}) is None


@pytest.mark.parametrize("kind", sorted(KEPT_FLAT_TYPES))
def test_canary_kept_flat(kind):
    action = parse_claude_code_entry({"type": kind, "sessionId": "s1", "timestamp": TS})
    assert action is not None and action.tool_name == kind


def test_canary_message_types():
    use = {"type": "assistant", "sessionId": "s1", "timestamp": TS, "message": {
        "role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}}
    assert parse_claude_code_entry(use).tool_name == "Bash"
    result = {"type": "user", "sessionId": "s1", "timestamp": TS, "message": {
        "role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t0", "is_error": True, "content": "x"}]}}
    assert parse_claude_code_entry(result).tool_name == "tool_result"


def test_canary_fixtures_hold_only_known_types():
    # A new scrubbed Claude Code fixture with an unplaced record type fails
    # here: put the type in one of the groups above first.
    from pathlib import Path

    known = set().union(*GROUPS)
    seen = set()
    for path in (Path(__file__).parent / "fixtures").glob("claude*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line) if line.strip() else None
            if isinstance(entry, dict):
                seen.add(entry.get("type"))
    assert seen and seen <= known, seen - known
