"""Loop circuit breaker: the coach hook's PreToolUse path (Feature 7)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from agentwatch import coach
from agentwatch.detectors.health.loops import LoopDetector
from agentwatch.parser.logs import parse_file
from agentwatch.parser.models import ActionBuffer

CMD = "python -c 'import x'"
FIXTURE = Path(__file__).parent / "fixtures" / "claude_code_2_1_30x.jsonl"


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")
    monkeypatch.delenv("AGENTWATCH_LOOP_BREAKER", raising=False)


def _call(i: int, name: str, tool_input: dict, error: str | None = "boom") -> list[dict]:
    ts = f"2026-10-17T10:{i // 60:02d}:{i % 60:02d}Z"
    use = {"type": "assistant", "timestamp": ts, "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": f"t{i}", "name": name, "input": tool_input}]}}
    block = {"type": "tool_result", "tool_use_id": f"t{i}", "content": error or "ok"}
    if error:
        block["is_error"] = True
    return [use, {"type": "user", "timestamp": ts, "message": {"role": "user", "content": [block]}}]


def _transcript(tmp_path: Path, calls: list[tuple[str, dict]], name: str = "s.jsonl") -> Path:
    entries = [e for i, (n, inp) in enumerate(calls) for e in _call(i, n, inp)]
    path = tmp_path / name
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


def _hook(transcript: Path, event: str, tool_input: dict, tool: str = "Bash",
          agent_id: str | None = None, tool_use_id: str = "tnext") -> str | None:
    payload = {"session_id": "sess-1", "transcript_path": str(transcript),
               "hook_event_name": event, "tool_name": tool, "tool_input": tool_input,
               "tool_use_id": tool_use_id}
    if agent_id:
        payload["agent_id"] = agent_id
    return coach.run(json.dumps(payload))


def _loop(tmp_path: Path, n: int = 6, command: str = CMD) -> Path:
    """n identical failing Bash calls; PostToolUse after the last one arms at n >= 6."""
    t = _transcript(tmp_path, [("Bash", {"command": command})] * n)
    _hook(t, "PostToolUse", {"command": command}, tool_use_id=f"t{n - 1}")
    return t


def _denied(out: str | None) -> bool:
    return out is not None and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_seventh_call_after_high_loop_is_denied_with_documented_json(tmp_path):
    t = _loop(tmp_path)
    data = json.loads(_hook(t, "PreToolUse", {"command": CMD}))
    assert set(data) == {"hookSpecificOutput"}
    spec = data["hookSpecificOutput"]
    assert set(spec) == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "deny"
    reason = spec["permissionDecisionReason"]
    assert reason.startswith("agentwatch blocked this call: the same action ran 6 times")
    assert CMD not in reason and "<" not in reason and ">" not in reason


def test_retry_after_denial_is_allowed_and_stays_blocked_once(tmp_path):
    t = _loop(tmp_path)
    assert _denied(_hook(t, "PreToolUse", {"command": CMD}))
    assert _hook(t, "PreToolUse", {"command": CMD}) is None
    # Next PostToolUse still sees the same HIGH loop: no second block.
    t = _loop(tmp_path, n=8)
    assert _hook(t, "PreToolUse", {"command": CMD}) is None


def test_different_call_is_allowed(tmp_path):
    t = _loop(tmp_path)
    assert _hook(t, "PreToolUse", {"command": "ls"}) is None


def test_medium_loop_does_not_arm(tmp_path):
    t = _loop(tmp_path, n=5)
    assert _hook(t, "PreToolUse", {"command": CMD}) is None


@pytest.mark.parametrize("command", ["sleep 30", "  pytest -x", "gh run watch 1",
                                     "python -m pytest tests", "git status"])
def test_allowlisted_command_is_never_denied(tmp_path, command):
    t = _loop(tmp_path, command=command)
    assert _hook(t, "PreToolUse", {"command": command}) is None


def test_missing_state_allows(tmp_path):
    assert _hook(tmp_path / "none.jsonl", "PreToolUse", {"command": CMD}) is None


@pytest.mark.parametrize("text", ["{not json", "[]", '{"armed": 5}', '{"armed": {}}'])
def test_corrupt_state_allows(tmp_path, text):
    t = _loop(tmp_path)
    (tmp_path / "state" / "sess-1.json").write_text(text, encoding="utf-8")
    assert _hook(t, "PreToolUse", {"command": CMD}) is None


@pytest.mark.parametrize("stdin", ["", "garbage", "{}", '{"hook_event_name": "PreToolUse"}'])
def test_bad_stdin_allows(stdin):
    assert coach.run(stdin) is None


@pytest.mark.parametrize("value", ["off", "OFF", " Off "])
def test_env_off_switch_allows(tmp_path, monkeypatch, value):
    t = _loop(tmp_path)
    monkeypatch.setenv("AGENTWATCH_LOOP_BREAKER", value)
    assert _hook(t, "PreToolUse", {"command": CMD}) is None
    monkeypatch.setenv("AGENTWATCH_LOOP_BREAKER", "on")
    assert _denied(_hook(t, "PreToolUse", {"command": CMD}))


def test_subagent_state_is_separate_from_parent(tmp_path):
    parent = _transcript(tmp_path, [("Bash", {"command": f"echo {i}"}) for i in range(12)])
    sub_dir = parent.with_suffix("") / "subagents"
    sub_dir.mkdir(parents=True)
    _transcript(sub_dir, [("Bash", {"command": CMD})] * 6, name="agent-a1b2.jsonl")
    _hook(parent, "PostToolUse", {"command": "echo 11"}, tool_use_id="t11")
    _hook(parent, "PostToolUse", {"command": CMD}, agent_id="a1b2", tool_use_id="t5")
    assert _hook(parent, "PreToolUse", {"command": CMD}) is None  # parent not armed
    assert _denied(_hook(parent, "PreToolUse", {"command": CMD}, agent_id="a1b2"))


@pytest.mark.parametrize("tool, tool_input", [
    ("Bash", {"command": CMD, "description": "run it"}),
    ("Edit", {"file_path": "/p/a.py", "old_string": "a", "new_string": "b"}),
    ("Write", {"file_path": "/p/a.py", "content": "x"}),
    ("MultiEdit", {"file_path": "/p/a.py", "edits": [{"old_string": "a", "new_string": "b"}]}),
    ("NotebookEdit", {"notebook_path": "/p/n.ipynb", "new_source": "x = 1"}),
    ("Read", {"file_path": "/p/a.py"}),
    ("mcp__claude-in-chrome__javascript_tool", {"action": "javascript_exec", "tabId": 1,
                                                "text": "document.title"}),
])
def test_pre_tool_use_key_matches_loop_detector(tmp_path, tool, tool_input):
    t = _transcript(tmp_path, [(tool, tool_input)] * 6)
    buffer = ActionBuffer()
    for action in parse_file(t):
        buffer.add(action)
    warning = LoopDetector().check(buffer)
    assert warning.details["loop_id"] == coach.call_loop_id(tool, tool_input)


def _edit_transcript(tmp_path: Path, calls: list[tuple[str, dict]], error: str | None) -> Path:
    entries = [e for i, (n, inp) in enumerate(calls) for e in _call(i, n, inp, error=error)]
    t = tmp_path / "s.jsonl"
    t.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return t


def test_same_edit_loop_denies_the_next_edit_to_the_file(tmp_path):
    """The same successful edit 10 times arms the breaker (successful calls
    reach the 10-call warm-up later than failed ones). A repeat is a return
    to an earlier state, so the file is on the per-file key and the next
    edit to it is denied whatever it writes, as on develop@35dc817."""
    same = {"file_path": "/p/a.py", "old_string": "a", "new_string": "b"}
    t = _edit_transcript(tmp_path, [("Edit", same)] * 10, error=None)
    _hook(t, "PostToolUse", same, tool="Edit", tool_use_id="t9")
    other = {"file_path": "/p/a.py", "old_string": "a", "new_string": "c"}
    assert _denied(_hook(t, "PreToolUse", other, tool="Edit"))


def test_failing_edits_deny_any_next_edit_to_the_file(tmp_path):
    """Failing edits keep develop's per-file key: the next edit to that file
    is denied whatever it writes, as on develop."""
    calls = [("Edit", {"file_path": "/p/a.py", "old_string": f"x{i}", "new_string": f"y{i}"})
             for i in range(6)]
    t = _edit_transcript(tmp_path, calls, error="String to replace not found")
    _hook(t, "PostToolUseFailure", calls[-1][1], tool="Edit", tool_use_id="t5")
    nxt = {"file_path": "/p/a.py", "old_string": "x9", "new_string": "y9"}
    assert _denied(_hook(t, "PreToolUse", nxt, tool="Edit"))


def _qa_edit(old: str, new: str) -> tuple[str, dict]:
    return ("Edit", {"file_path": "/p/a.py", "old_string": old, "new_string": new})


_QA_SHAPES = {
    "same": lambda i: _qa_edit("a", "b"),
    "toggle": lambda i: _qa_edit("a", "b") if i % 2 == 0 else _qa_edit("b", "a"),
    "space": lambda i: _qa_edit("a" + " " * i, "a" + " " * (i + 1)),
}


@pytest.mark.parametrize("error", ["boom", None])
@pytest.mark.parametrize("n", [6, 8, 12])
@pytest.mark.parametrize("shape", list(_QA_SHAPES))
def test_breaker_denies_qa_edit_loops(tmp_path, shape, n, error):
    """QA #317: the same edit, an edit and its undo, and whitespace-only
    edits, failing or not: the next such edit is denied when develop denies
    it (failed calls count twice toward the 10-call warm-up, so 6 or 8
    successful calls arm nothing there either)."""
    make = _QA_SHAPES[shape]
    calls = [make(i) for i in range(n)]
    t = _edit_transcript(tmp_path, calls, error=error)
    event = "PostToolUseFailure" if error else "PostToolUse"
    _hook(t, event, calls[-1][1], tool="Edit", tool_use_id=f"t{n - 1}")
    out = _hook(t, "PreToolUse", make(n)[1], tool="Edit")
    assert _denied(out) == bool(error or n >= 10)


def test_six_different_successful_edits_do_not_arm(tmp_path):
    calls = [("Edit", {"file_path": "/p/a.py", "old_string": f"x{i}", "new_string": f"y{i}"})
             for i in range(6)]
    entries = [e for i, (n, inp) in enumerate(calls) for e in _call(i, n, inp, error=None)]
    t = tmp_path / "s.jsonl"
    t.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    _hook(t, "PostToolUse", calls[-1][1], tool="Edit", tool_use_id="t5")
    nxt = {"file_path": "/p/a.py", "old_string": "x9", "new_string": "y9"}
    assert _hook(t, "PreToolUse", nxt, tool="Edit") is None
    assert _hook(t, "PreToolUse", calls[0][1], tool="Edit") is None


def test_loop_clearing_rearms(tmp_path):
    t = _loop(tmp_path)
    assert _denied(_hook(t, "PreToolUse", {"command": CMD}))
    calls = [("Bash", {"command": CMD})] * 8
    calls += [("Bash", {"command": f"echo {i}"}) for i in range(10)]
    t = _transcript(tmp_path, calls)
    _hook(t, "PostToolUse", {"command": "echo 9"}, tool_use_id="t17")  # loop gone: entry dropped
    assert "armed" not in json.loads((tmp_path / "state" / "sess-1.json").read_text("utf-8"))
    t = _transcript(tmp_path, calls + [("Bash", {"command": CMD})] * 6)
    _hook(t, "PostToolUse", {"command": CMD}, tool_use_id="t23")
    assert _denied(_hook(t, "PreToolUse", {"command": CMD}))


def test_end_to_end_real_transcript_fixture(tmp_path):
    """Real Claude Code 2.1.30x lines: a failing Bash call cloned 6 times."""
    lines = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
    bash = next(e for e in lines if e["type"] == "assistant"
                and e["message"]["content"][0].get("name") == "Bash")
    failed = next(e for e in lines if e["type"] == "user"
                  and e["message"]["content"][0].get("is_error"))
    out = []
    for i in range(6):
        use, res = copy.deepcopy(bash), copy.deepcopy(failed)
        use["message"]["content"][0]["id"] = f"toolu_{i}"
        res["message"]["content"][0]["tool_use_id"] = f"toolu_{i}"
        out += [use, res]
    t = tmp_path / "real.jsonl"
    t.write_text("\n".join(json.dumps(e) for e in out) + "\n", encoding="utf-8")
    tool_input = bash["message"]["content"][0]["input"]
    payload = {"session_id": "real", "transcript_path": str(t), "tool_name": "Bash",
               "tool_input": tool_input, "tool_use_id": "toolu_5"}
    post = coach.run(json.dumps({**payload, "hook_event_name": "PostToolUseFailure"}))
    assert "agentwatch coach [high]" in post  # the coach note still fires
    pre = coach.run(json.dumps({**payload, "hook_event_name": "PreToolUse",
                                "tool_use_id": "toolu_6"}))
    assert _denied(pre)
    assert "so far)" in pre and "boom" not in pre


@pytest.mark.parametrize("command", ["cd /x && pytest", "cd /x && cd y && FOO=1 pytest -q",
                                     "uv run pytest", "CI=1 npm run test", "./gradlew test"])
def test_allowlist_forms_are_never_denied(tmp_path, command):
    t = _loop(tmp_path, command=command)
    assert _hook(t, "PreToolUse", {"command": command}) is None


@pytest.mark.parametrize("command", ["sleepy", "pytestfoo -x"])
def test_allowlist_needs_word_boundary(tmp_path, command):
    t = _loop(tmp_path, command=command)
    assert _denied(_hook(t, "PreToolUse", {"command": command}))


@pytest.mark.parametrize("tool", ["Agent", "Task"])
def test_agent_call_parity(tmp_path, tool):
    tool_input = {"description": "look", "prompt": "find it", "subagent_type": "Explore"}
    t = _transcript(tmp_path, [(tool, tool_input)] * 6)
    buffer = ActionBuffer()
    for action in parse_file(t):
        buffer.add(action)
    assert LoopDetector().check(buffer).details["loop_id"] == coach.call_loop_id(tool, tool_input)
    _hook(t, "PostToolUse", tool_input, tool=tool, tool_use_id="t5")
    assert _denied(_hook(t, "PreToolUse", tool_input, tool=tool))


def test_relative_vs_absolute_path_fails_open(tmp_path):
    t = _transcript(tmp_path, [("Read", {"file_path": "/p/a.py"})] * 6)
    _hook(t, "PostToolUse", {"file_path": "/p/a.py"}, tool="Read", tool_use_id="t5")
    assert _hook(t, "PreToolUse", {"file_path": "a.py"}, tool="Read") is None
    assert _denied(_hook(t, "PreToolUse", {"file_path": "/p/a.py"}, tool="Read"))  # was armed


def _mixed_transcript(tmp_path: Path, calls: list[tuple[str, dict, str | None]]) -> Path:
    """Calls with their own result: None = success, else the error text."""
    entries = [e for i, (n, inp, err) in enumerate(calls) for e in _call(i, n, inp, error=err)]
    t = tmp_path / "s.jsonl"
    t.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return t


@pytest.mark.parametrize("length", [3, 4])
def test_breaker_denies_a_repeated_edit_cycle(tmp_path, length):
    """Round-3 critic of #317: A->B, B->C, C->A, ... (successful) was a HIGH
    loop on develop@35dc817 and the next edit was denied; again so."""
    calls = [_qa_edit(f"s{i % length}", f"s{(i + 1) % length}") for i in range(12)]
    t = _edit_transcript(tmp_path, calls, error=None)
    _hook(t, "PostToolUse", calls[-1][1], tool="Edit", tool_use_id="t11")
    out = _hook(t, "PreToolUse", _qa_edit(f"s{12 % length}", "s9")[1], tool="Edit")
    assert _denied(out)


def test_breaker_denies_alternating_success_and_failure(tmp_path):
    calls = [(*_qa_edit(f"x{i}", f"y{i}"), None if i % 2 else "String to replace not found")
             for i in range(8)]
    t = _mixed_transcript(tmp_path, calls)
    _hook(t, "PostToolUse", calls[-1][1], tool="Edit", tool_use_id="t7")
    assert _denied(_hook(t, "PreToolUse", _qa_edit("x9", "y9")[1], tool="Edit"))


def test_breaker_denies_whitespace_only_edits_on_different_lines(tmp_path):
    calls = [_qa_edit(f"v{i}=1", f"v{i} = 1") for i in range(10)]
    t = _edit_transcript(tmp_path, calls, error=None)
    _hook(t, "PostToolUse", calls[-1][1], tool="Edit", tool_use_id="t9")
    assert _denied(_hook(t, "PreToolUse", _qa_edit("w=1", "w = 1")[1], tool="Edit"))


def test_twelve_distinct_successful_edits_do_not_arm(tmp_path):
    calls = [_qa_edit(f"x{i}", f"x{i + 1}") for i in range(12)]
    t = _edit_transcript(tmp_path, calls, error=None)
    _hook(t, "PostToolUse", calls[-1][1], tool="Edit", tool_use_id="t11")
    assert "armed" not in json.loads((tmp_path / "state" / "sess-1.json").read_text("utf-8"))
    assert _hook(t, "PreToolUse", _qa_edit("x12", "x13")[1], tool="Edit") is None


def test_lagging_transcript_pending_edit_keeps_develops_verdict(tmp_path):
    """PostToolUse before the transcript has the call: the hook folds it in
    with no result. A pending edit is not a known success, so the file
    keeps the per-file key and arms as on develop@35dc817 (11 distinct
    edits + the pending 12th fill a 10-call window of one file)."""
    calls = [_qa_edit(f"x{i}", f"x{i + 1}") for i in range(12)]
    t = _edit_transcript(tmp_path, calls[:11], error=None)
    _hook(t, "PostToolUse", calls[11][1], tool="Edit", tool_use_id="t11")
    state = json.loads((tmp_path / "state" / "sess-1.json").read_text("utf-8"))
    assert "armed" in state
