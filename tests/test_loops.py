"""Tests for `agentwatch.detectors.health.loops`.

Covers `LoopDetector`'s real-repetition detection, and the Cursor
role-label carve-out (`NON_TOOL_ROLE_LABELS`): Cursor's `state.vscdb` bubbles
always carry `tool_name` "user_message"/"assistant_message" (see
`cursor_source.py::bubble_to_action`), which used to make any ordinary
multi-turn Cursor conversation trip a false "loop" warning purely from the
constant role label, not from real repeated tool calls (PLAYBOOK Sprint 7,
2026-07-14 live finding).
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta

import pytest

from agentwatch.detectors.health.loops import LoopDetector, edit_content_key, loop_keys
from agentwatch.detectors.health.tool_thrash import _repeated_tool_calls
from agentwatch.parser.models import Action, ActionBuffer, ToolType


def _make_action(
    tool_name: str,
    tool_type: ToolType = ToolType.UNKNOWN,
    file_path: str | None = None,
    offset_seconds: float = 0,
) -> Action:
    return Action(
        timestamp=datetime(2026, 1, 29, 12, 0) + timedelta(seconds=offset_seconds),
        tool_name=tool_name,
        tool_type=tool_type,
        success=True,
        file_path=file_path,
    )


class TestLoopDetector:
    def test_no_fire_under_window(self):
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        for i in range(5):
            buf.add(_make_action("bash", ToolType.BASH))
        assert det.check(buf) is None

    def test_fires_on_real_repeated_tool_calls(self):
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_make_action("bash", ToolType.BASH, file_path="run.sh", offset_seconds=i))
        warning = det.check(buf)
        assert warning is not None
        assert warning.signal == "loop"
        assert "bash" in warning.message

    def test_cursor_role_labels_do_not_trip_false_loop(self):
        """The Sprint 7 live finding: a normal back-and-forth Cursor
        conversation (constant "user_message"/"assistant_message" tool_name,
        no real repeated tool call) must not be flagged as a loop."""
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        for i in range(5):
            buf.add(_make_action("user_message", offset_seconds=i * 2))
            buf.add(_make_action("assistant_message", offset_seconds=i * 2 + 1))
        assert det.check(buf) is None

    def test_real_loop_still_detected_alongside_cursor_role_labels(self):
        """A genuine repeated tool call mixed into a Cursor-style window
        (were `tool_name` ever to carry real per-turn values from
        `toolResults`) must still be caught -- the carve-out only excludes
        the role-label sentinels, not everything else."""
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        buf.add(_make_action("user_message", offset_seconds=0))
        buf.add(_make_action("assistant_message", offset_seconds=1))
        for i in range(4):
            buf.add(
                _make_action(
                    "run_command", ToolType.BASH, file_path="build.sh", offset_seconds=2 + i
                )
            )
        buf.add(_make_action("user_message", offset_seconds=10))
        buf.add(_make_action("assistant_message", offset_seconds=11))
        buf.add(_make_action("user_message", offset_seconds=12))
        buf.add(_make_action("assistant_message", offset_seconds=13))

        warning = det.check(buf)
        assert warning is not None
        assert warning.details["tool"] == "run_command"
        assert warning.details["count"] == 4


class TestLoopDetectorSecretRedaction:
    def test_last_command_does_not_leak_secret(self):
        """The repeated command lands in details["last_command"] and the
        suggestion text, both exported to SIEM -- secrets must be masked."""
        token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        for i in range(10):
            buf.add(
                Action(
                    timestamp=datetime(2026, 1, 29, 12, 0) + timedelta(seconds=i),
                    tool_name="bash",
                    tool_type=ToolType.BASH,
                    success=False,
                    command=f"curl -H 'X-Key: {token}' https://api.io/deploy",
                    error_message="HTTP 500",
                )
            )
        warning = det.check(buf)
        assert warning is not None
        assert warning.details["last_command"].startswith("curl -H 'X-Key: ")
        text = f"{warning.message}\n{warning.details}\n{warning.suggestion}"
        assert not any(token[i : i + 5] in text for i in range(len(token) - 4))

    def test_huge_last_command_is_capped_and_masked(self):
        """A heredoc-sized command must not be carried whole into details, and
        a token straddling the cap must still be masked. (Kept to 50KB: the
        cost of a 1MB command here is ActionBuffer.add's own stats scan, not
        the detector -- the >1MB timing case lives in test_network_detectors.)"""
        token = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        cmd = "p" * 180 + " " + token + " <<'EOF'\n" + "A" * 50_000 + "\nEOF"
        det = LoopDetector(threshold=4, window=10)
        buf = ActionBuffer()
        for i in range(10):
            buf.add(
                Action(
                    timestamp=datetime(2026, 1, 29, 12, 0) + timedelta(seconds=i),
                    tool_name="bash",
                    tool_type=ToolType.BASH,
                    success=False,
                    command=cmd,
                    error_message="HTTP 500",
                )
            )
        warning = det.check(buf)
        assert warning is not None
        assert len(warning.details["last_command"]) <= 200
        text = f"{warning.message}\n{warning.details}\n{warning.suggestion}"
        assert not any(token[i : i + 5] in text for i in range(len(token) - 4))


def _bash(command: str, i: int) -> Action:
    action = _make_action("Bash", ToolType.BASH, offset_seconds=i)
    action.command = command
    return action


class TestLoopKeyUsesCommand:
    """#46: with no file path, the command identifies the action."""

    def test_different_commands_are_not_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_bash(f"git log -{i}", i))
        assert LoopDetector(threshold=4, window=10).check(buf) is None

    def test_same_command_is_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_bash("pytest" if i % 2 else f"ls {i}", i))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None
        assert warning.details["last_command"] == "pytest"
        assert warning.details["tool"] == "Bash" and warning.details["path"] is None

    def test_claude_bookkeeping_labels_are_not_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_make_action(("system", "queue-operation", "text_output")[i % 3],
                                 offset_seconds=i))
        assert LoopDetector(threshold=4, window=10).check(buf) is None


def _edit(path: str, old: str, new: str, i: int, tool: str = "Edit",
          result: str | None = "ok") -> Action:
    """A Claude Code Edit call; *result* "ok" (merged, success), "error"
    (merged, failed) or None (no result yet)."""
    action = _make_action(tool, ToolType.EDIT, file_path=path, offset_seconds=i)
    action.raw = {"type": "tool_use", "name": tool,
                  "input": {"file_path": path, "old_string": old, "new_string": new}}
    if result is not None:
        action.result_revision = 1
    if result == "error":
        action.success, action.error_message = False, "String to replace not found"
    return action


def _edits(pairs, result: str | None = "ok") -> ActionBuffer:
    buf = ActionBuffer()
    for i in range(4):
        buf.add(_bash(f"git log -{i}", i))
    for i, (old, new) in enumerate(pairs):
        buf.add(_edit("/p/app.py", old, new, 10 + i, result=result))
    return buf


class TestLoopKeyUsesEditContent:
    """A file edit's key holds what it writes: different edits to one file
    are work, the same edit repeated is a loop."""

    def test_six_different_edits_to_one_file_are_not_a_loop(self):
        buf = ActionBuffer()
        for i in range(4):
            buf.add(_bash(f"git log -{i}", i))
        for i in range(6):
            buf.add(_edit("/p/app.py", f"x = {i}", f"x = {i + 1}", 10 + i))
        assert LoopDetector(threshold=4, window=10).check(buf) is None

    def test_same_edit_six_times_is_a_high_loop(self):
        buf = ActionBuffer()
        for i in range(4):
            buf.add(_bash(f"git log -{i}", i))
        for i in range(6):
            buf.add(_edit("/p/app.py", "x = 1", "x = 2", 10 + i))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["tool"] == "Edit" and warning.details["path"] == "/p/app.py"

    def test_write_of_same_content_six_times_is_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            action = _make_action("Write", ToolType.WRITE, file_path="/p/a.md", offset_seconds=i)
            action.raw = {"type": "tool_use", "name": "Write",
                          "input": {"file_path": "/p/a.md", "content": "same"}}
            buf.add(action)
        assert LoopDetector(threshold=4, window=10).check(buf) is not None

    def test_edit_without_kept_input_keys_on_path_as_before(self):
        """A parser that keeps no input: tool + path, as before."""
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_make_action("edit", ToolType.EDIT, file_path="/p/a.py", offset_seconds=i))
        assert LoopDetector(threshold=4, window=10).check(buf) is not None

    def test_whitespace_only_edits_are_a_high_loop(self):
        """QA #317: 12 Edits that each add one space (develop: loop high)."""
        pairs = [("x = 1" + " " * i, "x = 1" + " " * (i + 1)) for i in range(12)]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs))
        assert warning is not None and warning.severity.value == "high"

    def test_space_between_words_is_whitespace_only(self):
        pairs = [("ab", "a b"), ("a b", "a  b"), ("ab", "a\tb")] * 2
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs))
        assert warning is not None and warning.severity.value == "high"

    def test_edit_and_undo_toggling_is_a_high_loop(self):
        """QA #317: A->B, B->A, ... (develop: loop high)."""
        pairs = [("x = 1", "x = 2") if i % 2 == 0 else ("x = 2", "x = 1") for i in range(8)]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs))
        assert warning is not None and warning.severity.value == "high"

    def test_failed_different_edits_to_one_file_are_a_loop(self):
        """A failing edit keeps develop's per-file key: retrying it with
        different text is still a loop."""
        pairs = [(f"x = {i}", f"x = {i + 1}") for i in range(6)]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs, result="error"))
        assert warning is not None and warning.severity.value == "high"

    def test_edits_without_a_result_keep_the_per_file_key(self):
        pairs = [(f"x = {i}", f"x = {i + 1}") for i in range(6)]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs, result=None))
        assert warning is not None and warning.severity.value == "high"

    def test_writes_of_different_content_keep_the_per_file_key(self):
        """Write is keyed on tool + path as on develop (a toggle or a
        whitespace change of a whole file is still a loop)."""
        buf = ActionBuffer()
        for i in range(10):
            action = _make_action("Write", ToolType.WRITE, file_path="/p/a.py", offset_seconds=i)
            action.raw = {"type": "tool_use", "name": "Write",
                          "input": {"file_path": "/p/a.py", "content": "x = 1" + " " * i}}
            action.result_revision = 1
            buf.add(action)
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.severity.value == "high"



def _cycle(n: int, length: int) -> list[tuple[str, str]]:
    """n edits cycling one line through *length* states: s0->s1, ..., s{length-1}->s0."""
    return [(f"x = {i % length}", f"x = {(i + 1) % length}") for i in range(n)]


def _multi(path: str, pairs, i: int) -> Action:
    action = _make_action("MultiEdit", ToolType.EDIT, file_path=path, offset_seconds=i)
    action.raw = {"type": "tool_use", "name": "MultiEdit", "input": {
        "file_path": path, "edits": [{"old_string": o, "new_string": n} for o, n in pairs]}}
    action.result_revision = 1
    return action


class TestEditKeyReturnsToAnEarlierState:
    """Round-3 critic of #317: the content key is used for a file only when
    all its edits in the window succeeded and none returns the file to an
    earlier state; otherwise develop@35dc817's per-file key and verdict."""

    @pytest.mark.parametrize("length", [3, 4, 5])
    def test_repeated_cycle_is_a_high_loop(self, length):
        warning = LoopDetector(threshold=4, window=10).check(_edits(_cycle(12, length)))
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["count"] == 10
        assert warning.details["loop_id"] == hashlib.sha1(b"Edit:/p/app.py").hexdigest()[:12]

    def test_one_return_puts_the_whole_file_on_the_per_file_key(self):
        """5 forward edits, then one back to the first text: 6 edits, high."""
        pairs = [(f"x = {i}", f"x = {i + 1}") for i in range(5)] + [("x = 5", "x = 0")]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs))
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["count"] == 6

    def test_whitespace_only_edits_on_different_lines_are_a_high_loop(self):
        """Each edit only respaces its own line: no earlier text comes back,
        but the file is where it was (develop@35dc817: loop high)."""
        pairs = [(f"v{i}=1", f"v{i} = 1") for i in range(6)]
        warning = LoopDetector(threshold=4, window=10).check(_edits(pairs))
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["count"] == 6

    def test_nine_distinct_edits_and_one_failure_is_a_high_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_edit("/p/app.py", f"x = {i}", f"x = {i + 1}", i,
                          result="error" if i == 9 else "ok"))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["count"] == 10

    @pytest.mark.parametrize("first", ["ok", "error"])
    def test_alternating_success_and_failure_is_a_high_loop(self, first):
        buf = ActionBuffer()
        for i in range(4):
            buf.add(_bash(f"git log -{i}", i))
        other = "error" if first == "ok" else "ok"
        for i in range(8):
            buf.add(_edit("/p/app.py", f"x = {i}", f"x = {i + 1}", 10 + i,
                          result=first if i % 2 == 0 else other))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.severity.value == "high"
        assert warning.details["count"] == 8

    @pytest.mark.parametrize("n", [5, 6, 8, 10, 12])
    def test_distinct_successful_edits_with_no_return_are_not_a_loop(self, n):
        pairs = [(f"x = {i}", f"x = {i + 1}") for i in range(n)]
        assert LoopDetector(threshold=4, window=10).check(_edits(pairs)) is None

    def test_distinct_multiedits_are_not_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            buf.add(_multi("/p/a.py", [(f"a{i}", f"a{i + 1}"), (f"b{i}", f"b{i + 1}")], i))
        assert LoopDetector(threshold=4, window=10).check(buf) is None

    def test_multiedit_returning_an_earlier_text_is_a_loop(self):
        buf = ActionBuffer()
        for i in range(10):
            # The second pair puts back b0 every time.
            buf.add(_multi("/p/a.py", [(f"a{i}", f"a{i + 1}"), (f"b{i + 1}", "b0")], i))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.severity.value == "high"

    def test_a_write_to_the_file_keeps_the_per_file_key(self):
        buf = _edits([(f"x = {i}", f"x = {i + 1}") for i in range(6)])
        action = _make_action("Write", ToolType.WRITE, file_path="/p/app.py", offset_seconds=30)
        action.raw = {"type": "tool_use", "name": "Write",
                      "input": {"file_path": "/p/app.py", "content": "x"}}
        action.result_revision = 1
        buf.add(action)
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.details["tool"] == "Edit"
        assert warning.details["count"] == 6

    def test_a_cycle_on_another_file_leaves_this_file_on_content_keys(self):
        buf = ActionBuffer()
        for i in range(5):
            buf.add(_edit("/p/a.py", f"x = {i}", f"x = {i + 1}", 2 * i))
            old, new = _cycle(5, 2)[i]
            buf.add(_edit("/p/b.py", old, new, 2 * i + 1))
        warning = LoopDetector(threshold=4, window=10).check(buf)
        assert warning is not None and warning.details["path"] == "/p/b.py"
        assert warning.details["count"] == 5

    def test_keys_of_a_clean_file_are_its_content_keys(self):
        actions = [_edit("/p/a.py", f"x = {i}", f"x = {i + 1}", i) for i in range(6)]
        assert loop_keys(actions) == [edit_content_key(a) for a in actions]
        assert len(set(loop_keys(actions))) == 6

    def test_tool_thrash_counts_a_cycle(self):
        score, evidence = _repeated_tool_calls(_edits(_cycle(12, 3)), window=20)
        assert score > 0 and "Edit on /p/app.py" in evidence[0]
        score, _ = _repeated_tool_calls(_edits([(f"x{i}", f"x{i + 1}") for i in range(12)]))
        assert score == 0
