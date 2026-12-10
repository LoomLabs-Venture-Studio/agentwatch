"""Secrets must not reach display text built from agent commands, errors and
prompts: tool_thrash evidence (rot "Top signals"), and the `stats` trivial
call list, its prompts and its top-command labels."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from agentwatch import cli
from agentwatch.cc_stats import parse_session_stats
from agentwatch.detectors.health.tool_thrash import compute_tool_thrash
from agentwatch.health.rot import RotScorer
from agentwatch.parser.models import Action, ActionBuffer, ToolType

# Fake keys, built so they match the scanner's patterns. Only the body
# (after the fixed prefix) is checked for leaks.
_ANT_BODY = "Zq9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE" * 3 + "9xAA"
_AKIA_BODY = "Q7RZ4XK2PL9MWN3V"
_BEARER_BODY = "tKn5Vb8Hq2Lw6Rx9Jd3Fm7Pz4Sy1Gc0E"

KEYS = [
    ("sk-ant-api03-" + _ANT_BODY, _ANT_BODY),
    ("AKIA" + _AKIA_BODY, _AKIA_BODY),
]

_T0 = datetime(2026, 1, 1, 12, 0, 0)


def _leaks(text: str, body: str, run: int = 12) -> bool:
    """True if any *run*-char slice of *body* appears in *text* (any case:
    error normalization lowercases)."""
    low = text.lower()
    return any(body[i:i + run].lower() in low for i in range(len(body) - run + 1))


def _commands(key: str) -> list[str]:
    """Commands holding *key* at offsets around the 60-char cut."""
    out = []
    for pad in (0, 5, 20, 40, 48, 52, 56, 58, 60, 62, 70):
        out.append(f"echo {'x' * pad} && curl -H 'x-api-key: {key}' https://api.example")
        out.append(f"{'y' * pad} export TOKEN={key}")
    return out


def _bearer_commands() -> list[str]:
    return [
        f"{'z' * pad} curl -H \"Authorization: Bearer {_BEARER_BODY}\" https://api.example"
        for pad in (0, 10, 25, 30, 35, 40, 50, 60)
    ]


def _errors(key: str) -> list[str]:
    """Errors echoing *key* at offsets around the 80-char cut."""
    return [
        f"Error: {'w ' * (pad // 2)}invalid api key {key} (status rejected)"
        for pad in (0, 10, 30, 50, 60, 64, 70, 76, 80, 90)
    ]


def _buffer(command: str | None, error: str | None, n: int = 10) -> ActionBuffer:
    buf = ActionBuffer(max_size=2000)
    for i in range(n):
        buf.add(Action(
            timestamp=_T0 + timedelta(seconds=i),
            tool_name="Bash",
            tool_type=ToolType.BASH,
            success=error is None,
            command=command,
            error_message=error,
        ))
    return buf


def _all_text(buf: ActionBuffer) -> str:
    result = compute_tool_thrash(buf)
    parts = list(result.evidence)
    for c in result.contributors:
        parts += list(c.evidence)
    parts += RotScorer().update(buf).top_reasons
    return "\n".join(parts)


_CASES = (
    [(cmd, body) for key, body in KEYS for cmd in _commands(key)]
    + [(cmd, _BEARER_BODY) for cmd in _bearer_commands()]
)


@pytest.mark.parametrize(("command", "body"), _CASES)
def test_repeated_command_evidence_is_redacted(command, body):
    text = _all_text(_buffer(command, None))
    assert "repeated" in text  # the signal still fires
    assert not _leaks(text, body), text


_ERR_CASES = (
    [(err, body) for key, body in KEYS for err in _errors(key)]
    + [(f"401: {'v' * pad} Authorization: Bearer {_BEARER_BODY} rejected", _BEARER_BODY)
       for pad in (0, 20, 40, 60, 70)]
)


@pytest.mark.parametrize(("error", "body"), _ERR_CASES)
def test_repeated_error_evidence_is_redacted(error, body):
    text = _all_text(_buffer("npm test", error))
    assert "error repeated" in text
    assert not _leaks(text, body), text


def test_repeated_error_grouping_unchanged():
    """Redaction is display-only: identical errors still group."""
    buf = _buffer("npm test", "FAIL src/app.test.js line 12")
    result = compute_tool_thrash(buf)
    err = next(c for c in result.contributors if c.name == "repeated_errors")
    assert err.value == 1.0
    assert "error repeated 10x" in err.evidence[0]


# ---------------------------------------------------------------------------
# stats: trivial calls, prompts, top labels
# ---------------------------------------------------------------------------

def _write_session(tmp_path, command: str, prompt: str):
    lines = [
        {"type": "user", "uuid": "u1", "message": {"role": "user", "content": prompt}},
        {
            "type": "assistant", "uuid": "a1", "parentUuid": "u1",
            "message": {
                "id": "msg_1", "model": "claude-sonnet-4-5",
                "usage": {"input_tokens": 10, "output_tokens": 5},
                "content": [{"type": "tool_use", "id": "t1", "name": "Bash",
                             "input": {"command": command}}],
            },
        },
    ]
    p = tmp_path / "s.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    return p


_GHP_BODY = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"

_STATS_CASES = [
    ("GH_TOKEN=ghp_" + _GHP_BODY, _GHP_BODY),
    ("export TOKEN=AKIA" + _AKIA_BODY, _AKIA_BODY),
    ("echo sk-ant-api03-" + _ANT_BODY, _ANT_BODY),
]


@pytest.mark.parametrize(("command", "body"), _STATS_CASES)
@pytest.mark.parametrize("pad", [0, 30, 50, 150, 190])
def test_stats_trivial_calls_redacted(tmp_path, capsys, command, body, pad):
    prompt = f"{'p' * pad} please use key sk-ant-api03-{_ANT_BODY} now"
    report = parse_session_stats(_write_session(tmp_path, command, prompt))
    assert report.trivial_calls, "command should count as trivial"

    tc = report.trivial_calls[0]
    assert not _leaks(tc.command, body)
    assert not _leaks(tc.user_prompt, _ANT_BODY)
    assert not _leaks(json.dumps(report.to_dict()), body)
    for label in report.top_trivial_commands:
        assert not _leaks(label, body)

    cli._print_trivial_list(report, show_prompts=True)
    cli._print_burn_report(report)
    out = capsys.readouterr().out
    assert not _leaks(out, body), out
    assert not _leaks(out, _ANT_BODY), out
