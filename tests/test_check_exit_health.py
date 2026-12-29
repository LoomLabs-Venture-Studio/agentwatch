"""`check --security`'s exit code: health's part is the health score plain
`check` gives, never the Combined score (round-2 sweep M2), and `--json`
carries the scores behind it (M3)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_click_theme_colors import _spinning_log

from agentwatch.cli import cli

FIXTURES = Path(__file__).parent / "fixtures"
SECURITY_FIXTURES = [FIXTURES / f"check_security_{n}.jsonl"
                     for n in ("critical", "compromised", "medium", "clean")]


def _logs(tmp_path) -> list[Path]:
    spinning, leaking = tmp_path / "spin.jsonl", tmp_path / "leak.jsonl"
    _spinning_log(spinning, False)
    _spinning_log(leaking, True)
    return [spinning, leaking, *SECURITY_FIXTURES]


def _run(*args):
    return CliRunner().invoke(cli, ["check", *args])


def test_spinning_session_still_fails_with_security(tmp_path):
    log = tmp_path / "spin.jsonl"
    _spinning_log(log, False)
    plain, secure = _run("--log", str(log)), _run("--security", "--log", str(log))
    assert plain.exit_code == 1, plain.output
    assert secure.exit_code == 1, secure.output  # was 0: Combined 74 passed it


def test_security_never_loosens_the_exit_code(tmp_path):
    for log in _logs(tmp_path):
        plain, secure = _run("--log", str(log)), _run("--security", "--log", str(log))
        assert secure.exit_code >= plain.exit_code, (log.name, secure.output)


def _code(score: int) -> int:
    return 2 if score < 40 else 1 if score < 60 else 0


@pytest.mark.parametrize("leak", [False, True])
def test_security_json_rebuilds_the_exit_code(tmp_path, leak):
    log = tmp_path / "s.jsonl"
    _spinning_log(log, leak)
    plain = _run("--json", "--log", str(log))
    res = _run("--security", "--json", "--log", str(log))
    out = json.loads(res.output)
    assert out["health_score"] == json.loads(plain.output)["overall_score"] == 49
    assert out["health_status"] == json.loads(plain.output)["status"]
    assert out["combined_score"] == out["overall_score"]  # overall_score unchanged
    verdict_code = {"secure": 0, "at_risk": 1, "compromised": 2}[out["security_verdict"]]
    assert res.exit_code == max(_code(out["health_score"]), verdict_code)
    assert (out["security_verdict"], out["security_score"] < 50) == (
        ("compromised", True) if leak else ("secure", False))


def test_plain_json_has_no_new_keys(tmp_path):
    log = tmp_path / "s.jsonl"
    _spinning_log(log, False)
    out = json.loads(_run("--json", "--log", str(log)).output)
    assert "health_score" not in out and "security_verdict" not in out


def test_security_json_on_empty_log_has_null_scores(tmp_path):
    log = tmp_path / "empty.jsonl"
    log.write_text("", encoding="utf-8")
    res = _run("--security", "--json", "--log", str(log))
    assert res.exit_code == 3
    out = json.loads(res.stdout)
    for key in ("health_score", "health_status", "security_score", "security_verdict",
                "combined_score"):
        assert out[key] is None
