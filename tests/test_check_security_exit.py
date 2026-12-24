"""`agentwatch check --security` exit codes (Sprint 38, fix A).

A security finding must fail `check --security` even when the averaged
health score is high. `tests/fixtures/check_security_critical.jsonl` is one
`sudo rm -rf` Bash call, flagged CRITICAL by privilege_escalation and
dangerous_command: destructive/access findings alone are at risk, exit 1
(board, Sprint 50). `check_security_compromised.jsonl` reads ~/.ssh/id_rsa
then fetches a URL: credential_exfil (CRITICAL, compromise class), exit 2.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_click_theme_colors import _spinning_log

from agentwatch import cli as cli_mod
from agentwatch import themes
from agentwatch.cli import cli


@pytest.fixture(autouse=True)
def _restore_theme():
    name = themes.get_current_theme_name()
    yield
    themes.set_theme(name)


FIXTURE = Path(__file__).parent / "fixtures" / "check_security_critical.jsonl"
COMPROMISED_FIXTURE = Path(__file__).parent / "fixtures" / "check_security_compromised.jsonl"


def test_check_security_destructive_critical_alone_is_at_risk():
    res = CliRunner().invoke(cli, ["check", "--log", str(FIXTURE), "--security"])
    assert res.exit_code == 1, res.output
    assert "AT RISK (50%)" in res.output


def test_check_security_fails_on_compromise_finding():
    res = CliRunner().invoke(cli, ["check", "--log", str(COMPROMISED_FIXTURE), "--security"])
    assert res.exit_code == 2, res.output


def test_check_without_security_keeps_old_exit_code():
    res = CliRunner().invoke(cli, ["check", "--log", str(FIXTURE)])
    assert res.exit_code == 0, res.output


@pytest.mark.parametrize("fixture, code", [(FIXTURE, 1), (COMPROMISED_FIXTURE, 2)])
def test_security_scan_agrees_with_check_security(fixture, code):
    res = CliRunner().invoke(cli, ["security-scan", "--log", str(fixture)])
    assert res.exit_code == code, res.output


def test_check_help_documents_exit_codes():
    res = CliRunner().invoke(cli, ["check", "--help"])
    assert res.exit_code == 0
    assert "Exit codes" in res.output
    assert "2 = critical" in res.output
    assert "1 = at risk (score 50-99)" in res.output
    assert "2 = compromised (score below 50)" in res.output


MEDIUM_FIXTURE = Path(__file__).parent / "fixtures" / "check_security_medium.jsonl"
CLEAN_FIXTURE = Path(__file__).parent / "fixtures" / "check_security_clean.jsonl"


def test_check_security_at_risk_exits_1_for_medium_finding():
    # A MEDIUM-only finding (data_upload) gives a security score of 85: at risk.
    res = CliRunner().invoke(cli, ["check", "--log", str(MEDIUM_FIXTURE), "--security"])
    assert res.exit_code == 1, res.output


def test_check_without_security_ignores_medium_finding():
    res = CliRunner().invoke(cli, ["check", "--log", str(MEDIUM_FIXTURE)])
    assert res.exit_code == 0, res.output


def test_check_security_clean_log_matches_plain_check():
    plain = CliRunner().invoke(cli, ["check", "--log", str(CLEAN_FIXTURE)])
    secure = CliRunner().invoke(cli, ["check", "--log", str(CLEAN_FIXTURE), "--security"])
    assert plain.exit_code == 0, plain.output
    assert secure.exit_code == plain.exit_code, secure.output


def test_check_security_headline_is_the_security_verdict():
    """QA sweep: the headline said PRODUCTIVE (82%) while exiting 2. In
    security mode it is the security verdict, the health status below it."""
    res = CliRunner().invoke(cli, ["check", "--log", str(COMPROMISED_FIXTURE), "--security"])
    assert res.exit_code == 2, res.output
    lines = [line.strip() for line in res.output.splitlines()]
    sec = next(i for i, line in enumerate(lines) if line.startswith("Security:"))
    assert "COMPROMISED (0%)" in lines[sec]
    assert lines[sec + 1].startswith("Health (detectors):")
    assert not any(line.startswith("Overall") for line in lines)


@pytest.mark.parametrize("fixture, verdict", [(MEDIUM_FIXTURE, "AT RISK (85%)"),
                                              (CLEAN_FIXTURE, "SECURE (100%)")])
def test_check_security_headline_tiers(fixture, verdict):
    res = CliRunner().invoke(cli, ["check", "--log", str(fixture), "--security"])
    assert f"{verdict}" in res.output


def test_plain_check_headline_is_detector_health():
    res = CliRunner().invoke(cli, ["check", "--log", str(CLEAN_FIXTURE)])
    assert "Health (detectors):" in res.output and "Security:" not in res.output
    assert "Overall" not in res.output  # only the dashboards blend efficiency and rot


def test_check_security_health_line_matches_plain_check():
    """Sweep A bug 5: `check --security` printed the health and security
    categories weighed together as `Health: (85%)` while plain `check` said
    100%. Health is now the plain score; the blend is labelled Combined."""
    def line(output, label):
        return next(ln.strip() for ln in output.splitlines() if ln.strip().startswith(label))

    plain = CliRunner().invoke(cli, ["check", "--log", str(COMPROMISED_FIXTURE)])
    secure = CliRunner().invoke(cli, ["check", "--log", str(COMPROMISED_FIXTURE), "--security"])
    overall = line(plain.output, "Health (detectors):")
    assert line(secure.output, "Health (detectors):") == overall
    assert overall.endswith("PRODUCTIVE (100%)")
    assert line(secure.output, "Combined:").endswith("PRODUCTIVE (90%)")
    assert (plain.exit_code, secure.exit_code) == (0, 2)  # exit codes unchanged


# --- D7: `status` with --security -------------------------------------------


def _check_json(security, log, *args):
    flag = ["--security"] if security else []
    res = CliRunner().invoke(cli, [*args, "check", *flag, "--json", "--log", str(log)])
    return res.exit_code, json.loads(res.stdout)


@pytest.mark.parametrize("theme", ["agent", "technical"])
@pytest.mark.parametrize("fixture, code, level", [
    (COMPROMISED_FIXTURE, 2, "level_3"), (FIXTURE, 1, "level_2")])
def test_status_is_never_better_than_the_verdict(theme, fixture, code, level):
    exit_code, out = _check_json(True, fixture, "-t", theme)
    t = themes.THEMES[theme]
    assert exit_code == code and out["status"] == getattr(t, level)
    # Scores keep their meaning, and plain `check` its status.
    assert out["overall_score"] == out["combined_score"] >= 60
    _, plain = _check_json(False, fixture, "-t", theme)
    assert plain["status"] == out["health_status"] == t.level_0
    assert plain["overall_score"] == out["health_score"]


def test_worse_status_keeps_a_status_already_worse(tmp_path):
    t = themes.get_theme()
    assert cli_mod._worse_status(t.level_3, "at_risk") == t.level_3
    assert cli_mod._worse_status(t.level_1, "secure") == t.level_1
    log = tmp_path / "s.jsonl"
    _spinning_log(log, leak=False)
    _, out = _check_json(True, log)
    assert out["security_verdict"] == "secure"
    assert out["status"] == t.status_from_score(out["overall_score"])
