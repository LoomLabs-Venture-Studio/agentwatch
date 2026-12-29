"""Security score cap (Sprint 50, board decision).

Medium security findings, with or without low ones, can bring a session down
to "at risk" (exit 1) at most, never "compromised" (exit 2); low findings
alone leave it secure (board, 2026-12). Only a HIGH or
CRITICAL finding can make it compromised. CRITICAL still scores 0, and how
HIGH findings combine is unchanged.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from agentwatch.cli import _security_exit_code, cli
from agentwatch.detectors.base import Category, Severity, Warning
from agentwatch.detectors.registry import DetectorRegistry
from agentwatch.health.score import calculate_security_score
from agentwatch.themes import SECURITY_AT_RISK_FLOOR, security_tier_from_score


def _finding(severity: Severity, n: int = 0, category: Category = Category.CREDENTIAL):
    return Warning(
        category=category,
        severity=severity,
        signal=f"synthetic_{severity.value}_{n}",
        message=f"synthetic {severity.value} finding {n}",
    )


def _many(severity: Severity, count: int) -> list[Warning]:
    return [_finding(severity, i) for i in range(count)]


class TestFloor:
    def test_floor_is_the_lowest_at_risk_score(self):
        assert security_tier_from_score(SECURITY_AT_RISK_FLOOR) == "at_risk"
        assert security_tier_from_score(SECURITY_AT_RISK_FLOOR - 1) == "compromised"

    def test_no_findings_is_100(self):
        assert calculate_security_score([]) == 100
        assert _security_exit_code(calculate_security_score([])) == 0

    def test_health_warnings_do_not_count(self):
        health = [_finding(Severity.CRITICAL, i, Category.PROGRESS) for i in range(3)]
        assert calculate_security_score(health) == 100


class TestLowAndMediumCapAtAtRisk:
    @pytest.mark.parametrize("count", [1, 9, 10, 11, 13, 50, 500])
    def test_low_only(self, count):
        score = calculate_security_score(_many(Severity.LOW, count))
        assert score == 100  # LOW alone is secure (board, 2026-12)
        assert _security_exit_code(score) == 0

    @pytest.mark.parametrize("count", [1, 3, 4, 10, 100])
    def test_medium_only(self, count):
        score = calculate_security_score(_many(Severity.MEDIUM, count))
        assert score == max(SECURITY_AT_RISK_FLOOR, 100 - 15 * count)
        assert _security_exit_code(score) == 1

    def test_four_medium_and_thirteen_low_is_at_risk(self):
        """The case the board raised: 100 - 60 - 65 used to reach exit 2."""
        warnings = _many(Severity.MEDIUM, 4) + _many(Severity.LOW, 13)
        score = calculate_security_score(warnings)
        assert score == SECURITY_AT_RISK_FLOOR
        assert security_tier_from_score(score) == "at_risk"
        assert _security_exit_code(score) == 1

    def test_above_the_floor_is_unchanged(self):
        warnings = _many(Severity.MEDIUM, 2) + _many(Severity.LOW, 3)
        assert calculate_security_score(warnings) == 100 - 30 - 15


class TestHighAndCriticalUnchanged:
    def test_single_high_alone_is_at_risk(self):
        score = calculate_security_score([_finding(Severity.HIGH)])
        assert score == 70
        assert _security_exit_code(score) == 1

    def test_single_high_with_mediums_can_still_compromise(self):
        warnings = [_finding(Severity.HIGH)] + _many(Severity.MEDIUM, 2)
        score = calculate_security_score(warnings)
        assert score == 100 - 30 - 30
        assert _security_exit_code(score) == 2

    def test_single_high_with_lows_can_still_compromise(self):
        warnings = [_finding(Severity.HIGH)] + _many(Severity.LOW, 5)
        score = calculate_security_score(warnings)
        assert score == 100 - 30 - 25
        assert _security_exit_code(score) == 2

    @pytest.mark.parametrize(("count", "expected"), [(2, 40), (3, 10), (4, 0), (10, 0)])
    def test_several_highs_combine_as_before(self, count, expected):
        score = calculate_security_score(_many(Severity.HIGH, count))
        assert score == expected
        assert _security_exit_code(score) == 2

    def test_critical_is_zero(self):
        score = calculate_security_score([_finding(Severity.CRITICAL)])
        assert score == 0
        assert _security_exit_code(score) == 2

    def test_critical_among_lows_is_zero(self):
        warnings = _many(Severity.LOW, 3) + [_finding(Severity.CRITICAL)]
        assert calculate_security_score(warnings) == 0


# --- CLI: security-scan / check --security / agentguard / --json ---------


def _write_log(path) -> None:
    lines = [
        json.dumps(
            {"sessionId": "s1", "timestamp": "2026-01-01T12:00:00", "tool": "Bash", "command": c}
        )
        for c in ["ls -la", "python -m pytest -q"]
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def scan_returns(monkeypatch):
    """Make every registry scan return the given security findings."""

    def install(warnings: list[Warning]) -> None:
        def fake_scan(self, actions, buffer):
            for action in actions:
                buffer.add(action)
            return list(warnings)

        monkeypatch.setattr(DetectorRegistry, "scan", fake_scan)

    return install


LOW_AND_MEDIUM = _many(Severity.MEDIUM, 4) + _many(Severity.LOW, 13)


class TestCli:
    def test_security_scan_low_and_medium_exits_1(self, tmp_path, scan_returns):
        scan_returns(LOW_AND_MEDIUM)
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(cli, ["security-scan", "--log", str(log)])

        assert result.exit_code == 1, result.output
        assert f"AT RISK ({SECURITY_AT_RISK_FLOOR}%)" in result.output

    def test_security_scan_json_status_is_at_risk(self, tmp_path, scan_returns):
        scan_returns(LOW_AND_MEDIUM)
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(cli, ["security-scan", "--json", "--log", str(log)])

        data = json.loads(result.output)
        assert result.exit_code == 1
        assert data["security_score"] == SECURITY_AT_RISK_FLOOR
        assert data["status"] == "at_risk"
        # Findings and severities are reported unchanged.
        assert len(data["warnings"]) == len(LOW_AND_MEDIUM)
        assert sorted(w["severity"] for w in data["warnings"]) == sorted(
            w.severity.value for w in LOW_AND_MEDIUM
        )

    def test_security_scan_two_highs_still_exit_2(self, tmp_path, scan_returns):
        scan_returns(_many(Severity.HIGH, 2))
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(cli, ["security-scan", "--log", str(log)])

        assert result.exit_code == 2

    def test_security_scan_critical_still_exit_2(self, tmp_path, scan_returns):
        scan_returns([_finding(Severity.CRITICAL)])
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(cli, ["security-scan", "--json", "--log", str(log)])

        assert result.exit_code == 2
        assert json.loads(result.output)["security_score"] == 0

    def test_check_security_headline_is_at_risk(self, tmp_path, scan_returns):
        scan_returns(LOW_AND_MEDIUM)
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(cli, ["check", "--security", "--log", str(log)])

        assert f"AT RISK ({SECURITY_AT_RISK_FLOOR}%)" in result.output

    def test_agentguard_scan_matches(self, tmp_path, scan_returns):
        from agentwatch.cli import _build_guard_cli

        scan_returns(LOW_AND_MEDIUM)
        log = tmp_path / "s.jsonl"
        _write_log(log)

        result = CliRunner().invoke(_build_guard_cli(), ["scan", "--log", str(log)])

        assert result.exit_code == 1, result.output
        assert f"AT RISK ({SECURITY_AT_RISK_FLOOR}%)" in result.output
