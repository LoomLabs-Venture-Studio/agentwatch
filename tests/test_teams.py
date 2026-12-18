"""Tests for team health scoring."""

from agentwatch.health.score import (
    HealthReport,
    calculate_team_health,
)


def _make_report(overall_score: int) -> HealthReport:
    """Create a minimal HealthReport with the given score."""
    return HealthReport(
        overall_score=overall_score,
        category_scores={},
        warnings=[],
    )


class TestCalculateTeamHealth:
    def test_empty_members(self):
        """Empty team returns 100 score."""
        report = calculate_team_health({}, root_pid=100)
        assert report.overall_score == 100
        assert report.member_count == 0

    def test_solo_root(self):
        """Single root agent: team score = root score."""
        report = calculate_team_health(
            {100: _make_report(75)},
            root_pid=100,
            team_name="test-team",
        )
        assert report.overall_score == 75
        assert report.member_count == 1
        assert report.subagent_count == 0
        assert report.team_name == "test-team"

    def test_root_and_subagents_weighted(self):
        """Root 50% weight, sub-agents share 50%."""
        report = calculate_team_health(
            {100: _make_report(80), 200: _make_report(70), 300: _make_report(90)},
            root_pid=100,
        )
        # root=80*0.5=40, sub_avg=(70+90)/2=80*0.5=40, total=80
        assert report.overall_score == 80
        assert report.subagent_count == 2

    def test_cascade_failure_warning(self):
        """Triggers when majority of sub-agents are struggling."""
        report = calculate_team_health(
            {100: _make_report(90), 200: _make_report(30), 300: _make_report(25)},
            root_pid=100,
        )
        # Both sub-agents below 60 -> cascade warning
        signals = [w.signal for w in report.cross_agent_warnings]
        assert "team_cascade_failure" in signals

    def test_subagent_distress_warning(self):
        """Root healthy, sub-agent critical."""
        report = calculate_team_health(
            {100: _make_report(90), 200: _make_report(30)},
            root_pid=100,
        )
        signals = [w.signal for w in report.cross_agent_warnings]
        assert "subagent_distress" in signals

    def test_no_warnings_when_all_healthy(self):
        """No cross-agent warnings when everyone is healthy."""
        report = calculate_team_health(
            {100: _make_report(90), 200: _make_report(85), 300: _make_report(95)},
            root_pid=100,
        )
        assert len(report.cross_agent_warnings) == 0

    def test_cross_agent_penalty_applied(self):
        """Cross-agent warnings reduce the overall team score."""
        report = calculate_team_health(
            {100: _make_report(90), 200: _make_report(30), 300: _make_report(25)},
            root_pid=100,
        )
        # Without penalty: root=90*0.5=45, sub_avg=(30+25)/2=27.5*0.5=13.75 -> 58
        # With cascade warning (HIGH=30): 58 - 30 = 28
        # With subagent_distress (MEDIUM=15): 28 - 15 = 13
        assert report.overall_score < 58
        assert len(report.cross_agent_warnings) > 0

    def test_score_clamped_at_zero(self):
        """Team score never goes below 0."""
        report = calculate_team_health(
            {100: _make_report(10), 200: _make_report(5), 300: _make_report(5)},
            root_pid=100,
        )
        assert report.overall_score >= 0

    def test_to_dict(self):
        """TeamHealthReport serializes correctly."""
        report = calculate_team_health(
            {100: _make_report(80), 200: _make_report(60)},
            root_pid=100,
            team_name="test",
        )
        d = report.to_dict()
        assert "team_id" in d
        assert "overall_score" in d
        assert "member_scores" in d
        assert "cross_agent_warnings" in d
        assert d["member_count"] == 2

    def test_root_key_other_than_pid(self):
        """Members keyed by log path: the root is *root_key*."""
        report = calculate_team_health(
            {"lead": _make_report(82), "a": _make_report(94), "b": _make_report(96)},
            root_pid=100, root_key="lead",
        )
        assert report.overall_score == int(82 * 0.5 + 95 * 0.5)
        assert report.subagent_count == 2
        assert report.team_id == 100


def test_watch_all_team_blends_lead_and_subagents_sharing_its_pid():
    """Round-2 sweep M4: subagent rows share the lead's pid; keyed by pid,
    each overwrote the one before and the team showed the last subagent's
    score (96 here) instead of the 50/50 blend."""
    from pathlib import Path
    from types import SimpleNamespace

    from agentwatch.ui.multi_app import MultiAgentWatchApp

    app = MultiAgentWatchApp()
    lead = Path("lead.jsonl")
    a, b = Path("subagents/agent-a.jsonl"), Path("subagents/agent-b.jsonl")
    app.agents = {lead: {"pid": 7}, a: {"pid": 7, "parent_log": lead},
                  b: {"pid": 7, "parent_log": lead}}
    app._team_by_pid = {7: 7}
    app.teams = {7: SimpleNamespace(name="claude-code:x")}
    app._update_teams({lead: _make_report(82), a: _make_report(94), b: _make_report(96)})
    assert app._team_scores[7] == int(82 * 0.5 + 95 * 0.5) == 88
