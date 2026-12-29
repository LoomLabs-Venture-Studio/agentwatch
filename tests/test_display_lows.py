"""Round-3 sweep, low-severity display and reporting issues."""

from __future__ import annotations

import pytest
from click.testing import CliRunner
from test_ascii_theme_chrome import leak_log  # noqa: F401 (fixture)
from test_report import DAY, NOW, add

from agentwatch import cli as cli_mod
from agentwatch import history, report
from agentwatch.agents import ADAPTERS
from agentwatch.cli import cli
from agentwatch.detectors.base import Category, Severity, Warning


def _run(*args):
    return CliRunner().invoke(cli, [str(a) for a in args])


# --- L3: empty details -----------------------------------------------------


def test_security_alert_leaves_out_empty_details(leak_log, capsys):  # noqa: F811
    out = _run("check", "--security", "--log", leak_log).output
    assert "CRITICAL SECURITY ALERTS" in out and "None" not in out
    w = Warning(Category.CREDENTIAL, Severity.CRITICAL, "secret_leak", "m",
                details={"file_path": None, "count": 0, "names": [], "later": "x"})
    cli_mod.print_security_alert([w])
    out = capsys.readouterr().out
    assert "count: 0" in out  # 0 is a value
    assert not any(k in out for k in ("file_path", "names", "later"))  # still the first 3 keys


# --- L4: report deltas -----------------------------------------------------


def _error(conn, h, kind, count):
    conn.execute("INSERT INTO session_errors (log_hash, kind, tool, count) VALUES (?, ?, ?, ?)",
                 (h, kind, "Bash", count))
    conn.commit()


def test_error_delta_needs_a_previous_period(tmp_path):
    conn = history.connect(tmp_path / "h.db")
    add(conn, "a", days_ago=1)
    _error(conn, "a", "timeout", 3)
    rep = report.build(conn, days=7, now=NOW)
    assert [(k["previous"], k["delta"]) for k in rep["errors"]["by_kind"]] == [(0, None)]
    text = "\n".join(report.render(rep))
    assert "timeout" in text and "3 vs previous" not in text

    # A previous period with sessions but none of these errors is a real +3.
    add(conn, "b", days_ago=9)
    rep = report.build(conn, days=7, now=NOW)
    assert rep["errors"]["by_kind"][0]["delta"] == 3
    assert "+3 vs previous" in "\n".join(report.render(rep))


# --- L6: agents without history --------------------------------------------


@pytest.mark.parametrize("agent, name", [
    ("cursor", "Cursor"), ("opencode", "OpenCode"), ("kilo-code", "Kilo Code"),
    ("aider", "Aider"), ("claude-desktop", "Claude Desktop")])
def test_report_hint_for_agents_without_history(tmp_path, agent, name):
    conn = history.connect(tmp_path / "h.db")
    text = "\n".join(report.render(report.build(conn, agent=agent, now=NOW)))
    assert f"{name} sessions are never recorded" in text and "history sync" not in text


def test_report_hint_for_agents_with_history(tmp_path):
    conn = history.connect(tmp_path / "h.db")
    rest = {a.name for a in ADAPTERS} - {
        "cursor", "opencode", "kilo-code", "aider", "claude-desktop"}
    for agent in (None, *rest):
        text = "\n".join(report.render(report.build(conn, agent=agent, now=NOW + DAY)))
        assert "history sync --include-active" in text, agent


# --- L5, L7, M2: wording ---------------------------------------------------


def test_prune_unit_and_plural(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_mod, "_history_db", lambda: history.connect(tmp_path / "h.db"))
    for value, want in (("1", "1 day ago"), ("1d", "1 day ago"), ("90", "90 days ago")):
        res = _run("history", "prune", "--older-than", value)
        assert res.exit_code == 0 and res.output.endswith(f"more than {want}\n")
    assert "90d or 90" in " ".join(_run("history", "prune", "--help").output.split())


def test_all_logs_help_names_the_agents_it_covers():
    text = " ".join(_run("watch-all", "--help").output.split())
    assert "Watch the Claude Code and Moltbot log directories" in text
    assert "Scan all log directories" not in text


def test_burn_wording_covers_scripts(tmp_path, capsys):
    from agentwatch.cc_stats import StatsReport

    cli_mod._print_burn_report(StatsReport())
    assert "running a script file included" in capsys.readouterr().out
