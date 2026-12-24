"""Machine-readable output when there is nothing to scan: a JSON object (or,
for `ledger --format jsonl`, one JSON line) with `error`, exit code unchanged,
like `check --json` (round-2 critic L4)."""

import json

import pytest
from click.testing import CliRunner

from agentwatch import cli as cli_mod
from agentwatch.cli import cli


def _run(*args):
    return CliRunner().invoke(cli, list(args))


@pytest.fixture
def empty_log(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("", encoding="utf-8")
    return p


@pytest.fixture
def no_logs(monkeypatch):
    monkeypatch.setattr(cli_mod, "_default_log", lambda: (None, None))


@pytest.mark.parametrize("flag", [["--json"], ["--format", "json"]])
def test_tools_empty_log(empty_log, flag):
    r = _run("tools", "--log", str(empty_log), *flag)
    assert r.exit_code == 3
    data = json.loads(r.stdout)
    assert data["error"] == "No actions found in log file"
    assert data["session"]["log"] == "e.jsonl" and data["session"]["calls"] == 0
    assert data["tools"] == []
    good = _run("tools", "--log", str(empty_log), "--calls", *flag)
    assert json.loads(good.stdout)["calls"] == []


def test_tools_no_log(no_logs):
    r = _run("tools", "--json")
    assert r.exit_code == 3
    data = json.loads(r.stdout)
    assert data["error"].startswith("No log files found") and data["session"]["log"] is None


def test_tools_text_prints_nothing_on_stdout(empty_log):
    r = _run("tools", "--log", str(empty_log), "--format", "text")
    assert r.exit_code == 3 and r.stdout == ""


CSV_HEADERS = {
    "tools": "table,rank,name,metric,value\n",
    "ledger": "ts,agent,tool,kind,target,success,outside_project,destructive,reason\n",
}


@pytest.mark.parametrize("command", CSV_HEADERS)
def test_csv_empty_log_prints_the_header(empty_log, command):
    r = _run(command, "--log", str(empty_log), "--format", "csv")
    assert (r.exit_code, r.stdout) == (3, CSV_HEADERS[command])
    assert r.stderr == "No actions found in log file\n"


@pytest.mark.parametrize("command", CSV_HEADERS)
def test_csv_no_log_prints_the_header(no_logs, command):
    r = _run(command, "--format", "csv")
    assert (r.exit_code, r.stdout) == (3, CSV_HEADERS[command])


def test_ledger_jsonl_empty_log(empty_log):
    r = _run("ledger", "--log", str(empty_log), "--format", "jsonl")
    assert r.exit_code == 3
    lines = r.stdout.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"schema": 1, "error": "No actions found in log file"}
    assert _run("ledger", "--log", str(empty_log)).stdout == ""  # text: stderr only


def test_ledger_jsonl_no_log(no_logs):
    r = _run("ledger", "--format", "jsonl")
    assert r.exit_code == 3 and "error" in json.loads(r.stdout)


def test_subagents_no_log(no_logs):
    r = _run("subagents", "--json")
    assert r.exit_code == 3
    data = json.loads(r.stdout)
    assert data["subagents"] == [] and data["total"] == 0 and data["error"]
    assert _run("subagents").stdout == ""


@pytest.mark.parametrize("flag", [["--json"], ["--format", "json"]])
def test_stats_no_messages(monkeypatch, flag):
    from agentwatch import cc_stats

    monkeypatch.setattr(cc_stats, "compute_stats", lambda **kw: cc_stats.StatsReport())
    r = _run("stats", "--all", *flag)
    assert r.exit_code == 1
    data = json.loads(r.stdout)
    assert data["error"] == "No Claude Code session logs found."
    assert data["messages"] == 0 and data["model"] is None and "totals" in data
    assert _run("stats", "--all").stdout == ""


def test_stats_unknown_session(monkeypatch):
    from agentwatch import cc_stats

    monkeypatch.setattr(cc_stats, "find_session_logs", lambda sid: [])
    r = _run("stats", "--session", "nope", "--json")
    assert r.exit_code == 1
    assert json.loads(r.stdout)["error"] == "No session matching nope found."


def test_report_json_with_no_sessions(tmp_path, monkeypatch):
    """Already fine: report always prints its object."""
    monkeypatch.setattr("agentwatch.agents.ADAPTERS", [])
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "data"))
    r = _run("report", "--format", "json")
    assert r.exit_code == 0
    assert json.loads(r.stdout)["schema"] == 1
