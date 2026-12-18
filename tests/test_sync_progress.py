"""Round-2 sweep M6: the first `report` / `history sync` read logs for up to
a minute with no output. On a TTY, more than 20 logs to read show a one-line
progress on stderr, cleared at the end; never with --json / --format csv."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from test_history import env, write_log  # noqa: F401  (env is a fixture)

from agentwatch import cli as cli_mod
from agentwatch import history
from agentwatch.cli import cli


def test_sync_reports_progress(env):  # noqa: F811
    for n in range(3):
        write_log(env / f"{n}.jsonl")
    calls = []
    counts = history.sync(history.connect(), progress=lambda d, t: calls.append((d, t)))
    assert counts["new"] == 3
    assert calls == [(0, 3), (1, 3), (2, 3), (3, 3)]


def _fake_sync(total):
    def sync(conn, days=None, include_active=False, now=None, full=False, progress=None):
        for done in range(total + 1):
            if progress is not None:
                progress(done, total)
        return {"new": total, "updated": 0, "unchanged": 0, "active": 0, "older": 0,
                "pruned": 0}
    return sync


@pytest.fixture
def tty(env, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cli_mod, "_stderr_is_tty", lambda: True)
    monkeypatch.setattr(cli_mod, "SYNC_PROGRESS_EVERY_S", 0)
    return monkeypatch


def test_history_sync_shows_and_clears_progress(tty):
    tty.setattr(history, "sync", _fake_sync(25))
    res = CliRunner().invoke(cli, ["history", "sync"])
    assert res.exit_code == 0, res.output
    err = res.stderr
    assert "reading 25 logs... (0/25)" in err and "(25/25)" in err
    assert err.endswith("\r" + " " * len("reading 25 logs... (25/25)") + "\r")
    assert "reading" not in res.stdout


@pytest.mark.parametrize("args", [["--json"], ["--format", "json"], ["--format", "csv"]])
def test_report_machine_formats_show_no_progress(tty, args):
    tty.setattr(history, "sync", _fake_sync(25))
    res = CliRunner().invoke(cli, ["report", *args])
    assert res.exit_code == 0, res.output
    assert "reading" not in res.stderr and "reading" not in res.stdout
    if "csv" not in args:
        json.loads(res.stdout)


def test_report_text_shows_progress(tty):
    tty.setattr(history, "sync", _fake_sync(25))
    res = CliRunner().invoke(cli, ["report"])
    assert res.exit_code == 0, res.output
    assert "reading 25 logs..." in res.stderr


def test_few_logs_or_no_tty_show_nothing(env, monkeypatch):  # noqa: F811
    monkeypatch.setattr(history, "sync", _fake_sync(20))
    monkeypatch.setattr(cli_mod, "_stderr_is_tty", lambda: True)
    assert "reading" not in CliRunner().invoke(cli, ["history", "sync"]).stderr
    monkeypatch.setattr(history, "sync", _fake_sync(25))
    monkeypatch.setattr(cli_mod, "_stderr_is_tty", lambda: False)
    assert "reading" not in CliRunner().invoke(cli, ["history", "sync"]).stderr


def test_progress_is_throttled(monkeypatch):
    monkeypatch.setattr(cli_mod, "_stderr_is_tty", lambda: True)
    clock = iter([0.0, 0.1, 0.2, 0.7])
    monkeypatch.setattr(cli_mod.time, "monotonic", lambda: next(clock))
    shown = []
    monkeypatch.setattr(cli_mod.click, "echo", lambda text, **kw: shown.append(text))
    p = cli_mod._SyncProgress()
    for done in range(4):
        p(done, 30)
    assert [t.strip() for t in shown] == ["reading 30 logs... (0/30)",
                                          "reading 30 logs... (3/30)"]
