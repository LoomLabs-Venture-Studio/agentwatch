"""`watch` / `watch-all` (dashboard and --headless) exit with the app's
return code when Textual stopped on an error (a crash in compose or on
mount). Textual prints the traceback and sets return_code, but run()
returns normally, so this used to exit 0.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from agentwatch.cli import cli

CLEAN = Path(__file__).parent / "fixtures" / "check_security_clean.jsonl"


@pytest.fixture
def no_agents(monkeypatch):
    monkeypatch.setattr("agentwatch.cli.find_running_agents", lambda *a: [])


def _fake_run(code):
    def run(self, **kw):
        self._return_code = code  # what Textual sets after an unhandled error
    return run


@pytest.mark.parametrize("headless", [True, False], ids=["headless", "tui"])
def test_watch_all_exits_1_after_app_error(no_agents, monkeypatch, headless):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run", _fake_run(1))
    args = ["watch-all", "--all-logs"] if not headless else ["watch-all", "--headless"]
    if not headless:
        monkeypatch.setattr("agentwatch.parser.logs.DEFAULT_SEARCH_PATHS", [Path.cwd()])
    r = CliRunner().invoke(cli, args)
    assert r.exit_code == 1, r.output
    assert "stopped after an error" in r.stderr


def test_watch_all_headless_clean_stop_exits_0(no_agents, monkeypatch):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run", _fake_run(0))
    r = CliRunner().invoke(cli, ["watch-all", "--headless"])
    assert r.exit_code == 0, r.output
    assert "stopped after an error" not in r.stderr


def test_watch_all_headless_return_code_none_exits_0(no_agents, monkeypatch):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run", _fake_run(None))
    r = CliRunner().invoke(cli, ["watch-all", "--headless"])
    assert r.exit_code == 0, r.output


def test_watch_exits_1_after_app_error(monkeypatch):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run", _fake_run(1))
    r = CliRunner().invoke(cli, ["watch", "--log", str(CLEAN)])
    assert r.exit_code == 1, r.output


async def test_real_app_compose_error_sets_return_code(monkeypatch):
    """The Textual behaviour _run_app relies on: a crash in compose leaves
    return_code 1 (and run() returns normally)."""
    from agentwatch.ui.multi_app import MultiAgentWatchApp

    def boom(self):
        raise RuntimeError("compose exploded")
        yield  # pragma: no cover

    monkeypatch.setattr(MultiAgentWatchApp, "compose", boom)
    app = MultiAgentWatchApp(watch_paths=[], machine_checks=False)
    with pytest.raises(RuntimeError):
        async with app.run_test():
            pass
    assert app.return_code == 1
