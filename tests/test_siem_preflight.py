"""`--siem-log` is checked before any scan or watch (`check`,
`security-scan`, `watch`, `watch-all`, agentguard's aliases): a missing
`siem` extra exits 1, an unwritable path exits 2 (a usage error, like an
unreadable --log), one line on stderr, never a traceback, and never a
silent headless run that writes nothing.
"""

from __future__ import annotations

import builtins
from pathlib import Path

import pytest
from click.testing import CliRunner

from agentwatch.cli import _build_guard_cli, cli

CLEAN = Path(__file__).parent / "fixtures" / "check_security_clean.jsonl"


@pytest.fixture
def no_agents(monkeypatch):
    monkeypatch.setattr("agentwatch.cli.find_running_agents", lambda *a: [])


@pytest.fixture
def unwritable(tmp_path) -> Path:
    # A regular file as the parent dir: fails for root and on Windows too,
    # unlike a chmod'd directory.
    parent = tmp_path / "afile"
    parent.write_text("x", encoding="utf-8")
    return parent / "siem.jsonl"


@pytest.fixture
def no_siem_extra(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("pythonjsonlogger"):
            raise ImportError("simulated: siem extra not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)


@pytest.mark.parametrize("command", [
    ["check", "--log", str(CLEAN)],
    ["check", "--security", "--log", str(CLEAN)],
    ["security-scan", "--log", str(CLEAN)],
    ["watch", "--log", str(CLEAN)],
    ["watch-all", "--headless"],
], ids=" ".join)
def test_unwritable_siem_log_is_one_line_exit_2(no_agents, monkeypatch, unwritable, command):
    started = []
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run",
                        lambda self, **kw: started.append(True))
    r = CliRunner().invoke(cli, [*command, "--siem-log", str(unwritable)])
    assert r.exit_code == 2, r.output
    assert not started  # failed before anything was watched
    assert isinstance(r.exception, SystemExit)  # no traceback
    lines = [ln for ln in r.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1, r.stderr
    assert lines[0] == (f"Error: cannot write --siem-log {unwritable}: "
                        "a parent is not a directory")
    assert r.stdout == ""


def test_agentguard_scan_unwritable_siem_log_exit_2(unwritable):
    r = CliRunner().invoke(_build_guard_cli(),
                           ["scan", "--log", str(CLEAN), "--siem-log", str(unwritable)])
    assert r.exit_code == 2, r.output
    assert "cannot write --siem-log" in r.stderr


@pytest.mark.parametrize("command", [
    ["check", "--log", str(CLEAN)],
    ["security-scan", "--log", str(CLEAN)],
    ["watch", "--log", str(CLEAN)],
    ["watch-all", "--headless"],
    ["watch-all", "--all-logs", "--headless"],
], ids=" ".join)
def test_missing_siem_extra_fails_fast_exit_1(no_agents, monkeypatch, no_siem_extra,
                                              tmp_path, command):
    started = []
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run",
                        lambda self, **kw: started.append(True))
    siem = tmp_path / "siem.jsonl"
    r = CliRunner().invoke(cli, [*command, "--siem-log", str(siem)])
    assert r.exit_code == 1, r.output
    assert not started
    assert "agentwatch-monitor[siem]" in r.stderr and "pip install" in r.stderr
    assert "Traceback" not in r.output


@pytest.mark.usefixtures("needs_siem")
def test_export_backstop_on_oserror(monkeypatch, tmp_path):
    """A path that passes the startup check but fails at export (it vanished,
    disk full) is still one line, exit 2."""
    import agentwatch.cli as cli_mod

    calls = {"n": 0}
    real = cli_mod.SiemLogger

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] > 1:  # the export, after the startup check
            raise PermissionError(13, "Permission denied")
        return real(*args, **kwargs)

    monkeypatch.setattr(cli_mod, "SiemLogger", flaky)
    siem = tmp_path / "siem.jsonl"
    r = CliRunner().invoke(cli, ["security-scan", "--log", str(CLEAN), "--siem-log", str(siem)])
    assert r.exit_code == 2, r.output
    assert r.stderr.strip() == f"Error: cannot write --siem-log {siem}: Permission denied"


@pytest.mark.usefixtures("needs_siem")
def test_writable_siem_log_still_works(no_agents, monkeypatch, tmp_path):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run",
                        lambda self, **kw: None)
    siem = tmp_path / "out" / "siem.jsonl"
    r = CliRunner().invoke(cli, ["watch-all", "--headless", "--siem-log", str(siem)])
    assert r.exit_code == 0, r.output
    assert siem.is_file()  # created (empty) by the startup check
