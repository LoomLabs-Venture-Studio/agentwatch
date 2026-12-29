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
def test_export_open_failure_keeps_report_and_exit(monkeypatch, tmp_path):
    """A path that passes the startup check but can't be opened at export (it
    went away since): one line, and the report and exit code as if SIEM were
    off."""
    import agentwatch.cli as cli_mod

    calls = {"n": 0}
    real = cli_mod.SiemLogger

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] > 1:  # the export, after the startup check
            raise PermissionError(13, "Permission denied")
        return real(*args, **kwargs)

    plain = CliRunner().invoke(cli, ["security-scan", "--log", str(CLEAN)])
    monkeypatch.setattr(cli_mod, "SiemLogger", flaky)
    siem = tmp_path / "siem.jsonl"
    r = CliRunner().invoke(cli, ["security-scan", "--log", str(CLEAN), "--siem-log", str(siem)])
    assert r.exit_code == plain.exit_code, r.output
    assert r.stdout == plain.stdout
    assert r.stderr.strip() == "agentwatch: SIEM log write failed: Permission denied"


_DEV_FULL = Path("/dev/full")
needs_dev_full = pytest.mark.skipif(not _DEV_FULL.exists(), reason="no /dev/full")


@needs_dev_full
@pytest.mark.usefixtures("needs_siem")
@pytest.mark.parametrize("command", [
    ["check", "--log", str(CLEAN)],
    ["check", "--security", "--log", str(CLEAN)],
    ["security-scan", "--log", str(CLEAN)],
    ["security-scan", "--json", "--log", str(CLEAN)],
], ids=" ".join)
def test_full_disk_siem_log_one_line_report_unchanged(command):
    plain = CliRunner().invoke(cli, command)
    r = CliRunner().invoke(cli, [*command, "--siem-log", str(_DEV_FULL)])
    assert r.exit_code == plain.exit_code, r.output
    assert r.stdout == plain.stdout  # the full report, as if SIEM were off
    assert "Traceback" not in r.stderr and "Logging error" not in r.stderr
    assert r.stderr.count("agentwatch: SIEM log write failed:") == 1
    assert "No space left on device" in r.stderr


@needs_dev_full
@pytest.mark.usefixtures("needs_siem")
def test_full_disk_siem_logger_never_raises(capfd):
    from agentwatch.detectors.base import Category, Severity, Warning
    from agentwatch.siem import SiemLogger

    w = Warning(category=Category.CREDENTIAL, severity=Severity.HIGH,
                signal="credential_access", message="x")
    siem = SiemLogger(_DEV_FULL)
    siem.log_warning(w)
    siem.log_warning(w)
    siem.close()  # the final flush fails too: kept, not raised
    assert siem.error is not None and siem.error.errno == 28
    assert capfd.readouterr().err == ""  # no `--- Logging error ---` dump


@needs_dev_full
@pytest.mark.usefixtures("needs_siem")
def test_full_disk_live_exporter_reports_once_and_closes(capfd):
    """watch-all --headless closes every SIEM exporter on unmount (Ctrl+C); a
    failed final flush used to raise there (traceback, exit 1)."""
    from agentwatch.detectors.base import Category, Severity, Warning
    from agentwatch.ui.live_integrations import LiveSiemExporter

    def warning(signal):
        return Warning(category=Category.CREDENTIAL, severity=Severity.HIGH,
                       signal=signal, message=signal)

    exporter = LiveSiemExporter(_DEV_FULL, agent_type="claude-code")
    first = exporter.export_new([warning("a")])
    assert first is not None and "No space left on device" in first
    assert exporter.export_new([warning("b")]) is None  # reported once
    exporter.close()  # must not raise
    err = capfd.readouterr().err
    assert "Traceback" not in err and "Logging error" not in err


@pytest.mark.usefixtures("needs_siem")
def test_writable_siem_log_still_works(no_agents, monkeypatch, tmp_path):
    monkeypatch.setattr("agentwatch.ui.multi_app.MultiAgentWatchApp.run",
                        lambda self, **kw: None)
    siem = tmp_path / "out" / "siem.jsonl"
    r = CliRunner().invoke(cli, ["watch-all", "--headless", "--siem-log", str(siem)])
    assert r.exit_code == 0, r.output
    assert siem.is_file()  # created (empty) by the startup check


# --- --audit-log gets the same up-front check -------------------------------


@pytest.mark.parametrize("group,command", [(cli, "security-scan"), (_build_guard_cli(), "scan")],
                         ids=["security-scan", "agentguard scan"])
def test_unwritable_audit_log_is_one_line_exit_2(monkeypatch, unwritable, group, command):
    scanned = []
    monkeypatch.setattr("agentwatch.cli.parse_file",
                        lambda *a, **k: scanned.append(True) or iter(()))
    r = CliRunner().invoke(group, [command, "--log", str(CLEAN),
                                   "--audit-log", str(unwritable)])
    assert r.exit_code == 2, r.output
    assert not scanned  # failed before the scan
    assert isinstance(r.exception, SystemExit)  # no traceback
    assert r.stderr.strip() == (f"Error: cannot write --audit-log {unwritable}: "
                                "a parent is not a directory")
    assert r.stdout == ""


def test_audit_log_export_backstop_on_oserror(monkeypatch, tmp_path):
    """Writable at startup, failing at export: still one line, exit 2."""
    import agentwatch.cli as cli_mod

    real_check = cli_mod._check_audit_log
    audit = tmp_path / "audit.jsonl"

    def check_then_break(path):
        real_check(path)
        path.unlink()
        path.mkdir()  # the export's open("a") now fails

    monkeypatch.setattr(cli_mod, "_check_audit_log", check_then_break)
    r = CliRunner().invoke(cli, ["security-scan", "--log", str(CLEAN),
                                 "--audit-log", str(audit)])
    assert r.exit_code == 2, r.output
    lines = [ln for ln in r.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0].startswith(f"Error: cannot write --audit-log {audit}: ")


def test_writable_audit_log_still_written(tmp_path):
    audit = tmp_path / "out" / "audit.jsonl"
    r = CliRunner().invoke(cli, ["security-scan", "--log", str(CLEAN),
                                 "--audit-log", str(audit)])
    assert r.exit_code in (0, 1, 2), r.output
    assert audit.read_text(encoding="utf-8").strip()  # one line per detector
