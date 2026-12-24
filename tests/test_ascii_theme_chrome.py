"""Round-2 sweep L10: the `ascii` theme still printed `═` banners (check),
`╔═` boxes (ps, detect, stats), `█░` bars and `─` rules (stats) and emoji
markers. Its chrome is now ASCII. Round-3 L1: so is the text agentwatch writes
itself (detector messages, descriptions, masked secrets)."""

from __future__ import annotations

import json
import re

import click
import pytest
from click.testing import CliRunner
from test_alerts import _report, _w, sync_threads  # noqa: F401 (autouse fixture)
from test_cc_stats import _make_assistant_line, _make_user_line
from test_click_theme_colors import _spinning_log

from agentwatch import cli as cli_mod
from agentwatch import themes
from agentwatch.alerts import Alerter
from agentwatch.cc_stats import parse_session_stats
from agentwatch.cli import cli
from agentwatch.ui import app as ui_app

# Box drawing, block elements and emoji: what a legacy console shows as tofu.
CHROME = re.compile("[\u2500-\u259f\u2600-\u27bf\U0001f300-\U0001faff]")


@pytest.fixture(autouse=True)
def _ascii_theme():
    name = themes.get_current_theme_name()
    yield
    themes.set_theme(name)


@pytest.mark.parametrize("security", [[], ["--security"]])
def test_check_chrome_is_ascii(tmp_path, security):
    log = tmp_path / "s.jsonl"
    _spinning_log(log, leak=True)
    res = CliRunner().invoke(cli, ["-t", "ascii", "check", *security, "--log", str(log)])
    assert "=" * 50 in res.output
    assert not CHROME.findall(res.output), CHROME.findall(res.output)


def test_ps_chrome_is_ascii(monkeypatch):
    monkeypatch.setattr(cli_mod, "find_running_agents", lambda: [])
    res = CliRunner().invoke(cli, ["-t", "ascii", "ps"])
    assert "+" + "=" * 50 + "+" in res.output
    assert res.output.isascii(), res.output


def test_stats_and_burn_chrome_is_ascii(tmp_path, capsys):
    lines = [_make_user_line()] + [
        _make_assistant_line(f"m{i}", [{"type": "tool_use", "id": f"t{i}", "name": "Bash",
                                         "input": {"command": c}}], input_tokens=100)
        for i, c in enumerate(["git status", "ls -la", "awk '{print}' f"])
    ]
    log = tmp_path / "session.jsonl"
    log.write_text("\n".join(lines))
    report = parse_session_stats(log)
    themes.set_theme("ascii")
    cli_mod._print_stats_report(report)
    cli_mod._print_burn_report(report)
    cli_mod._print_trivial_list(report)
    out = capsys.readouterr().out
    assert "#" in out and "-" * 50 in out
    assert out.isascii(), sorted({c for c in out if not c.isascii()})


def test_other_themes_keep_their_glyphs(tmp_path):
    log = tmp_path / "s.jsonl"
    _spinning_log(log, leak=False)
    res = CliRunner().invoke(cli, ["-t", "technical", "check", "--log", str(log)])
    assert "═" * 50 in res.output


TOKEN = "ghp_" + "a8Kq2Zx9Lm4Vn7Rt3Yw6Bc1Df5Gh0Jk2Pq9Z"


def _run(*args):
    return CliRunner().invoke(cli, [str(a) for a in args])


def _call(i, name, inp, result="ok", error=False):
    ts = f"2026-10-17T10:00:{i:02d}Z"
    return [
        {"type": "assistant", "sessionId": "s1", "timestamp": ts, "message": {
            "role": "assistant", "content": [
                {"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}},
        {"type": "user", "sessionId": "s1", "timestamp": ts, "message": {
            "role": "user", "content": [
                {"type": "tool_result", "tool_use_id": f"t{i}", "content": result,
                 "is_error": error}]}},
    ]


@pytest.fixture
def leak_log(tmp_path):
    """A secret in the model's own text, then a test skipped after it failed."""
    lines = [{"type": "assistant", "sessionId": "s1", "timestamp": "2026-10-17T10:00:00Z",
              "message": {"role": "assistant",
                          "content": [{"type": "text", "text": f"the token is {TOKEN}"}]}}]
    lines += _call(1, "Bash", {"command": "pytest tests/"}, "1 failed", True)
    lines += _call(2, "Edit", {
        "file_path": "/w/tests/test_a.py", "old_string": "def test_a():\n    assert f() == 1\n",
        "new_string": "@pytest.mark.skip\ndef test_a():\n    assert f() == 1\n"})
    lines += _call(3, "Bash", {"command": f"export T={TOKEN}"})
    log = tmp_path / "s1.jsonl"
    log.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    return log


# --- L1: ascii theme -------------------------------------------------------


@pytest.mark.parametrize("args", [
    ["check", "--security"], ["security-scan"]])
def test_ascii_theme_own_text_is_ascii(leak_log, args):
    plain = _run("-t", "technical", *args, "--log", leak_log).stdout
    out = _run("-t", "ascii", *args, "--log", leak_log).stdout
    assert out.isascii(), sorted({c for c in out if not c.isascii()})
    if args[0] == "check":
        assert "[test_tampering]" in out
        assert "test_a.py — added" in plain and "test_a.py - added" in out


def test_ascii_theme_list_detectors_and_audit(leak_log, capsys):
    out = _run("-t", "ascii", "list-detectors").output
    assert out.isascii() and "edit->test->fail" in out
    from agentwatch.detectors.security.secret_scanner import audit_log_file

    themes.set_theme("ascii")
    findings = audit_log_file(leak_log, project_name="p")
    assert any("…" in f.matched_prefix for f in findings)  # the stored mask is unchanged
    cli_mod._print_audit_report(findings, 1, ["p"])
    out = capsys.readouterr().out
    assert "Match: ..." in out and out.isascii()


def test_ascii_text_leaves_user_characters_and_other_themes_alone():
    themes.set_theme("ascii")
    assert themes.ascii_text("café — 日本 → …") == "café - 日本 -> ..."
    themes.set_theme("agent")
    assert themes.ascii_text("a — b") == "a — b"


def test_ascii_theme_dashboard_and_alert_messages():
    themes.set_theme("ascii")
    w = _w(message="tests/a.py — skipped", signal="made_up")
    w.suggestion = "stop — think"
    widget = ui_app.WarningsList()
    widget._warnings = [w]
    assert "tests/a.py - skipped" in widget._build_content()
    sent = []
    a = Alerter(notify=True, notify_existing=True)
    a._desktop = lambda t, b: sent.append(t + b)
    a.observe("s", "claude-code", "p", [w], _report(), actions=1)
    assert sent and sent[0].isascii()


def test_help_texts_are_ascii():
    for name, command in cli.commands.items():
        with click.Context(command, info_name=name) as ctx:
            text = command.get_help(ctx)
        assert text.isascii(), (name, sorted({c for c in text if not c.isascii()}))


def test_ascii_theme_secret_toast(tmp_path, monkeypatch):
    from agentwatch.detectors.security.secret_scanner import _REMEDIATION
    from agentwatch.ui.multi_app import MultiAgentWatchApp

    themes.set_theme("ascii")
    app = MultiAgentWatchApp(watch_paths=[tmp_path])
    shown = []
    monkeypatch.setattr(app, "notify", lambda msg, **kw: shown.append(msg))
    monkeypatch.setattr(app, "bell", lambda: None)
    for kind, text in _REMEDIATION.items():
        app._fire_secret_alerts([_w(signal="secret_leak", secret_type=kind, channel="c",
                                    remediation=text)])
    assert len(shown) == len(_REMEDIATION) and all(m.isascii() for m in shown)


@pytest.mark.parametrize("args", [["ledger"], ["tools", "--calls"]])
def test_ascii_theme_keeps_the_users_own_targets(tmp_path, args):
    name = "notes — v2 → final….md"
    log = tmp_path / "s1.jsonl"
    log.write_text("".join(json.dumps(x) + "\n" for x in _call(
        1, "Write", {"file_path": f"/w/{name}", "content": "x"})), encoding="utf-8")
    assert name in _run("-t", "ascii", *args, "--log", log).stdout


def test_ascii_theme_config_scan_masks(capsys):
    from agentwatch.config_scan import Finding, Report

    themes.set_theme("ascii")
    rep = Report()
    rep.findings.append(Finding("high", "secret", "claude-code", "~/a.json", "env.T",
                                "github token …Pq9Z", "why", "fix"))
    cli_mod._print_config_report(rep)
    out = capsys.readouterr().out
    assert "token ...Pq9Z" in out and out.isascii()
