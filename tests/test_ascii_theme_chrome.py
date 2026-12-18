"""Round-2 sweep L10: the `ascii` theme still printed `═` banners (check),
`╔═` boxes (ps, detect, stats), `█░` bars and `─` rules (stats) and emoji
markers. Its chrome is now ASCII. Text from detectors (a warning's own
message) is content and is printed as it is."""

from __future__ import annotations

import re

import pytest
from click.testing import CliRunner
from test_cc_stats import _make_assistant_line, _make_user_line
from test_click_theme_colors import _spinning_log

from agentwatch import cli as cli_mod
from agentwatch import themes
from agentwatch.cc_stats import parse_session_stats
from agentwatch.cli import cli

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
