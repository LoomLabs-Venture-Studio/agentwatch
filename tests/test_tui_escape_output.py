"""The dashboards (`watch`, `watch-all`) never draw terminal control
characters from a session log: Rich passes ESC through, so a crafted log
could clear the screen or write the clipboard (OSC 52) from a widget."""

from __future__ import annotations

import re

from test_multi_app_table import _wait
from test_terminal_escape_output import _write, crafted_rows
from textual.widgets import Static

from agentwatch.safe_text import safe_chars
from agentwatch.ui.app import plain_notify
from agentwatch.ui.detail import DetailScreen
from agentwatch.ui.multi_app import MultiAgentWatchApp

SGR = re.compile(r"\x1b\[[0-9;]*m")  # the app's own styling
BAD = ("\x1b", "\x07", "\r", "\b", "\x9b", "\x9d", "\x7f", "\u202e")


def _drawn(app) -> str:
    """What the driver would write for the current screen, minus SGR."""
    return "".join(SGR.sub("", s.render(app.console))
                   for s in app.screen._compositor.render_strips())


def _assert_clean(text: str, where: str) -> None:
    for ch in BAD:
        assert ch not in text, f"{ch!r} in {where}: {text!r}"


def _assert_screen_clean(app) -> None:
    drawn = _drawn(app)
    _assert_clean(drawn, "rendered screen")
    for w in app.screen.query(Static):  # off-screen panes too
        content = w.content
        _assert_clean(getattr(content, "plain", str(content)), f"#{w.id}")
    for n in app._notifications:  # the toasts' text (not drawn headless)
        _assert_clean(n.message + n.title, "a toast")


def _on_screen(app, marker: str) -> bool:
    return marker in _drawn(app)


async def test_watch_session_draws_no_control_chars(tmp_path):
    log = _write(tmp_path / "s-esc.jsonl", crafted_rows())
    app = MultiAgentWatchApp(session=log, security_mode=True)
    async with app.run_test(size=(160, 50)) as pilot:
        await _wait(pilot, lambda: isinstance(app.screen, DetailScreen) and app.screen.ready)
        # The payload-laden title and warnings are drawn.
        await _wait(pilot, lambda: _on_screen(app, "52;c;"))
        # The secret-leak toast carries the payload-laden file path.
        await _wait(pilot, lambda: any("creds.txt" in n.message for n in app._notifications))
        _assert_screen_clean(app)
        for tab in ("2", "3", "4", "1"):
            await pilot.press(tab)
            await pilot.pause()
            _assert_screen_clean(app)
        await pilot.press("escape")  # the table, the Selected pane, the feed
        await _wait(pilot, lambda: not isinstance(app.screen, DetailScreen))
        await _wait(pilot, lambda: _on_screen(app, "Selected:"))
        await pilot.pause(1.1)
        assert "[2J" in _drawn(app)  # the project/warnings reached the dashboard
        _assert_screen_clean(app)


async def test_toasts_and_titles_are_cleaned(tmp_path):
    log = _write(tmp_path / "s-esc.jsonl", crafted_rows())
    app = MultiAgentWatchApp(session=log)
    async with app.run_test(size=(160, 50)) as pilot:
        await _wait(pilot, lambda: isinstance(app.screen, DetailScreen) and app.screen.ready)
        plain_notify(app, "bad \x1b]52;c;eA==\x07 path\nline two\x1b[2J",
                     title="t\x1b[2J\x07")
        app.notify("via app.notify \x1b]52;c;eA==\x07")
        await pilot.pause()
        messages = [n.message for n in app._notifications]
        assert "bad  ]52;c;eA==  path\nline two [2J" in messages  # lines kept
        assert any(m.startswith("via app.notify") for m in messages)
        _assert_screen_clean(app)


def test_safe_chars_keeps_length_and_emoji():
    s = "a\x1b[2J\x07\r\b\x9b\x7f\u202eb\nc"
    assert safe_chars(s) == "a [2J     " + " " + "b c" and len(safe_chars(s)) == len(s)
    assert safe_chars(s, newlines=True).endswith("b\nc")
    emoji = "\U0001f9d1\u200d\U0001f4bb ⚠️"  # ZWJ and VS16 stay
    assert safe_chars(emoji) == emoji
