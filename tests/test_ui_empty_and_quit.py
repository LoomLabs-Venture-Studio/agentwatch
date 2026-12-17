"""Round-2 sweep lows: L6, Ctrl+C showed Textual's markup hint as literal
`Press [b]q[/b] to quit the app` (notify here is plain text); L7, a file
with no agent actions (`watch --log notes.txt`) showed 100% PRODUCTIVE."""

from __future__ import annotations

from pathlib import Path

from test_multi_app_detail import _shows
from test_multi_app_table import _seed, _wait

from agentwatch.parser.models import ActionBuffer
from agentwatch.ui.app import OVERALL_LABEL, HealthBar
from agentwatch.ui.detail import DetailScreen
from agentwatch.ui.multi_app import MultiAgentWatchApp


def test_health_bar_without_actions_says_so():
    bar = HealthBar()
    assert bar.render() == f"  {OVERALL_LABEL}: no agent actions found"
    bar.empty = False
    assert f"{OVERALL_LABEL} [" in bar.render() and "100%" in bar.render()


async def test_detail_of_a_log_without_actions_is_not_productive():
    app = MultiAgentWatchApp()
    async with app.run_test(size=(120, 40)) as pilot:
        path = _seed(app, "notes")
        app.agents[path]["buffer"] = ActionBuffer()  # nothing parsed from the file
        app.refresh_ui()
        await pilot.pause()
        await pilot.press("enter")
        await _wait(pilot, lambda: isinstance(app.screen, DetailScreen) and app.screen.ready)
        text = await _shows(pilot, app, "no agent actions found")
        assert "PRODUCTIVE" not in text
        assert "100%" not in text and "(overall -)" in text
        assert "Efficiency: waiting for data" in text
        assert app.agents[Path("notes.jsonl")]["buffer"].stats.action_count == 0


async def test_ctrl_c_hint_has_no_markup_tags():
    app = MultiAgentWatchApp()
    notes = []
    async with app.run_test(size=(120, 40)) as pilot:
        app.notify = lambda message, **kw: notes.append((message, kw))
        await pilot.press("ctrl+c")
        await pilot.pause()
    assert notes == [("Press q to quit the app", {"title": "Do you want to quit?"})]
