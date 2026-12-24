"""An MCP or dynamic tool call recorded inside a code-mode script can hold any
JSON value as its `path` or `file`: no reader may crash on it, and a risky
path in it still gives its finding."""

from __future__ import annotations

import os
import time

import pytest
from click.testing import CliRunner
from test_codex_commands_scanned import CWD, KEY, _done, _log, _scan

from agentwatch import history
from agentwatch.agents import CodexAdapter
from agentwatch.alerts import Alerter
from agentwatch.cli import cli
from agentwatch.ui.multi_app import MultiAgentWatchApp

KINDS = pytest.mark.parametrize("kind", ["McpToolCall", "DynamicToolCall"])
KEYS = pytest.mark.parametrize("key", ["path", "file"])
RISKY = pytest.mark.parametrize(
    "value", [[CWD + "/a.py", KEY], {"a": KEY}, [[KEY]]], ids=["list", "dict", "nested"])
SHAPES = pytest.mark.parametrize(
    "value", [[CWD + "/a.py", KEY], {"a": KEY}, 7, 1.5, True, [], {}, [7, None]], ids=str)


def _nested(kind, key, value, n=1):
    return [r for i in range(n) for r in _done({
        "type": kind, "id": f"exec-{i}", "server": "fs", "tool": "read_file",
        "arguments": {key: value}, "status": "completed"})]


@KINDS
@KEYS
@SHAPES
@pytest.mark.parametrize("command", [
    ["check"], ["check", "--security"], ["check", "--json"], ["security-scan"],
    ["tools", "--calls"], ["ledger"]], ids=" ".join)
def test_one_shot_commands_do_not_crash(tmp_path, command, kind, key, value):
    log = _log(tmp_path, _nested(kind, key, value, 3))
    res = CliRunner().invoke(cli, [*command, "--log", str(log)])
    assert res.exception is None or isinstance(res.exception, SystemExit), res.exception
    assert "read_file" in res.output or "tools" not in command


@KINDS
@KEYS
@RISKY
def test_a_risky_path_gives_its_finding(tmp_path, kind, key, value):
    plain = _scan(tmp_path, _nested(kind, key, KEY))
    assert plain[0] != 0 and plain[1]["credential_access"] == "high"
    assert _scan(tmp_path, _nested(kind, key, value)) == plain


def test_history_sync(tmp_path, monkeypatch):
    monkeypatch.setattr("agentwatch.agents.ADAPTERS", [CodexAdapter()])
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    day = tmp_path / "codex" / "sessions" / "2026" / "10" / "12"
    values = [[CWD + "/a.py", KEY], {"a": KEY}, 7, [], True]
    old = time.time() - 3600  # not "still being written"
    for i, value in enumerate(values):
        (tmp_path / str(i)).mkdir()
        day.mkdir(parents=True, exist_ok=True)
        log = _log(tmp_path / str(i), [
            r for kind in ("McpToolCall", "DynamicToolCall") for key in ("path", "file")
            for r in _nested(kind, key, value)]).rename(day / f"rollout-{i}.jsonl")
        os.utime(log, (old, old))
    res = CliRunner().invoke(cli, ["history", "sync"])
    assert res.exit_code == 0, res.output
    conn = history.connect()
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone() == (len(values),)
    assert conn.execute("SELECT COUNT(DISTINCT log_hash) FROM findings"
                        " WHERE signal = 'credential_access'").fetchone() == (2,)


async def test_headless_watch_engine(tmp_path):
    """The engine of `watch-all --headless`, over one log per shape."""
    values = {"list": [CWD + "/a.py", KEY], "dict": {"a": KEY}, "number": 7, "empty": []}
    for name, value in values.items():
        (tmp_path / name).mkdir()
        _log(tmp_path / name, [r for kind in ("McpToolCall", "DynamicToolCall")
                               for key in ("path", "file") for r in _nested(kind, key, value)]
             ).rename(tmp_path / f"{name}.jsonl")
    lines: list[str] = []
    app = MultiAgentWatchApp(watch_paths=[tmp_path], since=None, security_mode=True,
                             alerter=Alerter(log=lines.append))
    async with app.run_test(size=(120, 40)) as pilot:
        for _ in range(100):
            if len(app.agents) == 4 and all(d["buffer"].stats.action_count == 4
                                            for d in app.agents.values()):
                break
            await pilot.pause(0.05)
        app.refresh_ui()
        await pilot.pause()
        counts = {p.stem: d["buffer"].stats.action_count for p, d in app.agents.items()}
        assert counts == dict.fromkeys(values, 4)
    assert sum("credential_access" in x for x in lines) == 2, lines  # the list and the dict
