"""Theme colours reach click.style() as colours click knows.

Every theme's third band (SPINNING / WARNING ...) is "orange", which Textual
knows and click does not: `check` crashed with ValueError: Unknown color
'orange' (exit 1) on any session scoring 40-59, and `check --security` exited
1 instead of 2 on a compromised one.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import click
import pytest
from click.testing import CliRunner

from agentwatch import themes
from agentwatch.cli import cli
from agentwatch.themes import THEMES, click_color

T0 = datetime(2026, 10, 1, 12, 0, 0)


def _spinning_log(path, leak: bool) -> None:
    """Five rounds of a failing build, a failed edit, a failing test and a
    re-read: health 49 (the third band). *leak* adds a token written to a file
    (secret_leak CRITICAL: compromised)."""
    out, clock = [], iter(range(10_000))

    def ts():
        return (T0 + timedelta(seconds=5 * next(clock))).isoformat() + "Z"

    def call(n, name, inp, result, err):
        out.append({"type": "assistant", "sessionId": "s", "timestamp": ts(), "message": {
            "role": "assistant", "id": f"m{n}", "model": "claude-opus-5-5",
            "usage": {"input_tokens": 10, "output_tokens": 10},
            "content": [{"type": "tool_use", "id": f"t{n}", "name": name, "input": inp}]}})
        out.append({"type": "user", "sessionId": "s", "timestamp": ts(), "message": {
            "role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{n}",
                                         "is_error": err, "content": result}]}})

    out.append({"type": "user", "sessionId": "s", "timestamp": ts(),
                "message": {"role": "user", "content": "fix the build"}})
    n = 0
    for k in range(5):
        for name, inp, result, err in (
            ("Bash", {"command": "make build"}, "Exit code 2\nerror: build failed", True),
            ("Edit", {"file_path": "/w/src/app.py", "old_string": f"a{k}",
                      "new_string": f"b{k}"}, "String to replace not found", True),
            ("Bash", {"command": f"pytest tests/test_{k}.py"}, "Exit code 1\n1 failed", True),
            ("Read", {"file_path": "/w/src/app.py"}, "x = 1", False),
        ):
            n += 1
            call(n, name, inp, result, err)
    if leak:
        token = "ghp_" + "Zq7Lm2Xw9Rt4Kp8Vn3Bc6Hd1Fs5Gj0Ty2Ue8"
        call(n + 1, "Write", {"file_path": "/w/config.py", "content": f"T = '{token}'\n"},
             "ok", False)
    path.write_text("".join(json.dumps(e) + "\n" for e in out), encoding="utf-8")


@pytest.fixture(autouse=True)
def _restore_theme():
    name = themes.get_current_theme_name()
    yield
    themes.set_theme(name)


@pytest.mark.parametrize("theme", sorted(THEMES))
def test_every_theme_colour_is_a_click_colour(theme):
    t = THEMES[theme]
    for color in (t.color_0, t.color_1, t.color_2, t.color_3):
        fg = click_color(color)
        assert fg is not None, color
        click.style("x", fg=fg)  # raises ValueError on a name click doesn't know


def test_click_color_mapping():
    assert click_color("orange") == 208
    assert click_color("red") == "red" and click_color("bright_yellow") == "bright_yellow"
    assert click_color("chartreuse") is None and click_color(None) is None


@pytest.mark.parametrize("theme", sorted(THEMES))
@pytest.mark.parametrize("args, leak, code", [
    ([], False, 1),                # health 40-59: exit 1
    # Health 49 (the orange line): the secure categories lift only the
    # Combined score (74); the exit code uses health, so still exit 1.
    (["--security"], False, 1),
    (["--security"], True, 2),     # compromised: exit 2, never the crash's 1
])
def test_check_in_the_third_band_does_not_crash(tmp_path, theme, args, leak, code):
    log = tmp_path / "s.jsonl"
    _spinning_log(log, leak)
    res = CliRunner().invoke(cli, ["-t", theme, "check", *args, "--log", str(log)])
    assert res.exception is None or isinstance(res.exception, SystemExit), res.exception
    assert res.exit_code == code, res.output
    label = THEMES[theme].level_2.upper()
    line = "Health:" if args else "Overall:"
    assert any(ln.strip().startswith(line) and f"{label} (" in ln
               for ln in res.output.splitlines()), res.output
