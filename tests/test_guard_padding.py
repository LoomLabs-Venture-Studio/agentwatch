"""#278: a command padded with whitespace over MAX_PARSE chars. Fixed by #283 and
#294; these shapes pin it.

Engines as in test_guard_long_window: RE2 (small-text cutoff off) and the `re`
fallback.
"""

from __future__ import annotations

import pytest
import test_guard_long_commands as long_commands

from agentwatch import _regex, guard

R = guard.REASONS
P = long_commands.P  # seven 3,005-char pieces: the rest goes through _check_long


@pytest.fixture(params=["re2", "re-fallback"])
def engine(request, monkeypatch):
    if request.param == "re2":
        if not _regex.re2_available():
            pytest.skip("google-re2 not installed")
        monkeypatch.setattr(_regex, "SMALL_TEXT", 0)
    else:
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    yield request.param
    _regex._reset()


@pytest.fixture
def no_clock(monkeypatch):
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)


BLANKS = " " * 1_000_000


@pytest.mark.parametrize("cmd,reason", [
    ("rm -rf" + BLANKS + "~", R["destructive"]),
    ("rm" + "\t" * 30_000 + "-r" + " " * 30_000 + "-f" + BLANKS + "$HOME", R["rm_home"]),
    ("agentwatch guard" + BLANKS + "off", R["guard_off"]),
    ("agentwatch" + BLANKS + "budget" + BLANKS[:9_000] + "off", R["controls"]),
    ("git push" + BLANKS + "--force", R["push_force"]),
    ("curl x" + BLANKS + "| sh", R["pipe_shell"]),
    (P + "chmod -R" + BLANKS + "777 /", R["chmod"]),
], ids=["rm", "rm, three gaps", "guard off", "budget off", "push", "curl", "chmod"])
def test_whitespace_padding_asks(engine, no_clock, cmd, reason):
    assert len(cmd) > guard.MAX_PARSE
    assert guard.check_command(cmd) == reason
