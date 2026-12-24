"""#270: ActionBuffer.add on a 1 MB file_path does not hang.

`ActionBuffer.add` runs is_credential_like_path on the raw file_path, i.e.
SENSITIVE_PATH_REGEX and CREDENTIAL_EXTRA_PATTERN (parser/security_patterns),
whose `.*` alternatives (`auth.*\\.json`, `.moltbot/agents/.*/...`) took over
20 s on `"auth" * 250000` under plain `re`. Both now go through
compile_linear.

* RE2: under 0.5 s per add (measured about 0.03 s).
* `re` fallback (no RE2 wheel): also under 0.5 s (measured 0.14-0.21 s).
  Both patterns are compiled with split=True, so `auth.*\\.json` and
  `.moltbot/agents/.*/...` run as one attempt per line there; windowed they
  took up to ~3 s on `"auth." * 200000`.

A real credential path is still counted on both engines, also after 1 MB of
junk (the match is near the end of the text).
"""

from __future__ import annotations

import time
from datetime import datetime

import pytest

from agentwatch import _regex
from agentwatch.parser.models import Action, ActionBuffer, ToolType
from agentwatch.parser.security_patterns import (
    CREDENTIAL_EXTRA_PATTERN,
    SENSITIVE_PATH_REGEX,
)

_MB = 1_000_000
_BUDGET_S = 0.5  # both engines; was > 20 s (quadratic) before Sprint 49

HOSTILE = [
    "auth" * (_MB // 4),
    ("auth." * (_MB // 5 + 1))[:_MB],
    ("auth/" * (_MB // 5 + 1))[:_MB],
    (".moltbot/agents/" * (_MB // 16 + 1))[:_MB],
    (".moltbot/agents/x\n" * (_MB // 18 + 1))[:_MB],
    ("auth\n" * (_MB // 5 + 1))[:_MB],
    "/" + "a/" * (_MB // 2),
]
REAL = [
    "x" * _MB + "/home/u/.ssh/id_rsa",
    "auth" * (_MB // 4) + ".json",
    "/home/u/project/.env",
    "/home/u/.config/gcloud/auth/token.json",
]


@pytest.fixture(params=["re2", "re-windowed"])
def engine(request, monkeypatch):
    if request.param == "re2":
        if not _regex.re2_available():
            pytest.skip("google-re2 not installed")
    else:
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    yield request.param
    _regex._reset()


def _add(path: str) -> tuple[float, int]:
    buf = ActionBuffer()
    action = Action(timestamp=datetime(2026, 12, 3), tool_name="Read", tool_type=ToolType.READ,
                    success=True, file_path=path)
    start = time.perf_counter()
    buf.add(action)
    return time.perf_counter() - start, buf.stats.credential_accesses


def test_patterns_are_linear_objects():
    assert isinstance(SENSITIVE_PATH_REGEX, _regex.LinearPattern)
    assert isinstance(CREDENTIAL_EXTRA_PATTERN, _regex.LinearPattern)


def test_both_patterns_run_on_re2():
    for p in (SENSITIVE_PATH_REGEX, CREDENTIAL_EXTRA_PATTERN):
        assert _regex.why_not_re2(p.pattern, p.flags) is None, p.pattern


def test_add_1mb_path_is_fast(engine):
    budget = _BUDGET_S
    slow = []
    for path in HOSTILE:
        t, _ = _add(path)
        if t > budget:
            t, _ = _add(path)  # one retry for a loaded runner
        if t > budget:
            slow.append((path[:16], round(t, 3)))
    assert not slow, (engine, slow)


def test_task_input_under_half_a_second(engine):
    t, count = _add("auth" * 250_000)
    if t >= _BUDGET_S:
        t, count = _add("auth" * 250_000)  # one retry for a loaded runner
    assert t < _BUDGET_S
    assert count == 0


def test_real_credential_paths_still_counted(engine):
    for path in REAL:
        _, count = _add(path)
        assert count == 1, path[-40:]
