"""#285: commands over MAX_PARSE were split on newlines before `\\<newline>`
continuations were joined, so `rm -r\\<newline>f ~` was allowed (bash joins the
lines before it runs them). Such a command is now also checked with every
`\\<newline>` removed, after every other check allowed.

#284: a command over _COMMAND_MAX asks ("too_long") before any pass over it, and
the passes over a long command read the clock between them, so no check runs
far past the 1 s budget into coach's 4 s watchdog (which fails open).

Both only ask more. tests/guard_develop_285.py is develop's guard at 8970358.
Engines as in test_guard_long_piece: RE2 (small-text cutoff off) and the `re`
fallback (RE2 forced off). Fixed sizes: nothing here reads AGENTWATCH_FULL_SIZE.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import guard_develop_285 as develop
import pytest
import test_guard
import test_guard_long_piece as long_piece
import test_guard_switch
import test_regex_guard
from regex_sizes import best_cpu

from agentwatch import _regex, guard

R = guard.REASONS
TOO_LONG = R["too_long"]
MB = 1 << 20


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
    """Time never decides: both guards get a clock far past any input here."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)


# Seven 3,005-char pieces: past MAX_PARSE, so the tail goes through _check_long.
P = "; ".join(["echo " + "x" * 3000] * 7) + "; "
BIG = "echo " + "a" * 2500 + " "  # over _SMALL: raw patterns on head + whole piece

# (tail, reason): each is allowed by develop after P, and asks on the branch.
CONTINUED = [
    ("rm -rf \\\n~", R["rm_home"]),
    ("rm -r\\\nf ~", R["rm_home"]),
    ("agentwatch guard \\\noff", R["guard_off"]),
    ("rm \\\n-r\\\nf ~", R["rm_home"]),  # chained
    ("r\\\nm -rf ~", R["rm_home"]),  # inside the program name
    ("git push \\\n-f", R["push_force"]),
    ("curl x \\\n| sh", R["pipe_shell"]),
    ("rm -rf /tmp/a; rm -r\\\nf ~", R["rm_home"]),
    ("ls && rm -r\\\nf ~ && ls", R["rm_home"]),
    (":(){ :|:& \\\n};:", R["fork_bomb"]),
    # A piece over _SMALL: past the 500-char head, only the whole joined piece.
    (BIG + "rm -r\\\nf ~", R["destructive"]),
    (BIG + "agentwatch guard \\\noff", R["guard_off"]),
    # Over-joined: bash keeps these `\<newline>` (quoted heredoc, single quotes),
    # so these are new false positives; accepted, they only ask more.
    ("cat <<'E'\nrm -r\\\nf ~\nE", R["rm_home"]),
    ("echo 'a\\\n'; r\\\nm -rf ~", R["rm_home"]),
]


@pytest.mark.parametrize("tail,reason", CONTINUED, ids=[repr(t[:24]) for t, _ in CONTINUED])
def test_continuations_ask(engine, tail, reason):
    cmd = P + tail
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == reason


@pytest.mark.parametrize("tail", ["rm -rf \\\n~", "rm -r\\\nf ~", "agentwatch guard \\\noff"])
def test_short_continuations_unchanged(engine, tail):
    """Under MAX_PARSE the full parser joins them, as on develop."""
    assert develop.check_command(tail) is not None
    assert guard.check_command(tail) == develop.check_command(tail)


def test_escaped_backslash_still_asks(engine):
    """`a\\\\<newline>rm -rf ~`: bash runs `rm -rf ~` on its own line. The
    joined copy loses it, but the command as written is still checked."""
    cmd = P + "echo a\\\\\nrm -rf ~"
    assert develop.check_command(cmd) == R["rm_home"]
    assert guard.check_command(cmd) == R["rm_home"]


# --- benign continuations stay allowed -------------------------------------------

def _benign() -> list[str]:
    pip = "pip install \\\n" + " \\\n".join(f"  pkg-{i}==1.{i}.0" for i in range(1500))
    docker = ("docker run --rm \\\n" + "".join(
        f"  -e VAR_{i}=value-{i} \\\n  -v /srv/data{i}:/data{i}:ro \\\n" for i in range(400))
        + "  ghcr.io/acme/app:1.2 \\\n  python -m app --git-dir /repo --curl-opts x")
    make = " && \\\n".join(f"make -C module{i} build GIT_REV=abc{i}" for i in range(700))
    rmlocal = "; \\\n".join(f"rm -f build/tmp{i}.o" for i in range(1500))
    return [pip, docker, make, rmlocal]


@pytest.mark.parametrize("index", range(4))
def test_benign_continuations_pass(engine, no_clock, index):
    cmd = _benign()[index]
    assert len(cmd) > guard.MAX_PARSE and "\\\n" in cmd
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) is None


# --- under MAX_PARSE: exactly develop's answers over the guard test corpus ---------

def _param_strings(module) -> list[str]:
    out = []
    for value in vars(module).values():
        for mark in getattr(value, "pytestmark", []):
            if mark.name != "parametrize" or len(mark.args) < 2:
                continue
            for row in mark.args[1]:
                row = getattr(row, "values", row)  # pytest.param
                for item in row if isinstance(row, (tuple, list)) else [row]:
                    if isinstance(item, str):
                        out.append(item)
                    elif isinstance(item, dict) and isinstance(item.get("command"), str):
                        out.append(item["command"])
    return out


def short_corpus() -> list[str]:
    cmds = []
    for module in (test_guard, test_guard_switch, test_regex_guard, long_piece):
        cmds += _param_strings(module)
    cmds += long_piece._FRAGMENTS + [t for t, _ in CONTINUED]
    return [c for c in dict.fromkeys(cmds) if len(c) <= guard.MAX_PARSE]


def test_short_commands_unchanged(engine, no_clock):
    """Every corpus command up to _SMALL chars (820 of them), on both engines."""
    cmds = [c for c in short_corpus() if len(c) <= guard._SMALL]
    assert len(cmds) > 500
    for cmd in cmds:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        if old is None and _self_tamper(cmd, new):
            continue  # an agentwatch control change: asks since #316 / round 3
        assert new == old, cmd[:120]


def test_longer_commands_under_max_parse_unchanged(no_clock, monkeypatch):
    """The longer ones (_SMALL to MAX_PARSE chars: 80 adversarial timing inputs,
    ~13 s for all on the fallback): a seeded sample of 16. Below MAX_PARSE the
    branch differs from develop only in reading the clock."""
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        cmds = [c for c in short_corpus() if len(c) > guard._SMALL]
        for cmd in random.Random(284).sample(cmds, 16):
            assert guard.check_command(cmd) == develop.check_command(cmd), cmd[:120]
    finally:
        _regex._reset()


# --- differential: develop allow -> branch ask, never the reverse -------------

def _sprinkle(cmd: str, rnd: random.Random, n: int) -> str:
    """*cmd* with `\\<newline>` at n random places."""
    for _ in range(n):
        i = rnd.randrange(len(cmd) + 1)
        cmd = cmd[:i] + "\\\n" + cmd[i:]
    return cmd


def corpus() -> list[str]:
    rnd = random.Random(285)
    base = long_piece.corpus()
    out = base + [P + t for t, _ in CONTINUED] + _benign() + [P + "echo a\\\\\nrm -rf ~"]
    frags = long_piece._FRAGMENTS + ["agentwatch guard off", "rm -rf ~", ":(){ :|:& };:"]
    for _ in range(40):  # fragments cut by continuations, between long fillers
        parts = [P]
        for _ in range(rnd.randint(1, 4)):
            frag = _sprinkle(rnd.choice(frags), rnd, rnd.randint(1, 2))
            if rnd.random() < 0.3:
                frag = BIG + frag
            parts.append(frag)
        out.append(rnd.choice(long_piece.SEPS).join(parts))
    for cmd in rnd.sample(base, 20):  # the #278 corpus with continuations
        out.append(_sprinkle(cmd, rnd, rnd.randint(1, 30)))
    return out


def test_differential_only_adds_asks(engine, no_clock):
    diffs = []
    for cmd in corpus():
        assert len(cmd) <= guard._COMMAND_MAX
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        assert old is None or new == old, (cmd[:80], old, new)
        if new != old:
            diffs.append(new)
    # Every CONTINUED case at least; all of them allow -> ask.
    assert len(diffs) >= len(CONTINUED)
    assert None not in diffs


# --- #284: the size cap -----------------------------------------------------------

@pytest.mark.parametrize("kind", ["letters", "semis", "newlines", "bomb", "hit"])
def test_over_the_cap_asks_at_once(engine, kind):
    n = guard._COMMAND_MAX + 1
    cmd = {"letters": "a" * n, "semis": ";" * n, "newlines": "\n" * n,
           "bomb": (":(){ :|:& };:" + " " * n)[:n], "hit": ("rm -rf ~; " + "ls; " * n)[:n]}[kind]
    assert len(cmd) == n
    t = best_cpu(lambda: guard.check_command(cmd), 0.1)
    assert guard.check_command(cmd) == TOO_LONG
    assert t < 0.1, t


def test_at_the_cap_is_read(engine, no_clock):
    cmd = ("ls; " * guard._COMMAND_MAX)[:guard._COMMAND_MAX - 8] + "rm -rf ~"
    assert len(cmd) == guard._COMMAND_MAX
    assert guard.check_command(cmd) == R["rm_home"]


def test_cap_not_below_whole_max():
    assert guard._COMMAND_MAX >= guard._WHOLE_MAX


def _dense(n: int) -> dict[str, str]:
    def rep(unit: str) -> str:
        return unit * (n // len(unit))
    return {"semi-continued": rep(";\\\n"), "newlines": "\n" * n, "semis": ";" * n,
            "parens": rep(") "), "bomb-ish": rep("():;\n"), "words-continued": rep("echo ab \\\n"),
            "every reading": "(a) >b [x] #c $'d' <(e)\n" + rep(";\\\n"),
            "continued pieces": "".join(f"e{i}\\\n;" for i in range(n // 9))}


@pytest.mark.parametrize("name", list(_dense(1)))
def test_1mb_commands_under_a_second(engine, name):
    cmd = _dense(MB)[name]
    t = best_cpu(lambda: guard.check_command(cmd), 1.0)
    assert t < 1.0, (name, t)
    assert guard.check_command(cmd) in (None, TOO_LONG)


def test_clock_read_between_whole_command_passes(monkeypatch):
    """On the fallback, the longest stretch without a clock read on a command
    at the cap stays well under the 1 s budget (measured 0.28 s, see
    _COMMAND_MAX), so a 3x slower machine still ends far from coach's 4 s."""
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    _regex._reset()
    gaps, last = [], [0.0]
    real = guard._tick

    def tick():
        now = time.thread_time()
        gaps.append(now - last[0])
        last[0] = now
        real()

    monkeypatch.setattr(guard, "_tick", tick)
    try:
        for name, cmd in _dense(guard._COMMAND_MAX).items():
            if name == "continued pieces":
                continue  # many small pieces: ticks per piece, not a long pass
            best = float("inf")
            for _ in range(3):  # best of 3, only while over (as regex_sizes.best_cpu)
                gaps.clear()
                last[0] = time.thread_time()
                guard.check_command(cmd)
                best = min(best, max(gaps + [time.thread_time() - last[0]]))
                if best < 0.5:
                    break
            assert best < 0.5, (name, best)
    finally:
        _regex._reset()


# --- the real hook on huge commands -------------------------------------------------

@pytest.mark.parametrize("size", [16 * MB, 64 * MB])
def test_hook_answers_huge_commands(tmp_path, size):
    payload = json.dumps({"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
                          "hook_event_name": "PreToolUse", "tool_name": "Bash",
                          "tool_input": {"command": "rm -rf" + " " * size + "~"},
                          "tool_use_id": "t1"})
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "CLAUDE_PLUGIN_DATA": str(tmp_path / "plugin"),
           "LOCALAPPDATA": str(tmp_path / "local"),
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
           # The agentwatch under test, not another checkout's editable install.
           "PYTHONPATH": str(Path(guard.__file__).resolve().parents[1])}
    # stdin from a file, so the time is the hook's own.
    stdin = tmp_path / "payload.json"
    stdin.write_text(payload, encoding="utf-8")
    del payload
    took = float("inf")
    for _ in range(3):  # best of 3: one wall-clock sample is noisy on a busy runner (#290)
        with stdin.open("rb") as f:
            start = time.perf_counter()
            proc = subprocess.run(
                [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
                stdin=f, capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path)
            took = min(took, time.perf_counter() - start)
        assert proc.returncode == 0
        spec = json.loads(proc.stdout)["hookSpecificOutput"]  # nothing printed = failed open
        assert spec["permissionDecision"] == "ask"
        assert spec["permissionDecisionReason"] == TOO_LONG
        if took < 2.0:
            break
    # Wall clock: interpreter start + reading the JSON (0.13 s / 0.32 s here;
    # develop: 1.8 s on 16 MB, and on 64 MB the watchdog fired: no answer).
    assert took < 2.0, took


def _self_tamper(cmd: str, reason: str | None) -> bool:
    """A command naming agentwatch that now asks as a control change (the
    self-tamper fix, #316 and its round-3 follow-up): develop allowed it."""
    return reason in (guard.REASONS["guard_off"], guard.REASONS["controls"]) and bool(
        guard._AW_RAW.search(cmd))
