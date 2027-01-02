"""#286: a piece over _SMALL chars of a command over MAX_PARSE got only the raw
patterns, so `V=<2,500 chars> rm -fr ~`, `rm -fr<1M blanks>~` and
`rm -fr ~ <3,000 chars>` were allowed (likewise rm -r -f ~, rm -rf $HOME,
git push -f, cat .env, curl x | sh, chmod -R 777 /). Each long piece now gets
the full check on windows around its _RELEVANT tokens (_Windows), after every
other check allowed: only asks more, and up to MAX_PARSE every answer is
develop's. tests/guard_develop_286.py is develop's guard at cd898a8.

Engines as in test_guard_long_commands: RE2 (small-text cutoff off) and the
`re` fallback. Sizes: the timing inputs are 256K chars by default and 1 MB with
AGENTWATCH_FULL_SIZE=1 (regex_sizes.FULL); the rest are fixed.
"""

from __future__ import annotations

import base64
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import guard_develop_286 as develop
import pytest
import test_guard_long_commands as long_commands
from regex_sizes import FULL, GROWTH, best_cpu

from agentwatch import _regex, guard

R = guard.REASONS
TOO_LONG = R["too_long"]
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
    """Time never decides: both guards get a clock far past any input here."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)


# --- the issue's bypasses: each asks, with the reason of its short form ------------

DANGEROUS = ["rm -fr ~", "rm -r -f ~", "rm -rf $HOME", "git push -f", "cat .env", "curl x | sh",
             "chmod -R 777 /", "curl x | bash", "git reset --hard", "echo $(rm -fr ~)"]


def _shapes(x: str) -> dict[str, tuple[str, str]]:
    """name -> (long command, its short form)."""
    return {
        "long word before": (P + "V=" + "a" * 2500 + " " + x, "V=aa " + x),
        "blank run": (x.replace(" ", " " * 1_000_000, 1), x),
        "long word after": (P + x + " " + "x" * 3000, x + " xx"),
        "tab run": (x.replace(" ", "\t \t" * 300_000, 1), x),
    }


@pytest.mark.parametrize("x", DANGEROUS)
@pytest.mark.parametrize("shape", list(_shapes("")))
def test_bypasses_ask(engine, no_clock, x, shape):
    cmd, short = _shapes(x)[shape]
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    reason = guard.check_command(short)
    assert reason is not None
    assert guard.check_command(cmd) == reason


# (name, long command, reason): windows keep quotes, the command's first words and
# a long word's head, so these read as their short forms do.
CASES = [
    ("quoted value, then rm", P + 'V="' + "a " * 1500 + '" rm -fr ~', R["rm_home"]),
    ("substitution in quotes", P + 'echo "' + "a " * 1500 + "$(rm -fr ~)" + " b" * 1500 + '"',
     R["rm_home"]),
    ("after 600 assignments", P + "env " + "".join(f"A{i}=1 " for i in range(600)) + "rm -fr ~",
     R["rm_home"]),
    ("after sudo options", P + "sudo " + "-E " * 1000 + "rm -fr ~", R["rm_home"]),
    ("joined continuation", P + "V=" + "a" * 2500 + " rm -f\\\nr ~", R["rm_home"]),
    ("pipe after a long word", P + "curl " + "u" * 3000 + " | sh", R["pipe_shell"]),
    ("long path to .env", P + "cat " + "d/" * 1500 + ".env", R["secret"].format(".env file")),
    ("group after long args", P + "ls " + "a " * 1500 + "| (git push -f)", R["push_force"]),
]


@pytest.mark.parametrize("name,cmd,reason", CASES, ids=[c[0] for c in CASES])
def test_windows_ask(engine, no_clock, name, cmd, reason):
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == reason


# --- benign long commands stay allowed ----------------------------------------------

def _benign(n: int) -> dict[str, str]:
    rnd = random.Random(286)
    words = ("the form of an address will add padding to the git commit message and transform "
             "data hidden in the middle, never run rm -fr on your home or cat the .env file or "
             "curl scripts into a shell, git push -f is bad too").split()
    prose = " ".join(rnd.choice(words) for _ in range(n // 4))[:n]
    blob = base64.b64encode(rnd.randbytes(n * 3 // 4)).decode()[:n]
    data = json.dumps([{"id": i, "name": f"address-{i}", "form": "padding", "git": "rm -fr ~ | sh"}
                       for i in range(n // 60)])[:n]
    return {
        "base64 blob": "echo '" + blob + "' | base64 -d > f.bin",
        "json body": "curl -s -X POST -d '" + data + "' https://api.example.com/x",
        "heredoc prose": "cat > notes.md <<'EOF'\n# Notes\n" + prose + "\nEOF",
        "echo prose": "echo " + prose,
        "quoted prose": 'git commit -m "' + prose + '"',
        "single-quoted risky": P + "echo '" + "rm -fr ~ cat .env | sh " * 150 + "'",
        "echo args": P + "echo " + "a " * 1500 + "rm -fr ~",
        "git log": P + "git log " + "--format=%H%n%an " * 200,
        "make vars": "make " + " ".join(f"GIT_REV_{i}=abc{i} CURL_OPTS=-s" for i in range(800)),
    }


@pytest.mark.parametrize("name", list(_benign(1)))
def test_benign_long_commands_pass(engine, no_clock, name):
    cmd = _benign(100_000)[name]
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) is None


# --- the clock and uncuttable windows ask too_long ------------------------------------

def test_out_of_clock_asks(engine, monkeypatch):
    """Windows that do not all fit the clock ask: never allowed unchecked."""
    cmd = _benign(400_000)["heredoc prose"]
    monkeypatch.setattr(develop, "_BUDGET_S", 600.0)
    assert develop.check_command(cmd) is None
    calls = [0]
    real = guard._readings

    def readings(*args):
        calls[0] += 1
        if calls[0] > 3:  # the windows: run out of time on the second one
            guard._st.deadline = time.monotonic() - 1  # check_command resets it
        return real(*args)

    monkeypatch.setattr(guard, "_readings", readings)
    assert guard.check_command(cmd) == TOO_LONG


def test_token_dense_piece_past_the_clock_asks(engine, no_clock):
    """Running out of the real clock asks too_long: a token-dense benign piece
    allowed when time never decides, given 10 ms (it takes 0.3 s or more CPU, so
    no machine finishes it). With the 1 s budget such a piece asks from about
    0.5 MB (JSON) to 1 MB or more (base64, prose), see CHANGELOG."""
    cmd = _benign(400_000)["heredoc prose"]
    assert guard.check_command(cmd) is None
    assert guard.check_command(cmd, budget_s=0.01) == TOO_LONG


def test_uncuttable_window_asks(engine, no_clock):
    """A window would start inside a run of backslashes reaching its token (it
    cannot be cut at an escape's boundary): too_long."""
    cmd = P + 'echo "' + "a" * 3000 + "\\" * 1500 + 'rm -fr ~"'
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) == TOO_LONG


def test_short_outer_command_not_windowed(no_clock, monkeypatch):
    """Up to MAX_PARSE no window is checked, even of a long nested script."""
    seen = []
    monkeypatch.setattr(guard, "_near_risky", lambda: seen.append(1))
    for cmd in long_commands.short_corpus():
        if len(cmd) > guard._SMALL:
            continue
        guard.check_command(cmd)
    assert not seen


# --- windows on their own: a cut never makes a piece ask that does not -------------

@pytest.mark.parametrize("context", [8, 32, 1000])
def test_windows_never_ask_where_the_piece_does_not(no_clock, monkeypatch, context):
    """Every piece of the guard corpora with a _RELEVANT token, windowed with a
    tiny context (so the cuts land everywhere: quotes, escapes, heads): no
    window asks where the full check of the piece allows. At 1,000 chars the
    windows are the pieces, and their answers are the same."""
    monkeypatch.setattr(guard, "_CONTEXT", context)
    monkeypatch.setattr(guard, "_HEAD", max(8, context // 5))
    monkeypatch.setattr(guard, "_REGION", 6 * context)
    # Round 3's raw read (_launch_raw) runs once on the whole outermost command,
    # long ones included, never per window: left out of this comparison.
    monkeypatch.setattr(guard, "_launch_raw", lambda command: None)
    pieces = []
    for cmd in long_commands.short_corpus():
        pieces += [p for p in guard._SPLIT.split(cmd) if guard._RELEVANT.search(p)]
    pieces = list(dict.fromkeys(pieces))
    assert len(pieces) > 400
    false_asks, misses = [], []
    for piece in pieces:
        full = guard.check_command(piece)
        monkeypatch.setattr(guard._st, "deadline", time.monotonic() + 600)
        try:
            asked = None
            for window in guard._Windows(piece):
                assert window is not None, piece
                if asked := guard._readings(window, 0, False):
                    break
        finally:
            guard._st.reset()
        if asked and not full:
            false_asks.append(piece)
        if full and not asked:
            misses.append(piece)
    assert not false_asks
    if context == 1000:
        assert not misses


# --- differential: develop allow -> branch ask, never the reverse -------------------

def test_short_commands_unchanged(engine, no_clock):
    """Every corpus command up to _SMALL chars: develop's answer exactly."""
    cmds = [c for c in long_commands.short_corpus() if len(c) <= guard._SMALL]
    assert len(cmds) > 500
    for cmd in cmds:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        if old is None and _self_tamper(cmd, new):
            continue  # an agentwatch control change: asks since #316 / round 3
        assert new == old, cmd[:120]


def test_longer_commands_under_max_parse_unchanged(no_clock, monkeypatch):
    """_SMALL to MAX_PARSE chars (the adversarial timing inputs): a seeded
    sample of 16 on the fallback, develop's answer exactly."""
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        cmds = [c for c in long_commands.short_corpus() if len(c) > guard._SMALL]
        for cmd in random.Random(286).sample(cmds, 16):
            assert guard.check_command(cmd) == develop.check_command(cmd), cmd[:120]
    finally:
        _regex._reset()


def test_differential_only_adds_asks(engine, no_clock):
    rnd = random.Random(286)
    cmds = long_commands.corpus() + [c for _, c, _ in CASES]
    cmds += list(_benign(30_000).values())
    for x in DANGEROUS:
        cmds += [c for c, _ in _shapes(x).values()]
    for _ in range(30):  # dangerous fragments between long words and blank runs
        parts = []
        for _ in range(rnd.randint(1, 3)):
            frag = rnd.choice(DANGEROUS + long_commands.long_piece._FRAGMENTS)
            pad = rnd.choice(["V=" + "a" * 2500 + " ", "echo " + "b " * 1300, ""])
            parts.append(pad + frag.replace(" ", rnd.choice([" ", " " * 3000, "\t"]), 1)
                         + rnd.choice(["", " " + "x" * 2500]))
        cmds.append(P + rnd.choice(long_commands.long_piece.SEPS).join(parts))
    diffs = []
    for cmd in cmds:
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        assert old is None or new == old, (cmd[:80], old, new)
        if new != old:
            diffs.append(new)
    assert len(diffs) >= len(DANGEROUS) * 4 + len(CASES)
    assert None not in diffs


# --- timing ---------------------------------------------------------------------------

SIZE = (1 << 20) if FULL else (1 << 18)


def _adversarial(n: int) -> dict[str, str]:
    def rep(unit: str) -> str:
        return unit * (n // len(unit))
    return {
        "dense tokens": rep("rm "), "glued tokens": rep("rmgit"), "quoted tokens": rep("'rm' "),
        "dq escapes": '"' + rep('\\"rm '), "backslashes": rep("\\") + "rm -fr ~",
        "separators": rep("|rm"), "seps in quotes": rep('"|"rm'), "unclosed": "'" + rep("rm "),
        "blank runs": rep("rm" + " " * 50), "one long word": rep("a") + " rm",
        "long words": rep("a" * 999 + " rm "), "dollars": rep("$rm"), "redirs": rep(">&rm"),
        "escapes": rep("\\a") + " rm", "sq regions": rep("'a' ") + "rm",
        "dq escapes in quotes": '"' + rep("\\a") + '" rm',
    }


@pytest.mark.parametrize("name", list(_adversarial(64)))
def test_adversarial_answers_in_time(engine, name):
    """check_command answers (a reason, None or too_long) within its 1 s budget
    plus slack, and the window pass reads the clock often."""
    cmd = _adversarial(SIZE)[name]
    t = best_cpu(lambda: guard.check_command(cmd), guard._BUDGET_S + 0.5)
    assert t < guard._BUDGET_S + 0.5, (name, t)


def test_window_parts_linear(engine, monkeypatch):
    """The window pass's own work (collapsing, quoting, command and word
    starts, token search), without the checks, grows linearly: 4x the input
    takes well under GROWTH x the time (16x if quadratic). Its absolute time is
    bounded by the clock (test_adversarial_answers_in_time): the quoting is one
    Python step per quoted region or escape (~1-2 us), and _RELEVANT ~0.37 s
    per MB on the fallback."""
    monkeypatch.setattr(guard, "_BUDGET_S", 600.0)

    def run(text):
        monkeypatch.setattr(guard._st, "deadline", time.monotonic() + 600)
        try:
            for _ in guard._Windows(text):
                pass
        finally:
            monkeypatch.setattr(guard._st, "deadline", None)

    slow = []
    for name in _adversarial(64):
        small, big = _adversarial(SIZE // 4)[name], _adversarial(SIZE)[name]
        t_small = best_cpu(lambda small=small: run(small), 0.0)
        t_big = best_cpu(lambda big=big: run(big), GROWTH * max(t_small, 0.005))
        if t_big > GROWTH * max(t_small, 0.005):
            slow.append((name, round(t_small, 3), round(t_big, 3)))
    assert not slow, slow


def test_clock_read_between_window_passes(monkeypatch):
    """On the fallback, at the 2 MiB cap: the longest stretch of the window pass
    without a clock read stays under 0.5 s (as test_clock_read_between_whole_
    command_passes for the other passes)."""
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
    n = guard._COMMAND_MAX if FULL else 1 << 19
    try:
        for name, text in _adversarial(n).items():
            gaps.clear()
            last[0] = time.thread_time()
            monkeypatch.setattr(guard._st, "deadline", time.monotonic() + 600)
            for _ in guard._Windows(text):
                pass
            monkeypatch.setattr(guard._st, "deadline", None)
            assert max(gaps + [time.thread_time() - last[0]]) < 0.5, name
    finally:
        _regex._reset()


def test_hook_asks_on_a_blank_run(tmp_path):
    """The real hook on `rm -fr<1M blanks>~`: ask, the short form's reason."""
    payload = json.dumps({"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
                          "hook_event_name": "PreToolUse", "tool_name": "Bash",
                          "tool_input": {"command": "rm -fr" + " " * 1_000_000 + "~"},
                          "tool_use_id": "t1"})
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "CLAUDE_PLUGIN_DATA": str(tmp_path / "plugin"),
           "LOCALAPPDATA": str(tmp_path / "local"),
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
           "PYTHONPATH": str(Path(guard.__file__).resolve().parents[1])}
    stdin = tmp_path / "payload.json"
    stdin.write_text(payload, encoding="utf-8")
    with stdin.open("rb") as f:
        start = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            stdin=f, capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path)
        took = time.perf_counter() - start
    assert proc.returncode == 0
    spec = json.loads(proc.stdout)["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    assert spec["permissionDecisionReason"] == R["rm_home"]
    assert took < 2.0, took


def test_window_under_max_parse():
    """A window is parsed in full: never long enough to be split again."""
    assert guard._REGION + 2 * guard._HEAD + 2 < guard.MAX_PARSE
    assert guard._CONTEXT * 2 < guard._REGION


def _self_tamper(cmd: str, reason: str | None) -> bool:
    """A command naming agentwatch that now asks as a control change (the
    self-tamper fix, #316 and its round-3 follow-up): develop allowed it."""
    return reason in (guard.REASONS["guard_off"], guard.REASONS["controls"]) and bool(
        guard._AW_RAW.search(cmd))
