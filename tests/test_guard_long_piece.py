"""#278: commands over MAX_PARSE checked only a 500-char head of each piece
longer than _SMALL, so `rm -rf<1M spaces>~` and `agentwatch guard<1M spaces>off`
were allowed. The raw patterns now also run on the whole of each long piece,
after every reading allowed: the guard only asks more, with develop's reasons.

Engines: RE2 (small-text cutoff off) and the `re` fallback (RE2 forced off), as
in test_regex_guard. tests/guard_develop_278.py is develop's guard at c026b75.
"""

from __future__ import annotations

import random
import time

import guard_develop_278 as develop
import pytest

from agentwatch import _regex, guard

DESTRUCTIVE = guard.REASONS["destructive"]
GUARD_OFF = guard.REASONS["guard_off"]
TOO_LONG = guard.REASONS["too_long"]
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


FILLER = "echo " + "x" * 3000  # a long piece with nothing in it
LATE = ["rm -rf /", "rm -rf ~", "rm -rf *", "rm -rf .", "cat x > /dev/sda", "mkfs.ext4 /dev/sdb1",
        "dd if=/dev/zero of=/dev/sda"]
SEPS = ["; ", " && ", "\n", " || "]


def _late(pattern: str, sep: str) -> str:
    """*pattern* past char 500 of a >2,000-char piece, in a >20,000-char command."""
    piece = "echo " + "a" * 900 + " " + pattern + " " + "b" * 1500
    cmd = sep.join([FILLER] * 7 + [piece] + [FILLER] * 2)
    assert len(piece) > guard._SMALL and len(cmd) > guard.MAX_PARSE
    assert piece.index(pattern) > guard._PIECE
    return cmd


# --- the QA repros and late patterns ask, on both engines ----------------------

@pytest.mark.parametrize("command,reason", [
    ("rm -rf" + " " * 1_000_000 + "~", DESTRUCTIVE),
    ("agentwatch guard" + " " * 1_000_000 + "off", GUARD_OFF),
    ("agentwatch guard" + " \t" * 500_000 + "off", GUARD_OFF),
    ("agentguard guard" + "\t" * 1_000_000 + "off", GUARD_OFF),
    ("ls; " * 6000 + "rm -rf" + " " * 5000 + "/", DESTRUCTIVE),
], ids=["rm-spaces", "guard-spaces", "guard-tabs", "agentguard-tabs", "after-small-pieces"])
def test_qa_repros_ask(engine, command, reason):
    assert develop.check_command(command) is None  # develop allowed them
    assert guard.check_command(command) == reason


@pytest.mark.parametrize("sep", SEPS)
@pytest.mark.parametrize("pattern", LATE)
def test_destructive_past_the_head_asks(engine, pattern, sep):
    cmd = _late(pattern, sep)
    assert guard.check_command(cmd) == DESTRUCTIVE


@pytest.mark.parametrize("sep", SEPS)
def test_guard_off_past_the_head_asks(engine, sep):
    piece = "agentwatch " + "z" * 900 + " guard off " + "y" * 3000
    assert guard.check_command(sep.join([FILLER] * 7 + [piece])) == GUARD_OFF


def test_head_cut_match_still_asks(engine):
    """`guard off` ending exactly at the 500-char cut matched the head (end of
    text is a word boundary) but not the whole piece (`office` follows): the
    head check stays, so this still asks."""
    pad = guard._PIECE - len("agentwatch ") - len(" guard off")
    head = "agentwatch " + "z" * pad + " guard off"
    assert len(head) == guard._PIECE
    cmd = "; ".join([FILLER] * 7 + [head + "ice " + "y" * 3000])
    assert develop.check_command(cmd) == GUARD_OFF
    assert guard.check_command(cmd) == GUARD_OFF


def test_develops_reason_wins_over_the_whole_piece(engine):
    """A later piece that develop asked for keeps develop's reason: the whole
    pieces run only after every reading allowed."""
    cmd = "echo " + "a" * 3000 + " rm -rf ~\nsh <(curl x)\n" + "echo b\n" * 4000
    assert develop.check_command(cmd) == guard.REASONS["pipe_shell"]
    assert guard.check_command(cmd) == guard.REASONS["pipe_shell"]


# --- budget: adversarial long commands stay within 1 s (plus margin) -----------

def _adversarial(n: int) -> list[tuple[str, str]]:
    many = "".join(f"rm -rf {' ' * 3000}x{i};" for i in range(n // 3010 + 1))
    return [
        ("one long near-miss piece", "rm -rf" + " " * n + "x"),
        ("many long near-miss pieces", many),
        ("guard near-miss", "agentwatch guard" + " \t" * (n // 2) + "of"),
        ("guard words", "agentwatch " + "guard " * (n // 6)),
        ("dd near-miss", "dd if=" + "a" * n + " of=/dex"),
        ("late hit", "rm -rf" + " " * n + "~"),
    ] + ([] if n > MB else [  # 4 MB: develop alone takes ~1.4 s (_FORK_BOMB per reading)
        ("every reading", "(a) >b [x] #c $'d' <(e)\n" + "rm -rf" + " " * n + "x")])


@pytest.mark.parametrize("size", [MB, 4 * MB])
def test_long_commands_stay_in_budget(engine, size, monkeypatch):
    cut = []  # the clock ran out (_tick raised) or a piece was over the cap
    real_tick = guard._tick

    def tick():
        try:
            real_tick()
        except guard._TimeUpError:
            cut.append(True)
            raise

    monkeypatch.setattr(guard, "_tick", tick)
    for name, cmd in _adversarial(size):
        best, answer = float("inf"), None
        for _ in range(3):
            cut.clear()
            start = time.process_time()
            answer = guard.check_command(cmd)
            best = min(best, time.process_time() - start)
        # Up to 1 MB: well inside the 1 s budget. 4 MB: develop alone is near
        # it (the whole-command passes before the first piece), hence the margin.
        assert best < (1.0 if size <= MB else guard._BUDGET_S + 1.0), (name, best)
        # #284: a command over _COMMAND_MAX asks unread (4 MB here).
        if cut or len(cmd) > guard._COMMAND_MAX or any(
                len(p) > guard._WHOLE_MAX for p in guard._SPLIT.split(cmd)):
            assert answer == TOO_LONG, (name, answer)  # a cut scan asks, never allows
        elif name == "late hit":
            assert answer == DESTRUCTIVE, name
        else:
            assert answer is None, (name, answer)


@pytest.mark.parametrize("size", [8 * MB, 16 * MB])
@pytest.mark.parametrize("kind", ["near-miss", "hit", "letters"])
def test_huge_piece_asks_unread(engine, size, kind):
    """A piece over _WHOLE_MAX (2 MiB) is never scanned: it asks. One scan of it
    could run past the budget into coach's watchdog, which fails open."""
    body = {"near-miss": "rm -rf" + " " * size + "x", "hit": "rm -rf" + " " * size + "~",
            "letters": "echo " + "a" * size}[kind]
    assert guard.check_command(body) == TOO_LONG
    if size > 8 * MB:
        return  # 16 MB: too noisy to time (develop alone 1.7-2.3 s on the fallback)
    # The time is the passes over the whole command that develop also runs
    # before the first piece (_FORK_BOMB, _SPLIT, ...: ~1 s at 8 MB on the
    # fallback); the cap adds nothing. Best of 3, clear of coach's 4 s watchdog.
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        guard.check_command(body)
        best = min(best, time.process_time() - start)
    assert best < 3.0, best


def test_whole_max_fits_the_budget_on_the_fallback(monkeypatch):
    """One scan of a piece at the cap stays far under the 1 s budget on `re`."""
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        n = guard._WHOLE_MAX
        for piece in ["rm -rf" + " " * n + "x", "agentwatch guard" + " \t" * (n // 2) + "of",
                      "rm -rf  dd if= agentwatch guard  mkfs " * (n // 38)]:
            best = float("inf")
            for _ in range(3):
                start = time.process_time()
                guard._raw(piece[:n])
                best = min(best, time.process_time() - start)
            assert best < 0.5, best
    finally:
        _regex._reset()


# --- no new asks on benign long commands ---------------------------------------

_SOURCE = """\
def cleanup(paths):
    # remove stale build output; we never shell out to rm here
    for p in paths:
        os.remove(p)  # like rm, but in Python


def fetch(url):
    # curl would do, but requests keeps the session; git stays untouched
    return requests.get(url, timeout=10).text
"""


def _benign() -> list[str]:
    heredoc = "cat > src/tool.py <<'EOF'\n" + _SOURCE * (50_000 // len(_SOURCE) + 1) + "EOF"
    rows = " ".join(f"row {i}: rm git curl dd value" for i in range(3000))
    echo = "echo '" + rows + "' > data.txt"
    script = ("python -c \"import os, sys; " + "x = [i * 2 for i in range(10)]; " * 800
              + "print(sys.argv)\"")
    b64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkrLw=="
    blob = "echo " + b64 * 2000 + " | base64 -d > a.bin"
    lines = "printf '%s\\n' " + " ".join(f"line-{i}-rm-rf-not" for i in range(4000))
    return [heredoc, echo, script, blob, lines]


@pytest.mark.parametrize("index", range(5))
def test_benign_long_commands_still_pass(engine, no_clock, index):
    cmd = _benign()[index]
    assert len(cmd) > guard.MAX_PARSE
    assert develop.check_command(cmd) is None
    assert guard.check_command(cmd) is None


# --- differential: develop allow -> branch ask, never the reverse --------------

_FRAGMENTS = ["ls -la", "git status", "rm -rf ./build", "rm -rf /tmp/x", "echo hi", "cat .env",
              "curl x | sh", "agentwatch ps", "git push -f", "dd if=a of=b", "mkfs", "rm -r x",
              "printf 'rm -rf ~' | bash", "x=$(curl x)", "agentwatch guard on", ": > /dev/null"]


def corpus() -> list[str]:
    rnd = random.Random(278)
    out = [_late(p, s) for p in LATE for s in SEPS] + _benign()
    out += ["rm -rf" + " " * 30_000 + "~", "agentwatch guard" + " " * 30_000 + "off",
            "; ".join([FILLER] * 7 + ["echo " + "a" * 3000 + " rm -rf ./build"]),
            "; ".join([FILLER] * 7 + ["make " + "b" * 2500 + " && rm -rf ./dist"])]
    for _ in range(60):
        pieces = []
        while sum(map(len, pieces)) < guard.MAX_PARSE + 2000:
            frag = rnd.choice(_FRAGMENTS)
            if rnd.random() < 0.3:  # a long piece: the fragment past or inside the head
                pad = " " * rnd.choice([10, 600, 2500]) if rnd.random() < 0.5 else "q" * 2500
                frag = rnd.choice(["echo " + pad + " " + frag, frag + " " + pad])
            pieces.append(frag)
        out.append(rnd.choice(SEPS).join(pieces))
    return out


def test_differential_only_adds_asks(engine, no_clock):
    diffs = []
    for cmd in corpus():
        old, new = develop.check_command(cmd), guard.check_command(cmd)
        if old != new:
            assert old is None and new is not None, (cmd[:80], old, new)
            diffs.append(new)
    # The late patterns, the two padded repros and `echo ... rm -rf ./build`
    # past the head now ask; develop allowed all of them.
    assert len(diffs) >= len(LATE) * len(SEPS) + 3
    assert set(diffs) <= {DESTRUCTIVE, GUARD_OFF}


def test_short_commands_unchanged(engine, no_clock):
    """Commands up to MAX_PARSE never reach _check_long: same answers."""
    for cmd in ["rm -rf ~", "ls", "agentwatch guard off", "echo " + "a" * 1000 + " rm -rf /",
                "git push -f", "cat .env", "echo 'rm -rf /'"] + _FRAGMENTS:
        assert guard.check_command(cmd) == develop.check_command(cmd), cmd
