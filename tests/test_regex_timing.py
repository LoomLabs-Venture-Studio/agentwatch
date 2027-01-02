"""Sprint 49: no migrated scanner pattern can stall on hostile input.

* RE2 mode: each pattern on RE2 handles 1 MB of each adversarial input in
  <= 0.1 s.
* Patterns left on `re` everywhere (RE2 cannot take them): <= 1 s per MB,
  and linear growth (4x input -> <= 8x time) with AGENTWATCH_SLOW_TESTS=1.
* Fallback mode (re2 forced off): every pattern grows linearly (4x input ->
  <= 8x time, median of 5 runs, base time >= 50 ms) and stays
  <= 2 s per MB (C2 beacon 3 s, DNS exfil 5 s: _FALLBACK_BUDGET_PER_MB;
  measured at 256 KB, so the default run stays
  short; linear growth carries it to 1 MB). The safety property is "never
  hangs", not "as fast as RE2".

Helpers only ever used anchored (``.match`` on one match's text) are timed
through ``.match``, the way they run.

Budgets are on CPU time, best of three runs over the budget (regex_sizes):
a loaded runner does not fail them. Sizes: the full-size CI job
(AGENTWATCH_FULL_SIZE=1) times every adversarial input at full size; the
default run screens them at 1/16 and 1/64 of the size and times the slowest at full
size (regex_sizes.slow_inputs). Patterns that run on plain `re` whatever the
engine are timed once, not once per engine.
"""

from __future__ import annotations

import importlib
import os
import re
import statistics
import time

import pytest
import regex_frozen as frozen
from regex_sizes import FULL, best_cpu, cpu, slow_inputs

from agentwatch import _regex
from agentwatch.detectors.registry import create_registry
from agentwatch.detectors.security import pii, secret_scanner

_MB = 1_000_000
_BUDGET_S = 0.1  # per pattern per 1 MB input, on RE2


def _patterns():
    """(name, pattern object) for every compile_linear pattern in scope."""
    out = []
    for i, (p, label) in enumerate(secret_scanner._SECRET_PATTERNS):
        out.append((f"secret:{i}:{label}", p))
    for p, label in pii._PII_PATTERNS:
        out.append((f"pii:{label}", p))
    for table in (frozen.MODULE_PATTERNS, frozen.INLINE_PATTERNS):
        for modname, attrs in table.items():
            mod = importlib.import_module(modname)
            for attr in attrs:
                out.append((f"{modname.rsplit('.', 1)[-1]}.{attr}", getattr(mod, attr)))
    for det in create_registry(mode="security").security_detectors:
        # Instance and class attributes, and lists of (source, pattern).
        attrs = {}
        for klass in reversed(type(det).__mro__):
            attrs.update(vars(klass))
        attrs.update(vars(det))
        for attr, val in attrs.items():
            if isinstance(val, _regex.LinearPattern):
                out.append((f"{type(det).__name__}.{attr}", val))
            elif isinstance(val, list):
                for i, item in enumerate(val):
                    if isinstance(item, tuple) and any(
                            isinstance(x, _regex.LinearPattern) for x in item):
                        pat = next(x for x in item if isinstance(x, _regex.LinearPattern))
                        out.append((f"{type(det).__name__}.{attr}[{i}]", pat))
    seen, uniq = set(), []
    for name, p in out:
        assert isinstance(p, _regex.LinearPattern), name
        if (p.pattern, p.flags) not in seen:
            seen.add((p.pattern, p.flags))
            uniq.append((name, p))
    return uniq


def _literals(pattern: str, flags: int) -> list[str]:
    import re._constants as _c
    import re._parser as _p

    out: set[str] = set()

    def walk(seq):
        run: list[str] = []
        for op, av in seq:
            if op is _c.LITERAL:
                run.append(chr(av))
                continue
            if run:
                out.add("".join(run))
                run = []
            if op is _c.BRANCH:
                for b in av[1]:
                    walk(b)
            elif op is _c.SUBPATTERN:
                walk(av[3])
            elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
                walk(av[2])
            elif op in (_c.ASSERT, _c.ASSERT_NOT):
                walk(av[1])
        if run:
            out.add("".join(run))

    walk(_p.parse(pattern, flags))
    return sorted(out, key=lambda s: (-len(s), s))[:8]


def _before_any(pattern: str, flags: int) -> list[str]:
    """Literal runs directly followed by a star/plus repeat of one char or
    class (`auth.*\\.json`, `eyJ[a-z0-9_-]*\\.`): each start there scans the
    whole run, the worst case on `re`. #270."""
    import re._constants as _c
    import re._parser as _p

    out: set[str] = set()

    def walk(seq):
        seq = list(seq)
        run: list[str] = []
        for i, (op, av) in enumerate(seq):
            if op is _c.LITERAL:
                run.append(chr(av))
                continue
            if (run and op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT)
                    and av[1] == _c.MAXREPEAT and len(av[2]) == 1
                    and av[2][0][0] in (_c.ANY, _c.IN, _c.NOT_LITERAL)):
                out.add("".join(run))
            run = []
            if op is _c.BRANCH:
                for b in av[1]:
                    walk(b)
            elif op is _c.SUBPATTERN:
                walk(av[3])

    walk(_p.parse(pattern, flags))
    return sorted(out)[:4]


def _inputs(p: _regex.LinearPattern, size: int) -> list[str]:
    """Adversarial inputs: runs of single chars and of the pattern's own
    literals (repeated prefixes, no terminator), plus a non-ASCII mix."""
    units = ["a", " ", "0", ":", "\\n", "éa "]
    lits = _literals(p.pattern, p.flags)[:4]
    lits += [x for x in _before_any(p.pattern, p.flags) if x not in lits]
    for lit in lits:
        units += [lit, lit + " ", lit + "a", lit + "."]
    return [(u * (size // len(u) + 1))[:size] for u in units]


_MAX_MATCHES = 1000


def _scan(p, text: str) -> None:
    """search from the start and from the middle (a whole scan when nothing
    matches) plus finditer up to 1000 matches. Matches past that cost the
    same per match on any engine (one match object each), so they say
    nothing about backtracking."""
    p.search(text)
    p.search(text, len(text) // 2)
    for n, _ in enumerate(p.finditer(text)):
        if n >= _MAX_MATCHES:
            break


# Used only through .match/.fullmatch on one match's text (see their callers).
ANCHORED_ONLY = {
    "secret_scanner._ASSIGNMENT_PREFIX_RE", "secret_scanner._URL_PASSWORD_RE",
    "secret_scanner._PLACEHOLDER_PREFIX_RE", "secret_scanner._PLACEHOLDER_BRACKET_RE",
    "secret_scanner._TOKEN_PREFIX_RE", "secret_scanner._HOST_RE", "secret_scanner._X_RUN_RE",
    "pii._CARD_BRAND_RE", "pii._NUMBERED_HOST_RE",
    # Sprint 50 helpers (example_keys, local_defaults, SecretInOutputDetector).
    "example_keys._VENDOR_PREFIX", "local_defaults._AUTHORITY", "local_defaults._URL_REST",
    "local_defaults._PORT", "local_defaults._IPV4", "SecretInOutputDetector._NAME_VALUE",
}


def _call(name, p, text: str) -> None:
    if name in ANCHORED_ONLY:
        p.match(text)
        p.match(text, 1)
    else:
        _scan(p, text)


def _run(name, p, text: str) -> float:
    """CPU seconds of one call the way the scanners make it."""
    return cpu(lambda: _call(name, p, text))


def _cases(pats):
    """slow_inputs cases: every adversarial input of every pattern."""
    out = []
    for name, p in pats:
        for i in range(len(_inputs(p, 64))):
            out.append((name, i, lambda n, p=p, i=i: _inputs(p, n)[i],
                        lambda text, name=name, p=p: _call(name, p, text)))
    return out


SLOW = os.environ.get("AGENTWATCH_SLOW_TESTS") == "1"


_GROWTH_MAX = 8.0  # 4x input -> at most this x time (true growth is about 4x)
# base time at least this, so ratios are not noise (CPU time: 25 ms is
# steady enough for the default run; the full-size job keeps 50 ms)
_GROWTH_BASE_S = 0.05 if FULL else 0.025
_GROWTH_RUNS = 5 if FULL else 3  # median of this many runs per size (CPU time)


def _growth_start(p) -> int:
    """Measure growth from 4 windows (16 * bound): nearer one window the
    regrowth of long matches (doubling) adds a constant that differs
    between the two sizes and reads as superlinear."""
    return max(20_000, 16 * p.bound)


def _median_time(name, p, text: str) -> float:
    return statistics.median(_run(name, p, text) for _ in range(_GROWTH_RUNS))


def _growth(name, p, small: int, max_small: int = 256_000) -> float:
    """time(4 * s) / time(s) for the input that is slowest at *small*, with s
    doubled from *small* until that input takes >= 50 ms (at most
    *max_small*), each time the median of 5 runs. 0.0 when even max_small
    stays under 50 ms: then there is no growth worth measuring (the
    absolute per-MB budgets cover it)."""
    probes = _inputs(p, small)
    worst = max(range(len(probes)), key=lambda i: _run(name, p, probes[i]))
    s = small
    while True:
        base = _median_time(name, p, _inputs(p, s)[worst])
        if base >= _GROWTH_BASE_S:
            break
        if s >= max_small:
            return 0.0
        s = min(2 * s, max_small)
    return _median_time(name, p, _inputs(p, 4 * s)[worst]) / base


def test_patterns_in_scope_are_linear_objects():
    pats = _patterns()
    assert len(pats) >= 70
    assert {n for n in ANCHORED_ONLY} <= {n for n, _ in pats} | {
        "secret_scanner._PLACEHOLDER_BRACKET_RE", "secret_scanner._X_RUN_RE"}
    names = {n for n, _ in pats}
    for n in ("DangerousCommandDetector._destructive", "DangerousCommandDetector._takeover",
              "SecretInOutputDetector._VALUE_START", "SecretInOutputDetector._each[0]",
              "example_keys._KEY_RUN", "local_defaults._IPV4"):
        assert n in names, n


@pytest.mark.skipif(not _regex.re2_available(), reason="google-re2 not installed")
def test_re2_mode_0_1s_per_mb():
    _regex._reset()
    slow = slow_inputs(_cases([(n, p) for n, p in _patterns() if p.engine == "re2"]),
                       _BUDGET_S)
    assert not slow, slow


@pytest.mark.skipif(not _regex.re2_available(), reason="google-re2 not installed")
def test_patterns_left_on_re_linear_and_1s_per_mb():
    """RE2 cannot take these (lookaround in the middle, backrefs, possessive
    groups): they run on windowed `re` everywhere."""
    _regex._reset()
    left = [(n, p) for n, p in _patterns() if p.engine == "re"]
    assert 5 <= len(left) <= 15, [n for n, _ in left]
    bad = slow_inputs(_cases(left), 1.0)
    # Growth from 256 KB to 1 MB takes over a minute: slow run only.
    for name, p in left if SLOW else []:
        g = _growth(name, p, _growth_start(p))
        if g > _GROWTH_MAX:
            bad.append((name, "growth", round(g, 1)))
    assert not bad, bad


@pytest.fixture
def fallback(monkeypatch):
    monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    yield
    _regex._reset()


def test_fallback_linear_growth(fallback):
    """Default run: the patterns with windows up to DEFAULT_BOUND (sizes up
    to 256 KB). AGENTWATCH_SLOW_TESTS=1 adds the secret patterns (16384:
    up to 1 MB)."""
    bad = []
    for name, p in _patterns():
        assert p.engine == "re"
        if p.bound > _regex.DEFAULT_BOUND and not SLOW:
            continue
        g = _growth(name, p, _growth_start(p))
        if g > _GROWTH_MAX:
            bad.append((name, round(g, 1)))
    assert not bad, bad


# Sprint 49 (board 2026-12-03, fallback at most 1 s/MB): the patterns that
# were slow windowed (`auth.*`, `python.*`, `curl.*`, `dig\s+.*`, the C2
# beacon, `dd ... .+`, the JWT `eyJ[...]*\.eyJ`) run split (agentwatch._regex
# "Fallback: split alternation"); test_regex_split holds them to 1 s per MB.
_FALLBACK_BUDGET_PER_MB: dict[str, float] = {}


# Pre-existing exception (QA, PR #274): key_value_secret on a repeated key
# name with nothing after it (`apikey:apikey:...`). At every `key:` its
# lookaheads read up to 64 chars, so it is linear but heavy: ~2.6 s per MB
# for one search on `re` (RE2 cannot take it: lookaround in the middle),
# develop ~1.9 s (no windows). Measured at 256 KB by this file's measure
# (search + search from the middle + finditer): ~6.5 s per MB; budget 10.
# #261's env-name key pattern (same label, same value look-aheads) is held
# to the same budget on its own keys (`a_pass:`, `DB_PASS:`, `SSHPASS:`).
_KV_PROBES = ["apikey:", "pwd:", "token:", "secret:", "a_token:", "a_pass:", "DB_PASS:",
              "a_b_pwd:", "SSHPASS:"]
_KV_BUDGET_PER_MB = 10.0


def test_key_value_secret_probes():
    _regex._reset()
    pats = [p for p, label in secret_scanner._SECRET_PATTERNS if label == "key_value_secret"]
    assert len(pats) == 2
    size = _MB // 4
    budget = _KV_BUDGET_PER_MB * size / _MB
    slow = []
    for i, p in enumerate(pats):
        assert p.engine == "re"
        for unit in _KV_PROBES:
            text = (unit * (size // len(unit) + 1))[:size]
            t = _run("key_value_secret", p, text)
            if t > budget:
                t = _run("key_value_secret", p, text)  # one retry
            if t > budget:
                slow.append((i, unit, round(t * _MB / size, 2)))
    assert not slow, f"seconds per MB: {slow}"
    p = pats[0]
    if SLOW:  # linear: 4x the input, at most 8x the time
        t1 = _median_time("kv", p, ("apikey:" * (size // 7 + 1))[:size])
        t4 = _median_time("kv", p, ("apikey:" * (_MB // 7 + 1))[:_MB])
        assert t4 / t1 <= _GROWTH_MAX


def test_fallback_2s_per_mb(fallback):
    size = _MB // 4
    slow = []
    for name, p in _patterns():
        budget = _FALLBACK_BUDGET_PER_MB.get(name, 2.0) * size / _MB
        slow += slow_inputs(_cases([(name, p)]), budget, size)
    assert not slow, f"seconds at 256 KB: {slow}"


# --- the command guard (Sprint 49 Wave B) ---------------------------------------
# Every guard pattern, compile_linear or plain `re` (GUARD_EXEMPT), on 1 MB of
# adversarial text, the way the guard calls it (one search, one match, or every
# match for the ones the guard iterates): < 0.5 s each, on RE2 and on the
# fallback. Then check_command on 1 MB and on 20K (MAX_PARSE: the longest text
# the guard parses) adversarial commands answers within its clock.

_GUARD_BUDGET_S = 0.5
# How guard.py calls each pattern (match/fullmatch at offset 0 or at offsets of
# one text, .split, .sub); the rest are searched (search + finditer).
_GUARD_MATCH = {"_HOME_RE", "_DISK", "_CMD_RUN", "_CURL_FILE", "_DOWNLOAD"}
_GUARD_FULLMATCH = {"_SHELL_RE", "_REDIR", "_LAUNCHERS", "_ENV_S", "_FD_VAR", "_EXEC_OPTS",
                    "_ASSIGN_ANY", "_OPT_I", "_OPT_N", "_OPT_S", "_OPT_C", "_ECHO_OPTS",
                    "_DIGITS"}
_GUARD_AT = {"_CODE_RUN", "_DQ_RUN", "_BRACE_RUN", "_SUB_RUN", "_ASSIGN_WORD", "_SUB_OPEN",
             "_ASSIGN_SUB", "_ANSI", "_BACKTICK", "_DL_BODY"}  # .match(s, pos)
_GUARD_SPLIT = {"_SPLIT", "_AW_NAME_END"}
_GUARD_SUB = {"_SLASHES", "_ENV_SEP", "_BT_ESCAPED", "_BT_ESCAPED_QUOTED"}
_GUARD_FINDITER = {"_DECODER", "_DIRECTIVE", "_PARENS", "_SHELL_WORD", "_ENV_ESC",
                   "_ESCAPE[ansi]", "_ESCAPE[fmt]", "_ESCAPE[b]"}


def _guard_patterns():
    import regex_frozen as frozen

    from agentwatch import guard

    out = []
    for name in frozen.GUARD_PATTERNS:
        if "[" in name:
            base, key = name[:-1].split("[")
            out.append((name, getattr(guard, base)[key]))
        else:
            out.append((name, getattr(guard, name)))
    return out


# Shapes the generic inputs miss: a flag word with no end (develop: 2 s at 20K),
# a printf flag run with no conversion (11 s at 20K), fork-bomb pieces with long
# gaps, a paren followed by a long blank run, escapes, substitutions.
_GUARD_SHAPES = [
    "a(){ ", "a(){ a | ", ") ", "){a", "\\x", "$(", "`", "a[", "=", "/a", "rm -rf ",
    "dd if=", "guard ", "agentwatch/", "/curl", "base64|", "$HOME", "日本 ",
]
_GUARD_HEADS = {"-": "i!", "%": "0!", "a(){": " ", ":(){ :|": " ", ")": " \t", "curl -d ": "=",
                "dd if=": "x"}


def _guard_inputs(name, p, size: int) -> list[str]:
    units = ["a", " ", "0", "\\n", "éa "]
    for lit in _literals(p.pattern, p.flags)[:2]:
        units += [lit, lit + " "]
    texts = [(u * (size // len(u) + 1))[:size] for u in units + _GUARD_SHAPES]
    for head, fill in _GUARD_HEADS.items():
        texts.append(head + (fill[0] * size) + fill[1:])
    return texts


def _guard_call(name, p, text: str) -> None:
    if name in _GUARD_MATCH:
        p.match(text)
        p.match(text, 1)
    elif name in _GUARD_FULLMATCH:
        p.fullmatch(text)
        p.fullmatch(text, 1)
    elif name in _GUARD_AT:
        for pos in (0, 1, len(text) // 2):
            p.match(text, pos)
    elif name in _GUARD_SPLIT:
        p.split(text, maxsplit=1) if name == "_AW_NAME_END" else p.split(text)
    elif name in _GUARD_SUB:
        p.sub(lambda m: "", text)
    elif name in _GUARD_FINDITER:
        for _ in p.finditer(text):  # the guard reads every match
            pass
    else:
        p.search(text)  # one search: with no match, a scan of the whole text


def _guard_slow(size: int, linear_only: bool = False) -> list:
    """linear_only: only the compile_linear patterns (the plain `re` ones,
    GUARD_EXEMPT, run the same whatever the engine: timed once, in the
    fallback test)."""
    cases = []
    for name, p in _guard_patterns():
        if linear_only and not isinstance(p, _regex.LinearPattern):
            continue
        for i in range(len(_guard_inputs(name, p, 64))):
            cases.append((name, i, lambda n, name=name, p=p, i=i: _guard_inputs(name, p, n)[i],
                          lambda text, name=name, p=p: _guard_call(name, p, text)))
    return slow_inputs(cases, _GUARD_BUDGET_S, size)


def test_guard_calls_are_classified():
    names = {n for n, _ in _guard_patterns()}
    classified = (_GUARD_MATCH | _GUARD_FULLMATCH | _GUARD_AT | _GUARD_SPLIT | _GUARD_SUB
                  | _GUARD_FINDITER)
    assert classified <= names, classified - names
    assert len(names) >= 45


@pytest.mark.skipif(not _regex.re2_available(), reason="google-re2 not installed")
def test_guard_patterns_1mb_re2():
    _regex._reset()
    assert not _guard_slow(_MB, linear_only=True)


def test_guard_patterns_1mb_fallback(fallback):
    """Every guard pattern: the compile_linear ones on the fallback, the plain
    `re` ones (engine-independent) once, here."""
    assert not _guard_slow(_MB)


def _guard_commands(size: int) -> list[str]:
    def fill(unit, tail=""):
        return (unit * (size // len(unit) + 1))[:size - len(tail)] + tail

    return [
        fill("a"), fill(" "), fill(";"), fill("$("), fill("`"), fill("("), fill(")"),
        fill("\\"), fill("'a"), fill("#"), fill("a[") + "]=1", fill("$'\\x"),
        "bash -" + fill("i", "! -c 'rm -rf ~'"), "printf '%" + fill("0", "!' | bash"),
        "printf '" + fill("%0", "' | sh"), "env -" + fill("v", "S 'rm -rf /'"),
        "echo -e '" + fill("\\n", "rm -rf ~' | bash"), "rm -rf" + fill(" ", "~"),
        "dd if=" + fill("x", " of=/dev/sda"), "(bash)" + fill("\t", "<<<'rm -rf ~'"),
        fill("a(){ "), fill("a(){ a | a & }" + " " * 50), "curl -d " + fill("=", "@.env x"),
        "cat <<EOF | bash\n" + fill("x\n", "rm -rf ~\nEOF"), fill("x=$(curl x) "),
        fill("a | "), fill("rm -rf ~ # "), fill("日本 "), fill("sh -c 'echo x'; "),
    ]


@pytest.mark.parametrize("size", [20_000, _MB])
@pytest.mark.parametrize("mode", ["re2", "fallback"])
def test_guard_check_command_answers_in_time(mode, size, monkeypatch):
    """1 MB and MAX_PARSE-sized adversarial commands: check_command answers
    (a reason, None, or too_long when the clock runs out) within its 1 s budget
    plus slack for the parts between clock ticks; it never hangs."""
    from agentwatch import guard

    if mode == "re2" and not _regex.re2_available():
        pytest.skip("google-re2 not installed")
    if mode == "fallback":
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    slow = []
    try:
        for cmd in _guard_commands(size):
            start = time.perf_counter()
            guard.check_command(cmd)
            t = time.perf_counter() - start
            if t > guard._BUDGET_S + 0.5:
                slow.append((cmd[:20], len(cmd), round(t, 2)))
    finally:
        _regex._reset()
    assert not slow, slow


def test_guard_raw_4mb():
    """_GUARD_RAW stays on plain `re` (exact at any length): < 0.5 s per MB on
    4 MB of its worst shapes."""
    from agentwatch import guard

    size = 4 * _MB
    slow = []
    for unit in ("guard ", "guard\t", "agentwatch/", "agentwatch/coach/", "a", " ", "g"):
        text = (unit * (size // len(unit) + 1))[:size]
        t = best_cpu(lambda text=text: guard._GUARD_RAW.search(text), 0.5 * size / _MB)
        if t > 0.5 * size / _MB:
            slow.append((unit, round(t, 2)))
    assert not slow, slow


def test_control_raw_4mb():
    """_CONTROL_RAW stays on plain `re` like _GUARD_RAW: < 0.5 s per MB on 4 MB
    of its worst shapes."""
    from agentwatch import guard

    size = 4 * _MB
    slow = []
    for unit in ("budget ", "notify\t", "agentwatch/", "agentwatch\\", "agentwatch/ignore",
                 "b", " ", "n"):
        text = (unit * (size // len(unit) + 1))[:size]
        t = best_cpu(lambda text=text: guard._CONTROL_RAW.search(text), 0.5 * size / _MB)
        if t > 0.5 * size / _MB:
            slow.append((unit, round(t, 2)))
    assert not slow, slow


# --- the ledger (Sprint 49 Wave B2) ----------------------------------------------
# Every ledger pattern, compile_linear or plain `re` (LEDGER_EXEMPT), and the
# home-dir pattern _home_re() builds, on 1 MB of adversarial text the way the
# ledger calls it: < 0.5 s each, on RE2 and on the fallback.

_LEDGER_MATCH = {"_WIN_ABS", "_HOME_VAR", "_DISCORD_PATH"}
_LEDGER_FULLMATCH = {"_WEBHOOK_HOST", "_DISCORD_HOST", "_CMD_SWITCH"}
_LEDGER_SEARCH = {"_DRIVE", "_DELETE_TOOL"}
_LEDGER_SUB = {"_URL", "home"}  # .sub over a whole command
_LEDGER_SHAPES = ["a.", "a-", "ab+", "a:/", "http://a", "http://a?", "/q:", "/", "C:", "C:\\",
                  "~", "$HOME", "${HOME", "hooks.slack.", "discord", "/api/v1", "/home/u",
                  "/home/uu", "c:\\users\\k", "İ", "\u212a",
                  "1", "a1", "_a", "1a.", "a" * 40 + ":/", "é1a://", "a:", "+-.://"]  # #280


def _ledger_patterns(home: str = "/home/u"):
    from agentwatch import ledger

    out = [(n, getattr(ledger, n)) for n in sorted(
        _LEDGER_MATCH | _LEDGER_FULLMATCH | _LEDGER_SEARCH | {"_HOST_END", "_URL"})]
    orig = ledger._home
    ledger._home = lambda: home
    try:
        out.append(("home", ledger._home_re()))
    finally:
        ledger._home = orig
    return out


def _ledger_call(name, p, text: str) -> None:
    from agentwatch import ledger

    if name in _LEDGER_MATCH:
        p.match(text)
    elif name in _LEDGER_FULLMATCH:
        p.fullmatch(text)
    elif name in _LEDGER_SEARCH:
        p.search(text)
    elif name in _LEDGER_SUB:
        p.sub(ledger._scrub_url if name == "_URL" else "~", text)
    else:
        p.split(text, maxsplit=1)


def _ledger_slow(size: int, linear_only: bool = False) -> list:
    """Every input at full size (cheap: ~2 s). linear_only: skip the plain
    `re` patterns (LEDGER_EXEMPT, engine-independent: timed in the fallback
    test)."""
    slow = []
    for home in ("/home/u", "C:\\Users\\Kiss"):
        for name, p in _ledger_patterns(home):
            if name != "home" and home != "/home/u":
                continue  # only the home pattern depends on the home
            if linear_only and not isinstance(p, _regex.LinearPattern):
                continue
            units = ["a", " ", "\\n", "éa "] + _LEDGER_SHAPES + [home, home + "x"]
            for u in units + _literals(p.pattern, p.flags)[:2]:
                text = (u * (size // len(u) + 1))[:size]
                t = best_cpu(lambda name=name, p=p, text=text: _ledger_call(name, p, text),
                             _GUARD_BUDGET_S)
                if t > _GUARD_BUDGET_S:
                    slow.append((name, home, repr(u), round(t, 3)))
    return slow


def test_ledger_calls_are_classified():
    from agentwatch import ledger

    held = {n for n, v in vars(ledger).items()
            if isinstance(v, (_regex.LinearPattern, re.Pattern))}
    assert held == {n for n, _ in _ledger_patterns()} - {"home"}


@pytest.mark.skipif(not _regex.re2_available(), reason="google-re2 not installed")
def test_ledger_patterns_1mb_re2():
    _regex._reset()
    assert not _ledger_slow(_MB, linear_only=True)


def test_ledger_patterns_1mb_fallback(fallback):
    assert not _ledger_slow(_MB)


@pytest.mark.parametrize("mode", ["re2", "fallback"])
def test_ledger_wrapped_shell_option_20k(mode, monkeypatch):
    """A shell option word as long as the ledger parses (MAX_PARSE): develop's
    inline `-[a-z]*c[a-z]*` took 2 s on it; guard's _OPT_C is linear. The
    whole command_effects stays well inside the budget."""
    from agentwatch import guard, ledger

    if mode == "re2" and not _regex.re2_available():
        pytest.skip("google-re2 not installed")
    if mode == "fallback":
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        word = "-" + "c" * (guard.MAX_PARSE - 20) + "!"

        def run():
            ledger._wrapped("bash", [word, "x"])
            ledger.command_effects("bash " + word + " x")

        t = best_cpu(run, _GUARD_BUDGET_S)
        assert t <= _GUARD_BUDGET_S, t
    finally:
        _regex._reset()


# --- config-scan (Sprint 49 Wave B3) ---------------------------------------------
# Every config_scan pattern, compile_linear or plain `re` (CONFIG_SCAN_EXEMPT),
# on 1 MB of adversarial text the way config_scan calls it: < 0.5 s each (the
# compile_linear ones on RE2 and on the fallback). Exceptions, as called:
# * window-only script patterns (_DECODE_EXEC, _SAVED, _CRED_REF) run on
#   <= 2,000-char windows under the 1 s per-file budget: timed per window, and
#   script_checks on 1 MB of their worst shape answers within the budget;
# * _VAR_REF / _VAR_REF_OPEN through _strip_var_refs (#247: _VAR_REF.sub alone
#   is quadratic on "${" with no "}"; its caller cuts the text at the last "}");
#   the JSONC tokenizers (_STR_BODY, _COMMA_END) per match: the whole JSONC
#   pass is a Python loop per token, ~0.75 s on 1 MB of quotes (linear,
#   unchanged; timed in test_config_scan_linear.py);
# * _runs_file() searches the 20,000 chars after a download; _shell_runs() one
#   <= 400-char string.

_CS_MATCH = {"_URL_REF", "_DRIVE_PATH", "_SHEBANG_CODE", "_SHEBANG_SH", "_SUDO_FLAGS",
             "_WORD_FLAGS", "_SHELL_WORD", "_SUB_DOWNLOAD", "_AT", "_STR_BODY", "_COMMA_END"}
_CS_FULLMATCH = {"_SEMVER", "_IMAGE", "_PY_SPEC", "_PY_VERSION", "Scanner._ALLOW_RULE"}
_CS_SUB = {"_WIN_EXT", "_FLAG"}
_CS_SPLIT = {"_PATH_SEP"}
_CS_FINDITER = {"_PIPE_SHELL", "_PIPE_SUDO", "_PIPE_SPACE_SLASH", "_WORD_SLASH_SHELL",
                "_PIPE_SLASH", "_HIDDEN_CHAR", "_EXEC_CALL", "_CALL_STRING", "_TICK_STRING"}
_CS_WINDOW = {"_DECODE_EXEC", "_CRED_REF"} | {f"_SAVED[{i}]" for i in range(8)}
_CS_CALLER = {"_VAR_REF", "_VAR_REF_OPEN"}
# the rest are searched once (a whole scan when nothing matches)
_CS_SHAPES = ["curl ", "curl|", "curl;", "| ", "|sudo -x", "| /a", "a/", "a/sh ", "sh ",
              "bash -x ", "eval ", "source ", "<(", "$(", "iex ", "iwr ", "iex\n", "${", "%a",
              "\\", '"', "/*", "-a ", "1.", "a@", "0" * 39 + "g", "​", "a‍",
              "\U0001f3f4\U000e0067", "ignore ", "disregard ", "#!", "subprocess.", "os.exec",
              "`a", "'a", ".ssh/id_", ".env.", "xxd -r ", "base64 -d ", "curl -O ", "Bash(",
              " \t", "\n", "é "]


def _cs_patterns():
    import regex_frozen as frozen
    from test_regex_config_scan import held

    return [(n, held(n)) for n in frozen.CONFIG_SCAN_PATTERNS]


def _cs_units(p) -> list[str]:
    units = ["a", " ", "0"] + _CS_SHAPES
    for lit in _literals(p.pattern, p.flags)[:2]:
        units += [lit, lit + " "]
    return list(dict.fromkeys(u for u in units if u))


def _fill(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


def _cs_call(name, p, text: str) -> None:
    from agentwatch import config_scan

    if name in _CS_MATCH:
        for pos in (0, 1, len(text) // 2):
            p.match(text, pos)
    elif name in _CS_FULLMATCH:
        p.fullmatch(text)
    elif name in _CS_SUB:
        p.sub("", text)
    elif name in _CS_SPLIT:
        p.split(text)
    elif name in _CS_FINDITER:
        for _ in p.finditer(text):
            pass
    elif name in _CS_CALLER:
        config_scan._strip_var_refs(text)
    else:
        p.search(text)


def _cs_run(name, p, text: str) -> float:
    return cpu(lambda: _cs_call(name, p, text))


def _cs_slow(size: int, names=None) -> list:
    """Every shape screened at 32 KB; the three slowest per pattern timed at
    *size* (a superlinear pattern is slow at 32 KB already)."""
    slow = []
    for name, p in _cs_patterns():
        if name in _CS_WINDOW or (names is not None and name not in names):
            continue
        units = _cs_units(p)
        worst = sorted(units, key=lambda u: -_cs_run(name, p, _fill(u, 32_000)))[:3]
        for unit in worst:
            text = _fill(unit, size)
            t = best_cpu(lambda name=name, p=p, text=text: _cs_call(name, p, text),
                         _GUARD_BUDGET_S)
            if t > _GUARD_BUDGET_S:
                slow.append((name, repr(text[:12]), round(t, 3)))
    return slow


def _cs_linear_names() -> set[str]:
    return {n for n, p in _cs_patterns() if isinstance(p, _regex.LinearPattern)}


def test_config_scan_patterns_1mb():
    """Plain `re` patterns (engine-independent), and the compile_linear ones on
    the default engine (RE2 when installed)."""
    _regex._reset()
    assert not _cs_slow(_MB)


def test_config_scan_linear_patterns_1mb_fallback(fallback):
    assert not _cs_slow(_MB, _cs_linear_names())


_CS_WINDOW_BUDGET_S = 0.25  # per 2,000-char window (worst measured: ~60 ms)


def test_config_scan_window_patterns_per_window():
    from agentwatch import config_scan

    slow = []
    for name, p in _cs_patterns():
        if name not in _CS_WINDOW:
            continue
        for unit in _CS_SHAPES + _literals(p.pattern, p.flags)[:3]:
            window = (unit * (config_scan._WINDOW // len(unit) + 1))[:config_scan._WINDOW]

            def run(name=name, p=p, window=window):
                if name == "_DECODE_EXEC":
                    p.search(window)
                else:
                    for _ in p.finditer(window):
                        pass

            t = best_cpu(run, _CS_WINDOW_BUDGET_S)
            if t > _CS_WINDOW_BUDGET_S:
                slow.append((name, unit, round(t, 3)))
    assert not slow, slow


def test_config_scan_script_checks_1mb_within_budget(tmp_path):
    """1 MB of the window patterns' worst shape (one line, and short lines):
    script_checks stops on its 1 s CPU clock, with slack for one window
    (test_config_drift.py times more shapes on 2 MB). The scanner spends its
    whole clock here by design (the time is the clock plus the overshoot past
    it), so the assertion is on the overshoot: < 0.5 s. Same clock as the
    scanner (process CPU time)."""
    from agentwatch import config_scan

    unit = "xxd -r "
    for text in ((unit * (_MB // len(unit))), (unit * 100 + "\n") * (_MB // (len(unit) * 100))):
        scanner = config_scan.Scanner(tmp_path, tmp_path, scripts=True)
        start = time.process_time()
        scanner.script_checks(text, tmp_path / "x.sh")
        t = time.process_time() - start
        overshoot = t - config_scan._SCRIPT_BUDGET_S
        assert overshoot < 0.5, (round(t, 3), round(overshoot, 3))


def test_config_scan_run_searches():
    """_runs_file() over the 20,000 chars after a download (every style), and
    _shell_runs() on 400-char strings, on adversarial text."""
    from agentwatch import config_scan

    slow = []
    for unit in ["a", " ", "(", ";", "sh ", "sh -x ", "bash -" + "x" * 50 + " ", "cmd /c ",
                 "chmod +x ", ". ", "& ", "start-process ", "pwsh -a -b ", "exec(open('",
                 "\n", "\t", "\"", "f", "./f", "then "]:
        text = (unit * (_MB // len(unit) + 1))[:_MB]
        for style in ("shell", "ps", "code", "code-ticks"):
            def run(style=style, text=text):
                config_scan._runs_file(style, text, 1000, 1000 + config_scan._RUN_AFTER, "f.sh")
                config_scan._shell_runs(text[:400], "f.sh")

            t = best_cpu(run, _GUARD_BUDGET_S)
            if t > _GUARD_BUDGET_S:
                slow.append((unit, style, round(t, 3)))
    assert not slow, slow


def test_config_scan_calls_are_classified():
    import regex_frozen as frozen

    names = set(frozen.CONFIG_SCAN_PATTERNS)
    for group in (_CS_MATCH, _CS_FULLMATCH, _CS_SUB, _CS_SPLIT, _CS_FINDITER, _CS_WINDOW,
                  _CS_CALLER):
        assert group <= names, group - names
