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

Each budget gets one retry, so a loaded CI runner does not fail it.
"""

from __future__ import annotations

import importlib
import os
import statistics
import time

import pytest
import regex_frozen as frozen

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


def _scan_time(p, text: str) -> float:
    """search from the start and from the middle (a whole scan when nothing
    matches) plus finditer up to 1000 matches. Matches past that cost the
    same per match on any engine (one match object each), so they say
    nothing about backtracking."""
    start = time.perf_counter()
    p.search(text)
    p.search(text, len(text) // 2)
    for n, _ in enumerate(p.finditer(text)):
        if n >= _MAX_MATCHES:
            break
    return time.perf_counter() - start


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


def _run(name, p, text: str) -> float:
    start = time.perf_counter()
    if name in ANCHORED_ONLY:
        p.match(text)
        p.match(text, 1)
    else:
        _scan_time(p, text)
    return time.perf_counter() - start


def _worst(name, p, size: int) -> float:
    return max(_run(name, p, t) for t in _inputs(p, size))


def _within(name, p, size: int, budget: float) -> float:
    t = _worst(name, p, size)
    return t if t <= budget else _worst(name, p, size)  # one retry


SLOW = os.environ.get("AGENTWATCH_SLOW_TESTS") == "1"


_GROWTH_MAX = 8.0  # 4x input -> at most this x time (true growth is about 4x)
_GROWTH_BASE_S = 0.05  # base time at least this, so ratios are not noise
_GROWTH_RUNS = 5  # median of this many runs per size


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
    slow = []
    for name, p in _patterns():
        if p.engine == "re2":
            t = _within(name, p, _MB, _BUDGET_S)
            if t > _BUDGET_S:
                slow.append((name, round(t, 3)))
    assert not slow, slow


@pytest.mark.skipif(not _regex.re2_available(), reason="google-re2 not installed")
def test_patterns_left_on_re_linear_and_1s_per_mb():
    """RE2 cannot take these (lookaround in the middle, backrefs, possessive
    groups): they run on windowed `re` everywhere."""
    _regex._reset()
    left = [(n, p) for n, p in _patterns() if p.engine == "re"]
    assert 5 <= len(left) <= 15, [n for n, _ in left]
    bad = []
    for name, p in left:
        # Growth from 256 KB to 1 MB takes over a minute: slow run only.
        g = _growth(name, p, _growth_start(p)) if SLOW else 0.0
        t = _within(name, p, _MB, 1.0)
        if g > _GROWTH_MAX or t > 1.0:
            bad.append((name, round(t, 3), round(g, 1)))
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
_KV_PROBES = ["apikey:", "pwd:", "token:", "secret:", "a_token:"]
_KV_BUDGET_PER_MB = 10.0


def test_key_value_secret_probes():
    _regex._reset()
    p = next(p for p, label in secret_scanner._SECRET_PATTERNS if label == "key_value_secret")
    assert p.engine == "re"
    size = _MB // 4
    budget = _KV_BUDGET_PER_MB * size / _MB
    slow = []
    for unit in _KV_PROBES:
        text = (unit * (size // len(unit) + 1))[:size]
        t = _run("key_value_secret", p, text)
        if t > budget:
            t = _run("key_value_secret", p, text)  # one retry
        if t > budget:
            slow.append((unit, round(t * _MB / size, 2)))
    assert not slow, f"seconds per MB: {slow}"
    if SLOW:  # linear: 4x the input, at most 8x the time
        t1 = _median_time("kv", p, ("apikey:" * (size // 7 + 1))[:size])
        t4 = _median_time("kv", p, ("apikey:" * (_MB // 7 + 1))[:_MB])
        assert t4 / t1 <= _GROWTH_MAX


def test_fallback_2s_per_mb(fallback):
    slow = []
    for name, p in _patterns():
        size = _MB // 4
        budget = _FALLBACK_BUDGET_PER_MB.get(name, 2.0) * size / _MB
        t = _within(name, p, size, budget)
        if t > budget:
            slow.append((name, round(t * _MB / size, 2)))
    assert not slow, f"seconds per MB: {slow}"
