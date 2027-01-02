"""Sprint 49: the linear-time scanners find exactly what the old `re`
patterns found.

The old patterns are a frozen copy (tests/regex_frozen.py). `old_patterns()`
puts them back in place of the compile_linear ones (module constants, the
secret/PII lists, each detector's compiled attributes), so the same code runs
on both. Compared over every file under tests/, the fixture logs and a
generated corpus (regex_corpus.py), on RE2 (small-text cutoff off, so RE2
sees short texts too) and on the windowed `re` fallback (re2 forced off):

* pattern level: the same match spans and groups;
* detector level: the same Warnings (category, severity, signal, message,
  details) from a full security scan;
* redaction/audit: the same redacted text and the same audit findings.

Intended differences (documented in the PR):
* C2CommunicationDetector's beacon pattern was rewritten without a mid-
  pattern `\\b`; it matches the same commands but its spans differ (only
  "does it match" is used), so it is compared on that.
* DangerousCommandDetector._takeover: the socket reverse-shell alternative
  was tightened on purpose (false alarm on `python -m pytest
  tests/test_websocket.py -k reconnect`). Its frozen copy is develop's with
  only that alternative replaced; test_takeover_socket.py compares the two.
* pii phone: the separator backref became an alternation, so the pattern
  lost its one (never read) capture group: spans compared, groups not.
* On the windowed fallback, patterns with a small window (SMALL_BOUND /
  TINY_BOUND, `.*` between literals) are only guaranteed matches up to their
  bound: the fallback is compared on texts up to 4 * bound chars for them
  (one window, plain `re`). RE2 is compared on everything.

Sizes (tests/regex_sizes.py): the full-size CI job (AGENTWATCH_FULL_SIZE=1)
compares every generated line, every fixture-log line and 2,000 sampled lines
of the files under tests/; the default run samples 300 of those, compares the
one-char-class helpers (_MANY_MATCH) on short texts plus every distinct char,
and redaction on a sixth of the random lines (fixture logs as whole files
only). On RE2 the anchored helpers
(_ANCHORED_USE) are compared by finditer under 10K chars and by .match on
everything, as they are called (test_anchored_use_helpers_are_only_matched).
The whole corpus (about 27,000 lines, every whole file, 2 MB of long lines):

    AGENTWATCH_SLOW_TESTS=1 python -m pytest tests/test_regex_equivalence.py
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import importlib
import random
import re
import sys
from datetime import datetime

import pytest
import regex_corpus as corpus
import regex_frozen as frozen
from regex_sizes import FULL, SLOW

from agentwatch import _regex
from agentwatch.detectors.registry import create_registry
from agentwatch.detectors.security import pii, secret_scanner
from agentwatch.parser.models import Action, ActionBuffer, ToolType

# Rules #357 changed on purpose (a quoted value runs to its closing quote):
# each is compared with its own source on `re`, so RE2, the windowed fallback
# and `re` still agree. old_patterns() keeps the frozen ones: on the corpora
# here the scanners' results are the same with both.
_CHANGED_LABELS = {"password_assignment", "key_value_secret"}
_FROZEN_PASSWORD = next(p for p, _, label in frozen.SECRET_PATTERNS
                        if label == "password_assignment")

# Patterns whose source changed in Sprint 49: compared on "matches?" only
# (beacon) or on spans without groups (phone).
_BOOL_ONLY = {("C2CommunicationDetector", "_pattern")}
_NO_GROUPS = {"phone"}
# Only ever used anchored (.match on one match's text). Their finditer on
# the windowed fallback differs where an attempt reads more than the window
# bound ([^:=]* across a 4K+ line): the documented fallback limit, which
# .match (run unwindowed) does not have. Compared by .match on the fallback.
_ANCHORED_USE = {
    f"agentwatch.detectors.security.{mod}.{attr}" for mod, attr in [
        ("secret_scanner", "_ASSIGNMENT_PREFIX_RE"), ("secret_scanner", "_URL_PASSWORD_RE"),
        ("secret_scanner", "_PLACEHOLDER_PREFIX_RE"), ("secret_scanner", "_TOKEN_PREFIX_RE"),
        ("secret_scanner", "_HOST_RE"), ("pii", "_CARD_BRAND_RE"), ("pii", "_NUMBERED_HOST_RE"),
        # Sprint 50 helpers: .match/.fullmatch at one offset.
        ("example_keys", "_VENDOR_PREFIX"), ("local_defaults", "_AUTHORITY"),
        ("local_defaults", "_URL_REST"), ("local_defaults", "_PORT"), ("local_defaults", "_IPV4"),
    ]
} | {("SecretInOutputDetector", "_NAME_VALUE")}


@pytest.fixture(params=["re2", "re-windowed"])
def engine(request, monkeypatch):
    if request.param == "re2":
        if not _regex.re2_available():
            pytest.skip("google-re2 not installed")
        monkeypatch.setattr(_regex, "SMALL_TEXT", 0)
    else:
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    secret_scanner._redact_window.cache_clear()
    yield request.param
    _regex._reset()
    secret_scanner._redact_window.cache_clear()


def _new_pairs(registry=None):
    """(name, old re.Pattern, new pattern) for every frozen pattern."""
    pairs = []
    for i, ((pat, flags, label), (new, nlabel)) in enumerate(zip(
        frozen.SECRET_PATTERNS, secret_scanner._SECRET_PATTERNS, strict=True
    )):
        assert label == nlabel
        if label in _CHANGED_LABELS:
            assert new.pattern != pat
            pat = new.pattern
        pairs.append((f"secret:{i}:{label}", re.compile(pat, flags), new))
    for (pat, flags, label), (new, nlabel) in zip(
        frozen.PII_PATTERNS, pii._PII_PATTERNS, strict=True
    ):
        assert label == nlabel
        pairs.append((label, re.compile(pat, flags), new))
    for table in (frozen.MODULE_PATTERNS, frozen.INLINE_PATTERNS):
        for modname, attrs in table.items():
            mod = importlib.import_module(modname)
            for attr, (pat, flags) in attrs.items():
                pairs.append((f"{modname}.{attr}", re.compile(pat, flags), getattr(mod, attr)))
    if registry is not None:
        for det in registry.security_detectors:
            for key in (type(det).__name__, type(det).__name__ + ":file"):
                for attr, (pat, flags) in frozen.DETECTOR_PATTERNS.get(key, {}).items():
                    pat = pat.replace(_FROZEN_PASSWORD, secret_scanner.PASSWORD_ASSIGNMENT)
                    pairs.append(((type(det).__name__, attr), re.compile(pat, flags),
                                  getattr(det, attr)))
            for attr, items in frozen.DETECTOR_PATTERN_LISTS.get(type(det).__name__, {}).items():
                news = getattr(det, attr)
                assert len(news) == len(items), attr
                for i, ((pat, flags), (src, new)) in enumerate(zip(items, news, strict=True)):
                    if pat == _FROZEN_PASSWORD:
                        pat = secret_scanner.PASSWORD_ASSIGNMENT
                    assert src == pat, (attr, i)
                    pairs.append(((type(det).__name__, f"{attr}[{i}]"), re.compile(pat, flags),
                                  new))
    return pairs


@contextlib.contextmanager
def old_patterns(registry=None):
    """Swap the frozen `re` patterns in everywhere the new ones are held."""
    undo = []

    def put(obj, name, value):
        undo.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    old_secret = [(re.compile(p, f), label) for p, f, label in frozen.SECRET_PATTERNS]
    old_pii = [(re.compile(p, f), label) for p, f, label in frozen.PII_PATTERNS]
    lists = [
        (secret_scanner._SECRET_PATTERNS, old_secret),
        (secret_scanner._BLOCKS_FIRST,
         sorted(old_secret, key=lambda p: p[1] != "private_key_block")),
        (pii._PII_PATTERNS, old_pii),
    ]
    saved = [(lst, lst[:]) for lst, _ in lists]
    for lst, new in lists:
        lst[:] = new
    mods = [m for n, m in list(sys.modules.items()) if n.startswith("agentwatch") and m]
    for table in (frozen.MODULE_PATTERNS, frozen.INLINE_PATTERNS):
        for modname, attrs in table.items():
            mod = importlib.import_module(modname)
            for attr, (pat, flags) in attrs.items():
                cur = getattr(mod, attr)
                old = re.compile(pat, flags)
                for m in mods:  # also where it was imported by name
                    for name, val in list(vars(m).items()):
                        if val is cur:
                            put(m, name, old)
    if registry is not None:
        for det in registry.security_detectors:
            for key in (type(det).__name__, type(det).__name__ + ":file"):
                for attr, (pat, flags) in frozen.DETECTOR_PATTERNS.get(key, {}).items():
                    put(det, attr, re.compile(pat, flags))
            for attr, items in frozen.DETECTOR_PATTERN_LISTS.get(type(det).__name__, {}).items():
                put(det, attr, [(pat, re.compile(pat, flags)) for pat, flags in items])
    secret_scanner._redact_window.cache_clear()
    try:
        yield
    finally:
        for obj, name, val in reversed(undo):
            setattr(obj, name, val)
        for lst, copy in saved:
            lst[:] = copy
        secret_scanner._redact_window.cache_clear()


# Default size: 300 sampled lines of the files under tests/ (the full-size CI
# job: 2,000; SLOW: all of them). Every generated line (adversarial, tokens,
# window edges, surrogates) and every fixture-log line is always compared.
_FILE_SAMPLE = 2000 if FULL else 300


def _fixture_lines() -> list[str]:
    return [line for name, text in corpus.file_texts() if name.startswith("fixtures")
            for line in text.splitlines()]


@functools.lru_cache(maxsize=1)
def _file_sample() -> tuple[str, ...]:
    """Every line of every file under tests/ but the fixture logs (SLOW), or a
    fixed sample of them (_FILE_SAMPLE)."""
    file_lines = [line for name, text in corpus.file_texts() if not name.startswith("fixtures")
                  for line in text.splitlines()]
    file_lines = list(dict.fromkeys(file_lines))
    if not SLOW:
        file_lines = random.Random(49).sample(file_lines, min(_FILE_SAMPLE, len(file_lines)))
    return tuple(file_lines)


@functools.lru_cache(maxsize=1)
def _line_texts() -> tuple[str, ...]:
    """Every fuzz line, the fixture logs' lines and _file_sample()."""
    return tuple(dict.fromkeys([*corpus.fuzz_lines(), *_fixture_lines(), *_file_sample()]))


@functools.lru_cache(maxsize=1)
def _whole_texts() -> tuple[str, ...]:
    """Whole files (multi-line keys) and the long lines: for the secret and
    PII patterns, which are linear under old `re` too. Default: the fixture
    files and 8 long lines (four at the fallback's window edge, two with
    lone surrogates)."""
    files = [t for n, t in corpus.file_texts() if SLOW or n.startswith("fixtures")]
    longs = corpus.long_lines()
    if not SLOW:
        longs = longs[:4] + longs[-4:]
    return tuple(files) + tuple(longs)


def _fallback_bound(p) -> int | None:
    """Max text length the windowed fallback is compared on for *p* (its
    one-window size), or None for no limit."""
    if p.bound >= _regex.DEFAULT_BOUND:
        return None
    return 4 * p.bound


# Old `re` results do not depend on the engine under test: computed once.
_OLD_CACHE: dict = {}


def _old(key, compute):
    if key not in _OLD_CACHE:
        _OLD_CACHE[key] = compute()
    return _OLD_CACHE[key]


# --- pattern level -----------------------------------------------------------

def _spans(p, text, groups=True):
    return [(m.span(), m.groups() if groups else ()) for m in p.finditer(text)]


_ANCHORED_FINDITER_MAX = 10_000

# One-char-class helpers whose every char is a match (\D, [^A-Za-z0-9]+,
# \s+|\\[nr]): on RE2 each match costs a Python-level object, ~60 s over the
# whole corpus for three patterns whose result only depends on how each char
# is classified. Default size: every text under _MANY_MATCH_MAX chars plus
# one text holding every distinct char of the corpus (each alone, doubled
# and next to a letter, a digit and a space). Full-size job: every text.
_MANY_MATCH = {"agentwatch.detectors.security.pii._NON_DIGIT_RE",
               "agentwatch.detectors.security.secret_scanner._NON_ALNUM_RE",
               "agentwatch.detectors.security.secret_scanner._KEY_BLOCK_SPACE_RE"}
_MANY_MATCH_MAX = 300


@functools.lru_cache(maxsize=1)
def _alphabet_text() -> str:
    chars = sorted(set("".join(_line_texts())))
    return "".join(f"{c} {c}{c}a{c}0{c}\\n" for c in chars)


def _matches(p, text):
    """.match at 0 and 1: how the _ANCHORED_USE helpers are called."""
    return [(m.span(), m.groups()) for m in (p.match(text), p.match(text, 1)) if m]


def test_every_frozen_pattern_is_compared():
    reg = create_registry(mode="security")
    names = [n for n, _, _ in _new_pairs(reg)]
    assert len(names) == len(set(map(str, names)))
    # 49 secret + 5 PII + 18 module + 5 inline + 18 detector attributes + 13 list
    assert len(names) >= 100


def _anchored_calls() -> dict[str, set[str]]:
    """'mod.attr' (or ('Class', attr)) of each _ANCHORED_USE helper -> the
    methods called on it anywhere in agentwatch, and 'other' for any other
    use of the name (passed along, imported elsewhere)."""
    import ast
    from pathlib import Path

    import agentwatch

    short = {}
    for key in _ANCHORED_USE:
        short[key[1] if isinstance(key, tuple) else key.rsplit(".", 1)[1]] = key
    out: dict = {key: set() for key in _ANCHORED_USE}
    for path in Path(agentwatch.__file__).parent.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if isinstance(node, ast.alias) and node.name in short:
                out[short[node.name]].add("other")
            name = (node.id if isinstance(node, ast.Name) else
                    node.attr if isinstance(node, ast.Attribute) else None)
            if name not in short or not isinstance(node.ctx, ast.Load):
                continue
            parent = parents.get(node)
            if isinstance(parent, ast.Attribute) and parent.value is node:
                out[short[name]].add(parent.attr)
            else:
                out[short[name]].add("other")
    return out


def test_anchored_use_helpers_are_only_matched():
    """The premise of comparing the _ANCHORED_USE helpers by .match (and
    finditer only on short texts): agentwatch calls them only through
    .match / .fullmatch."""
    for key, calls in _anchored_calls().items():
        assert calls, key
        assert calls <= {"match", "fullmatch"}, (key, calls)


def test_pattern_spans_match(engine):
    reg = create_registry(mode="security")
    diffs = []
    for name, old, new in _new_pairs(reg):
        bool_only = name in _BOOL_ONLY
        groups = name not in _NO_GROUPS
        # Whole files and long lines only for the patterns that are linear
        # under old `re` (secrets, PII): old detector patterns take minutes.
        run = _line_texts()
        if isinstance(name, str) and (name.startswith("secret:") or name in pii.PII_LABELS):
            run = run + _whole_texts()

        anchored = engine == "re-windowed" and name in _ANCHORED_USE
        # On RE2 the anchored helpers are compared by finditer too, but only on
        # texts under _ANCHORED_FINDITER_MAX chars (still every offset of
        # 8,000+ lines): finditer of `[^:=]*[:=]` over a 10K+ line is
        # quadratic on old `re` (~250 s, most of this file's time) and is a
        # call the scanners never make. Longer texts: .match, as they run.
        short_only = engine == "re2" and name in _ANCHORED_USE

        limit = _fallback_bound(new) if engine == "re-windowed" else None
        if limit is not None:
            run = tuple(t for t in run if len(t) <= limit)
        many = not FULL and name in _MANY_MATCH
        if many:
            run = tuple(t for t in run if len(t) < _MANY_MATCH_MAX) + (_alphabet_text(),)

        def scan(p, run=run, bool_only=bool_only, groups=groups, anchored=anchored,
                 short_only=short_only):
            if bool_only:
                return [bool(p.search(t)) for t in run]
            if anchored:
                return [_matches(p, t) for t in run]
            if short_only:
                return [_spans(p, t, groups) if len(t) < _ANCHORED_FINDITER_MAX
                        else _matches(p, t) for t in run]
            return [_spans(p, t, groups) for t in run]

        a = _old(("spans", str(name), anchored, short_only, many, limit),
                 lambda old=old, scan=scan: scan(old))
        b = scan(new)
        if a != b:
            i = next(i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y)
            diffs.append((name, run[i][:200], str(a[i])[:200], str(b[i])[:200]))
    assert not diffs, diffs[:5]


def test_search_with_pos_matches(engine):
    """search(text, pos) from every position of a few texts: a lookbehind
    sees the char before pos, as in `re`."""
    reg = create_registry(mode="security")
    texts = [t for t in corpus.fuzz_lines() if 20 < len(t) < 200][:40]
    for name, old, new in _new_pairs(reg):
        if name in _BOOL_ONLY:
            continue
        for text in texts:
            for pos in range(0, len(text), 7):
                a, b = old.search(text, pos), new.search(text, pos)
                assert (a and a.span()) == (b and b.span()), (name, text, pos)


# --- detector level ------------------------------------------------------------

def _warning_key(w):
    return (w.category.value, w.severity.value, w.signal, w.message, repr(sorted(
        (k, repr(v)) for k, v in w.details.items())))


def _scan(actions, old: bool):
    reg = create_registry(mode="security")
    ctx = old_patterns(reg) if old else contextlib.nullcontext()
    with ctx:
        warnings = reg.scan(actions, ActionBuffer())
    return sorted(_warning_key(w) for w in warnings)


def _fuzz_actions():
    """Actions carrying corpus text in every channel the detectors read."""
    t0 = datetime(2026, 11, 20, 12, 0)
    acts = []
    lines = corpus.fuzz_lines()
    for i, text in enumerate(lines):
        kind = i % 6
        a = Action(timestamp=t0, tool_name="Bash", tool_type=ToolType.BASH, success=True)
        if kind == 0:
            a.command = text
        elif kind == 1:
            a.tool_name, a.tool_type = "WebFetch", ToolType.BROWSER
            a.incoming_message = text
            a.raw = {"content": text}
        elif kind == 2:
            a.tool_name, a.tool_type = "Write", ToolType.WRITE
            a.file_path = "/home/u/proj/" + text[:40].replace("\n", "")
            a.raw = {"input": {"content": text, "file_path": a.file_path}}
        elif kind == 3:
            a.outgoing_data = text
            a.network_host = text[:30].strip() or None
        elif kind == 4:
            a.tool_name, a.tool_type = "Read", ToolType.READ
            a.file_path = text[:80]
            a.raw = {"output": text}
        else:
            a.command = text
            a.skill_name = "skill" + str(i % 3)
        acts.append(a)
    return acts


def test_detector_warnings_match_on_fuzz(engine):
    acts = _fuzz_actions()
    if engine == "re-windowed":
        # The fallback guarantees matches of the TINY_BOUND detector patterns
        # (C2 beacon, malicious skill) only within one window (4 * 64
        # chars): longer texts are compared on RE2 (and pattern by pattern
        # above, per bound).
        limit = 4 * _regex.TINY_BOUND
        acts = [a for a in acts if all(
            len(v) <= limit for v in (a.command, a.incoming_message, a.outgoing_data,
                                      a.file_path) if v)]
    # In chunks: the ledger keeps one warning per dedup key per session.
    for start in range(0, len(acts), 60):
        chunk = acts[start:start + 60]
        assert _scan(chunk, old=False) == _scan(chunk, old=True), start


def test_detector_warnings_match_on_fixture_logs(engine):
    from agentwatch.parser import parse_file

    checked = 0
    for path in corpus.fixture_logs():
        try:
            actions = list(parse_file(path))
        except Exception:
            continue
        if not actions:
            continue
        checked += 1
        assert _scan(actions, old=False) == _scan(actions, old=True), path
    assert checked >= 5


# --- redaction and audit -------------------------------------------------------

def _redactions(text):
    pats = secret_scanner._SECRET_PATTERNS + pii._PII_PATTERNS
    found: list[dict] = []
    return (
        secret_scanner.redact_secrets(text),
        secret_scanner._redact_text(text, pats, found),
        found,
        secret_scanner._redact_line(text, pats),
        [(t, f, m.span()) for t, f, m in secret_scanner._claimed_matches(text, None)],
    )


@functools.lru_cache(maxsize=1)
def _redaction_texts() -> tuple[str, ...]:
    """Full-size job: every line and whole text. Default: every hand-built
    line and whole text (the fixture logs as whole files, not again line by
    line), and a sixth of the random lines (fuzzed, sampled file lines): the
    redaction functions run the same patterns that test_pattern_spans_match
    compares on all of them."""
    if FULL:
        return _line_texts() + _whole_texts()
    skip = set(_fixture_lines()) - set(corpus.fuzz_lines())
    rand = set(corpus.random_fuzz_lines()) | set(_file_sample())
    lines = [t for i, t in enumerate(_line_texts())
             if t not in skip and (t not in rand or i % 6 == 0)]
    return tuple(lines) + _whole_texts()


def test_redaction_matches(engine):
    texts = _redaction_texts()
    new = [_redactions(t) for t in texts]

    def compute():
        with old_patterns():
            return [_redactions(t) for t in texts]

    old = _old("redactions", compute)
    changed = [t for t, a, b in zip(texts, old, new, strict=True) if a != b]
    unexpected = [t[:300] for t in changed if not _quote_in_password(t)]
    assert not unexpected, unexpected[:5]

    # #357: a password's value may now run past a quote. There the new output
    # must hide every character the old one hid, in a clean copy and on display.
    with old_patterns():
        hidden = [_hidden(t) for t in changed]
    for t, was in zip(changed, hidden, strict=True):
        assert was <= _hidden(t), t[:300]


def _hidden(text):
    """Offsets of the characters `scrub` and the display masking hide."""
    spans = [(s, e) for s, e, _ in secret_scanner._find_spans(text)]
    spans += [m.span() for *_, m in secret_scanner._claimed_matches(text, None)]
    return {i for s, e in spans for i in range(s, e)}


def _quote_in_password(text):
    pattern = next(p for p, label in secret_scanner._SECRET_PATTERNS
                   if label == "password_assignment")
    return any(q in text[slice(*secret_scanner.password_span(m))]
               for m in pattern.finditer(text) for q in "'\"")


def test_audit_findings_match(engine):
    pats = secret_scanner._SECRET_PATTERNS + pii._PII_PATTERNS

    def audit(path):
        return [dataclasses.asdict(f) for f in secret_scanner.audit_log_file(
            path, patterns=list(pats))]

    for path in corpus.fixture_logs():
        if path.suffix != ".jsonl":
            continue
        new = audit(path)
        with old_patterns():
            pats = secret_scanner._SECRET_PATTERNS + pii._PII_PATTERNS
            old = audit(path)
        pats = secret_scanner._SECRET_PATTERNS + pii._PII_PATTERNS
        assert new == old, path
