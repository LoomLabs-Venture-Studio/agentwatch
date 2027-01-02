"""Linear-time regex for untrusted text (Sprint 49).

``compile_linear(pattern, flags)`` returns a pattern object with the ``re``
API the scanners use (``search``, ``match``, ``fullmatch``, ``finditer``,
``findall``, ``sub``, ``pattern``, ``groupindex``; match objects with
``start/end/span/group/groups/groupdict``). ``pattern`` is always a Python
``re`` pattern: it defines the semantics.

Engine choice, per pattern (lazily, on first use):

* **RE2** (``google-re2``) when it imports and the pattern translates
  exactly. The pattern is parsed with Python's own parser and re-emitted in
  RE2 syntax with Python's meaning kept: ``\\w``/``\\d``/``\\s`` become the
  Unicode classes Python uses (RE2's are ASCII-only; RE2's \\p tables where
  this Python's Unicode version is RE2's, else ranges spelled out from this
  interpreter: see _unicode_classes), ``re.I`` literals get
  Python's extra case partners (``i`` also matches U+0130/U+0131, ``k``
  U+212A, ``s`` U+017F), ``\\Z`` becomes ``\\z``. RE2 has no lookaround, so
  only assertions at the edges of each top-level alternative are taken:
  a one-char lookbehind (or ``\\b`` before a word / non-word char) at the
  start is matched by consuming the previous char, and a lookahead (or
  ``\\b``, or ``$``) at the end by consuming what it tests; the reported
  span is the alternative's body, so spans equal ``re``'s. A possessive
  repeat of one char class becomes greedy only when the next node can never
  start with a char of that class (then giving back never helps, so both
  match the same). Anything else (lookaround in the middle, backrefs,
  atomic groups, counts over 1000) is not translated.
* **re, windowed** otherwise (no wheel for this platform, the import fails,
  the pattern is not translatable, or the text holds lone surrogates). The
  text is searched in windows of ``4 * bound`` chars that overlap by
  ``bound``; a match is accepted only if it starts at least ``bound`` chars
  before the window end, and a match that runs into the window end is
  re-run from its start in a window that doubles, up to ``64 * bound``.
  Guarantee: every match whose attempt (from its start, successful or not)
  reads at most ``bound`` chars is found exactly as ``re`` finds it.
  Longer matches are not guaranteed: the regrowth up to ``64 * bound``
  only runs when an attempt matches into the window end, not when the
  window end makes the attempt fail (a 3 KB JWT is missed with a 512
  bound, for example). ``match``/``fullmatch`` try one start only and run
  ``re`` unwindowed. Texts up to ``4 * bound`` chars are one window, so
  plain ``re`` behaviour.

  Safety property of the fallback: it never hangs (time is linear in the
  text, about ``bound`` steps per char at worst), not that it is as fast as
  RE2. Bounds used: ``DEFAULT_BOUND`` (4096) and 16384 for the secret
  patterns, which are linear under ``re`` anyway; ``SMALL_BOUND`` (512),
  256 (DNS exfiltration) and ``TINY_BOUND`` (64) for patterns with ``.*``
  between two literals, which are quadratic per window, so on the fallback
  a match of theirs is only guaranteed up to 512 / 256 / 64 chars (in
  practice up to about 3x that, when it falls inside one window). RE2 has
  no such limit: on RE2 every match is found, whatever its length.

  **Split** (``compile_linear(..., split=True)``; Sprint 49, board
  2026-12-03: fallback at most 1 s per MB): instead of the windows, each
  top-level alternative runs on its own and the leftmost match wins (ties:
  the earlier alternative), as in ``re``. Alternatives shaped ``P0 G1 P1
  ... Gk Pk`` (``Gj`` a greedy ``*``/``+`` of one char class: ``.*``,
  ``[a-z0-9_-]*``) run as one ``re`` attempt per line / run of that class,
  exact for any match length; others stay windowed. See "Fallback: split
  alternation" for the rules that keep it exact and linear.

  Lone surrogates (surrogateescape text, ``\\udXXX`` JSON escapes) do not
  push a text off RE2: they are U+FFFD there (same offsets; see _encode).
  Patterns that can match the empty string iterate (finditer, sub,
  findall, split) on ``re``: Python's empty-match rules cannot be
  reproduced on RE2 one call at a time.

``google-re2`` is imported on first use, never at import time.
"""

from __future__ import annotations

import bisect
import re
import re._constants as _c
import re._parser as _parser
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator
from typing import Any, Union

DEFAULT_BOUND = 4096
# For patterns that backtrack quadratically under `re` (`.*` between two
# literals): the fallback's cost per char grows with the window, so they get
# a small one. Matches up to this long are guaranteed on the fallback.
SMALL_BOUND = 512
TINY_BOUND = 64
_GROW = 64  # max growth of a window around one long match, in bounds
_MARGIN = 256  # a match ending this close to a window end may be cut

# Bumped by _reset(): compiled plans are rebuilt (tests force re2 off).
_generation = 0
_re2_mod: Any = None
_re2_state = 0  # 0 = not tried, 1 = loaded, -1 = unavailable


def _import_re2() -> Any:
    """The ``re2`` module, or None. Tests monkeypatch this."""
    try:
        import re2  # noqa: PLC0415 -- lazy: keep the hook's import cost flat

        return re2
    except Exception:  # ImportError, or a broken binary wheel
        return None


_SEARCH: Any = None  # RE2 anchors, set once re2 loads
_START: Any = None
_BOTH: Any = None


def _driver_api_ok(mod: Any) -> bool:
    """The private google-re2 pieces the driver uses still behave as when it
    was written: char/byte offset helpers on a known non-ASCII sample, and a
    Match call returning byte spans per group. Otherwise RE2 is off for the
    process (windowed `re`), rather than spans being silently wrong."""
    try:
        data = "aé😀b".encode()  # 1 + 2 + 4 + 1 bytes
        if mod._re2.CharLenToBytes(data, 0, 3) != 7 or mod._re2.CharLenToBytes(data, 1, 2) != 6:
            return False
        if mod._re2.BytesToCharLen(data, 0, 7) != 3 or mod._re2.BytesToCharLen(data, 3, 8) != 2:
            return False
        prog = mod.compile("(b)")._regexp
        return list(prog.Match(mod._Anchor.UNANCHORED, data, 0, len(data))) == [(7, 8), (7, 8)]
    except Exception:
        return False


def _get_re2() -> Any:
    global _re2_mod, _re2_state, _SEARCH, _START, _BOTH
    if _re2_state == 0:
        mod = _import_re2()
        try:
            anchor = mod._Anchor
            _SEARCH, _START, _BOTH = anchor.UNANCHORED, anchor.ANCHOR_START, anchor.ANCHOR_BOTH
            if not _driver_api_ok(mod):
                mod = None
        except Exception:  # None, or a re2 without the private API we drive
            mod = None
        _re2_mod = mod
        _re2_state = 1 if mod is not None else -1
    return _re2_mod


def _reset() -> None:
    """Forget the re2 import and every compiled plan (for tests)."""
    global _re2_mod, _re2_state, _generation
    _re2_mod, _re2_state = None, 0
    _generation += 1


def re2_available() -> bool:
    return _get_re2() is not None


# ---------------------------------------------------------------------------
# Translation: Python AST -> RE2 syntax with Python semantics
# ---------------------------------------------------------------------------

class _UnsupportedError(Exception):
    pass


_I = _c.SRE_FLAG_IGNORECASE
_M = _c.SRE_FLAG_MULTILINE
_S = _c.SRE_FLAG_DOTALL
_A = _c.SRE_FLAG_ASCII
_MAXREPEAT = _c.MAXREPEAT

# Python's str.isspace() set (what `\s` matches without re.ASCII).
_SPACE_U = (
    r"\x{9}-\x{d}\x{1c}-\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}"
    r"\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}"
)
_SPACE_U_CHARS = frozenset(
    [*range(0x9, 0xE), *range(0x1C, 0x21), 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
     0x2028, 0x2029, 0x202F, 0x205F, 0x3000]
)
_SPACE_A_CHARS = frozenset([*range(0x9, 0xE), 0x20])
_WORD_A = r"0-9A-Z_a-z"
_DIGIT_A = r"0-9"
_SPACE_A = r"\x{9}-\x{d}\x{20}"
# The Unicode version of google-re2's tables (1.1.20251105): its \p{L},
# \p{N} and \p{Nd} equal Python's \w and \d at every code point, assigned
# or not, when Python's unicodedata has this version (checked by
# test_regex for every code point). On any other Python (3.11: 14.0, 3.12:
# 15.0, 3.14: 16.0) they differ, so the classes are spelled out from the
# running interpreter's own \w and \d instead.
_RE2_UNIDATA = "15.1.0"
_uni: dict[str, str] | None = None


def _unicode_classes() -> dict[str, str]:
    """RE2 class bodies with Python's Unicode meaning: "w" (\\w), "d" (\\d),
    "D" (\\D). Built once per process: about 0.2 s on a Python whose Unicode
    version is not RE2's, nothing otherwise."""
    global _uni
    if _uni is None:
        import unicodedata  # noqa: PLC0415

        if unicodedata.unidata_version == _RE2_UNIDATA:
            _uni = {"w": r"\p{L}\p{N}_", "d": r"\p{Nd}", "D": r"\P{Nd}"}
        else:
            _uni = _spelled_out_classes()
    return _uni


def _spelled_out_classes() -> dict[str, str]:
    word, digit = _python_runs(r"\w+"), _python_runs(r"\d+")
    return {"w": _ranges(word), "d": _ranges(digit), "D": _ranges(_complement(digit))}


def _python_runs(pattern: str) -> list[tuple[int, int]]:
    """(first, last) code point of each run of chars *pattern* matches, over
    every code point but the surrogates (which never reach RE2)."""
    import array  # noqa: PLC0415
    import sys  # noqa: PLC0415

    code = next(t for t in "ILH" if array.array(t).itemsize == 4)
    cps = array.array(code, range(0xD800))
    cps.extend(range(0xE000, 0x110000))
    text = cps.tobytes().decode("utf-32-le" if sys.byteorder == "little" else "utf-32-be")
    return [(ord(m.group()[0]), ord(m.group()[-1])) for m in re.finditer(pattern, text)]


def _complement(runs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out, nxt = [], 0
    for lo, hi in runs:
        if lo > nxt:
            out.append((nxt, lo - 1))
        nxt = hi + 1
    if nxt <= 0x10FFFF:
        out.append((nxt, 0x10FFFF))
    # no surrogates in an RE2 (UTF-8) class: the text never holds them
    return [r for lo, hi in out for r in ((lo, min(hi, 0xD7FF)), (max(lo, 0xE000), hi))
            if r[0] <= r[1]]


def _ranges(runs: list[tuple[int, int]]) -> str:
    return "".join(_esc(lo) if lo == hi else f"{_esc(lo)}-{_esc(hi)}" for lo, hi in runs)


def _word(flags: int) -> str:
    return _WORD_A if flags & _A else _unicode_classes()["w"]


def _digit(flags: int) -> str:
    return _DIGIT_A if flags & _A else _unicode_classes()["d"]


def _space(flags: int) -> str:
    return _SPACE_A if flags & _A else _SPACE_U
_ANYCHAR = r"[\x{0}-\x{10ffff}]"
_NEVER = r"[^\x{0}-\x{10ffff}]"
# Non-ASCII chars Python's re.I pairs with ASCII letters (exhaustive over
# all code points; test_regex checks it against the running Python).
_FOLD_EXTRA = {"i": "İı", "k": "K", "s": "ſ"}


def _esc(cp: int) -> str:
    ch = chr(cp)
    if ch.isascii() and ch.isalnum():
        return ch
    return "\\x{%x}" % cp


def _is_word(cp: int, flags: int) -> bool:
    ch = chr(cp)
    if flags & _A:
        return ch.isascii() and (ch.isalnum() or ch == "_")
    return ch.isalnum() or ch == "_"


def _case_variants(cp: int, flags: int) -> list[int]:
    """Code points Python's re.I treats as equal to *cp*."""
    if not flags & _I:
        return [cp]
    ch = chr(cp)
    if ch.isascii():
        if not ch.isalpha():
            return [cp]
        out = {ch.lower(), ch.upper()}
        if not flags & _A:
            out.update(_FOLD_EXTRA.get(ch.lower(), ""))
        return sorted(map(ord, out))
    if flags & _A:
        return [cp]
    import _sre  # noqa: PLC0415

    if _sre.unicode_iscased(cp) or cp in (0x130, 0x131, 0x212A, 0x17F):
        raise _UnsupportedError("non-ASCII cased literal under re.I")
    return [cp]


def _range_items(lo: int, hi: int, flags: int) -> list[str]:
    if not flags & _I or flags & _A and hi > 0x7F and lo > 0x7F:
        return [f"{_esc(lo)}-{_esc(hi)}" if lo != hi else _esc(lo)]
    if hi <= 0x7F:
        out: list[str] = []
        for cp in range(lo, hi + 1):
            out.extend(_esc(v) for v in _case_variants(cp, flags))
        return out
    if hi - lo > 0x3000:
        raise _UnsupportedError("large non-ASCII range under re.I")
    import _sre  # noqa: PLC0415

    for cp in range(lo, hi + 1):
        if _sre.unicode_iscased(cp) or cp in (0x130, 0x131, 0x212A, 0x17F):
            raise _UnsupportedError("cased non-ASCII range under re.I")
    return [f"{_esc(lo)}-{_esc(hi)}"]


def _class(items: list, flags: int, negate: bool = False) -> str:
    """RE2 char class for Python IN items (+ NEGATE)."""
    uni = not flags & _A
    parts: list[str] = []
    lits: set[int] = set()  # explicit chars, for set algebra with \S
    neg_cats: list = []
    has_cat = False  # a category among the items: no set algebra then
    for op, av in items:
        if op is _c.NEGATE:
            negate = not negate
        elif op is _c.LITERAL:
            for v in _case_variants(av, flags):
                parts.append(_esc(v))
                lits.add(v)
        elif op is _c.RANGE:
            parts.extend(_range_items(av[0], av[1], flags))
            lits.update(range(av[0], av[1] + 1) if av[1] - av[0] < 0x100 else ())
            if av[1] - av[0] >= 0x100:
                lits.add(-1)  # too big for set algebra
        elif op is _c.CATEGORY:
            if av is _c.CATEGORY_DIGIT:
                parts.append(_digit(flags))
            elif av is _c.CATEGORY_WORD:
                parts.append(_word(flags))
            elif av is _c.CATEGORY_SPACE:
                parts.append(_space(flags))
            elif av is _c.CATEGORY_NOT_DIGIT:
                parts.append(_unicode_classes()["D"] if uni else r"\x{0}-\x{2f}\x{3a}-\x{10ffff}")
            elif av in (_c.CATEGORY_NOT_WORD, _c.CATEGORY_NOT_SPACE):
                neg_cats.append(av)
                continue
            else:
                raise _UnsupportedError(f"category {av}")
            has_cat = True
        else:
            raise _UnsupportedError(f"class item {op}")
    if neg_cats:
        if len(neg_cats) > 1:
            raise _UnsupportedError("two negated categories in one class")
        cat = neg_cats[0]
        if not parts:
            # [\W] / [^\S] ...: the positive category, negation flipped.
            pos = _word(flags) if cat is _c.CATEGORY_NOT_WORD else _space(flags)
            return ("[" if negate else "[^") + pos + "]"
        if cat is not _c.CATEGORY_NOT_SPACE or -1 in lits or has_cat:
            raise _UnsupportedError("negated category mixed with other items")
        # [\S x] = not (space - x): set algebra on the explicit space set.
        space = (_SPACE_U_CHARS if uni else _SPACE_A_CHARS) - lits
        body = "".join(_esc(cp) for cp in sorted(space)) or None
        if body is None:
            return _NEVER if negate else _ANYCHAR
        return ("[" if negate else "[^") + body + "]"
    if not parts:
        return _ANYCHAR if negate else _NEVER
    return ("[^" if negate else "[") + "".join(parts) + "]"


def _single_char(sub) -> tuple[int, Any] | None:
    data = list(sub)
    if len(data) == 1 and data[0][0] in (_c.LITERAL, _c.NOT_LITERAL, _c.IN, _c.ANY):
        return data[0]
    return None


def _char_node(node, flags: int) -> str:
    op, av = node
    if op is _c.LITERAL:
        vs = _case_variants(av, flags)
        return _esc(vs[0]) if len(vs) == 1 else "[" + "".join(map(_esc, vs)) + "]"
    if op is _c.NOT_LITERAL:
        return "[^" + "".join(map(_esc, _case_variants(av, flags))) + "]"
    if op is _c.ANY:
        return _ANYCHAR if flags & _S else r"[^\n]"
    if op is _c.IN:
        return _class(av, flags)
    raise _UnsupportedError(str(op))


def _neg_char_node(node, flags: int) -> str:
    """Class for 'any char NOT matched by this single-char node'."""
    op, av = node
    if op is _c.LITERAL:
        return "[^" + "".join(map(_esc, _case_variants(av, flags))) + "]"
    if op is _c.NOT_LITERAL:
        return "[" + "".join(map(_esc, _case_variants(av, flags))) + "]"
    if op is _c.IN:
        return _class(av, flags, negate=True)
    if op is _c.ANY:
        return _NEVER if flags & _S else r"\n"
    raise _UnsupportedError(str(op))


def _first_chars(node, flags: int) -> list[int] | None:
    """The explicit chars a node can start with, or None if not a small
    literal set."""
    op, av = node
    if op is _c.LITERAL:
        return _case_variants(av, flags)
    if op is _c.IN:
        out: list[int] = []
        for iop, iav in av:
            if iop is _c.LITERAL:
                out.extend(_case_variants(iav, flags))
            elif iop is _c.RANGE and iav[1] - iav[0] < 64:
                for cp in range(iav[0], iav[1] + 1):
                    out.extend(_case_variants(cp, flags))
            else:
                return None
        return out
    if op is _c.SUBPATTERN:
        data = list(av[3])
        return _first_chars(data[0], (flags | av[1]) & ~av[2]) if data else None
    if op is _c.BRANCH:
        out = []
        for b in av[1]:
            data = list(b)
            got = _first_chars(data[0], flags) if data else None
            if got is None:
                return None
            out.extend(got)
        return out
    if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT) and av[0] >= 1:
        data = list(av[2])
        return _first_chars(data[0], flags) if data else None
    return None


def _edge_kind(nodes: list, flags: int, first: bool) -> str | None:
    """'word' / 'nonword' if every char a sequence can start (end) with is
    a word / non-word char, else None."""
    if not nodes:
        return None
    node = nodes[0] if first else nodes[-1]
    op, av = node
    if op is _c.SUBPATTERN:
        return _edge_kind(list(av[3]), (flags | av[1]) & ~av[2], first)
    if op is _c.BRANCH:
        kinds = {_edge_kind(list(b), flags, first) for b in av[1]}
        return kinds.pop() if len(kinds) == 1 else None
    if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
        return _edge_kind(list(av[2]), flags, first) if av[0] >= 1 else None
    if op is _c.IN and all(iop is _c.CATEGORY for iop, _ in av):
        cats = {iav for _, iav in av}
        if cats <= {_c.CATEGORY_WORD, _c.CATEGORY_DIGIT}:
            return "word"
        if cats <= {_c.CATEGORY_SPACE}:
            return "nonword"
        return None
    chars = _first_chars(node, flags) if op in (_c.LITERAL, _c.IN) else None
    if not chars:
        return None
    kinds = {_is_word(cp, flags) for cp in chars}
    if len(kinds) != 1:
        return None
    return "word" if kinds.pop() else "nonword"


class _Emitter:
    def __init__(self, groupnames: dict[int, str], re2: Any) -> None:
        self.names = groupnames
        self.re2 = re2
        self.ngroups = 0  # RE2 capturing groups emitted so far
        self.gmap: dict[int, int] = {}  # python group -> RE2 group

    def seq(self, nodes: list, flags: int, tail_ok: bool = False) -> str:
        out = []
        for i, node in enumerate(nodes):
            nxt = nodes[i + 1] if i + 1 < len(nodes) else None
            out.append(self.node(node, flags, nxt, tail_ok and nxt is None))
        return "".join(out)

    def node(self, node, flags: int, nxt=None, at_tail: bool = False) -> str:
        op, av = node
        if op in (_c.LITERAL, _c.NOT_LITERAL, _c.ANY, _c.IN):
            return _char_node(node, flags)
        if op is _c.BRANCH:
            return "(?:" + "|".join(self.seq(list(b), flags) for b in av[1]) + ")"
        if op is _c.SUBPATTERN:
            gid, add, dele, sub = av
            f2 = (flags | add) & ~dele
            if gid is None:
                return "(?:" + self.seq(list(sub), f2, tail_ok=at_tail) + ")"
            self.ngroups += 1
            self.gmap[gid] = self.ngroups
            body = self.seq(list(sub), f2, tail_ok=at_tail)
            name = self.names.get(gid)
            return (f"(?P<{name}>" if name else "(") + body + ")"
        if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
            lo, hi, sub = av
            if op is _c.POSSESSIVE_REPEAT:
                self._check_possessive(sub, flags, nxt, at_tail)
            if lo > 1000 or (hi is not _MAXREPEAT and hi > 1000):
                raise _UnsupportedError("repeat count over 1000")
            body = self.seq(list(sub), flags)
            body = "(?:" + body + ")"
            if hi is _MAXREPEAT:
                q = "*" if lo == 0 else "+" if lo == 1 else "{%d,}" % lo
            elif lo == 0 and hi == 1:
                q = "?"
            elif lo == hi:
                q = "{%d}" % lo
            else:
                q = "{%d,%d}" % (lo, hi)
            return body + q + ("?" if op is _c.MIN_REPEAT else "")
        if op is _c.AT:
            if av is _c.AT_BEGINNING_STRING:
                return r"\A"
            if av is _c.AT_END_STRING:
                return r"\z"
            if av is _c.AT_BEGINNING:
                return "(?m:^)" if flags & _M else r"\A"
            if av is _c.AT_END and flags & _M:
                return "(?m:$)"
            raise _UnsupportedError(f"assertion {av}")
        raise _UnsupportedError(str(op))

    def _check_possessive(self, sub, flags: int, nxt, at_tail: bool) -> None:
        """A possessive repeat of one char class equals the greedy one when
        the next node never starts with a char of that class."""
        if nxt is None and at_tail:
            # Nothing follows: the first path greedy tries is the possessive
            # one, and nothing after it can fail, so both stop there.
            return
        item = _single_char(sub)
        if item is None:
            raise _UnsupportedError("possessive repeat of a group")
        if nxt is None:
            raise _UnsupportedError("possessive repeat at a group end")
        chars = _first_chars(nxt, flags)
        if chars is None:
            raise _UnsupportedError("possessive repeat before a non-literal")
        cls = self.re2.compile(_char_node(item, flags), _options(self.re2))
        if any(cls.fullmatch(chr(cp)) for cp in chars):
            raise _UnsupportedError("possessive repeat can give back")


def _take_lead(nodes: list, flags: int) -> tuple[tuple[bool, str] | None, list]:
    """Leading one-char lookbehind / \\b of an alternative: (allowed at text
    start, RE2 expr matching the one allowed previous char)."""
    if not nodes:
        return None, nodes
    op, av = nodes[0]
    lead = _lookbehind(nodes[0], flags)
    branch, f2 = None, flags
    if op is _c.BRANCH:  # (?:(?<=a)|(?<!b)) -- the parser inlines the group
        branch = av
    elif op is _c.SUBPATTERN and av[0] is None:
        data = list(av[3])
        f2 = (flags | av[1]) & ~av[2]
        if len(data) == 1 and data[0][0] is _c.BRANCH:
            branch = data[0][1]
    if lead is None and branch is not None:
        parts = [list(b) for b in branch[1]]
        if all(len(p) == 1 and p[0][0] in (_c.ASSERT, _c.ASSERT_NOT) for p in parts):
            leads = [_lookbehind(p[0], f2) for p in parts]
            if all(x is not None for x in leads):
                lead = (any(x[0] for x in leads), "(?:" + "|".join(x[1] for x in leads) + ")")
    if lead is None and op is _c.AT and av is _c.AT_BOUNDARY:
        kind = _edge_kind(nodes[1:], flags, first=True)
        word = _word(flags)
        if kind == "word":
            lead = (True, "[^" + word + "]")
        elif kind == "nonword":
            lead = (False, "[" + word + "]")
        else:
            raise _UnsupportedError("\\b before mixed chars")
    if lead is None:
        return None, nodes
    rest = nodes[1:]
    if rest and _is_assertion(rest[0]):
        raise _UnsupportedError("two leading assertions")
    return lead, rest


def _lookbehind(node, flags: int) -> tuple[bool, str] | None:
    op, av = node
    if op in (_c.ASSERT, _c.ASSERT_NOT) and av[0] == -1:
        item = _single_char(av[1])
        if item is None:
            raise _UnsupportedError("lookbehind wider than one char")
        if op is _c.ASSERT:
            return False, _char_node(item, flags)
        return True, _neg_char_node(item, flags)
    return None


def _is_assertion(node) -> bool:
    op, av = node
    return op in (_c.ASSERT, _c.ASSERT_NOT) or (
        op is _c.AT and av in (_c.AT_BOUNDARY, _c.AT_NON_BOUNDARY)
    )


def _take_trail(nodes: list, flags: int, em: _Emitter) -> tuple[str | None, list]:
    """Trailing lookahead / \\b / $ of an alternative, as a consuming RE2
    suffix (a test of what follows; the reported span excludes it)."""
    if not nodes:
        return None, nodes
    op, av = nodes[-1]
    rest = nodes[:-1]
    suffix = None
    if op is _c.ASSERT and av[0] == 1:
        before = em.ngroups
        suffix = "(?:" + em.seq(list(av[1]), flags) + ")"
        if em.ngroups != before:
            raise _UnsupportedError("capturing group in a lookahead")
    elif op is _c.ASSERT_NOT and av[0] == 1:
        item = _single_char(av[1])
        if item is None:
            raise _UnsupportedError("negative lookahead wider than one char")
        suffix = r"(?:\z|" + _neg_char_node(item, flags) + ")"
    elif op is _c.AT and av is _c.AT_BOUNDARY:
        kind = _edge_kind(rest, flags, first=False)
        word = _word(flags)
        if kind == "word":
            suffix = r"(?:\z|[^" + word + "])"
        elif kind == "nonword":
            suffix = "[" + word + "]"
        else:
            raise _UnsupportedError("\\b after mixed chars")
    elif op is _c.AT and av is _c.AT_END and not flags & _M:
        suffix = r"(?:\n?\z)"
    if suffix is None:
        return None, nodes
    if rest and _is_assertion(rest[-1]):
        raise _UnsupportedError("two trailing assertions")
    return suffix, rest


class _Plan:
    """A translated pattern: RE2 programs plus how to read their groups."""

    __slots__ = ("prog", "prog0", "lead", "bodies", "gmap", "ngroups", "pymap")

    def __init__(self, prog, prog0, lead, bodies, gmap, ngroups):
        self.pymap = [gmap[g] for g in sorted(gmap)]  # RE2 group of python 1..n
        self.prog = prog  # RE2 object (search)
        self.prog0 = prog0  # RE2 object anchored at text start (lead only)
        self.lead = lead  # True: prog consumes one char before the match
        self.bodies = bodies  # RE2 groups holding the real span, or None
        self.gmap = gmap  # python group index -> RE2 group index
        self.ngroups = ngroups


def translate(pattern: str, flags: int = 0) -> str | None:
    """The RE2 pattern string for *pattern* (search program), or None if it
    cannot be translated exactly. For tests and the inventory."""
    re2 = _get_re2()
    if re2 is None:
        return None
    try:
        return _translate(pattern, flags, re2)[0]
    except (_UnsupportedError, Exception):
        return None


def why_not_re2(pattern: str, flags: int = 0) -> str | None:
    """Why *pattern* stays on ``re`` (None if it runs on RE2)."""
    re2 = _get_re2()
    if re2 is None:
        return "re2 not available"
    if _build_plan(pattern, flags) is not None:
        return None
    try:
        _translate(pattern, flags, re2)
    except _UnsupportedError as e:
        return str(e)
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {e}"
    return "RE2 rejected the translation"


def _is_trail(node, flags: int) -> bool:
    op, av = node
    if op in (_c.ASSERT, _c.ASSERT_NOT):
        return av[0] == 1
    return op is _c.AT and (av is _c.AT_BOUNDARY or (av is _c.AT_END and not flags & _M))


def _translate(pattern: str, flags: int, re2: Any) -> tuple[str, str | None, bool,
                                                          list[int] | None, dict[int, int]]:
    if not isinstance(pattern, str):
        raise _UnsupportedError("bytes pattern")
    if flags & (_c.SRE_FLAG_LOCALE | _c.SRE_FLAG_DEBUG):
        raise _UnsupportedError("flag")
    parsed = _parser.parse(pattern, flags)
    gflags = parsed.state.flags
    names = {v: k for k, v in parsed.state.groupdict.items()}
    data = list(parsed)
    if len(data) == 1 and data[0][0] is _c.BRANCH:
        alts = [list(b) for b in data[0][1][1]]
    else:
        alts = [data]
    em = _Emitter(names, re2)
    edges = []
    for alt in alts:
        lead, body = _take_lead(alt, gflags)
        if len(body) == 1 and body[0][0] is _c.BRANCH:
            # The parser factors a shared leading assertion out of the
            # alternatives (\bfoo\b|\bbar\b -> \b(?:foo\b|bar\b)): split it
            # back so each alternative's own trailing assertion is an edge.
            edges.extend((lead, list(b)) for b in body[0][1][1])
        else:
            edges.append((lead, body))
    has_lead = any(lead for lead, _ in edges)
    has_trail = any(body and _is_trail(body[-1], gflags) for _, body in edges)
    if not has_lead and not has_trail:
        prog = "|".join(em.seq(a, gflags, tail_ok=True) for a in alts)
        return prog, None, False, None, em.gmap
    pieces, pieces0, bodies = [], [], []
    for lead, body in edges:
        trail_node = body and _is_trail(body[-1], gflags)
        core = body[:-1] if trail_node else body
        em.ngroups += 1
        bgroup = em.ngroups
        bodies.append(bgroup)
        inner = em.seq(core, gflags, tail_ok=not trail_node)
        suffix = _take_trail(body, gflags, em)[0] if trail_node else ""
        alt = f"(?P<_b{bgroup}>{inner}){suffix}"
        if has_lead:
            pieces.append((lead[1] if lead else _ANYCHAR) + alt)
            pieces0.append(("" if lead is None or lead[0] else _NEVER) + alt)
        else:
            pieces.append(alt)
    prog0 = "|".join(pieces0) if has_lead else None
    return "|".join(pieces), prog0, has_lead, bodies, em.gmap


def _options(re2: Any) -> Any:
    opts = re2.Options()
    opts.max_mem = 64 << 20
    opts.log_errors = False
    return opts


def _build_plan(pattern: str, flags: int, py: re.Pattern | None = None) -> _Plan | None:
    re2 = _get_re2()
    if re2 is None:
        return None
    try:
        if py is not None:  # an re2_form must have the same groups
            form = re.compile(pattern, flags)
            if form.groups != py.groups or form.groupindex != py.groupindex:
                return None
        prog, prog0, lead, bodies, gmap = _translate(pattern, flags, re2)
        opts = _options(re2)
        p = re2.compile(prog, opts)._regexp
        p0 = re2.compile(prog0, opts)._regexp if prog0 is not None else None
    except (_UnsupportedError, re.error, RecursionError):
        return None
    except Exception:  # re2.error: RE2 rejected what we emitted
        return None
    if sorted(gmap) != list(range(1, len(gmap) + 1)):
        return None
    return _Plan(p, p0, lead, bodies, gmap, p.NumberOfCapturingGroups())


# ---------------------------------------------------------------------------
# Text encoding cache: per thread, a few entries (scanners run many patterns
# on one text, and redaction scans a JSON line and its long string values)
# ---------------------------------------------------------------------------

_CK = 1024  # chars between offset checkpoints of a non-ASCII text
# Shorter texts are not cached: cheap to encode, and caching them would evict
# the long texts a scanner is walking (re-encoding one per match: quadratic).
_CACHE_MIN = 4096
# Texts cached per thread. Nested redaction keeps a line, a string value of
# it and one escape layer down live at once; a few spare entries. Memory is
# bounded: at most this many texts (UTF-8 copies) per thread.
_CACHE_SIZE = 4
# Shorter texts go to `re`, the reference engine: at this size it cannot run
# long, and RE2's per-call overhead would dominate.
SMALL_TEXT = 128
_local = threading.local()
_SURROGATES = re.compile("[\ud800-\udfff]")


class _Encoded:
    __slots__ = ("text", "data", "ascii", "ck_bytes")

    def __init__(self, text: str, data: bytes, ascii_: bool, ck_bytes: list[int] | None):
        self.text, self.data, self.ascii, self.ck_bytes = text, data, ascii_, ck_bytes

    def to_byte(self, pos: int, re2mod) -> int:
        if self.ascii:
            return pos
        k, r = divmod(pos, _CK)
        b = self.ck_bytes[k]
        return b + re2mod._re2.CharLenToBytes(self.data, b, r) if r else b

    def to_char(self, b: int, re2mod) -> int:
        if self.ascii or b < 0:
            return b
        k = bisect.bisect_right(self.ck_bytes, b) - 1
        base = self.ck_bytes[k]
        return k * _CK + (re2mod._re2.BytesToCharLen(self.data, base, b) if b > base else 0)


def _cache() -> OrderedDict:
    cache = getattr(_local, "cache", None)
    if cache is None or getattr(_local, "generation", None) != _generation:
        cache = _local.cache = OrderedDict()
        _local.generation = _generation
    return cache


def _encode(text: str, re2mod) -> _Encoded:
    """*text* as UTF-8 for RE2, cached per thread by identity (LRU).

    A lone surrogate (text decoded with surrogateescape, a ``\\udXXX`` JSON
    escape) cannot be UTF-8: it is replaced by U+FFFD, one char for one, so
    every offset stays the same. No pattern tells the two apart: both are
    outside \\w, \\d and \\s and every literal and range a pattern names
    (test_regex checks the patterns in scope), and both match ``.``, ``\\S``,
    ``\\W`` and negated classes. Without this the text went to the windowed
    fallback, where a match longer than the window could be missed: a
    surrogate appended to a long command hid it from the detectors.
    """
    cache = _cache() if len(text) >= _CACHE_MIN else None
    if cache is not None:
        key = id(text)
        hit = cache.get(key)
        if hit is not None and hit.text is text:
            cache.move_to_end(key)
            return hit
    if text.isascii():
        enc = _Encoded(text, text.encode("ascii"), True, None)
    else:
        try:
            data = text.encode("utf-8")
        except UnicodeEncodeError:  # lone surrogates
            data = _SURROGATES.sub("\ufffd", text).encode("utf-8")
        cks = [0]
        b = 0
        cl = re2mod._re2.CharLenToBytes
        for _ in range(len(text) // _CK):
            b += cl(data, b, _CK)
            cks.append(b)
        enc = _Encoded(text, data, False, cks)
    if cache is not None:
        cache[id(text)] = enc  # holds text: its id cannot be reused meanwhile
        while len(cache) > _CACHE_SIZE:
            cache.popitem(last=False)
    return enc


# ---------------------------------------------------------------------------
# Match objects
# ---------------------------------------------------------------------------

class LinearMatch:
    """A match from the RE2 engine, shaped like ``re.Match``."""

    __slots__ = ("re", "string", "pos", "endpos", "_spans")

    def __init__(self, pat: LinearPattern, string: str, pos: int, endpos: int,
                 spans: list[tuple[int, int]]) -> None:
        self.re, self.string, self.pos, self.endpos = pat, string, pos, endpos
        self._spans = spans  # index = python group number

    def _idx(self, g: int | str) -> int:
        if isinstance(g, str):
            try:
                return self.re.groupindex[g]
            except KeyError:
                raise IndexError("no such group") from None
        if not 0 <= g < len(self._spans):
            raise IndexError("no such group")
        return g

    def span(self, g: int | str = 0) -> tuple[int, int]:
        return self._spans[self._idx(g)]

    def start(self, g: int | str = 0) -> int:
        return self.span(g)[0]

    def end(self, g: int | str = 0) -> int:
        return self.span(g)[1]

    def __getitem__(self, g: int | str) -> str | None:
        s, e = self._spans[self._idx(g)]
        return None if s < 0 else self.string[s:e]

    def group(self, *gs: int | str) -> Any:
        if not gs:
            return self[0]
        if len(gs) == 1:
            return self[gs[0]]
        return tuple(self[g] for g in gs)

    def groups(self, default: Any = None) -> tuple:
        return tuple(default if v is None else v
                     for v in (self[i] for i in range(1, len(self._spans))))

    def groupdict(self, default: Any = None) -> dict[str, Any]:
        out = {}
        for name, i in self.re.groupindex.items():
            v = self[i]
            out[name] = default if v is None else v
        return out

    @property
    def lastindex(self) -> int | None:
        best, best_end = None, -1
        for i in range(1, len(self._spans)):
            s, e = self._spans[i]
            if s >= 0 and e > best_end:
                best, best_end = i, e
        return best

    def expand(self, template: str) -> str:
        return _expand(self, template)

    def __repr__(self) -> str:
        return f"<LinearMatch span={self.span()!r} match={self.group(0)!r}>"


def _expand(m: Any, template: str) -> str:
    """Python's template expansion (\\1, \\g<name>) over *m*'s groups."""
    if "\\" not in template:
        return template
    if isinstance(m, re.Match):
        return m.expand(template)
    parsed = _parser.parse_template(template, m.re._py_pattern())
    if isinstance(parsed, tuple):  # Python 3.11: (groups, literals)
        groups, literals = parsed
        out = [lit or "" for lit in literals]
        for index, group in groups:
            out[index] = m.group(group) or ""
        return "".join(out)
    return "".join(
        item if i % 2 == 0 else (m.group(item) or "") for i, item in enumerate(parsed)
    )


# ---------------------------------------------------------------------------
# The pattern object
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Fallback: split alternation (no RE2)
# ---------------------------------------------------------------------------
#
# Windowed `re` is linear but slow for `X.*Y` and `X[c]*Y` shapes: every
# start inside a window rescans to the window end. A pattern compiled with
# split=True runs, on the fallback, each top-level alternative on its own
# and takes the leftmost match (ties: the earlier alternative), which is
# exactly what `re` does with the alternation. An alternative of the shape
#
#     P0 G1 P1 G2 ... Gk Pk      (Gj: a greedy `*`/`+` of one char class,
#                                 the "gaps"; Pj: the pieces between)
#
# runs as ONE `re` attempt per gap region instead of one per start. Why that
# is exact: when P0's chars are all in G1 (region mode), every P0 inside one
# maximal G1-run leads into the same run, so if the FIRST P0 of the run fails
# all later ones fail too (their regions are subsets). Middle pieces are
# fixed width and either (a) lie inside the same gap class as both of their
# gaps (so every choice lands in the same run: the first one is best), or
# (b) cannot start on a gap char (so the only candidate is the run end): the
# atomic `(?>G*?Pj)` picks that choice. The last gap and piece run as written
# (greedy), so the span is `re`'s.
#
# Two more modes (QA round, PR #274), both needing a deterministic prefix
# that never overlaps itself (_pre_ok: e.g. `\bsleep\s+\d+\s*;`, which may
# cross lines): "prefix" for `PRE .* FINAL` tries the starts in order and
# skips those whose `.*` lands on a line where an earlier one already failed
# (a later end on that line sees a subset of it); "det" runs a whole
# deterministic alternative (`PRE (?:curl|wget)\b`) on plain `re`, each
# attempt reading its own stretch. finditer over several alternatives
# resolves only the next match's alternative (LinearPattern._split_iter);
# failed lines / runs are remembered, so none is read twice. Only
# alternatives that pass these checks are split; the others run windowed as
# before. test_regex_split checks the
# result against plain `re` on fuzzed texts.

_ALL_CHARS: str | None = None
_CHECK_CACHE: dict[tuple[str, str, int, bool], bool] = {}
_SPLIT_LOOP = 16  # runs tried one by one before the all-C search


def _all_chars() -> str:
    global _ALL_CHARS
    if _ALL_CHARS is None:
        _ALL_CHARS = "".join(map(chr, range(0x110000)))
    return _ALL_CHARS


def _never(probe: str, flags: int) -> bool:
    """*probe* matches nowhere in a text holding every code point once (at
    one char per position: the probes are one-char checks)."""
    key = (probe, "", flags, False)
    if key not in _CHECK_CACHE:
        _CHECK_CACHE[key] = re.search(probe, _all_chars(), flags) is None
    return _CHECK_CACHE[key]


def _literal_chars(atom: str, flags: int) -> set[str] | None:
    """The chars an ASCII literal atom (``a``, ``\\.``) matches, without
    scanning every code point: itself and, with re.I, its case partners
    (_FOLD_EXTRA holds the non-ASCII ones; test_fold_extras_complete)."""
    ch = atom[1] if len(atom) == 2 and atom[0] == "\\" and not atom[1].isalnum() else atom
    if len(ch) != 1 or not ch.isascii() or (ch.isalnum() and atom != ch):
        return None
    cands = {ch}
    if flags & _I:
        cands |= {ch.lower(), ch.upper(), *_FOLD_EXTRA.get(ch.lower(), "")}
    got = {c for c in cands if len(c) == 1 and re.fullmatch(atom, c, flags)}
    return got or None


def _subset(atom: str, gap: str, flags: int) -> bool:
    """Every char *atom* (one char wide) can match is matched by *gap*."""
    chars = _literal_chars(atom, flags)
    if chars is not None:
        return all(re.fullmatch(gap, c, flags) for c in chars)
    return _never(f"(?!{gap}){atom}", flags)


def _disjoint(atom: str, gap: str, flags: int) -> bool:
    """*atom* cannot match at a position whose char *gap* matches."""
    chars = _literal_chars(atom, flags)
    if chars is not None:
        return not any(re.fullmatch(gap, c, flags) for c in chars)
    return _never(f"(?={gap}){atom}", flags)


def _split_top(pattern: str) -> list[str] | None:
    """*pattern* split at its top-level `|`, or None if it is not plain
    enough to split by hand (inline flags, verbose mode)."""
    if pattern.startswith("(?") and not pattern.startswith(("(?:", "(?=", "(?!", "(?<")):
        return None
    out, depth, i, start = [], 0, 0, 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            i = _class_end(pattern, i)
            if i < 0:
                return None
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            out.append(pattern[start:i])
            start = i + 1
        i += 1
    out.append(pattern[start:])
    return out


def _class_end(pattern: str, i: int) -> int:
    """Index after the `[...]` class starting at *i*, or -1."""
    j = i + 1
    if j < len(pattern) and pattern[j] == "^":
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        j += 1
    while j < len(pattern):
        if pattern[j] == "\\":
            j += 2
            continue
        if pattern[j] == "]":
            return j + 1
        j += 1
    return -1


_QUANT = re.compile(r"\*\??|\+\??|\?\??|\{\d*(?:,\d*)?\}\??")


def _tokens(alt: str) -> list[tuple[str, str]] | None:
    """(atom, quantifier) pairs of one alternative, or None."""
    out = []
    i, n = 0, len(alt)
    while i < n:
        ch = alt[i]
        if ch == "\\":
            if i + 1 >= n or alt[i + 1] in "0123456789xuUNpPgk":
                return None  # backrefs and escapes with arguments: not split
            j = i + 2
        elif ch == "[":
            j = _class_end(alt, i)
            if j < 0:
                return None
        elif ch == "(":
            depth, j = 0, i
            while j < n:
                c = alt[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "[":
                    j = _class_end(alt, j)
                    if j < 0:
                        return None
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
                j += 1
            if depth:
                return None
        elif ch in "*+?{)|":
            return None
        else:
            j = i + 1
        atom = alt[i:j]
        q = _QUANT.match(alt, j)
        quant = q.group(0) if q else ""
        if q and alt.startswith("+", q.end()):
            return None  # possessive: not split
        out.append((atom, quant))
        i = j + len(quant)
    return out


def _one_char(atom: str, flags: int) -> bool:
    try:
        return _parser.parse(atom, flags).getwidth() == (1, 1)
    except re.error:
        return False


def _width(src: str, flags: int) -> tuple[int, int]:
    return _parser.parse(src, flags).getwidth()


class _SplitAlt:
    """One alternative of a split pattern: a fast single-attempt-per-region
    regex (region/plain modes), or None for "run windowed"."""

    __slots__ = ("fast", "tail", "p0", "run", "prev", "region", "windowed", "pre", "rest")

    def __init__(self, alt: str, flags: int, bound: int) -> None:
        self.fast = self.tail = self.p0 = self.run = self.prev = None
        self.pre = self.rest = None
        self.region = False
        self.windowed = None
        if not (self._build(alt, flags) or self._try_prefix(alt, flags)
                or self._try_det(alt, flags)):
            self.windowed = LinearPattern(alt, flags, bound)

    @property
    def mode(self) -> str:
        """'region', 'plain', 'prefix', 'det' or 'windowed'."""
        if self.windowed is not None:
            return "windowed"
        if self.pre is not None:
            return "prefix"
        return "region" if self.region else ("det" if self.tail is None else "plain")

    def _try_prefix(self, alt: str, flags: int) -> bool:
        """PRE .* FINAL, PRE deterministic and never overlapping itself
        (_pre_ok), FINAL as in _final_ok: one attempt per line the `.*`
        lands on (see search)."""
        toks = _tokens(alt)
        if not toks or flags & _S:
            return False
        g = next((i for i, (a, q) in enumerate(toks) if a == "." and q in ("*", "+")), None)
        if not g:
            return False
        pre, (gap, q), final = toks[:g], toks[g], toks[g + 1:]
        if any(a == "." and _unbounded(qq) for a, qq in final):
            return False
        if not _pre_ok(pre, flags) or not _final_ok(final, flags):
            return False
        try:
            self.pre = re.compile("".join(a + qq for a, qq in pre), flags)
            self.rest = re.compile(gap + q + "".join(a + qq for a, qq in final), flags)
        except re.error:
            return False
        return True

    def _try_det(self, alt: str, flags: int) -> bool:
        """The whole alternative deterministic (_pre_ok), then fixed groups /
        \\b: plain `re`, each attempt reads its own stretch of text."""
        toks = _tokens(alt)
        if not toks:
            return False
        k = len(toks)
        while k > 0 and not toks[k - 1][1] and (
                toks[k - 1][0].startswith("(?:") or toks[k - 1][0] in ("\\b", "\\B")):
            k -= 1
        tail = toks[k:]
        if any(a.startswith("(") and _nested_unbounded(a, flags) for a, _ in tail):
            return False
        if not _pre_ok(toks[:k], flags):
            return False
        try:
            self.fast = re.compile(alt, flags)
        except re.error:
            return False
        return True

    def _build(self, alt: str, flags: int) -> bool:
        toks = _tokens(alt)
        if not toks:
            return False
        # gaps: greedy * / + of one char (at top level)
        gaps = [i for i, (a, q) in enumerate(toks) if q in ("*", "+") and _one_char(a, flags)]
        if not gaps or gaps[0] == 0:
            return False
        for k in range(len(gaps), 0, -1):  # fewest-merged split that is valid
            if self._try(toks, gaps[:k], flags):
                return True
        return False

    def _try(self, toks, gaps, flags) -> bool:
        cuts = [0, *gaps]
        pieces = []  # pieces[j] = list of atoms (with quantifiers) before gap j+1
        for a, b in zip(cuts, gaps, strict=False):
            start = a if a == 0 else a + 1
            pieces.append(toks[start:b])
        pieces.append(toks[gaps[-1] + 1:])
        gsrc = [toks[g][0] for g in gaps]
        gmin = [0 if toks[g][1] == "*" else 1 for g in gaps]

        def src(piece):
            return "".join(a + q for a, q in piece)

        p0 = src(pieces[0])
        if not p0 or _width(p0, flags)[0] != _width(p0, flags)[1] or _width(p0, flags)[0] < 1:
            return False
        # P0 atoms must be single chars, no quantifiers (for the region test)
        if any(q or not _one_char(a, flags) for a, q in pieces[0]):
            return False
        g1 = gsrc[0]
        if all(_subset(a, g1, flags) for a, _ in pieces[0]):
            region = True
        elif _disjoint(pieces[0][-1][0], g1, flags):
            region = False
        else:
            return False
        # middle pieces
        mids = []
        for j in range(1, len(gaps)):
            piece, g, gn = pieces[j], gsrc[j - 1], gsrc[j]
            ps = src(piece)
            w = _width(ps, flags) if ps else (0, 0)
            if w[0] != w[1]:
                return False
            atoms_ok = all(not q and _one_char(a, flags) for a, q in piece)
            if (ps and atoms_ok and g == gn
                    and all(_subset(a, g, flags) for a, _ in piece)):
                pass  # (a): stays inside one run of the shared gap
            elif ps and _first_disjoint(piece[0], g, flags):
                pass  # (b): only the run end can start it
            else:
                return False
            mids.append(f"(?>{g}{'*?' if gmin[j - 1] == 0 else '+?'}{ps})")
        if not region and not _plain_ok(pieces, gsrc, flags):
            return False
        if not _final_ok(pieces[-1], flags):
            return False
        last = f"{gsrc[-1]}{'*' if gmin[-1] == 0 else '+'}{src(pieces[-1])}"
        core = p0 + "".join(mids) + last
        try:
            self.tail = re.compile(core, flags)
            if region:
                self.fast = re.compile(f"(?<!{g1})(?>{g1}*?(?={p0}))({core})", flags)
                self.p0 = re.compile(p0, flags)
                self.run = re.compile(f"{g1}*", flags)
                self.prev = re.compile(g1, flags)
            else:
                self.fast = self.tail
        except re.error:
            return False
        self.region = region
        return True

    # -- finditer over several alternatives (LinearPattern._split_iter) ----
    # candidate() gives the next start worth trying at or after pos (cheap:
    # a search for P0 / PRE), with the whole span when it costs nothing more;
    # resolve() decides one start (the expensive part: REST / tail to the
    # end of its line or run). Failures go in *memo*, kept for the whole
    # iteration: a failed line (prefix) or run (region) is never read again.

    def candidate(self, text: str, pos: int, memo: dict) -> Any:
        if self.pre is not None:
            fail_to = memo.get("fail_to", -1)
            while True:
                m = self.pre.search(text, pos)
                if m is None:
                    return None
                if m.end() > fail_to:
                    memo["pre"] = m.span()
                    return m.start(), None
                pos = m.end()
        if self.region:
            fs, fe = memo.get("failed", (-1, -1))
            while True:
                m = self.p0.search(text, pos)
                if m is None:
                    return None
                if not fs <= m.start() < fe:
                    return m.start(), None
                pos = fe
        got = self.search(text, pos)
        return None if got is None else (got[0], got)

    def after_fail(self, text: str, start: int, memo: dict) -> Any:
        """The next candidate once *start* failed. Region mode: the next run
        whose first P0 succeeds, found by `fast` in C (the failed runs in
        between are read once, there), returned resolved."""
        if self.region:
            m = self.fast.search(text, memo["failed"][1])
            return None if m is None else (m.start(1), m.span(1))
        return self.candidate(text, start + 1, memo)

    def resolve(self, text: str, start: int, memo: dict) -> tuple[int, int] | None:
        if self.pre is not None:
            s, e = memo.pop("pre")
            t = self.rest.match(text, e)
            if t is not None:
                return start, t.end()
            end = text.find("\n", e)
            memo["fail_to"] = len(text) if end < 0 else end
            return None
        t = self.tail.match(text, start)
        if t is not None:
            return t.span()
        memo["failed"] = (start, self.run.match(text, start).end())
        return None

    def search(self, text: str, pos: int) -> tuple[int, int] | None:
        if self.windowed is not None:
            m = next(self.windowed._win_iter(text, pos, len(text)), None)
            return None if m is None else m.span()
        if self.pre is not None:
            # Starts in order; PRE never overlaps itself, so the next one is
            # at or after this one's end, and ends grow with starts. If REST
            # fails from end e, it fails from every later end on the same
            # line (the `.*` sees less of the line): skip those.
            fail_to = -1
            while True:
                m = self.pre.search(text, pos)
                if m is None:
                    return None
                e = m.end()
                if e > fail_to:
                    t = self.rest.match(text, e)
                    if t is not None:
                        return m.start(), t.end()
                    fail_to = text.find("\n", e)
                    if fail_to < 0:
                        fail_to = len(text)
                pos = e
        if not self.region:
            m = self.fast.search(text, pos)
            return None if m is None else m.span()
        if pos > 0 and self.prev.match(text, pos - 1, pos):
            # pos inside a G1 run: its first P0 at or after pos decides it
            end = self.run.match(text, pos).end()
            m = self.p0.search(text, pos, end)
            if m is not None:
                t = self.tail.match(text, m.start())
                if t is not None:
                    return t.span()
            pos = end
        # The first P0 at or after pos is the first of its run (an earlier
        # one in the run would be found first): try it, skip the rest of the
        # run on failure. A few runs this way (a P0-free text costs one scan
        # for P0, not one attempt per position), then many failing runs go
        # to `fast`, which does the same in C.
        for _ in range(_SPLIT_LOOP):
            m = self.p0.search(text, pos)
            if m is None:
                return None
            t = self.tail.match(text, m.start())
            if t is not None:
                return t.span()
            pos = self.run.match(text, m.start()).end()
        m = self.fast.search(text, pos)
        return None if m is None else m.span(1)


def _pre_ok(toks, flags) -> bool:
    """*toks* match deterministically and never overlap themselves: an
    optional leading \\b / \\B, a literal run L, then one-char atoms, each
    plain or greedy `+` / `*`, ending on a plain one.

    One end per start: no repeat can give back (every atom that may follow
    it, up to the first required one, is disjoint from it). No overlap: the
    atom after L shares no char with L (so no start inside L) and L's first
    char matches none of the later atoms (so no start after L); with nothing
    after L, L has no border."""
    i = 1 if toks and toks[0] in (("\\b", ""), ("\\B", "")) else 0
    j = i
    while j < len(toks) and not toks[j][1] and _literal_chars(toks[j][0], flags) is not None:
        j += 1
    lit, rest = toks[i:j], toks[j:]
    if not lit:
        return False
    if any(q not in ("", "+", "*") or not _one_char(a, flags) for a, q in rest):
        return False
    if rest and rest[-1][1]:
        return False
    for k, (a, q) in enumerate(rest):
        if not q:
            continue
        for b, qb in rest[k + 1:]:
            if not _disjoint(b, a, flags):
                return False
            if qb != "*":
                break
    lchars = [_literal_chars(a, flags) or set() for a, _ in lit]
    if rest:
        first, fq = rest[0]
        if fq == "*" or any(re.fullmatch(first, c, flags) for cs in lchars for c in cs):
            return False
        return all(not any(re.fullmatch(a, c, flags) for c in lchars[0]) for a, _ in rest)
    n = len(lit)
    return not any(all(lchars[k + t] & lchars[t] for t in range(n - k)) for k in range(1, n))


def _unbounded(q: str) -> bool:
    return q[:1] in ("*", "+") or (q.startswith("{") and q.rstrip("?").endswith(",}"))


def _plain_ok(pieces, gsrc, flags) -> bool:
    """Plain mode (P0 not inside G1: one attempt per P0) stays linear when
    the attempts' regions cannot overlap. One gap: P0 ends outside G1, so
    each P0 has its own G1 run. More gaps: only the newline landing shape
    (P0 G1 \\n G2 P2 G3 ..., G1 without newlines, P0 outside G2, P2 able to
    start only at the run end): each attempt reaches its own newline and
    lands on its own line (socat's fallback form)."""
    if len(gsrc) == 1:
        return True
    p1 = pieces[1]
    if [a for a, _ in p1] != ["\\n"] or not _disjoint("\\n", gsrc[0], flags):
        return False
    if not all(_one_char(a, flags) and _disjoint(a, gsrc[1], flags) for a, _ in pieces[0]):
        return False
    return all(_first_disjoint(pieces[j][0], gsrc[j - 1], flags) if pieces[j] else False
               for j in range(2, len(gsrc)))


def _final_ok(piece, flags) -> bool:
    """The last piece runs at every position the last gap backs off to: an
    unbounded repeat in it may only be of whitespace after a first atom that
    is never whitespace (each run is then read by one attempt)."""
    if any(a.startswith("(") and _nested_unbounded(a, flags) for a, _ in piece):
        return False  # e.g. (?:.*x)? : a whole gap inside the last piece
    loose = [a for a, q in piece if _unbounded(q)]
    if not loose:
        return True
    if _unbounded(piece[0][1]) or not _first_disjoint(piece[0], r"\s", flags):
        return False
    return all(_one_char(a, flags) and _subset(a, r"\s", flags) for a in loose)


def _nested_unbounded(atom: str, flags: int) -> bool:
    def walk(seq) -> bool:
        for op, av in seq:
            if op in (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT):
                if av[1] == _MAXREPEAT or walk(av[2]):
                    return True
            elif op is _c.SUBPATTERN and walk(av[3]):
                return True
            elif op is _c.BRANCH and any(walk(b) for b in av[1]):
                return True
            elif op in (_c.ASSERT, _c.ASSERT_NOT, _c.ATOMIC_GROUP) and walk(
                    av[1] if op is not _c.ATOMIC_GROUP else av):
                return True
        return False

    return walk(_parser.parse(atom, flags))


def _first_disjoint(tok: tuple[str, str], gap: str, flags: int) -> bool:
    atom, q = tok
    if q:
        return False
    if atom.startswith(("(?!", "(?<")):
        return False
    try:  # a one-char atom, a lookahead or a group: probed at every code point
        return _disjoint(atom, gap, flags)
    except re.error:
        return False


class LinearPattern:
    """See the module docstring."""

    __slots__ = ("pattern", "flags", "bound", "re2_form", "_split", "fallback_form", "_py",
                 "_plan", "_gen", "_min", "_alts")

    def __init__(self, pattern: str, flags: int = 0, bound: int = DEFAULT_BOUND,
                 re2_form: str | None = None, split: bool = False,
                 fallback_form: str | None = None) -> None:
        if bound < 64:
            raise ValueError("bound must be at least 64")
        self.pattern = pattern
        self.flags = flags
        self.bound = bound
        self.re2_form = re2_form
        self._split = split
        self.fallback_form = fallback_form
        self._alts: list[_SplitAlt] | None = None
        self._py: re.Pattern | None = None
        self._plan: _Plan | None = None
        self._gen = -1
        self._min: int | None = None

    # -- pickling: a pattern is its source; engines are rebuilt on use -------

    def __reduce__(self):
        return (LinearPattern, (self.pattern, self.flags, self.bound, self.re2_form,
                                self._split, self.fallback_form))

    def __copy__(self) -> LinearPattern:
        return self  # immutable, like re.Pattern

    def __deepcopy__(self, memo: dict) -> LinearPattern:
        return self

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, LinearPattern):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def _key(self) -> tuple:
        return (self.pattern, self.flags, self.bound, self.re2_form, self._split,
                self.fallback_form)

    def _can_match_empty(self) -> bool:
        """Python's finditer/sub rules for empty matches (retry the spot for a
        non-empty match, through other alternatives) cannot be reproduced on
        RE2 one call at a time: such patterns iterate on `re`."""
        return self.min_width == 0

    @property
    def min_width(self) -> int:
        """Fewest chars a match has: a shorter text needs no search."""
        if self._min is None:
            self._min = _width(self.pattern, self.flags)[0]
        return self._min

    # -- engines -----------------------------------------------------------

    def _py_pattern(self) -> re.Pattern:
        if self._py is None:
            self._py = re.compile(self.pattern, self.flags)
        return self._py

    def _get_plan(self) -> _Plan | None:
        if self._gen != _generation:
            py = self._py_pattern()  # validate with Python first
            if self.re2_form is None:
                self._plan = _build_plan(self.pattern, self.flags)
            else:
                self._plan = _build_plan(self.re2_form, self.flags, py)
            self._gen = _generation
        return self._plan

    @property
    def engine(self) -> str:
        """'re2' or 're' (windowed): which engine this pattern runs on."""
        return "re2" if self._get_plan() is not None else "re"

    @property
    def groupindex(self) -> dict[str, int]:
        return dict(self._py_pattern().groupindex)

    @property
    def groups(self) -> int:
        return self._py_pattern().groups

    def __repr__(self) -> str:
        return f"compile_linear({self.pattern!r}, {self.flags!r})"

    def split_alts(self) -> list[_SplitAlt]:
        """The fallback's per-alternative engines (split=True), else []."""
        if self._alts is None:
            alts: list[_SplitAlt] = []
            if self._split:
                src = self.fallback_form or self.pattern
                parts = _split_top(src)
                if (parts and self._py_pattern().groups == 0
                        and re.compile(src, self.flags).groups == 0
                        and not self._can_match_empty()):
                    alts = [_SplitAlt(a, self.flags, self.bound) for a in parts]
            self._alts = alts
        return self._alts

    def _split_iter(self, string: str, text: str, pos: int) -> Iterator[Any]:
        """Leftmost match over the alternatives, ties to the earlier one, as
        `re` resolves an alternation; each alternative's next match is kept
        while it still starts at or after the search position."""
        alts = self.split_alts()
        n = len(text)
        if len(alts) == 1:  # one alternative: each search starts past the last
            while pos <= n:
                best = alts[0].search(text, pos)
                if best is None:
                    return
                yield _restring(LinearMatch(self, text, pos, n, [best]), string)
                pos = best[1] if best[1] > best[0] else best[1] + 1
            return
        # Several: only the smallest (start, index) candidate is resolved, so
        # an alternative's expensive part runs only when its match would be
        # the next one (then it is yielded) or to record a failure in memo.
        # Recomputing every alternative after each match instead re-read a
        # long line per match (QA, PR #274: ~17 s/MB).
        memos: list[dict] = [{} for _ in alts]
        cand: list[Any] = [None] * len(alts)  # (start, span or None) / None / False
        while pos <= n:
            for i, alt in enumerate(alts):
                c = cand[i]
                if c is not False and (c is None or c[0] < pos):
                    c = alt.candidate(text, pos, memos[i])
                    cand[i] = c if c is not None else False
            best = None
            while best is None:
                live = [(c[0], i) for i, c in enumerate(cand) if c]
                if not live:
                    return
                start, i = min(live)
                if cand[i][1] is not None:
                    best = cand[i][1]
                    break
                best = alts[i].resolve(text, start, memos[i])
                if best is None:
                    c = alts[i].after_fail(text, start, memos[i])
                    cand[i] = c if c is not None else False
            yield _restring(LinearMatch(self, text, pos, n, [best]), string)
            pos = best[1] if best[1] > best[0] else best[1] + 1

    # -- RE2 driver ----------------------------------------------------------

    def _re2_match(self, plan: _Plan, text: str, pos: int, anchor: int) -> Any:
        """One RE2 match (*anchor*: _SEARCH, _START or _BOTH); returns a
        LinearMatch, None, or NotImplemented when `re` must decide (a
        fullmatch whose end was a consumed suffix)."""
        re2 = _re2_mod
        enc = _encode(text, re2)
        n = len(text)
        if pos > n:
            return None
        data = enc.data
        bend = len(data)
        if plan.lead:
            if pos == 0:
                got = plan.prog0.Match(_BOTH if anchor == _BOTH else _START, data, 0, bend)
                if got[0][0] < 0:
                    if anchor != _SEARCH:
                        return None
                    got = plan.prog.Match(_SEARCH, data, 0, bend)
            else:
                got = plan.prog.Match(anchor, data, enc.to_byte(pos - 1, re2), bend)
        else:
            got = plan.prog.Match(anchor, data, enc.to_byte(pos, re2), bend)
        if got[0][0] < 0:
            return None
        if plan.bodies is not None:
            whole = next(got[g] for g in plan.bodies if got[g][0] >= 0)
        else:
            whole = got[0]
        out = [whole]
        out.extend(got[g] for g in plan.pymap)
        if not enc.ascii:  # bytes -> chars, in increasing order of offsets
            conv = {b: enc.to_char(b, re2) for b in sorted({x for sp in out for x in sp})}
            conv[-1] = -1
            out = [(conv[s], conv[e]) for s, e in out]
        if anchor == _BOTH and plan.bodies is not None and out[0][1] != n:
            return NotImplemented  # a consumed suffix: let re decide
        return LinearMatch(self, text, pos, n, out)

    # -- windowed re ---------------------------------------------------------

    def _win_iter(self, text: str, pos: int, endpos: int) -> Iterator[re.Match]:
        """`re` finditer in windows of 4 * bound chars overlapping by bound.

        Inside a window `re`'s own finditer runs (so its empty-match rules
        hold). A match starting in the last *bound* chars is left to the
        next window; one running into the window end is re-run from its
        start in a window that doubles (up to _GROW bounds)."""
        py = self._py_pattern()
        bound = self.bound
        win = 4 * bound
        margin = min(_MARGIN, bound // 4)
        n = endpos
        skip_empty_at = -1  # an empty match already yielded here
        while pos <= n:
            b = min(n, pos + win)
            last_end = pos
            restart = None
            for m in py.finditer(text, pos, b):
                s, e = m.span()
                if s == e == skip_empty_at:
                    continue
                if b < n and s >= b - bound:
                    restart = max(b - bound, last_end)
                    break
                if b < n and e + margin > b:
                    first = m
                    size = b - s
                    while True:  # may be cut by the window: grow it
                        size *= 2
                        b2 = min(n, s + size)
                        m = py.match(text, s, b2)
                        if (m is None or b2 >= n or m.end() + margin <= b2
                                or size >= _GROW * bound):
                            break
                    if m is None:
                        restart = s + 1
                        break
                    if m.end() == s == skip_empty_at:
                        m = first  # match() cannot skip an empty result
                    s, e = m.span()
                    yield m
                    restart = e
                    skip_empty_at = e if s == e else -1
                    break
                yield m
                last_end = e
                skip_empty_at = e if s == e else -1
            if restart is None:
                if b >= n:
                    return
                restart = max(b - bound, last_end)
            pos = restart

    # -- public API ----------------------------------------------------------

    def _plan_for(self, text: str) -> _Plan | None:
        return None if len(text) < SMALL_TEXT else self._get_plan()

    def search(self, string: str, pos: int = 0, endpos: int | None = None) -> Any:
        text, pos, endpos = self._args(string, pos, endpos)
        plan = self._plan_for(text)
        if plan is not None:
            got = self._re2_match(plan, text, pos, _SEARCH)
            if got is not NotImplemented:
                return _restring(got, string)
        elif len(text) < SMALL_TEXT:
            return self._py_pattern().search(string, pos, endpos)
        if self.split_alts():
            return next(self._split_iter(string, text, pos), None)
        return next(self._win_iter(string, pos, endpos), None)

    def match(self, string: str, pos: int = 0, endpos: int | None = None) -> Any:
        text, pos, endpos = self._args(string, pos, endpos)
        plan = self._plan_for(text)
        if plan is not None:
            got = self._re2_match(plan, text, pos, _START)
            if got is not NotImplemented:
                return _restring(got, string)
        return self._py_pattern().match(string, pos, endpos)

    def fullmatch(self, string: str, pos: int = 0, endpos: int | None = None) -> Any:
        text, pos, endpos = self._args(string, pos, endpos)
        plan = self._plan_for(text)
        if plan is not None:
            got = self._re2_match(plan, text, pos, _BOTH)
            if got is not NotImplemented:
                return _restring(got, string)
        return self._py_pattern().fullmatch(string, pos, endpos)

    def finditer(self, string: str, pos: int = 0, endpos: int | None = None) -> Iterator[Any]:
        text, pos, endpos = self._args(string, pos, endpos)
        if len(text) < SMALL_TEXT:
            yield from self._py_pattern().finditer(string, pos, endpos)
            return
        plan = self._get_plan()
        if plan is None and self.split_alts():
            yield from self._split_iter(string, text, pos)
            return
        if plan is None or self._can_match_empty():
            yield from self._win_iter(string, pos, endpos)
            return
        n = len(text)
        while pos <= n:
            m = self._re2_match(plan, text, pos, _SEARCH)
            if m is None:
                return
            s, e = m.span()
            yield _restring(m, string)
            # Never empty here (those patterns iterate on `re`); guard anyway.
            pos = e if e > s else e + 1

    def findall(self, string: str, pos: int = 0, endpos: int | None = None) -> list:
        ng = self.groups
        out = []
        for m in self.finditer(string, pos, endpos):
            if ng == 0:
                out.append(m.group(0))
            elif ng == 1:
                out.append(m.group(1) or "")
            else:
                out.append(m.groups(""))
        return out

    def subn(self, repl: str | Callable[[Any], str], string: str, count: int = 0) -> tuple[str,
                                                                                         int]:
        pieces, last, n = [], 0, 0
        for m in self.finditer(string):
            if count and n >= count:
                break
            pieces.append(string[last:m.start()])
            pieces.append(repl(m) if callable(repl) else _expand(m, repl))
            last = m.end()
            n += 1
        pieces.append(string[last:])
        return "".join(pieces), n

    def sub(self, repl: str | Callable[[Any], str], string: str, count: int = 0) -> str:
        return self.subn(repl, string, count)[0]

    def split(self, string: str, maxsplit: int = 0) -> list[str | None]:
        out: list[str | None] = []
        last, n = 0, 0
        for m in self.finditer(string):
            if maxsplit and n >= maxsplit:
                break
            out.append(string[last:m.start()])
            out.extend(m.groups())
            last = m.end()
            n += 1
        out.append(string[last:])
        return out

    @staticmethod
    def _args(string: str, pos: int, endpos: int | None) -> tuple[str, int, int]:
        n = len(string)
        pos = max(0, min(pos, n))
        endpos = n if endpos is None else max(0, min(endpos, n))
        text = string if endpos == n else string[:endpos]
        return text, min(pos, endpos), endpos


def _restring(m: Any, string: str) -> Any:
    if m is not None and m.string is not string:
        m.string = string
    return m


def compile_linear(
    pattern: str, flags: int = 0, *, bound: int = DEFAULT_BOUND, re2_form: str | None = None,
    split: bool = False, fallback_form: str | None = None,
) -> LinearPattern:
    """A pattern object that never backtracks for long on untrusted text.

    See the module docstring for the engines and the guarantee *bound*
    gives on the ``re`` fallback. *re2_form*, if given, is a pattern with
    the same matches, spans and groups as *pattern* written so it
    translates (e.g. a possessive group that can never give back written
    greedy); RE2 runs it, while the ``re`` fallback keeps *pattern*.
    test_regex_equivalence checks each one against its *pattern*.

    *split* (no capture groups, never empty): on the ``re`` fallback, run
    each top-level alternative on its own and the `X.*Y` / `X[c]*Y` ones as
    one attempt per line or run (see "Fallback: split alternation"), not
    windowed. *fallback_form*, if given, is what the split fallback runs: a
    pattern with the same matches and spans as *pattern* written so more of
    its alternatives split (test_regex_split checks it).
    """
    return LinearPattern(pattern, flags, bound, re2_form, split, fallback_form)


# What callers may hold: a compile_linear pattern, or a plain re one (tests
# and callers passing their own pattern lists).
PatternLike = Union[re.Pattern, LinearPattern]  # noqa: UP007
MatchLike = Union[re.Match, LinearMatch]  # noqa: UP007
