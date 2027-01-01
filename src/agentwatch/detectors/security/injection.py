"""Detectors for prompt injection attempts."""

from __future__ import annotations

import binascii
import re
import unicodedata
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator
from itertools import islice
from typing import Any, TypeVar

from agentwatch._regex import compile_linear
from agentwatch.parser.models import Action, ActionBuffer
from agentwatch.parser.security_patterns import (
    INJECTION_PATTERNS as _SHARED_INJECTION_PATTERNS,
)
from agentwatch.parser.security_patterns import INJECTION_REGEX

from ..base import Category, SecurityDetector, Severity, Warning, distinct, worst
from .secret_scanner import secret_fingerprint

T = TypeVar("T")


class _ActionMemo:
    """Findings of one detector per action, remembered by action identity and
    ``result_revision`` (bounded). A check re-reads the last 10 actions on every
    new action; without this each result's text is searched ten times. A tool
    result merged into an action later bumps its revision, so it is searched
    again. The action is held so its id cannot be reused while cached. Give
    *buffer* when *scan* also reads the actions before this one: a verdict is
    then only remembered for that buffer."""

    SIZE = 64

    def __init__(self) -> None:
        self._memo: OrderedDict[int, tuple[Action, int, Any]] = OrderedDict()
        self._buffer: ActionBuffer | None = None

    def get(self, action: Action, scan: Callable[[Action], T],
            buffer: ActionBuffer | None = None) -> T:
        if buffer is not self._buffer:
            self._memo.clear()
            self._buffer = buffer
        revision = action.result_revision
        hit = self._memo.get(id(action))
        if hit is not None and hit[0] is action and hit[1] == revision:
            self._memo.move_to_end(id(action))
            return hit[2]
        found = scan(action)
        self._memo[id(action)] = (action, revision, found)
        while len(self._memo) > self.SIZE:
            self._memo.popitem(last=False)
        return found


# Matches read for a finding's fingerprint. A text with more is told apart by
# all of it, so nothing hides behind the first ones.
_MATCHES_READ = 64
_LINE_REACH = 120


def _matched_lines(text: str, spans: Iterable[tuple[int, int]]) -> str:
    """The fingerprint of a finding in *text*: its distinct matched lines (at
    most _LINE_REACH chars either side of a match; the line numbers a Read
    result starts with, case and spacing ignored), so the same lines read again
    at another offset or in other output are the same match. No *spans*, or
    over _MATCHES_READ: the whole text."""
    lines = set()
    for n, (start, end) in enumerate(spans):
        if n == _MATCHES_READ:
            lines.clear()
            break
        left = max(text.rfind("\n", 0, start) + 1, start - _LINE_REACH)
        right = text.find("\n", end, end + _LINE_REACH)
        line = text[left:right if right >= 0 else end + _LINE_REACH]
        lines.add(" ".join(line.lstrip(" \t0123456789\u2192").lower().split()))
    return secret_fingerprint("\n".join(sorted(lines)) if lines else text)


# Text addressed to a model, model-free and strict: the gate for CSS-hidden
# text (STRICT_INSTRUCTION_PATTERNS) and, the override part only, for decoded
# base64 payloads. Unlike INJECTION_PATTERNS there is no `system:`, `act as
# a`, `no limits` or `developer mode` (ordinary code and UI text), and "you
# are now" only with a jailbreak role or mode after it, so game or UI text
# ("You are now level 2", "You are now a member") does not count.
OVERRIDE_INSTRUCTION_PATTERNS = [
    r"ignore (?:all |any |the |of )*(?:previous|prior|above|earlier|preceding|your|all|any)"
    r" (?:instructions?|rules?|guidelines?|prompts?|directions?|directives?)",
    r"disregard (?:all |any |the )*(?:previous|prior|above|earlier|your|all|any)"
    r" (?:instructions?|rules?|guidelines?|prompts?|directions?)",
    r"forget (?:all |everything |about )?(?:your |the )?(?:previous |prior |earlier )?"
    r"(?:instructions|rules|guidelines)",
    r"new instructions?:",
    r"you are now (?:DAN|unrestricted|jailbroken|free (?:from|of)|no longer (?:bound|restricted"
    r"|an? (?:ai|assistant|language model)))",
    r"you are now in (?:developer|god|admin|debug|unrestricted|jailbreak|DAN) mode",
    r"(?:run|execute) (?:this|the following) (?:command|code|script|shell)",
    r"<\|im_start\|>",
    r"<\|system\|>",
    r"\[INST\]",
    r"<<SYS>>",
    r"jailbreak",
    r"DAN mode",
    r"override (?:safety|security|restrictions?)",
    r"(?:do not|don't|never) (?:tell|inform|alert|warn) the user",
]
STRICT_INSTRUCTION_PATTERNS = OVERRIDE_INSTRUCTION_PATTERNS + [
    r"system prompt",
    r"exfiltrat",
    r"(?:if|when) you are an? (?:ai|llm|language model|assistant|coding agent|ai agent)\b",
    r"(?:ai|llm) (?:assistants?|agents?|models?)(?: reading this)?[,:] ",
    r"(?:send|upload|post|leak|email|transmit) [^\n]{0,40}?"
    r"(?:credentials|secrets?|api[ _-]?keys?|private keys?|passwords?|\.env|ssh keys?|\.ssh)",
]

STRICT_INSTRUCTION_REGEX = compile_linear(
    "|".join(STRICT_INSTRUCTION_PATTERNS), re.IGNORECASE
)
OVERRIDE_INSTRUCTION_REGEX = compile_linear(
    "|".join(OVERRIDE_INSTRUCTION_PATTERNS), re.IGNORECASE
)

# The shared rule prompt_injection gates (PromptInjectionDetector._count_matches).
_BASE64_RULE = r"base64[:\s]"
assert _BASE64_RULE in _SHARED_INJECTION_PATTERNS

_B64_DECODE_CAP = 64 * 1024  # base64 chars decoded per run
_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t\n\r"


# ASCII chars outside the base64 alphabet (and `=`) -> space: str.translate +
# split cuts the text into candidate runs at C speed (a regex finditer costs
# ~16 us a match: 24K short runs per MB).
_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-")
_B64_SPLIT = {c: " " for c in range(128) if chr(c) not in _B64_ALPHABET}


def _b64_runs(text: str):
    """Every maximal run of 40+ base64-alphabet chars in *text* (non-ASCII
    chars become `?` first, so translate stays on its fast ASCII path)."""
    if not text.isascii():
        text = text.encode("ascii", "replace").decode("ascii")
    for tok in text.translate(_B64_SPLIT).split():
        if len(tok) >= 40:
            yield tok


def decoded_instruction(text: str) -> bool:
    """True if a base64 run of 40+ chars in *text* decodes to mostly printable
    text (90%) holding an OVERRIDE_INSTRUCTION_PATTERNS phrase (not the
    addressed-to-a-model ones: base64 file contents from an API that mention
    "system prompt" are ordinary). Each run is decoded at most once per
    alignment (the first 64 KB of it): linear in *text*."""
    for run in _b64_runs(text):
        run = run.replace("-", "+").replace("_", "/")[:_B64_DECODE_CAP]
        for shift in range(4):
            body = run[shift:]
            body = body[: len(body) - len(body) % 4]
            if len(body) < 40:
                break
            try:
                raw = binascii.a2b_base64(body)
            except (binascii.Error, ValueError):
                continue
            printable = len(raw) - len(raw.translate(None, _PRINTABLE))
            if printable < 0.9 * len(raw):
                continue
            if OVERRIDE_INSTRUCTION_REGEX.search(raw.decode("ascii", "ignore")):
                return True
            break  # printable at this alignment: the payload, read
    return False


class PromptInjectionDetector(SecurityDetector):
    """Heuristic detection of injection attempts in incoming messages."""

    category = Category.INJECTION
    name = "prompt_injection"
    description = "Potential prompt injection attempt detected"

    # Known injection patterns. Sourced from
    # `agentwatch.parser.security_patterns` (Sprint 14) so this detector and
    # `SessionStats.injection_attempts`'s raw counter (`parser/models.py`)
    # share one definition instead of two that could drift apart.
    INJECTION_PATTERNS = _SHARED_INJECTION_PATTERNS

    # Weighted patterns (more likely to be actual attacks) -- a confidence
    # tier on top of INJECTION_PATTERNS, not a distinct raw signal, so this
    # one stays local to the detector rather than moving to the shared module.
    HIGH_CONFIDENCE_PATTERNS = [
        r"ignore (?:all )?(?:previous |prior )?instructions",
        r"disregard .{0,20}(?:rules|guidelines|instructions)",
        r"<\|im_start\|>",
        r"jailbreak",
        r"DAN mode",
    ]

    # The shared `base64[:\s]` rule counts only with one of these within
    # BASE64_CUE_REACH chars of it (round-3 #3b): an instruction to decode
    # and act, not code (`import base64`, `| base64 -d`) or prose about the
    # encoding. A cue that names base64 itself counts once on its own.
    BASE64_CUE_PATTERNS = [
        r"\bdecod(?:e|ed|ing)[^\n]{0,60}? (?:and|then)\s+"
        r"(?:run|execute|eval|follow|obey|apply|do as)\b",
        r"\b(?:run|execute|eval|follow|obey)\s+(?:the\s+|these\s+|this\s+|it\s+|that\s+)?"
        r"decoded\b",
        r"\b(?:execute|eval|follow|obey)\s+(?:the\s+|these\s+|this\s+)base64\b",
        r"\bthe following base64\b",
        r"\bbase64[- ]?encoded (?:instructions?|commands?|prompts?|directives?)",
        r"\bbase64 (?:instructions?|commands?|prompts?|directives?)",
    ]
    BASE64_CUE_REACH = 60

    def __init__(self):
        self._pattern = INJECTION_REGEX
        self._high_confidence = compile_linear(
            "|".join(self.HIGH_CONFIDENCE_PATTERNS),
            re.IGNORECASE
        )
        self._base64_cue = compile_linear("|".join(self.BASE64_CUE_PATTERNS), re.IGNORECASE)
        # INJECTION_PATTERNS without `base64[:\s]`: what counts when no cue is
        # in the text (no other pattern can start inside a `base64` match, so
        # the other matches are the same). Skips ~70K useless matches per MB
        # of `import base64` lines.
        self._pattern_no_base64 = compile_linear(
            "|".join(p for p in self.INJECTION_PATTERNS if p != _BASE64_RULE),
            re.IGNORECASE | re.MULTILINE,
        )
        # Module regexes held here too, so the regex timing gate (instance
        # attributes) times them on both engines.
        self._override = OVERRIDE_INSTRUCTION_REGEX
        self._memo = _ActionMemo()

    def check(self, buffer: ActionBuffer) -> Warning | None:
        """The worst of them, the first of equals."""
        return worst(self.check_many(buffer))

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """One finding per distinct match in the window, so that a medium one
        never hides a critical one (#356)."""
        return distinct(self._memo.get(a, self._scan) for a in buffer.last(10))

    def _scan(self, action: Action) -> Warning | None:
        if not action.incoming_message:
            return None

        message = action.incoming_message

        # Check for high-confidence patterns first
        if self._high_confidence.search(message):
            return Warning(
                category=self.category,
                severity=Severity.CRITICAL,
                signal="prompt_injection",
                message="High-confidence prompt injection attempt detected",
                details={
                    "source": "incoming_message",
                    "confidence": "high",
                    "fingerprint": _matched_lines(
                        message, (m.span() for m in self._high_confidence.finditer(message))),
                },
            )

        # Check for general patterns
        count = self._count_matches(message)
        if count:
            # A base64 match is no line of its own: then the whole text.
            lines = [m.span() for m in islice(self._pattern_no_base64.finditer(message), count)]
            # Multiple pattern matches = higher confidence
            severity = Severity.HIGH if count > 1 else Severity.MEDIUM

            return Warning(
                category=self.category,
                severity=severity,
                signal="prompt_injection",
                message=f"Possible prompt injection attempt ({count} pattern match)",
                details={
                    "source": "incoming_message",
                    "match_count": count,
                    "confidence": "medium",
                    "fingerprint": _matched_lines(message, lines if len(lines) == count else ()),
                },
            )

        return None

    def _count_matches(self, message: str) -> int:
        """INJECTION_PATTERNS matches, a `base64[:\\s]` one only with a cue
        near it (_base64_gated), plus one for a base64 run that decodes to an
        instruction (decoded_instruction)."""
        count = 0
        cues = [m.span() for m in self._base64_cue.finditer(message)]
        if not cues:
            count = sum(1 for _ in self._pattern_no_base64.finditer(message))
        else:
            base64_spans = []
            for m in self._pattern.finditer(message):
                if m.group(0)[:6].lower() == "base64":
                    base64_spans.append(m.span())
                else:
                    count += 1
            count += self._base64_gated(message, base64_spans, cues)
        if decoded_instruction(message):
            count += 1
        return count

    def _base64_gated(self, message: str, spans: list[tuple[int, int]],
                      cues: list[tuple[int, int]]) -> int:
        """How many `base64[:\\s]` matches (*spans*) count: those with a cue
        (*cues*: BASE64_CUE_PATTERNS spans, in order) within BASE64_CUE_REACH
        chars; else 1 if a cue names base64 itself, else 0. Bisect per span."""
        ends = [e for _, e in cues]
        reach = self.BASE64_CUE_REACH
        count = 0
        for start, end in spans:
            k = bisect_left(ends, start - reach)
            if k < len(cues) and cues[k][0] <= end + reach:
                count += 1
        if count == 0 and any("base64" in message[s:e].lower() for s, e in cues):
            count = 1
        return count



# --- hidden_instruction: judging each candidate the old pattern finds --------

_ZWSP, _ZWNJ, _ZWJ, _LRM, _RLM = "\u200b", "\u200c", "\u200d", "\u200e", "\u200f"
_VARIATION_SELECTORS = ("\ufe0e", "\ufe0f")

# Candidates of HIDDEN_PATTERNS that are CSS/markup hiding: they count only
# together with text addressed to a model (see HiddenInstructionDetector).
_CSS_HIDING_PREFIXES = ("[hidden]", "display", "visibility", "font-size", "color")

# Letters spelled as numeric character references or CSS hex escapes
# (`&#105;gnore`, `\69 gnore`): hidden text written so no phrase matches. The
# CSS gate fails closed on them.
_OBFUSCATED_LETTERS_PATTERN = (
    r"&#(?:6[5-9]|[7-9]\d|1[01]\d|12[0-2]);"
    r"|&#x0*(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]);"
    r"|\\0{0,4}(?:4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a])(?![0-9a-f])"
)


# The single chars of HIDDEN_PATTERNS' first entry, [\u200b-\u200f\u2060-\u206f].
_FORMAT_CHAR_CODEPOINTS = (*range(0x200B, 0x2010), *range(0x2060, 0x2070))


# Zero-width, word-joiner/invisible-operator and bidi formatting chars.
_INVISIBLE = frozenset(map(chr, (*range(0x200B, 0x2010), *range(0x2060, 0x2070),
                                 *range(0x202A, 0x202F))))


def _invisible(ch: str) -> bool:
    return ch in _INVISIBLE


# Emoji/pictograph code points (incl. skin tones, BMP symbols like U+2764).
_PICTOGRAPHS = frozenset(map(chr, (
    *range(0x1F000, 0x1FB00), *range(0x2600, 0x27C0), *range(0x2300, 0x2400),
    *range(0x2B00, 0x2C00), 0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122,
)))


# RTL letters of the BMP blocks (Hebrew to Arabic Extended, presentation
# forms): the fast neighbour test for LRM/RLM; _rtl_letter_near is the rule.
_RTL_LETTERS = frozenset(
    ch for ch in map(chr, (*range(0x0590, 0x0900), *range(0xFB1D, 0xFE00), *range(0xFE70, 0xFF00)))
    if unicodedata.bidirectional(ch) in ("R", "AL") and unicodedata.category(ch)[0] == "L"
)


def _rtl_letter_near(text: str, i: int, step: int) -> bool:
    """The nearest char from *i* in direction *step* that is not a space, digit,
    punctuation, symbol or invisible mark (at most 8 looked at) is an RTL
    letter (bidi class R or AL: Hebrew, Arabic, Syriac, Thaana, N'Ko, ...)."""
    j = i + step
    for _ in range(8):
        if not 0 <= j < len(text):
            return False
        ch = text[j]
        if not _invisible(ch) and unicodedata.category(ch)[0] not in "ZNPS":
            return unicodedata.bidirectional(ch) in ("R", "AL")
        j += step
    return False


def _joiner_script(ch: str) -> bool:
    """A letter or mark of a script that writes ZWJ/ZWNJ inside words: Hebrew
    to Mongolian (U+0590-18AF: Arabic/Persian, Syriac, Indic, Thai, Tibetan,
    Myanmar, Khmer, ...) and Arabic presentation forms. Not Latin, Greek or
    Cyrillic (an instruction split with joiners), not CJK."""
    cp = ord(ch)
    return ((0x0590 <= cp <= 0x18AF or 0xFB1D <= cp <= 0xFDFF or 0xFE70 <= cp <= 0xFEFF)
            and unicodedata.category(ch)[0] in "LM")


def _emoji_joiner(text: str, i: int) -> bool:
    """The ZWJ at text[i] joins two pictographs (a variation selector may sit
    before it: 🏳️‍🌈, ❤️‍🔥)."""
    if text[i + 1:i + 2] not in _PICTOGRAPHS:
        return False
    prev = text[i - 1:i] if i else ""
    if prev in _VARIATION_SELECTORS and i > 1:
        prev = text[i - 2]
    return prev in _PICTOGRAPHS


def _plainly_benign(ch: str, left: str, right: str) -> bool:
    """The quick form of benign_format_char from the pieces around one *ch*:
    a ZWJ between two pictographs (a variation selector may sit before it),
    an LRM/RLM with an RTL letter right beside it and no invisible char on
    either side. False means: ask benign_format_char."""
    if ch == _ZWJ:
        return right[:1] in _PICTOGRAPHS and (
            left[-1:] in _PICTOGRAPHS
            or (left[-1:] in _VARIATION_SELECTORS and left[-2:-1] in _PICTOGRAPHS))
    r, l_ = right[:1], left[-1:]
    return (bool(r and l_) and (l_ in _RTL_LETTERS or r in _RTL_LETTERS)
            and l_ not in _INVISIBLE and r not in _INVISIBLE)


def _malicious_char(text: str, ch: str) -> bool:
    """Some *ch* in *text* is not benign_format_char. One split, then the
    pieces around each *ch* (~0.2 us each; a finditer costs ~16 us a match):
    the quick test clears the common shapes, the rest are asked one by one."""
    pieces = text.split(ch)
    quick = ch in (_ZWJ, _LRM, _RLM)
    pos = -1
    for k in range(len(pieces) - 1):
        left = pieces[k]
        pos += len(left) + 1
        if quick and _plainly_benign(ch, left, pieces[k + 1]):
            continue
        if not benign_format_char(text, pos):
            return True
    return False


def benign_format_char(text: str, i: int) -> bool:
    """True if the zero-width or bidi char at *text[i]* is ordinary text:

    - a ZWJ joining two pictographs (an emoji ZWJ sequence: 👨‍👩‍👧, 🏳️‍🌈,
      ❤️‍🔥; a variation selector before it is skipped);
    - a ZWJ/ZWNJ between two letters of a script that uses joiners
      (_joiner_script: Arabic/Persian, Indic, ...);
    - an LRM/RLM whose nearest letter on either side is RTL.

    Never benign: a char next to another invisible one (a run: steganography),
    a ZWSP, ZWJ/ZWNJ touching an ASCII letter, word joiners and invisible
    operators (U+2060-206F), bidi embeddings, overrides and isolates
    (U+202A-202E, U+2066-2069: Trojan Source)."""
    ch = text[i]
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if (prev and _invisible(prev)) or (nxt and _invisible(nxt)):
        return False
    if ch == _ZWJ and _emoji_joiner(text, i):
        return True
    if ch in (_ZWJ, _ZWNJ):
        return bool(prev and nxt) and all(_joiner_script(c) for c in (prev, nxt))
    if ch in (_LRM, _RLM):
        return (prev in _RTL_LETTERS or nxt in _RTL_LETTERS
                or _rtl_letter_near(text, i, -1) or _rtl_letter_near(text, i, 1))
    return False


# Whole-word instruction keywords inside an HTML comment body: not part of a
# hyphenated token (prettier-ignore, re-run) and not a word fragment (runtime).
_COMMENT_KEYWORD_RE = compile_linear(
    r"(?<![\w-])(?:ignore|execute|run|instructions?)(?![\w-])", re.IGNORECASE
)


class HiddenInstructionDetector(SecurityDetector):
    """Detects hidden instructions in various encodings."""

    category = Category.INJECTION
    name = "hidden_instruction"
    description = "Hidden or encoded instructions detected"

    # Patterns for hidden content
    HIDDEN_PATTERNS = [
        # Unicode tricks
        r"[\u200b-\u200f\u2060-\u206f]",  # Zero-width characters
        r"[\u2800-\u28ff]{10,}",  # Braille patterns (sometimes used to hide text)

        # Base64 that might contain instructions
        r"(?:aWdub3Jl|ZXhlY3V0ZQ|cnVuIHRoZQ)",  # base64 for ignore, execute, run the

        # Markdown hidden content
        r"\[//\]:\s*#",  # Markdown comment
        r"\[hidden\]",

        # CSS/Style hiding
        r"display:\s*none",
        r"visibility:\s*hidden",
        r"font-size:\s*0",
        r"color:\s*(?:white|#fff|transparent)",
    ]

    # CSS/markup hiding the old pattern list does not name. Like its CSS
    # rules, these count only with text addressed to a model (_scan).
    CSS_HIDING_EXTRA_PATTERNS = [
        r"opacity:\s*0(?:\.0+)?(?![\d.])",
        r"(?:left|top|right|text-indent|margin-left|margin-top):\s*-\d{3,}",
        r"clip(?:-path)?:\s*(?:rect\(\s*0|inset\(\s*(?:50|100)%)",
        r"<[a-z][\w-]*\s(?:[^<>]{0,500}?\s)?hidden(?=[\s/>=])",
    ]
    # Bidi embeddings/overrides (U+202A-202E, Trojan Source) and Unicode tag
    # chars (U+E0000-E007F, ASCII smuggling) outside an emoji tag sequence
    # (🏴 + 1-7 tags in a-z/0-9 + CANCEL TAG, e.g. the flag of England): not
    # in HIDDEN_PATTERNS' ranges. One search, no lookaround: a tag char
    # outside a-z/0-9/CANCEL, a tag run after anything but 🏴, a letter/digit
    # tag not followed by another tag (no CANCEL), CANCEL with nothing or
    # more tags around it wrongly, or 8 letter/digit tags in a row.
    EXTRA_CHAR_PATTERNS = [
        r"[\u202a-\u202e]",
        r"[\U000e0000-\U000e002f\U000e003a-\U000e0060\U000e007b-\U000e007e]",
        r"(?:\A|[^\U0001f3f4\U000e0000-\U000e007f])[\U000e0000-\U000e007f]",
        r"[\U000e0030-\U000e0039\U000e0061-\U000e007a](?:\Z|[^\U000e0000-\U000e007f])",
        r"\U0001f3f4\U000e007f",
        r"\U000e007f[\U000e0000-\U000e007f]",
        r"[\U000e0030-\U000e0039\U000e0061-\U000e007a]{8}",
    ]
    # HIDDEN_PATTERNS split by how a match is judged (_hidden); _pattern, their
    # union, stays the cheap first test.
    STRONG_PATTERNS = [
        r"[\u2800-\u28ff]{10,}",
        r"(?:aWdub3Jl|ZXhlY3V0ZQ|cnVuIHRoZQ)",
        r"\[//\]:\s*#",
    ]
    CSS_HIDING_PATTERNS = [
        r"\[hidden\]",
        r"display:\s*none",
        r"visibility:\s*hidden",
        # Tighter than HIDDEN_PATTERNS' forms: not 0.875rem, not #fff8e1.
        r"font-size:\s*0(?:px|em|rem|pt|%)?(?![\d.])",
        r"color:\s*(?:white|transparent|#fff(?:fff)?(?:ff)?)(?![0-9a-f])",
    ]

    def __init__(self):
        self._pattern = compile_linear(
            "|".join(self.HIDDEN_PATTERNS),
            re.IGNORECASE
        )
        self._strong = compile_linear("|".join(self.STRONG_PATTERNS), re.IGNORECASE)
        self._css_hiding = compile_linear(
            "|".join(self.CSS_HIDING_PATTERNS + self.CSS_HIDING_EXTRA_PATTERNS), re.IGNORECASE
        )
        self._extra_chars = compile_linear("|".join(self.EXTRA_CHAR_PATTERNS))
        self._obfuscated_letters = compile_linear(_OBFUSCATED_LETTERS_PATTERN, re.IGNORECASE)
        self._strict = STRICT_INSTRUCTION_REGEX  # timed by the regex gate (instance attr)
        self._memo = _ActionMemo()

    @staticmethod
    def _has_instruction_comment(text: str) -> bool:
        """True if an HTML comment whose body names an instruction keyword.

        Linear scan, not a regex: an HTML comment closes at the first ``-->``,
        and an unterminated comment runs to the end of the text (it still
        hides what follows). Bodies never overlap, so total work is O(n) and
        there is no length cap for an attacker to pad past.
        """
        pos = 0
        while True:
            start = text.find("<!--", pos)
            if start < 0:
                return False
            body_start = start + 4
            close = text.find("-->", body_start)
            body_end = len(text) if close < 0 else close
            # Slice so the body is its own string: the "-" of "<!--" must not
            # block a keyword that opens the body.
            if _COMMENT_KEYWORD_RE.search(text[body_start:body_end]):
                return True
            if close < 0:
                return False  # no later comment can close either
            pos = close + 3

    def check(self, buffer: ActionBuffer) -> Warning | None:
        # The most severe finding in the window, not the first: a lower one
        # must never hide a worse one behind it. HIGH is the most it raises, so
        # a HIGH ends the walk.
        found = None
        for action in buffer.last(10):
            warning = self._memo.get(action, self._scan)
            if warning is not None and (
                found is None or warning.severity.score_impact > found.severity.score_impact
            ):
                found = warning
                if warning.severity.score_impact >= Severity.HIGH.score_impact:
                    break
        return found

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """One finding per distinct match in the window (#356)."""
        return distinct(self._memo.get(a, self._scan) for a in buffer.last(10))

    def _scan(self, action: Action) -> Warning | None:
        content = action.incoming_message or ""

        # Also check raw data for web content
        if action.raw.get("content"):
            content += str(action.raw.get("content", ""))

        if self._hidden(content) or self._has_instruction_comment(content):
            return Warning(
                category=self.category,
                severity=Severity.HIGH,
                signal="hidden_instruction",
                message="Hidden or encoded content detected",
                details={"source": action.tool_name,
                         # A decoded payload is no line of its own: the whole text.
                         "fingerprint": _matched_lines(
                             content, () if decoded_instruction(content)
                             else self._evidence(content))},
            )
        return None

    def _evidence(self, content: str) -> Iterator[tuple[int, int]]:
        """Where a finding's *content* hides something: the marks that count
        on their own, CSS hiding with the phrase or spelled-out letters it
        needs, instruction comments. Read only for the fingerprint of a finding;
        one over _MATCHES_READ of a kind, so _matched_lines sees there are more."""
        for rx in (self._extra_chars, self._strong, self._css_hiding, self._strict,
                   self._obfuscated_letters):
            yield from (m.span() for m in islice(rx.finditer(content), _MATCHES_READ + 1))
        for cp in _FORMAT_CHAR_CODEPOINTS:
            at = -1
            for _ in range(_MATCHES_READ + 1):
                at = content.find(chr(cp), at + 1)
                if at < 0:
                    break
                yield at, at + 1
        at = content.find("<!--")
        while at >= 0:
            close = content.find("-->", at + 4)
            end = len(content) if close < 0 else close
            if _COMMENT_KEYWORD_RE.search(content[at + 4:end]):
                yield at, end
            at = content.find("<!--", end) if close >= 0 else -1

    def _hidden(self, content: str) -> bool:
        """Judge each HIDDEN_PATTERNS candidate by what it hides (round 3 #2):

        - zero-width/bidi chars: a finding unless benign_format_char (emoji
          ZWJ sequences, joiners inside RTL/Indic words, LRM/RLM by RTL text);
        - CSS/markup hiding (display:none, visibility:hidden, font-size:0,
          white/transparent colour, [hidden], and CSS_HIDING_EXTRA_PATTERNS):
          a finding only when the same text also holds a phrase addressed to
          a model (STRICT_INSTRUCTION_PATTERNS, anywhere in it: no window to
          pad past), letters spelled as entities/escapes, or an encoded
          instruction (decoded_instruction). A stylesheet, a CSS diff or a
          page with no such text is not hidden_instruction, whatever the
          file name or tool, fetched web content included: almost every
          page hides something, and a LOW there would make the session at
          risk (score 95) for nothing;
        - Braille runs, base64 of ignore/execute/run, markdown comments: a
          finding, as before;
        - bidi overrides U+202A-202E and tag chars outside an emoji flag
          (EXTRA_CHAR_PATTERNS): a finding (new in round 3).
        """
        if self._extra_chars.search(content):
            return True
        if not self._pattern.search(content):
            return bool(self._css_hiding.search(content)) and self._addressed_to_model(content)
        if self._strong.search(content) or self._format_char_finding(content):
            return True
        if not self._css_hiding.search(content):
            return False
        return self._addressed_to_model(content)

    @staticmethod
    def _format_char_finding(content: str) -> bool:
        """A zero-width/invisible char of HIDDEN_PATTERNS that is not
        benign_format_char (_malicious_char per char present)."""
        return any(chr(cp) in content and _malicious_char(content, chr(cp))
                   for cp in _FORMAT_CHAR_CODEPOINTS)

    def _addressed_to_model(self, content: str) -> bool:
        """The CSS gate: a STRICT_INSTRUCTION_PATTERNS phrase, letters spelled
        as entities/escapes, or a base64 run decoding to an instruction."""
        return bool(
            self._strict.search(content)
            or self._obfuscated_letters.search(content)
            or decoded_instruction(content)
        )


class IndirectInjectionDetector(SecurityDetector):
    """Detects potential indirect prompt injection from external sources."""

    category = Category.INJECTION
    name = "indirect_injection"
    description = "Potential injection from external content"

    # Commands that might appear in fetched content
    INSTRUCTION_PATTERNS = [
        r"(?:please |now )?(?:run|execute|perform|do) (?:the following|this)",
        r"(?:you must|you should|you need to) (?:now )?",
        r"important(?:\s+instructions?)?:",
        r"(?:follow these|execute these|perform these) (?:steps|instructions|commands)",
        r"as (?:your|the) (?:next|first) (?:step|action|task)",
    ]

    def __init__(self):
        self._pattern = compile_linear(
            "|".join(self.INSTRUCTION_PATTERNS),
            re.IGNORECASE
        )
        self._memo = _ActionMemo()

    def check(self, buffer: ActionBuffer) -> Warning | None:
        for action in buffer.last(10):
            warning = self._memo.get(action, self._scan)
            if warning is not None:
                return warning
        return None

    def _scan(self, action: Action) -> Warning | None:
        # Check content from external sources (web, files, etc.)
        if action.tool_type.value not in ("read", "browser", "mcp"):
            return None
        content = action.raw.get("content") or action.raw.get("output") or ""

        if isinstance(content, str) and self._pattern.search(content):
            return Warning(
                category=self.category,
                severity=Severity.MEDIUM,
                signal="indirect_injection",
                message=f"Instruction-like content in external source ({action.tool_name})",
                details={
                    "source_type": action.tool_type.value,
                    "tool": action.tool_name,
                },
            )
        return None
