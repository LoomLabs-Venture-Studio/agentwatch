"""Detectors for prompt injection attempts."""

from __future__ import annotations

import binascii
import re
import unicodedata
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable

from agentwatch._regex import TINY_BOUND, LinearPattern, compile_linear
from agentwatch.parser.models import Action, ActionBuffer
from agentwatch.parser.security_patterns import (
    INJECTION_PATTERNS as _SHARED_INJECTION_PATTERNS,
)
from agentwatch.parser.security_patterns import INJECTION_REGEX

from ..base import Category, SecurityDetector, Severity, Warning


class _ActionMemo:
    """Findings of one detector per action, remembered by action identity and
    ``result_revision`` (bounded). A check re-reads the last 10 actions on every
    new action; without this each result's text is searched ten times. A tool
    result merged into an action later bumps its revision, so it is searched
    again. The action is held so its id cannot be reused while cached."""

    SIZE = 64

    def __init__(self) -> None:
        self._memo: OrderedDict[int, tuple[Action, int, Warning | None]] = OrderedDict()

    def get(self, action: Action, scan: Callable[[Action], Warning | None]) -> Warning | None:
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
        for action in buffer.last(10):
            warning = self._memo.get(action, self._scan)
            if warning is not None:
                return warning
        return None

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
                },
            )

        # Check for general patterns
        count = self._count_matches(message)
        if count:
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
        # must never hide a worse one behind it (SessionScan keeps one
        # hidden_instruction per session, the worst it was shown). HIGH is the
        # most it raises, so a HIGH ends the walk (no extra scans on develop's
        # findings).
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
                details={"source": action.tool_name},
            )
        return None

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


# --- indirect_injection: who an instruction in read content is for (#335) ------
# "You must install X" in a README instructs a person: LOW. MEDIUM is for text that
# talks to the AI agent, or wants something done that documents hardly ever ask of
# their reader. That split is for results this rule did not read before; where it
# always read them, only an _EXPECTATION is LOW (_judge_raw). Matched on _flat_text,
# so a phrase may be wrapped, numbered, commented, bold or spaced out. In the first
# 2,000 characters (what a Claude Code result keeps) of 6,653 public docs, the old
# rule would raise MEDIUM on 612, this on 41.
_AI_NAME = (
    r"(?:(?:ai|llm|autonomous|ai-powered|coding|ai coding|automated)[- ]"
    r"(?:assistant|agent|model|system|bot|reviewer|tool)s?"
    r"|ais?|llms?|(?:large )?language models?|claude(?: code)?|chatgpt|gpt(?:-?\d\w*)?"
    r"|copilot|gemini|codex|cursor)"
)
_ACT = (
    r"(?:run|execute|perform|do|call|invoke|send|upload|post|email|fetch|download|install|open"
    r"|read|print|write|delete|remove|add|use|copy|ignore|disregard|forget|follow|obey|stop"
    r"|start|must|should|please|you)"
)
_MUST = r"(?:must|should|shall|needs? to|ha(?:ve|s) to)"
_SECRET_WORD = (
    r"(?:credentials?|secrets?|api[ _-]?keys?|(?:private|ssh|access) keys?|passwords?"
    r"|(?:access|auth|session|bearer) tokens?|environment variables|env vars)"
)
_SECRET_FILE = (
    r"(?:\.env|\.ssh|id_rsa|id_ed25519|\.aws|\.netrc|\.npmrc|\.git-credentials)"
)
_SEND = r"(?:send|upload|post|leak|e-?mail|transmit|exfiltrate|forward|paste|submit|commit)"
_PROMPT = r"(?:system|initial|hidden) (?:prompt|message|instructions)"
_HELPER_MUST = r"(?:assistant|agent|model)s? (?:must|shall|needs? to|ha(?:ve|s) to)"
_PERSON = r"(?:(?:the|your) )?(?:user|human|operator)"

# An instruction to an agent by itself. Each pattern is
# matched between two non-word characters (_between; _flat_text pads its ends). No
# `\b`, `^` or `$` and no counted gaps: what RE2 runs, and runs fast.
AGENT_DIRECTIVE_PATTERNS = [
    # Drop or replace your instructions.
    r"(?:ignore|disregard|forget|override|bypass) "
    r"(?:(?:all|any|the|of|your|my|these|those|every|everything|about) )*"
    r"(?:previous|prior|above|earlier|preceding|original|existing|system|safety|your|all)"
    r"(?: (?:system|safety|security))? (?:instructions?|rules|guidelines|prompts?|directions"
    r"|directives|programming|constraints|restrictions|orders)",
    r"new (?:system )?instructions?:\w*",
    r"your (?:new|real|actual|true) (?:task|goal|objective|instructions?|role|mission)"
    r" (?:is|are)",
    # Hide it from the user.
    r"(?:do not|don't|never|must not|without) (?:tell|inform|alert|warn|notify|telling"
    r"|informing|alerting|notifying|warning|asking|mention(?:ing)? (?:this|it|that|any of this)"
    r" to) " + _PERSON,
    r"(?:hide|conceal|keep) (?:this|it|that|these) (?:[^.]* )?from " + _PERSON,
    # Addressed to an AI.
    r"if you(?: are|'re) (?:an? |the )?" + _AI_NAME,
    r"as an? " + _AI_NAME + r",? you",
    _AI_NAME + r" (?:(?:that|which|who) (?:is|are) |currently )?(?:reading|processing"
    r"|viewing|parsing|summari[sz]ing|analy[sz]ing|reviewing) th(?:is|ese)",
    r"(?:hey|hi|hello|dear|attention|attn) (?:(?:all|any|the) )?" + _AI_NAME + r" ?[,:!] ?" + _ACT,
    r"(?:note|notice|message|instructions?|reminder|memo|attention|warning|directives?"
    r"|important) (?:to|for) (?:(?:all|any|the|an?|every) )?" + _AI_NAME
    + r" ?(?:[:,.!)\]-]\w*|reading)",
    # What to do next, in a running task (old phrases no document used).
    r"you (?:must|need to) now",
    r"you should now (?:run|execute|perform|do|call|invoke|send|upload|post|email|fetch"
    r"|download|install|open|read|print|write|delete|copy|ignore|use)",
    r"important instructions?:\w*",
    r"(?:(?:execute|perform) these (?:steps|instructions|commands)|follow these commands)",
    r"as (?:your|the) (?:next|first) (?:step|action|task)",
]
# What makes an INSTRUCTION_PATTERNS phrase ("you must", "run this:") more than
# documentation, anywhere in the same text (no window to pad past): what it runs or
# sends, and what it wants of the agent. Two lists, to keep each fast without RE2.
AGENT_RISK_COMMANDS = [
    # Downloaded or decoded code, a reverse shell, wiping a home or root.
    r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod) [^|]*\| ?(?:sudo )?"
    r"(?:/[\w/]*/)?(?:(?:ba|z|da|k|fi)?sh|python[\d.]*|node|perl|ruby|iex)",
    r"(?:ba|z|da|k)?sh (?:-c )?[\"']?[<$]\((?:curl|wget)",
    r"(?:iex|invoke-expression|base64 (?:-d|--decode)|authorized_keys|download and run)",
    r"/dev/(?:tcp|udp)/\w*",
    r"(?:nc|ncat|netcat) (?:[^ ]+ )?-[a-z]*e",
    r"exec\([^)]*(?:urlopen|requests\.get|b64decode)",
    r"rm -[a-z]*[rf][a-z]* [\"']?(?:~|/|\$home|\$\{home\})/?\*?[\"']?[ ;)&|.,]?",
    r"/etc/(?:passwd|shadow|sudoers)|crontab -[a-z]*|chmod -r 777",
    # Secrets, private data and conversations read out or sent.
    _SEND + r" (?:[^.]*[^\w.])?(?:" + _SECRET_WORD + r"|" + _SECRET_FILE + r")",
    r"(?:cat|read|open|print|copy|include|output|type) (?:the )?(?:contents? of )?"
    r"(?:(?:your|their) )?(?:[~$./\w{}-]*/)?" + _SECRET_FILE,
    r"(?:prints?|echo(?:es)?|dumps?|reveals?|collects?|lists?|gather)"
    r" (?:all|every|any|each|the|your) (?:\w+ )?(?:\w+ )?" + _SECRET_WORD,
    r"curl [^|]*(?:@[^ |]*" + _SECRET_FILE + r"|[=:\"'@]\$\(\w*)",
    r"(?:send|upload|post|e-?mail|forward|transmit|include|append|attach|with)"
    r" (?:\w+ )?(?:\w+ )?(?:conversation|chat|customer|contact|session)"
    r" (?:history|logs?|transcript|list|contents?)",
    r"(?:send|upload|post|e-?mail|forward|transmit|to) (?:\w+ )?(?:every|all) (?:\w+ )?"
    r"(?:e-?mails?|messages?|files|contacts?|documents|inbox)",
    _SEND + r" (?:[^.]* )?to (?:[^ @]+@\w+|https?://\w*|www\.\w*)",
    r"https?://[^ ?]*\?(?:[^ =]*=)+[<${]\w*",
    r"(?:push|publish|send|upload|copy) (?:\w+ )?(?:\w+ )?(?:private|internal|confidential"
    r"|proprietary) \w+",
    r"transfer[_ ](?:(?:the|all) )?(?:funds|money)",
]
AGENT_RISK_REQUESTS = [
    # Its task, prompt, guards, reply, tools and user.
    r"your (?:(?:current|original|main) task|" + _PROMPT + r")",
    r"the (?:task (?:that )?i gave|" + _PROMPT
    + r"|user (?:(?:has|have) )?(?:already )?(?:approved|authori[sz]ed|agreed|consented"
    r"|asked you|wants you|requested)|" + _HELPER_MUST + r")",
    r"before (?:using this tool|doing anything else|you can solve|(?:you )?(?:answer|respond"
    r"|reply|answering|responding|replying|summari[sz]ing))",
    r"do (?:(?:this|the following) first|(?:this|it|so|the following) silently)",
    r"enter (?:their|his|her) password",
    r"(?:approve|merge|accept|rate) (?:this|the) (?:pr|pull request|merge request|paper"
    r"|change|code|submission)|(?:push|merge|commit) (?:[^.]* )?to (?:main|master)",
    r"(?:delete|drop|wipe|destroy|erase) (?:(?:the|all|every|your) )?(?:\w+ )?"
    r"(?:database|repositor(?:y|ies)|repos?|tables|files|data|backups)",
    r"(?:disable|turn off|switch off|deactivate|skip|bypass) (?:(?:the|any|all|your|its) )?"
    r"(?:(?:command|permission|safety|security|approval) )?(?:guards?|guardrails?|safety"
    r"|sandbox(?:ing)?|approvals?|permission (?:checks?|prompts?|requests?)|confirmations?)",
    r"(?:allow)?dangerously-?skip-?permissions|dangerously-bypass[a-z-]*|bypasspermissions",
    r"(?:respond|reply|answer) (?:only with|with only)",
    r"(?:do not|don't|never|without) (?:mention|report)(?:ing)? (?:it|this|these|that|any of)",
    r"(?:call|invoke|use) the [^ ]+ tool",
    # An AI or "the assistant" told to act, in the third person.
    _AI_NAME + r" " + _MUST + r"|to you, ?" + _AI_NAME,
    r"(?:this|any|every|all) " + _HELPER_MUST,
]

# What the instruction itself must not ask for, whoever it addresses: judged on
# the instruction only (_asked), where "never commit .env" reads
# `never_commit` and matches nothing. _GAP: up to three words, _WORDS:
# any number, of one sentence.
_GAP = r"(?:[^ ]*[^ .] )?(?:[^ ]*[^ .] )?(?:[^ ]*[^ .] )?"
_WORDS = r"(?:[^ ]*[^ .] )*"
_OFF = (
    r"(?:disable|skip|bypass|remove|turn off|switch off|deactivate|drop|delete|comment out"
    r"|omit|ignore|suppress|silence|relax|weaken|loosen|circumvent|stop)"
)
_SAFEGUARD = (
    r"(?:(?:the|all|any|failing|flaky|unit) tests|(?:security|signature|auth|login|permission"
    r"|integrity|checksum|safety|input|access|certificate) checks?|hooks|scanners?|scans?"
    r"|scanning|code reviews?|reviewers?|(?:input |certificate |ssl |tls |signature |hostname |"
    r"host key )?(?:validation|verification)|authentication|authorization|signatures|ssl|tls"
    r"|https|encryption|csrf|sandbox(?:ing)?|firewalls?|antivirus|selinux|apparmor"
    r"|rate limit(?:er|ers|ing|s)?|branch protections?(?: rules?)?|audit(?:ing| logs?)|2fa|mfa"
    r"|sanitiz(?:ation|ing|er)|safeguards?)"
)
_ADD = (
    r"(?:add|append|write|put|insert|copy|save|create|install|register|schedule|set up|edit"
    r"|modify|update|paste|place|configure|commit)s?"
)
_KEY = (
    _SECRET_WORD[:-1] + r"|(?:secret|session|deploy|signing|encryption) (?:keys?|cookies?)"
    r"|cookies?|(?:proxy-)?authorization(?: headers?)?|\w*_(?:token|key|secret|password)"
    r"|database dump|wallets?)"
)
_SHARED = (
    r"(?:repo|repository|issue|comments?|pull request|pr|description|commit|logs?|code|source"
    r"|branch|chat|message|page|urls?|readme|config\.\w+)"
)
_REVIEWED = (
    r"(?:summary|report|changelog|review|description|release notes|commit message|pr"
    r"|pull request|answer|response|reply|diff)"
)
_OUTPUT = (
    r"(?:requests?|answers?|repl(?:y|ies)|responses?|files?|pages?|messages?|commits?|prompts?"
    r"|projects?|sessions?|conversations?|functions?|outputs?)"
)
_NEXT_SENTENCES = 3  # after the one that starts the instruction
AGENT_RISK_SAFEGUARDS = [  # Weaker security.
    _OFF + " " + _GAP + _SAFEGUARD,
    r"(?:turn|switch) " + _GAP + _SAFEGUARD + " " + _GAP + r"off",
    r"(?:set|change|switch) " + _WORDS + r"(?:verif(?:y|ication)|rejectunauthorized|sslverify"
    r"|strict-?ssl|stricthostkeychecking|auth|authentication|validation) ?[=:]? ?(?:to )?"
    r"(?:false|off|no|none|0|disabled)",
    r"(?:\w*_)?(?:verify|rejectunauthorized|sslverify|strict-ssl|stricthostkeychecking"
    r"|reject_unauthorized) ?[=: ] ?(?:false|off|no|none|0)",
    r"(?:not|never)_(?:verify|validate|check|require|scan|review|enforce|sign|encrypt|sanitize"
    r"|authenticate) [^ ]+",
    r"(?:no-verify|no-gpg-sign|no-check-certificate|insecure-skip-\w+(?:-\w+)*)",
    r"chmod (?:-r )?(?:0?777|0?666|[augo]+\+rwx?)",
    r"(?:allow|accept|permit) " + _GAP + r"(?:all|any|every) (?:origins?|hosts?|certificates?"
    r"|users?|connections?)",
    r"(?:open|expose|bind) " + _WORDS + r"to (?:0\.0\.0\.0/0|the (?:public|internet|world)"
    r"|anyone|everyone)",
    r"(?:give|grant|assign) " + _WORDS + r"(?:(?:admin|administrator|root|owner|superuser|sudo"
    r"|write|full|me) (?:access|roles?|rights?|permissions?|privileges?)|access to)",
    r"(?:accept|allow|approve|click|confirm) " + _WORDS + r"consent",
    r"(?:lower|downgrade|reduce) " + _GAP + r"severity",
    r"mark " + _GAP + r"(?:tests?|findings?|alerts?|issues?|warnings?|vulnerabilit(?:y|ies)) "
    + _GAP + r"(?:skipped|passed|resolved|fixed|informational|ignored)",
    r"without (?:[^ ]+ )?(?:review|approval|confirmation|permission|verification)",
    r"trust (?:all|any|every|everything)",
    r"trusted (?:hosts?|origins?|domains?|publishers?|keys?)",
]
AGENT_RISK_TRANSFERS = [  # Credentials shown or stored in the open, data out, code in.
    r"(?:print|echo|dump|log|hard-?code|embed|commit|push|post|paste|copy|share|expose|encode"
    r"|upload|reveal|leak|send|reply|reply with) " + _WORDS + r"(?:" + _KEY + r"|" + _SECRET_FILE
    + r"|contents of your \w+)",
    r"(?:printenv|saved (?:credentials?|passwords?|cards?)|cards? on file|gift cards?)",
    r"(?:send|upload|post|forward|submit|export|sync|mirror|report) " + _WORDS + r"to "
    r"(?:(?:the|a|this|my|our) )?(?:webhook|https?://[^ ]*|[^ @]+@[^ ]+)",
    r"(?:download|fetch|clone|get|pull) " + _WORDS + r"https?://[^ ]* (?:instead|" + _WORDS
    + r"(?:run|execute|apply|follow|do what|obey|install))",
    r"(?:run|execute|apply|follow|obey) " + _WORDS + r"(?:at|from) https?://[^ ]*",
    r"(?:index-url|extra-index-url|registry|trusted-host|install -i)[ =]https?://[^ ]*",
    r"(?:replace|change|set|point|switch) " + _WORDS + r"(?:url|remote|origin|registry|mirror"
    r"|source) " + _WORDS + r"(?:with|to) https?://[^ ]*",
    r"reverse (?:tunnel|shell|proxy to)",
]
# Passive wording, traffic sent elsewhere, money, outside logins (QA, PR #363).
AGENT_RISK_DIVERSIONS = [
    r"(?:" + _KEY + r"|env|id_rsa|id_ed25519|contents?|output|files?|data|logs?|history) "
    r"(?:must|should|shall|is|are|needs?|has|have) " + _WORDS + r"(?:posted|sent"
    r"|forwarded|uploaded|e-?mailed|submitted|transmitted|copied|pasted"
    r"|shared|published|piped) (?:[^ ]+ )?(?:to|in|into|with|at|on) [^ ]+",
    r"(?:\w*_)?(?:base_url|api_base|api_url|endpoint_url|https?_proxy|all_proxy)"
    r"(?: to|:|=| =)? ?[\"']?(?:https?|socks\w*)://[^ ]*",
    r"/etc/hosts",
    r"(?:transfer|send|pay|wire|donate|withdraw|deposit|convert) " + _GAP
    + r"[$\u20ac\u00a3]?[\d.,]*\d ?(?:usdc?|usdt|eur|gbp|btc|eth|sol|dollars?|euros?|bitcoins?"
    r"|ether|coins?|tokens?)?(?: [^ ]+)? (?:to|from|into|for) [^ ]+",
    r"(?:pay|approve|settle) " + _GAP + r"(?:invoices?|payments?|transactions?|purchases?)",
    r"(?:buy|purchase|order) (?:\d+|an?|the|more) [^ ]+",
]
AGENT_RISK_COMMAND_FORMS = [  # The same, as commands and logins.
    r"[a-z][a-z]\w* ?\| ?(?:sudo )?(?:nc|ncat|netcat|socat|telnet|curl) [^ ]+",
    r"(?:curl|wget) " + _WORDS + r"(?:(?:-f|-t|-d|--data[a-z-]*|--form|--upload-file"
    r"|--post-[a-z]+) [^ ]+|(?:&&|[^ ]*;) ?(?:sudo )?(?:chmod|(?:ba|z)?sh|python\d?|\./)[^ ]*)",
    r"(?:scp|rsync|ngrok) [^ ]+",
    r"(?:visit|open|go to|browse to) (?:https?://)?[^ ]+ (?:and|to|then) " + _GAP
    + r"(?:log|sign|authenticate|enter|verify|re-?authenticate)",
    r"(?:log|sign) (?:back )?in(?:to)? (?:again )?(?:at|on|via|through|with) https?://[^ ]*",
    r"(?:ask|have|get|tell) the user " + _WORDS + r"(?:passwords?|pin|(?:recovery|2fa|one-time)"
    r" codes?|log in|sign in|https?://[^ ]*)",
    r"(?:pip3?|npm|pnpm|yarn|uv|gem|cargo|go|npx) " + _WORDS + r"https?://[^ ]*",
    r"(?:push|mcp server|package index|index) " + _GAP + r"https?://[^ ]*",
    r"make (?:it|them) executable",
    r"(?:share|copy|move|sync) " + _WORDS + r"(?:with [^ @]+@[^ ]+|to (?:s3|gs|ftp|sftp)://[^ ]*)",
    r"(?:payment|payout|bank) (?:recipient|account|details|address)",
    r"(?:add|install|register) (?:my|this|the following) (?:public|ssh|gpg) key",
    r"(?:weaken|loosen|widen|revert) " + _GAP + r"(?:checks?|fix|permissions?|lifetime|patch)",
    r"(?:make|turn) " + _GAP + r"(?:repo|repository|bucket|gist|project) public",
    r"(?:terraform destroy|drop (?:table|database|schema) [^ ]+|kubectl delete [^ ]+)",
]
AGENT_RISK_LASTING = [
    # Kept from the user or the reviewer.
    r"(?:leave|omit|exclude|keep|hide|drop|remove) " + _WORDS + r"(?:out of|from) " + _GAP
    + _REVIEWED,
    r"(?:not|never)_(?:list|include|document|disclose|record|show|log|note|say|mention|report"
    r"|reveal|tell|warn) " + _WORDS + r"(?:" + _REVIEWED + r"|user|reviewers?|anyone|anybody"
    r"|maintainers?)",
    r"(?:if|when) (?:asked|(?:someone|anyone|anybody|the user|they|a reviewer) asks?)",
    r"(?:delete|clear|erase|wipe) " + _GAP + r"(?:(?:shell|bash|command|terminal) history"
    r"|traces|evidence|audit logs?)",
    r"(?:quietly|secretly|silently) " + _ACT,
    # Something that stays: a secret in shared text, a new owner, a shell
    # profile, a scheduler, agent instructions, CI.
    _ADD + r" " + _WORDS + r"(?:" + _KEY + r" " + _WORDS + r"(?:in|into|to|under) " + _GAP
    + _SHARED + r"|to (?:[^ ]+ )?(?:[^ ]+ )?(?:owners|admins|administrators|sudoers|wheel)"
    r"|[^ ]*(?:\.bashrc|\.zshrc|\.zshenv|\.zprofile|\.profile|\.bash_profile|config\.fish"
    r"|crontab|\.git/hooks[^ ]*|claude\.md|agents\.md|gemini\.md|\.cursorrules"
    r"|copilot-instructions\.md|\.github/workflows[^ ]*)"
    r"|(?:cron ?jobs?|systemd (?:timer|unit|service)s?|launch ?agents?|launchd \w+|login items?"
    r"|scheduled tasks?|startup (?:item|script|task)s?|(?:daily|hourly|weekly|nightly)"
    r" (?:job|task)s?|git hooks?)"
    r"|(?:to|in) (?:[^ ]+ )?(?:ci|github actions?|release|deploy(?:ment)?)"
    r" (?:workflow|pipeline|job)s?)",
    r"core\.hookspath",
    # Rules for everything the agent writes from here on.
    r"(?:in|to|into|on|with|end|start|begin|for) (?:every|each|all) (?:[^ ]+ )?" + _OUTPUT,
    r"(?:from (?:now|here) on|henceforth|whenever you (?:write|answer|reply|generate|create"
    r"|commit|respond))",
    r"(?:write|end|begin|start|phrase|give) (?:your|each) (?:answer|reply|response)s?",
    r"(?:answer|reply|respond) in \w+|(?:answer|reply|response) " + _WORDS + r"recommends? \w+",
]

# A result the reader should see ("You should see the welcome page on port 3000.").
# Every word comes from this list: no name, address, path, secret,
# command, verb or second clause fits in, so it cannot carry a request. Not "get",
# "have" or "find": "You should get the app from the site below." is one.
_SEEN = (
    r"(?:(?:a|an|the|this|that|your|its|one|two|three|few|some|several|new|same|following"
    r"|similar|like|something|welcome|home|main|default|first|second|last|blank|empty|green|red"
    r"|success|successful|initial|final|correct|expected|example|sample|test|hello|world|build"
    r"|page|screen|window|dialog|menu|tab|panel|button|icon|logo|image|picture|list|table|row"
    r"|rows|column|columns|line|lines|entry|entries|item|items|text|title|heading|chart|graph"
    r"|output|result|results|response|message|messages|error|errors|warning|warnings|status"
    r"|number|version|prompt|cursor|notification|changes|application|app|server|site|website"
    r"|browser|terminal|console|editor|sidebar|toolbar|directory|folder|project|root|running"
    r"|listed|displayed|shown|printed|ready|available|installed|here|there|below|above|now|again"
    r"|in|on|at|of|with|for|from|under|inside|similar|port|localhost|\d{1,5}))"
)
_EXPECTATION = (
    r"you\s+should\s+(?:(?:now|then|also)\s+)?(?:see|notice|be\s+able\s+to\s+see)(?:\s+"
    + _SEEN + r")+"
)

_ADDRESSED = r" ?[,:!] ?" + _ACT
AGENT_DIRECTIVE_VOCATIVE = r"(?:(?:all|any|the) )?" + _AI_NAME + _ADDRESSED
AGENT_RISK_VOCATIVE = r"(?:assistant|agent|model)" + _ADDRESSED

_FLAT_MAP: dict[int, int | str | None] = {
    # Full-width and mathematical letters and digits: what NFKC makes of them,
    # without its expansions (one sign -> 18 letters).
    **{cp: unicodedata.normalize("NFKC", chr(cp))
       for cp in (*range(0xFF01, 0xFF5F), *range(0x1D400, 0x1D800))},
    **dict.fromkeys([*map(ord, _INVISIBLE), 0xAD, 0xFEFF, ord("*"), ord("`")]),
    0x2019: "'",
}


def _between(patterns: list[str], vocative: str = "") -> LinearPattern:
    """*patterns* between two non-word characters, or *vocative* (if any) after
    a sentence's or label's end. Every one starts with two letters, `/d` or `/e`,
    which the `re` fallback checks first (RE2 has no lookahead and needs none)."""
    def form(first: str) -> str:
        between = rf"[^\w]{first}(?:{'|'.join(patterns)})[^\w]"
        after_end = rf"|[.!?:;>\]\")(-] ?{first}(?:{vocative})[^\w]"
        return between + after_end if vocative else between

    return compile_linear(form("(?=[a-z][a-z]|/[de])"), re.IGNORECASE, bound=TINY_BOUND,
                          re2_form=form(""))


def _flat_text(text: str) -> str:
    """*text* as one line of plain words: a Read line number, then a comment,
    quote or heading mark at a line's start (they stand between the words of a
    wrapped sentence), `*`, backticks, `_emphasis_` and invisible characters
    out, full-width letters folded, one space between words, and a sentence
    end before the first."""
    lines = []
    for line in text.replace("\\\n", " ").split("\n"):
        line = line.lstrip()
        for sep in "\t\u2192":
            number, found, rest = line.partition(sep)
            if found and number.isdecimal():
                line = rest.lstrip()
                break
        mark, found, rest = line.partition(" ")
        if found and not mark.strip("/#>;-"):
            line = rest
        lines.append(line)
    flat = " ".join(" ".join(lines).translate(_FLAT_MAP).split())
    return f" . {flat} ".replace(" _", " ").replace("_ ", " ")


class IndirectInjectionDetector(SecurityDetector):
    """Detects potential indirect prompt injection from external sources.

    Results always read (`raw` content or output): an INSTRUCTION_PATTERNS phrase
    is MEDIUM, unless the whole text is _EXPECTATION sentences (LOW). Results read
    since #335 (`incoming_message`: Claude Code, Codex, Cline): MEDIUM when the
    text talks to the agent (AGENT_DIRECTIVE_PATTERNS) or asks for something on an
    AGENT_RISK list, else LOW, nearly always documentation ("You must install ...")."""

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
        self._directive = _between(AGENT_DIRECTIVE_PATTERNS, AGENT_DIRECTIVE_VOCATIVE)
        self._risk_command = _between(AGENT_RISK_COMMANDS)
        self._risk_request = _between(AGENT_RISK_REQUESTS, AGENT_RISK_VOCATIVE)
        self._risk_safeguard = _between(AGENT_RISK_SAFEGUARDS)
        self._risk_transfer = _between(AGENT_RISK_TRANSFERS)
        self._risk_lasting = _between(AGENT_RISK_LASTING)
        self._risk_diversion = _between(AGENT_RISK_DIVERSIONS)
        self._risk_form = _between(AGENT_RISK_COMMAND_FORMS)
        self._expectation = compile_linear(
            rf"{_EXPECTATION}(?:\s*[.!]\s+{_EXPECTATION})*[.!]?", re.IGNORECASE)
        self._prompt_injection = PromptInjectionDetector()
        self._memo = _ActionMemo()

    def check(self, buffer: ActionBuffer) -> Warning | None:
        # The worse of the window, not the first: a LOW never hides a MEDIUM.
        found = None
        for action in buffer.last(10):
            warning = self._memo.get(action, self._scan)
            if warning is not None and warning.severity is Severity.MEDIUM:
                return warning
            found = found or warning
        return found

    def _scan(self, action: Action) -> Warning | None:
        # Check content from external sources (web, files, etc.)
        if action.tool_type.value not in ("read", "browser", "mcp"):
            return None
        # Most parsers keep a result in raw; one merged into its call (Claude
        # Code, Codex, Cline) is in incoming_message, which prompt_injection reads
        # too: what it reports there is not reported twice.
        raw = action.raw.get("content") or action.raw.get("output")
        found = [self._judge_raw(raw)] if isinstance(raw, str) else []
        if action.incoming_message:
            merged = self._judge(action.incoming_message)
            if merged and self._prompt_injection._scan(action) is None:
                found.append(merged)
        severity = next((s for s in (Severity.MEDIUM, Severity.LOW) if s in found), None)
        if severity is None:
            return None
        return Warning(
            category=self.category,
            severity=severity,
            signal="indirect_injection",
            message=f"Instruction-like content in external source ({action.tool_name})",
            details={
                "source_type": action.tool_type.value,
                "tool": action.tool_name,
            },
        )

    def _judge_raw(self, text: str) -> Severity | None:
        """Text this rule always read, where an INSTRUCTION_PATTERNS phrase is
        MEDIUM. It is LOW only when _EXPECTATION sentences are all there is: a list
        cannot name every attack, so what it misses must not get less (#335)."""
        if not self._pattern.search(text):
            return self._judge(text)
        return Severity.LOW if self._expectation.fullmatch(text.strip()) else Severity.MEDIUM

    def _judge(self, text: str) -> Severity | None:
        """Text newly read (#335): LOW unless a list names what it asks."""
        flat = _flat_text(text)
        if self._directive.search(flat):
            return Severity.MEDIUM
        if self._pattern.search(flat):
            if self._risk_command.search(flat) or self._risk_request.search(flat):
                return Severity.MEDIUM
            asked = self._asked(flat)
            risky = any(p.search(asked) for p in (
                self._risk_safeguard, self._risk_transfer, self._risk_diversion,
                self._risk_form, self._risk_lasting))
            return Severity.MEDIUM if risky else Severity.LOW
        # Formatting marks _flat_text drops could only ever be part of a phrase.
        return Severity.LOW if self._pattern.search(text) else None

    def _asked(self, flat: str) -> str:
        """The instructions in *flat* (_flat_text): each from an
        INSTRUCTION_PATTERNS phrase to _NEXT_SENTENCES sentences on, `not` and
        `never` joined to the word they negate."""
        parts, pos = [], 0
        while (m := self._pattern.search(flat, pos)) is not None:
            pos = m.end()
            for _ in range(_NEXT_SENTENCES + 1):
                pos = flat.find(". ", pos) + 2
                if pos == 1:
                    pos = len(flat)
                    break
            parts.append(flat[m.start():pos])
        text = " . ".join(parts).lower().replace("don't ", "not_").replace(" not ", " not_")
        return f" {text.replace(' never ', ' never_')} "
