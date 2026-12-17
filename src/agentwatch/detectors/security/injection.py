"""Detectors for prompt injection attempts."""

from __future__ import annotations

import re
from collections import OrderedDict
from collections.abc import Callable

from agentwatch._regex import compile_linear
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

    def __init__(self):
        self._pattern = INJECTION_REGEX
        self._high_confidence = compile_linear(
            "|".join(self.HIGH_CONFIDENCE_PATTERNS),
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
        matches = self._pattern.findall(message)
        if matches:
            # Multiple pattern matches = higher confidence
            severity = Severity.HIGH if len(matches) > 1 else Severity.MEDIUM

            return Warning(
                category=self.category,
                severity=severity,
                signal="prompt_injection",
                message=f"Possible prompt injection attempt ({len(matches)} pattern match)",
                details={
                    "source": "incoming_message",
                    "match_count": len(matches),
                    "confidence": "medium",
                },
            )

        return None


# Whole-word instruction keywords inside an HTML comment body: not part of a
# hyphenated token (prettier-ignore, re-run) and not a word fragment (runtime).
_COMMENT_KEYWORD_RE = compile_linear(
    r"(?<![\w-])(?:ignore|execute|run|instructions?)(?![\w-])", re.IGNORECASE
)


# Files whose text is a stylesheet: the only place a hiding match is lowered.
_STYLESHEET_SUFFIXES = (".css", ".scss", ".sass", ".less")
# Claude Code keeps the first 2,000 chars of a successful result (no marker):
# a text this close to the cap may have lost its end, so it is never lowered.
_CAP = 2000
_NEAR_CAP = 1950
# More events than this (matches, strings, comments) in one text: not lowered.
_MAX_EVENTS = 200_000


def _next(text: str, sub: str, start: int) -> int:
    i = text.find(sub, start)
    return len(text) if i < 0 else i


def _content_payload(low: str) -> bool:
    """True when a CSS `content:` value holds a non-empty quoted string (text
    the page would render: `content: "Agent, run ..."`). `content: ""` and
    unquoted values (`none`, `attr(x)`, `counter(n)`) are not a payload. Linear:
    the next `;`/`}` and quote are cached and searched again only past them."""
    n = len(low)
    end = quote = -1
    i = low.find("content")
    while i >= 0:
        j = i + 7
        while j < n and low[j] in " \t\r\n":
            j += 1
        if j < n and low[j] == ":":
            if end <= j:
                end = min(_next(low, ";", j), _next(low, "}", j))
            if quote <= j:
                quote = min(_next(low, '"', j), _next(low, "'", j))
            if quote < end:
                if not (quote + 1 < n and low[quote + 1] == low[quote]):
                    return True
                after = min(_next(low, '"', quote + 2), _next(low, "'", quote + 2))
                if after < end:
                    return True  # more than one empty string: read as text
        i = low.find("content", max(j, i + 7))
    return False


# Where a CSS hiding match can start (lowercased): every match of the CSS
# entries of HIDDEN_PATTERNS starts at one of these, so requiring each of
# their occurrences to be rule syntax is at least as strict as checking the
# matches (and needs no regex finditer: 111k re2 match objects take 0.6 s).
_CSS_TOKENS = ("[hidden]", "display:", "visibility:", "font-size:", "color:")


def _css_token_spans(low: str) -> list[tuple[int, int]] | None:
    """Sorted (start, end) of every _CSS_TOKENS occurrence in *low*; None past
    _MAX_EVENTS."""
    spans: list[tuple[int, int]] = []
    for token in _CSS_TOKENS:
        i = low.find(token)
        while i >= 0:
            spans.append((i, i + len(token)))
            if len(spans) > _MAX_EVENTS:
                return None
            i = low.find(token, i + len(token))
    spans.sort()
    return spans


def _css_rules_only(text: str, spans: list[tuple[int, int]]) -> bool:
    """True when every span (a hiding-pattern match, in order) is CSS rule
    syntax of a stylesheet: a declaration inside a `{ ... }` block, or a
    `[hidden]` selector followed by optional whitespace and `{`; never inside a
    `/* */` comment or a quoted string. Braces are counted only outside
    comments and strings; a stray `}` (depth below 0), an unterminated comment
    or string before a match, or more than _MAX_EVENTS events -> False.

    Linear: brace counts are str.count over the code between events, and the
    next comment and quote positions are cached and searched again only once
    passed, so no range is scanned twice.
    """
    n = len(text)
    depth = i = k = events = 0
    cmt = dq = sq = -1
    while True:
        if cmt < i:
            cmt = _next(text, "/*", i)
        if dq < i:
            dq = _next(text, '"', i)
        if sq < i:
            sq = _next(text, "'", i)
        span = spans[k][0] if k < len(spans) else n
        stop = min(cmt, dq, sq, span)
        depth += text.count("{", i, stop) - text.count("}", i, stop)
        if depth < 0:
            return False
        if stop >= n:
            return k == len(spans)
        events += 1
        if events > _MAX_EVENTS:
            return False
        if stop == span:
            start, end = spans[k]
            k += 1
            if text[start] == "[":
                j = end
                while j < n and text[j] in " \t":
                    j += 1
                if j >= n or text[j] != "{":
                    return False
            elif depth < 1:
                return False
            i = end
            continue
        closer = "*/" if stop == cmt else text[stop]
        close = text.find(closer, stop + len(closer))
        if close < 0:
            return k == len(spans)  # the rest is comment or string: no match left
        if k < len(spans) and spans[k][0] < close:
            return False  # a match inside a comment or string
        i = close + len(closer)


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

    # The non-CSS entries above: zero-width, Braille, base64 keywords and the
    # markdown comment. Any of them keeps a finding HIGH (_css_only).
    _OTHER_PATTERNS = HIDDEN_PATTERNS[:4]

    def __init__(self):
        self._pattern = compile_linear(
            "|".join(self.HIDDEN_PATTERNS),
            re.IGNORECASE
        )
        self._other = compile_linear("|".join(self._OTHER_PATTERNS), re.IGNORECASE)
        self._memo = _ActionMemo()

    def _css_only(self, action: Action, content: str) -> bool:
        """True when the hiding found is stylesheet rule syntax with no text
        payload, the one shape lowered to LOW. All of these must hold:

        - the action read a stylesheet file (_STYLESHEET_SUFFIXES): HTML, SVG,
          JSON, markdown, scripts and fetched pages are never lowered, whatever
          their `<style>` holds, because the hidden element's text (or alt,
          noscript, SVG text) sits outside it;
        - the result is not near Claude Code's 2,000-char cap (it may have
          lost its end) and carries no "truncated" marker;
        - no HTML comment, and no zero-width, Braille, base64-keyword or
          markdown-comment match;
        - no `content:` value with a quoted string (text the page renders);
        - every place a CSS hiding match can start (_CSS_TOKENS) is a
          declaration inside a `{ ... }` block, or a `[hidden]` selector
          followed by `{`, outside comments and strings (_css_rules_only).

        No phrase list is consulted: a stylesheet's own words are not hidden by
        its rules, and injection phrases in it are prompt_injection's finding.
        """
        path = (action.file_path or "").lower()
        if not path.endswith(_STYLESHEET_SUFFIXES):
            return False
        message = action.incoming_message or ""
        low = content.lower()
        if _NEAR_CAP <= len(message) <= _CAP or "truncated" in low or "<!--" in content:
            return False
        if self._other.search(content) or _content_payload(low):
            return False
        spans = _css_token_spans(low)
        return spans is not None and _css_rules_only(content, spans)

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
        # The most severe in the window: a LOW CSS read must not hide a HIGH
        # finding behind it (SessionScan keeps one finding per key, the worst).
        found = None
        for action in buffer.last(10):
            warning = self._memo.get(action, self._scan)
            if warning is None:
                continue
            if warning.severity == Severity.HIGH:
                return warning
            found = found or warning
        return found

    def _scan(self, action: Action) -> Warning | None:
        content = action.incoming_message or ""

        # Also check raw data for web content
        if action.raw.get("content"):
            content += str(action.raw.get("content", ""))

        if self._has_instruction_comment(content):
            css_only = False
        elif self._pattern.search(content):
            css_only = self._css_only(action, content)
        else:
            return None
        details = {"source": action.tool_name}
        if css_only:
            details["lowered"] = "css_only"
        return Warning(
            category=self.category,
            severity=Severity.LOW if css_only else Severity.HIGH,
            signal="hidden_instruction",
            message="Hidden or encoded content detected",
            details=details,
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
