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


_HIDDEN_ATTR_RE = compile_linear(r"\[hidden\]", re.IGNORECASE)


def _hidden_selectors_are_css(text: str) -> bool:
    """True when every `[hidden]` in *text* reads as a CSS attribute selector:
    a quote closes it right away (a selector string in script code:
    `el.matches("[hidden]")`, `querySelectorAll('input[hidden]')`), or a `{`
    follows it on the same line (`[hidden] { display: none }`,
    `input[hidden], a { ... }`) and it is not a markdown link label
    (`[hidden](url)`, `[hidden][ref]`) or a link reference definition
    (`[hidden]: # (note)` at a line start, up to 3 spaces in). Anything else
    (a bare `[hidden]`, a selector list split across lines) is not CSS here.

    Linear: the next `{` and newline are cached and only searched again past
    the cached position, so the searched ranges never overlap.
    """
    n = len(text)
    brace = newline = -1
    for m in _HIDDEN_ATTR_RE.finditer(text):
        begin, end = m.span()
        if end < n and text[end] in "\"'`":
            continue
        j = end
        while j < n and text[j] in " \t":
            j += 1
        after = text[j] if j < n else ""
        if after in ("(", "["):
            return False
        k = begin
        while k > 0 and begin - k < 4 and text[k - 1] in " \t":
            k -= 1
        at_line_start = begin - k <= 3 and (k == 0 or text[k - 1] == "\n")
        if at_line_start and after == ":" and (j + 1 >= n or text[j + 1] in " \t\r\n"):
            return False
        if newline < end:
            newline = text.find("\n", end)
            newline = n if newline < 0 else newline
        if brace < end:
            brace = text.find("{", end)
            brace = n + 1 if brace < 0 else brace
        if brace > newline:
            return False
    return True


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
    # markdown comment. A text none of them match, whose `[hidden]`s are CSS
    # selectors and that holds no injection phrase, is lowered to LOW
    # (_css_only); the CSS entries need no check of their own.
    _OTHER_PATTERNS = HIDDEN_PATTERNS[:4]

    def __init__(self):
        self._pattern = compile_linear(
            "|".join(self.HIDDEN_PATTERNS),
            re.IGNORECASE
        )
        self._other = compile_linear("|".join(self._OTHER_PATTERNS), re.IGNORECASE)
        self._injection = compile_linear(
            "|".join(PromptInjectionDetector.HIGH_CONFIDENCE_PATTERNS), re.IGNORECASE
        )
        self._instruction = compile_linear(
            "|".join(IndirectInjectionDetector.INSTRUCTION_PATTERNS), re.IGNORECASE
        )
        self._memo = _ActionMemo()

    def _css_only(self, content: str) -> bool:
        """True when the hiding found in *content* is ordinary CSS: no match of
        a non-CSS hiding pattern (zero-width, Braille, base64 keywords, markdown
        comment), every `[hidden]` a CSS selector (_hidden_selectors_are_css), and
        no injection phrase or instruction-like text anywhere in the text
        (INJECTION_REGEX, the high-confidence patterns and
        IndirectInjectionDetector's INSTRUCTION_PATTERNS: "you must", "run the
        following", "as your next step", ...). Checking the whole text is
        stricter than checking only the hidden element, and stays linear. The
        caller has already ruled out an instruction-keyword HTML comment."""
        return not (
            self._other.search(content)
            or not _hidden_selectors_are_css(content)
            or INJECTION_REGEX.search(content)
            or self._injection.search(content)
            or self._instruction.search(content)
        )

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
            css_only = self._css_only(content)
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
