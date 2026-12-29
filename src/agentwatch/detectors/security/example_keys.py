"""Documented example credentials and obvious dummy keys (Sprint 50).

A secret finding whose matched value is exactly a vendor-documented example
credential, or a vendor prefix followed by one repeated character, is
lowered to LOW. Never dropped: the finding, its signal, fingerprint and
dedup key are unchanged. Exact-string matching only, no shell parsing.

The value must be a whole value: the characters right before and right
after it come from fixed allowlists, so an example glued to more key
characters, a dot, a zero-width space or ``%2F`` is not the example.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from agentwatch._regex import compile_linear

from ..base import Severity

# Exact documented example credentials, never real keys. A value that merely
# contains EXAMPLE, or differs in case, keeps its severity.
EXAMPLE_SECRETS = frozenset({
    # AWS, "Configuration and credential file settings in the AWS CLI"
    # (default and user1 profiles) and "Managing access keys for IAM users":
    # https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AKIAI44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
})

# Vendor prefixes a dummy keeps (ghp_xxxx, sk-ant-0000...); longest first.
# An anchored alternation of literals: linear.
_VENDOR_PREFIX = compile_linear(
    r"(?:sk-ant-api03-|sk-or-v1-|sk-ant-|sk-proj-|sk_live_|sk_test_|pk_live_|pk_test_"
    r"|github_pat_|ghp_|gho_|ghs_|glpat-|xox[bpors]-|AKIA|AIza|SG\.|hf_|r8_|pc-|fc-"
    r"|npm_|pypi-|lin_api_|nfp_|sbp_|railway_|vercel_|neondb_|dp\.st\.|key-|sk-)",
    re.IGNORECASE,
)
MIN_DUMMY = 8

# A secret type matched more often than this in one text keeps its severity.
MAX_MATCHES = 64

# What may stand right before and right after a whole value: an allowlist.
VALUE_BEFORE = frozenset(" \t\r\n'\"`=:([{<,;")
VALUE_AFTER = frozenset(" \t\r\n'\"`,;)]}>")


def dummy_secret(value: str) -> bool:
    """*value* is a documented example credential (exact), or a vendor
    prefix followed by one ASCII letter or digit repeated at least MIN_DUMMY
    times (sk-xxxxxxxx, AKIA0000000000000000). No prefix, mixed characters,
    separators and sequences (abcd..., 1234...) are never dummies."""
    if value in EXAMPLE_SECRETS:
        return True
    m = _VENDOR_PREFIX.match(value)
    if not m:
        return False
    body = value[m.end():]
    return (
        len(body) >= MIN_DUMMY
        and body.isascii()
        and body[0].isalnum()
        and body == body[0] * len(body)
    )


def bounded(text: str, start: int, end: int) -> bool:
    """[start, end) is a whole value: the text starts or a VALUE_BEFORE
    character stands before it, and it ends or a VALUE_AFTER one follows."""
    return (start == 0 or text[start - 1] in VALUE_BEFORE) and (
        end >= len(text) or text[end] in VALUE_AFTER
    )


# A key-like run after an example: base64(url) characters. "=" splits runs,
# so NAME=value is two runs. Linear (one pass, no nesting).
_KEY_RUN = compile_linear(r"[A-Za-z0-9+/_-]{16,}")
# How far past the value is looked at: the rest of its line and the next
# line, at most this many characters (bounds the work per match).
LOOKAHEAD = 512


def _real_key_after(text: str, end: int) -> bool:
    """A run of 16+ key characters, with a letter and a digit, that is not
    itself an example or a dummy, in the rest of the value's line or the
    next line: a real key may follow the example (EXAMPLE,<real key>), and
    no other pattern may report it. A plain name (AWS_SECRET_ACCESS_KEY, a
    path without digits) has no digit and does not count."""
    stop = min(len(text), end + LOOKAHEAD)
    nl = text.find("\n", end, stop)
    if nl >= 0:
        nl2 = text.find("\n", nl + 1, stop)
        if nl2 >= 0:
            stop = nl2
    for m in _KEY_RUN.finditer(text, end, stop):
        run = m.group(0)
        if (
            any(c.isdigit() for c in run)
            and any(c.isalpha() for c in run)
            and not dummy_secret(run)
        ):
            return True
    return False


def lowered(text: str, start: int, end: int) -> Severity | None:
    """LOW if text[start:end] is a whole example or dummy value with no
    real-looking key right after it, else None (keep the finding's own
    severity)."""
    if start >= end or not bounded(text, start, end):
        return None
    if not dummy_secret(text[start:end]) or _real_key_after(text, end):
        return None
    return Severity.LOW


_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def rank(severity: Severity) -> int:
    return _RANK[severity]


def capped(default: Severity, cap: Severity | None) -> Severity:
    """*default* lowered to *cap*; never raised."""
    if cap is None or rank(cap) >= rank(default):
        return default
    return cap


def all_lowered(caps: Iterable[Severity | None]) -> Severity | None:
    """The cap for several matches of one secret: None if any keeps."""
    out: Severity | None = None
    for cap in caps:
        if cap is None:
            return None
        if out is None or rank(cap) > rank(out):
            out = cap
    return out
