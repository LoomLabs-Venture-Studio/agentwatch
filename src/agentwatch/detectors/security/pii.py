"""Personal-info patterns for on-request redaction (`scrub`, `audit --pii`).

Same shape as ``_SECRET_PATTERNS``. Compiled case-sensitively: the street
address rule relies on Title Case. Never added to the live scanner (emails
are in every git commit). Checks a regex cannot express live in
``_PII_VALIDATORS`` (True = real), run by ``secret_scanner._is_placeholder``.
"""

from __future__ import annotations

from collections.abc import Callable

from agentwatch._regex import PatternLike, compile_linear

# Not inside a longer word/number run (ids, hashes, timestamps, versions).
# The patterns run on whole logs (scrub, audit --pii), so they are compiled
# linear-time (agentwatch._regex) and written so RE2 takes them: lookarounds
# only at the edges, no backrefs. _END is (?![\w-])(?!\.\d) as one test.
_START = r"(?<![\w+.-])"
_END = r"(?=\Z|[^\w.-]|\.(?:\Z|\D))"

_SUFFIXES = (
    "St|Ave|Rd|Blvd|Dr|Ln|Ct|Way|Pl|Ter|Pkwy|Hwy|Street|Avenue|Road|"
    "Boulevard|Drive|Lane|Court|Place|Terrace|Parkway|Highway"
)

_PII_PATTERNS: list[tuple[PatternLike, str]] = [
    (compile_linear(r"(?<![\w.+%-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w-])"),
     "email"),
    (compile_linear(
        # NANP: area code and exchange start 2-9. The two separators match
        # (555-123-4567, 555.123.4567), spelled out instead of a backref.
        _START + r"(?:\+\d(?:[ -]?\d){9,14}|\([2-9]\d\d\) ?[2-9]\d\d-\d{4}"
        r"|[2-9]\d\d(?:-[2-9]\d\d-|\.[2-9]\d\d\.)\d{4})" + _END
    ), "phone"),
    # Area not 000, 666 or 9xx; group not 00; serial not 0000 (spelled out:
    # [^\D0] is a digit other than 0).
    (compile_linear(
        _START + r"(?:[^\D069]\d\d|0(?:[^\D0]\d|0[^\D0])|6(?:[^\D6]\d|6[^\D6]))"
        r"-(?:[^\D0]\d|0[^\D0])"
        r"-(?:[^\D0]\d{3}|0[^\D0]\d\d|00[^\D0]\d|000[^\D0])" + _END
    ), "us_ssn"),
    # Fixed brand groupings, so a trailing CVV/expiry is not swallowed into
    # the digit run: unseparated 13-19, 4-4-4-4, Amex 4-6-5. Each gap is an
    # optional space/dash on its own, so mixed separators still match.
    # ponytail: separated 19-digit (4-4-4-4-3) cards are missed; add the
    # grouping if they show up.
    (compile_linear(
        _START + r"(?:\d{13,19}|\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}|\d{4}[ -]?\d{6}[ -]?\d{5})"
        + _END
    ), "credit_card"),
    # The word boundary after the suffix is the trailing (?!\w): the unit
    # part starts with "," or " " and its \w+ takes every word char.
    (compile_linear(
        r"(?<![\w.-])\d{1,5} (?:[A-Z][a-z]*\.? ){1,4}(?:" + _SUFFIXES + r")"
        r"(?:,? (?:Apt|Suite|Unit)\.? #?\w+)?(?!\w)"
    ), "street_address"),
]

PII_LABELS = frozenset(label for _, label in _PII_PATTERNS)

_FILE_EXTS = frozenset(
    "png jpg jpeg gif svg webp js ts py json md txt css html".split()
)


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


_NON_DIGIT_RE = compile_linear(r"\D")
_CARD_BRAND_RE = compile_linear(r"4|5[1-5]|2[2-7]|3[47]|6011|65")
_NUMBERED_HOST_RE = compile_linear(r"\d+x\.")


def _real_card(value: str) -> bool:
    digits = _NON_DIGIT_RE.sub("", value)
    return bool(_CARD_BRAND_RE.match(digits)) and _luhn(digits)


def _real_email(value: str) -> bool:
    local, _, domain = value.rpartition("@")
    domain = domain.lower()
    return not (
        local.lower() in {"git", "noreply", "no-reply"}
        # RFC 2606 reserved names: documentation addresses, never a person's.
        or domain in {"example.com", "example.org", "example.net"}
        or domain.rsplit(".", 1)[-1] in {"example", "test", "invalid", "localhost"}
        or "noreply" in domain
        or _NUMBERED_HOST_RE.match(domain)
        or domain.rsplit(".", 1)[-1] in _FILE_EXTS
    )


_PII_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "email": _real_email,
    "credit_card": _real_card,
}
