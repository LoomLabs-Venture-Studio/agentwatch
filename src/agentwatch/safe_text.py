"""Terminal-safe display text from untrusted text (stdlib only).

Text taken from a session log, a config file, a path, a process or a DNS
name can hold ANSI/OSC escape sequences (screen clears, OSC 52 clipboard
writes), CR/BS overprinting, bidi controls and newlines (a fake verdict
line, or a `::stop-commands::` GitHub Actions workflow command). Every text
report runs such fields through `safe_text`; the TUIs use `safe_chars`.

Both use one character rule (`UNSAFE`): C0 controls, DEL, C1 controls, the
Bidi_Control characters, the line/paragraph separators and lone
surrogates. Everything else is kept, including emoji joiners (ZWJ),
variation selectors and tag characters (flag sequences).

Neither redacts nor truncates: callers keep their own redaction and slicing
(sanitise first, then slice). JSON output is not passed through here:
json.dumps escapes C0 controls itself.

`json_loads` is where logs, agent stores and hook payloads are decoded, so a
lone surrogate (hashing or writing it as UTF-8 raises) never gets further.
"""

from __future__ import annotations

import json
import re
from typing import Any

# C0, DEL + C1, Bidi_Control (U+061C, U+200E/F, U+202A-202E, U+2066-2069),
# U+2028/2029 and surrogates (unencodable on any stream).
_CLASS = ("\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029"
          "\u202a-\u202e\u2066-\u2069\ud800-\udfff")
UNSAFE = re.compile(f"[\n{_CLASS}]")
_UNSAFE_BUT_LF = re.compile(f"[{_CLASS}]")
_WORKFLOW = "::"  # a GitHub Actions workflow command starts a line with this


def safe_text(text: object) -> str:
    """*text* as one display line: each `UNSAFE` character (ESC, BEL, CR,
    LF, TAB, BS, C1, DEL, bidi controls, ...) becomes a space and whitespace
    then collapses. A leading ``::`` (after any spaces) gets a ``·`` in
    front, so the field can never start a workflow command line. Clean text
    is returned unchanged."""
    s = str(text)
    if UNSAFE.search(s) is not None:
        s = " ".join(UNSAFE.sub(" ", s).split())  # one C-level pass each
    return "·" + s if s.lstrip().startswith(_WORKFLOW) else s


def safe_chars(text: str, newlines: bool = False) -> str:
    """*text* with each `UNSAFE` character replaced by one space, so its
    length (and any Rich span offsets into it) is unchanged. For the TUIs,
    whose own styling never travels as raw escapes; LF is kept when
    *newlines* (a multi-line widget body)."""
    return (_UNSAFE_BUT_LF if newlines else UNSAFE).sub(" ", text)


# An escaped surrogate pair, a lone surrogate (group 1), or any other escape
# (skipped whole, so the text `\\ud800` is not taken for one).
_ESCAPE = re.compile(
    r"\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|(u[dD][89a-fA-F][0-9a-fA-F]{2})|.)", re.DOTALL)
# Whether a text may hold a lone one: an unpaired half, or `\\ud` (which half is
# text then?). Much cheaper than _ESCAPE on a log full of escaped emoji.
_MAYBE_LONE = re.compile(
    r"\\(?:\\u[dD]|u[dD](?:[89abAB]..(?!\\u[dD][c-fC-F])"
    r"|[c-fC-F]..(?<!\\u[dD][89abAB]..\\u[dD]...)))")


def json_loads(text: str | bytes) -> Any:
    """json.loads for text agentwatch did not write: a lone surrogate or an
    undecodable byte becomes U+FFFD, and JSON nested too deeply is a ValueError
    like any other bad JSON."""
    if isinstance(text, (bytes, bytearray)):
        text = text.decode(json.detect_encoding(text), "replace")
    if ("\\ud" in text or "\\uD" in text) and _MAYBE_LONE.search(text):
        text = _ESCAPE.sub(lambda m: "\\ufffd" if m[1] else m[0], text)
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise ValueError("JSON nested too deeply") from exc
