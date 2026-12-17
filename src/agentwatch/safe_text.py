"""One terminal-safe display line from untrusted text (stdlib only).

Text taken from a session log, a config file, a path, a process or a DNS
name can hold ANSI/OSC escape sequences (screen clears, OSC 52 clipboard
writes), CR/BS overprinting, bidi overrides and newlines (a fake verdict
line, or a `::stop-commands::` GitHub Actions workflow command). Every text
report runs such fields through `safe_text` before printing them.

Unlike `secret_scanner.one_line` this neither redacts nor truncates: callers
keep their own redaction and slicing (sanitise first, then slice). JSON
output is not passed through here: json.dumps escapes C0 controls itself.
"""

from __future__ import annotations


def safe_text(text: object) -> str:
    """*text* as one display line: every non-printable character (C0 and C1
    controls including ESC, BEL, CR, LF, TAB and BS; DEL; format characters
    such as bidi overrides; line/paragraph separators; non-ASCII spaces)
    becomes a space, and then runs of whitespace collapse to one space.
    Text with nothing non-printable is returned unchanged."""
    s = str(text)
    if s.isprintable():
        return s  # the common case: nothing to change
    return " ".join("".join(c if c.isprintable() else " " for c in s).split())
