"""A path or command from a log, whatever JSON shape it came in, as the one
text the detectors read. The detectors are imported lazily: they import
``parser.models``, which uses this module."""

from __future__ import annotations

import json
import re
import shlex
from functools import cache
from typing import Any


def strings(value: Any) -> list[str]:
    """Every string in a JSON value, in order (dict keys left out)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    return [s for v in value for s in strings(v)] if isinstance(value, list) else []


@cache
def _patterns() -> tuple[re.Pattern[str], re.Pattern[str]]:
    from agentwatch.detectors.security.privilege import SensitiveDirectoryAccessDetector
    from agentwatch.detectors.security.supply_chain import MaliciousSkillDetector

    return (re.compile("|".join(SensitiveDirectoryAccessDetector.SENSITIVE_DIRS)),
            re.compile("|".join(MaliciousSkillDetector.SENSITIVE_FILE_PATTERNS), re.I))


def path_risk(path: str, write: bool = False) -> int:
    """How bad a path is to the path detectors, so the worst of several can
    stand for them: 5 a secret, 4 a write to agentwatch's own settings, 3 a
    sensitive directory, 2 a name flagged when a skill touches it, 1 a secret by
    name only (a read of a public key or of test material is LOW), else 0."""
    from agentwatch import guard
    from agentwatch.detectors.security.credentials import public_by_name

    from .security_patterns import credential_view, is_credential_like_path, named_test_material

    secret = is_credential_like_path(path)
    if secret and (write or not (public_by_name(path) or named_test_material(path))):
        return 5
    if write and (guard.is_guard_file(path) or guard.is_state_path(path)):
        return 4
    directory, skill_file = _patterns()
    view = credential_view(path)
    if directory.search(view):
        return 3
    return int(secret) or 2 * bool(skill_file.search(view))


def _closed(command: str) -> str:
    """*command* with an open quote or a trailing backslash closed: it would
    take in the next line, or make the readers give up on the whole text."""
    for text in (command, command + "'", command + '"', command.rstrip("\\")):
        try:
            shlex.split(text)
            return text
        except ValueError:
            pass
    return command


def command_text(value: Any) -> str | None:
    """A command that is not a string, as shell text. A list of strings is an
    argv (`bash -lc SCRIPT` keeps its quoting). Any string of several words may
    also be a command of its own, so it gets its own line, as does each string
    in a mixed list or an object; an object's words are joined too (`{"program":
    "cat", "args": [".env"]}`). Without any string: the value as JSON."""
    from .codex import _argv_command

    lines: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            lines.append(v)
        elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            lines.append(_argv_command(v))
            lines.extend(x for x in v if len(x.split(None, 1)) > 1)
        elif isinstance(v, (list, dict)):
            items = v if isinstance(v, list) else list(v.values())
            if isinstance(v, dict) and any(isinstance(x, list) for x in items):
                lines.append(" ".join(
                    s for x in items for s in (x if isinstance(x, list) else [x])
                    if isinstance(s, str)))
            for x in items:
                walk(x)

    walk(value)
    lines = [x for x in dict.fromkeys(lines) if x.strip()]
    if not lines:
        return json.dumps(value, ensure_ascii=False, default=str) if value else None
    if len(lines) > 1:  # a heredoc takes in the lines after it: last
        lines = sorted(map(_closed, lines), key=lambda x: "<<" in x)
    return "\n".join(lines)
