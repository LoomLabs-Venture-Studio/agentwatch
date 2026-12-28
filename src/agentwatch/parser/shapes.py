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

    from .security_patterns import is_credential_like_path, named_test_material

    secret = is_credential_like_path(path)
    if secret and (write or not (public_by_name(path) or named_test_material(path))):
        return 5
    if write and (guard.is_guard_file(path) or guard.is_state_path(path)):
        return 4
    directory, skill_file = _patterns()
    if directory.search(path):
        return 3
    return int(secret) or 2 * bool(skill_file.search(path))


def _closed(command: str) -> str:
    """*command* with an open quote or a trailing backslash closed: it would
    take in the next line, or make the readers give up on the whole text. One
    pass, whatever the size (shlex.split takes 10 s on a 1 MB word)."""
    pos, end = 0, len(command)
    while m := _QUOTING.search(command, pos):
        pos = m.end()
        if m[0] == "'":
            pos = command.find("'", pos) + 1
            if not pos:
                return command + "'"
        elif m[0] == '"':
            while (q := _IN_DOUBLE.search(command, pos)) and q[0] != '"':
                pos = q.end() + 1
            if q is None:  # a trailing backslash would escape the closing quote
                return (command[:-1] if pos > end else command) + '"'
            pos = q.end()
        else:
            pos += 1
            if pos > end:
                return command + "'"  # the backslash now escapes a quote
    return command


# The keys a program and its arguments come under, side by side in one object.
_PROGRAM_KEYS = ("command", "cmd", "program", "executable")
_ARGS_KEYS = ("args", "arguments", "argv")
# Where an MCP wrapper (`use_mcp_tool`) keeps the inner tool's own input.
_NESTED_KEYS = ("arguments", "Arguments", "args", "input", "params", "parameters")
# Actions of the text editor tool (`{"command": "view", "path": ...}`).
_EDITOR_ACTIONS = frozenset({"view", "create", "str_replace", "insert", "undo_edit"})
_PATH_KEYS = ("path", "file_path", "filePath")

_QUOTING = re.compile(r"[\\'\"]")
_IN_DOUBLE = re.compile(r"[\\\"]")
_SPACE = re.compile(r"\s")
_SPECIAL = re.compile(r"[\s'\"\\;|&()<>#`]")
_OPERATOR = re.compile(r"[|&;()]+|\d*[<>]\S*|[^\s'\"\\;|&()<>#`]+;")
_SCRIPT_FLAG = re.compile(r"-[a-z]*c|-command|/[ck]", re.I)


def _json(value: Any, opening: str) -> Any:
    """A JSON object or list sent as a string (*opening* is its bracket),
    decoded; anything else as is."""
    if isinstance(value, str) and value.lstrip()[:1] == opening:
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            pass
    return value


def _words(value: Any) -> list[str]:
    """The words of an argv: strings, numbers as text, the strings inside a
    nested list or object; booleans and null are left out."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [str(value)]
    if isinstance(value, list):
        return [w for v in value for w in _words(v)]
    return strings(value)


def _quote(word: str, before: str) -> str:
    """An argv word as shell text the detectors read as that one word. A bare
    operator or redirect (`|`, `/tmp;`, `2>&1`) stays one: the server may join the
    words and run them in a shell. For the same reason `$(...)` stays live
    (double quotes), and so do backticks in a word without spaces (with spaces
    they are Markdown in a message). A script after `-c` is only quoted. A word
    with a single quote is double quoted too: the detectors cannot read
    shlex.quote's `'"'"'` (`python -c "open('.env')"`)."""
    if word and (not _SPECIAL.search(word) or _OPERATOR.fullmatch(word)):
        return word
    spaced = _SPACE.search(word)
    live = "$(" in word or "`" in word and not spaced
    if "'" in word or live and not _SCRIPT_FLAG.fullmatch(before):
        return '"' + re.sub(r'["\\`]' if spaced else r'["\\]', r"\\\g<0>", word) + '"'
    return shlex.quote(word)


def _quoted(words: list[str], before: str = "") -> str:
    return " ".join(_quote(w, b) for w, b in zip(words, [before, *words]))


def _base(program: str) -> str:
    return program.replace("\\", "/").rsplit("/", 1)[-1]


def _with_args(program: Any, d: dict) -> Any:
    """*program* and the arguments beside it in *d*, as one shell text, or
    *program* itself when there are none."""
    text = program.rstrip() if isinstance(program, str) else (
        _quoted(_words(program)) if isinstance(program, list)
        and not any(isinstance(x, (list, dict)) for x in program) else command_text(program))
    added = []
    for key in _ARGS_KEYS:
        args = _json(_json(d.get(key), "["), "{")
        if isinstance(args, str):
            added.append(args)
        elif isinstance(args, list):
            words = _words(args)
            if len(words) > 1 and (words[0] == text or key == "argv"
                                   and _base(words[0]) == _base(text or "")):
                words = words[1:]  # execve style: argv[0] is the program again
            last = (text or "").rsplit(None, 1)
            added.append(_quoted(words, last[-1] if last else ""))
    added = [a for a in added if a.strip()]
    return " ".join([_closed(text or ""), *added]) if added else program


def is_editor_action(inp: dict) -> bool:
    """The text editor tool's input (`{"command": "view", "path": ...}`): its
    ``command`` is no program."""
    value = next((inp[k] for k in ("command", "cmd") if inp.get(k)), None)
    return (isinstance(value, str) and value.strip() in _EDITOR_ACTIONS
            and any(inp.get(k) for k in _PATH_KEYS))


def tool_command(inp: Any, *keys: str, _depth: int = 3) -> Any:
    """The command in a tool call's input, for ``Action.command``: the first
    value under *keys* (default ``command``, ``cmd``), with its arguments.

    The rule. No parser knows which MCP tools run a shell, so what is a command
    is decided by its key, never by the tool's name. It is joined with what is
    beside it, in the same object, under ``args``, ``arguments`` or ``argv``:

    - a list is an argv: every word is quoted, the program's text is kept as it
      is (`bash -c` stays two words). A list sent as a JSON string counts too;
    - a string is added as it is;
    - anything else (an object, a number) is other data: not joined;
    - an action of the text editor tool (`view`, `create`, `str_replace`,
      `insert`, `undo_edit`) with a path beside it is not a program: not joined.

    ``program`` and ``executable`` count only with such arguments (they name
    other things too). With no command here, the inner input of an MCP wrapper
    (``arguments``, ``input``, ...: an object, or one as JSON text) is read the
    same way, except an editor action, which is no command there: `view` alone
    would make views of different files look like one repeated call. A command
    without arguments is returned as it was sent."""
    if not isinstance(inp, dict):
        return None
    has_args = any(isinstance(inp.get(k), (str, list)) for k in _ARGS_KEYS)
    keys = keys or ("command", "cmd")
    value = next((inp[k] for k in (keys + _PROGRAM_KEYS if has_args else keys) if inp.get(k)),
                 None)
    if value is None:
        inner = (_json(inp.get(k), "{") for k in (_NESTED_KEYS if _depth else ()))
        return next((c for d in inner if isinstance(d, dict) and not is_editor_action(d)
                     and (c := tool_command(d, _depth=_depth - 1))), None)
    if not has_args or is_editor_action(inp):
        return value
    return _with_args(value, inp)


def command_text(value: Any) -> str | None:
    """A command that is not a string, as shell text. A list of strings and
    numbers is an argv (`bash -lc SCRIPT` keeps its quoting). Any string of
    several words may also be a command of its own, so it gets its own line, as
    does each string in a mixed list or an object; an object's program and
    arguments are joined first, in whatever order they come (`{"args":
    [".env"], "program": "cat"}`), and else its words are. Without any string:
    the value as JSON."""
    from .codex import _argv_command

    lines: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            lines.append(v)
        elif isinstance(v, list) and any(isinstance(x, str) for x in v) and not any(
                isinstance(x, (list, dict)) for x in v):
            argv = _words(v)
            lines.append(_argv_command(argv))
            lines.extend(x for x in argv if len(x.split(None, 1)) > 1)
        elif isinstance(v, (list, dict)):
            items = v if isinstance(v, list) else list(v.values())
            if isinstance(v, dict):
                program = next((v[k] for k in _PROGRAM_KEYS if isinstance(v.get(k), str)), None)
                joined = program and _with_args(program, v)
                if joined != program:
                    lines.append(joined)
                elif any(isinstance(x, list) for x in items):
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
