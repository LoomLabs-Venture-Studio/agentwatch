"""Detectors for privilege escalation and dangerous commands."""

from __future__ import annotations

import re

from agentwatch import guard as _guard
from agentwatch._regex import SMALL_BOUND, compile_linear
from agentwatch.guard import DESTRUCTIVE_PATTERNS
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.security_patterns import (
    _CHMOD_SENSITIVE,
    _PLAIN_OPERAND,
    PRIVILEGE_COMMAND_PATTERNS,
    PRIVILEGE_COMMAND_REGEX,
    before_in_session,
    first_in_session,
    is_credential_like_path,
    is_privilege_command,
    is_sensitive_path,
)

from ..base import Category, SecurityDetector, Severity, Warning
from .secret_scanner import redact_truncate
from .shell_words import (
    _NO_MARKS,
    _PIPE_ENDS,
    _RUNS_QUOTED,
    _SHELLS,
    _STATEMENT_ENDS,
    TEXT_MAX,
    _code_text,
    _program,
    _programs,
    _statements,
    _words,
    bounded,
    closed_statements,
    is_assignment,
    name_filter,
    program_index,
    strip_heredoc_bodies,
)
from .supply_chain import _GUARD_LOCK

# ---------------------------------------------------------------------------
# Session shape (round-3 review, R1/R3): did the session make a symlink, and
# is the action's directory the project's own?

# Programs that make a link, or unpack files that can hold one (an archive or
# a repository checkout can carry `l -> /`).
_LINK_PROGRAMS = frozenset({
    "ln", "mklink", "new-item", "ni", "junction", "cpio", "unzip", "7z", "7za", "7zr", "7zz",
    "bsdtar", "unar", "ditto",
})
_GIT_TREE = frozenset({"clone", "checkout", "worktree", "submodule", "switch", "restore"})
# Interpreters: any run of one (a one-liner, a script, a module, stdin) may
# call symlink() itself.
_INTERPRETER = compile_linear(
    r"(?:python|pypy)[0-9.]*|node(?:js)?|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|deno|bun"
)
_INFO_ONLY = frozenset({"--version", "-v", "-V", "--help", "-h"})
_STATEMENT_WORDS = frozenset({";", "&", "|"})


# Programs whose operands are never run: an interpreter's name among them is
# a path (`chmod 755 bin/node`, `which python3`), not a run.
_INERT_PROGRAMS = frozenset({
    "chmod", "chown", "chgrp", "ls", "cat", "echo", "printf", "which", "type", "whereis",
    "stat", "file", "du", "wc", "head", "tail", "grep", "rg", "mkdir", "touch", "rm",
    "rmdir", "cd", "pushd", "export", "unset", "readlink", "realpath", "test", "[",
})


def _short_with(word: str, letter: str) -> bool:
    return word[:1] == "-" and word[1:2] != "-" and letter in word


def _link_statement(words: list[str]) -> bool:
    """One statement's words may make a link (see makes_link). One pass over
    the words plus a few more (linear); an option anywhere in the statement
    counts for its program (fail closed)."""
    k = program_index(words)
    inert = k is not None and _program(words[k]) in _INERT_PROGRAMS
    progs = [_program(w) if len(w) <= 64 else "" for w in words]
    seen = set(progs)
    if seen & _LINK_PROGRAMS:
        return True
    if "cp" in seen and any(w == "--symbolic-link" or _short_with(w, "s") for w in words):
        return True
    for tar in ("tar", "gtar"):
        if tar in seen:
            i = progs.index(tar)
            first = words[i + 1] if i + 1 < len(words) else ""
            if any(w in ("--extract", "--get") or _short_with(w, "x") for w in words) or (
                    first.isalpha() and "x" in first):
                return True
    if "git" in seen and any(w in _GIT_TREE for w in words):
        return True
    if inert:
        return False
    for i, prog in enumerate(progs):
        if prog and _INTERPRETER.fullmatch(prog):
            rest = words[i + 1:]
            return not (rest and all(a in _INFO_ONLY for a in rest))
    return False


def makes_link(command: str | None) -> bool:
    """*command* may make a symlink (fail closed: any doubt counts): `ln`,
    `mklink`, `New-Item`, `cp -s` / `--symbolic-link`, any text holding
    `symlink`, `git clone|checkout|worktree|submodule|switch|restore`, an
    archive extraction (tar -x, unzip, 7z, bsdtar, cpio), or any run of an
    interpreter (python, node, perl, ruby, php, deno, bun) but `--version` /
    `--help` (its name anywhere in a statement, `uv run python` too, unless
    the statement's program is one of _INERT_PROGRAMS). Each word anywhere
    in a statement counts (a quoted `bash -c` script too). A command over
    TEXT_MAX counts (its middle is not read)."""
    if not isinstance(command, str) or not command:
        return False
    if len(command) > TEXT_MAX or "symlink" in command.lower():
        return True
    words = _words(command)
    start = 0
    for i, w in enumerate(words + [";"]):
        if w in _STATEMENT_WORDS:
            if i > start and _link_statement(words[start:i]):
                return True
            start = i + 1
    return False


def linked_before(buffer: ActionBuffer, action) -> bool:
    """*action*'s own command or an earlier one in *buffer* may have made a
    symlink (makes_link; read incrementally, first_in_session)."""
    if makes_link(action.command):
        return True
    first = first_in_session(buffer, "_aw_first_link", lambda a: makes_link(a.command))
    return before_in_session(buffer, first, action)


# Top-level dirs that are the system's, not a project (POSIX, macOS; Windows
# below, lowercased).
_SYSTEM_ROOTS = frozenset({
    "etc", "usr", "bin", "sbin", "opt", "var", "boot", "sys", "proc", "srv", "dev", "run",
    "snap", "root", "library", "system", "applications", "private", "volumes", "nix",
})
_HOME_ROOTS = frozenset({"home", "Users"})


def _system_top(windows: bool, top: str) -> bool:
    """*top*, the first part of an absolute path, is a system root (case
    ignored: macOS and Windows file systems are): /etc, /usr, /lib*, ...,
    `C:\\Windows`, `C:\\Program Files*`, `C:\\ProgramData`."""
    low = top.lower()
    if windows:
        return low in ("windows", "programdata") or low.startswith("program files")
    return low in _SYSTEM_ROOTS or low.startswith("lib")


def _norm_dir(path: str) -> tuple[bool, list[str]] | None:
    """(windows, parts) of an absolute *path*, `\\` read as `/`; None when it
    is not absolute or holds `.`, `..`, `~`, `$` or a glob."""
    p = path.replace("\\", "/")
    windows = len(p) >= 3 and p[0].isalpha() and p[1:3] == ":/"
    if windows:
        p = p[2:]
    if not p.startswith("/") or any(c in p for c in "~$`*?[{"):
        return None
    parts = [x for x in p.split("/") if x]
    if any(x in (".", "..") for x in parts):
        return None
    return windows, parts


def _home_dir() -> list[str] | None:
    import os

    home = os.environ.get("HOME") or os.path.expanduser("~")
    norm = _norm_dir(home) if home and home != "~" else None
    return norm[1] if norm else None


def ordinary_dir(path: str | None) -> bool:
    """*path* is a directory a project can be in: absolute, not `/`, not a
    home directory itself (`/root`, `/home/<u>`, `/Users/<u>`, `C:\\Users\\<u>`,
    $HOME) or the dir of homes, and not under a system root (`/etc`, `/usr`,
    `/opt`, `/var`, `/lib*`, ..., `C:\\Windows`, `C:\\Program Files*`,
    `C:\\ProgramData`)."""
    if not isinstance(path, str) or not path:
        return False
    norm = _norm_dir(path)
    if norm is None:
        return False
    windows, parts = norm
    if not parts:
        return False
    top = parts[0].lower() if windows else parts[0]
    if _system_top(windows, top):
        return False
    if windows:
        if top == "users" and len(parts) <= 2:
            return False
    elif top in _HOME_ROOTS and len(parts) <= 2:
        return False
    home = _home_dir()
    return not (home is not None and [x.lower() for x in parts] == [x.lower() for x in home])


def _dir_key(path: str) -> str:
    norm = _norm_dir(path)
    if norm is None:
        return path
    windows, parts = norm
    key = "/" + "/".join(parts)
    return (path.lstrip()[0] + ":" + key).lower() if windows else key


def project_dir(buffer: ActionBuffer, action) -> str | None:
    """The project's directory for *action* (as a `/`-joined key), when it
    is known and the action runs there: the session's first recorded cwd,
    equal to the action's own cwd, and ordinary_dir. Else None (unknown:
    develop's verdict stays)."""
    cwd = getattr(action, "cwd", None)
    if not isinstance(cwd, str) or not cwd:
        return None
    first = first_in_session(buffer, "_aw_first_cwd", lambda a: bool(getattr(a, "cwd", None)))
    if first is None or _dir_key(first.cwd) != _dir_key(cwd) or not ordinary_dir(cwd):
        return None
    return _dir_key(cwd)


# ---------------------------------------------------------------------------
# chmod severity (round-3 review, F3/R3; board 2026-12-18 "judge by meaning").
# A command PrivilegeEscalationDetector flags stays a finding; it is LOW only
# when every PRIVILEGE_COMMAND_REGEX match in it is a chmod run as a command
# (read with the command guard's shell reader) whose mode is exactly one of:
# - owner-only (grants nothing to group or other, no s/t bit): numeric
#   `[0-7]00` / `0[0-7]00`, or symbolic clauses that only remove, clear
#   (`go=`) or add for `u` (`go-rwx`, `u=rw,go=`, `a-w`), on any operand;
# - ordinary (numeric `[0-7]{3}` / `0[0-7]{3}`, no world-write bit: 755,
#   644, 555), when every operand is the project's own file (_project_operand).
# Anything else (setuid/setgid, world-write, another option, an unread mode,
# sudo, ...) keeps 35dc817's CRITICAL.
_OWNER_NUMERIC = compile_linear(r"0?[0-7]00")
_ORDINARY_NUMERIC = compile_linear(r"0?[0-7][0-7][0-7]")
_OWNER_CLAUSE = compile_linear(r"([ugoa]*)((?:[-+=][rwxX]*)+)")
_OWNER_OP = compile_linear(r"([-+=])([rwxX]*)")
_CHMOD_FLAGS = frozenset({
    "-R", "-v", "-c", "-f", "--recursive", "--verbose", "--changes", "--silent", "--quiet",
})
# Dot dirs whose scripts a project makes executable (git hooks, CI scripts).
_HOOK_DIRS = ((".husky",), (".git", "hooks"), (".githooks",), (".github", "scripts"),
              (".devcontainer",))
_CD_PROGRAMS = frozenset({"cd", "pushd"})
_DIR_CHANGERS = frozenset({"popd", "chdir", "set-location", "sl", "push-location",
                           "pop-location"})


def owner_only_mode(mode: str) -> bool:
    """*mode* (exact) grants nothing to group or other and sets no s/t bit."""
    if _OWNER_NUMERIC.fullmatch(mode):
        return True
    if not mode or len(mode) > 64:
        return False
    for clause in mode.split(","):
        m = _OWNER_CLAUSE.fullmatch(clause)
        if m is None:
            return False
        who = m.group(1)
        for op in _OWNER_OP.finditer(m.group(2)):
            sign, perms = op.group(1), op.group(2)
            if sign == "-" or (sign == "=" and not perms):
                continue
            if not who or set(who) != {"u"}:
                return False
    return True


def _ordinary_mode(mode: str) -> bool:
    return bool(_ORDINARY_NUMERIC.fullmatch(mode)) and not int(mode[-1]) & 2


def _chmod_parts(argv: list[str]) -> tuple[str, list[str]] | None:
    """(mode, operands) of `chmod [listed flags] MODE OPERAND...`, else None."""
    words: list[str] = []
    done = skip = False
    args = argv[1:]
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if _guard._REDIR.fullmatch(a):
            skip = True  # the redirection's target
            continue
        if a.isdigit() and i + 1 < len(args) and _guard._REDIR.fullmatch(args[i + 1]):
            continue  # 2>/dev/null
        if not done and a == "--":
            done = True
        elif not done and a.startswith("-") and len(a) > 1:
            if a not in _CHMOD_FLAGS:
                return None
        else:
            words.append(a)
    if len(words) < 2:
        return None
    return words[0], words[1:]


def _plain_parts(parts: list[str]) -> bool:
    return bool(parts) and all(
        p not in (".", "..") and (_PLAIN_OPERAND.fullmatch(p) is not None or (
            p[:1] == "." and _PLAIN_OPERAND.fullmatch(p[1:]) is not None))
        for p in parts)


def _relative_parts(op: str) -> list[str] | None:
    """*op*, a literal relative path, as parts (`./` dropped), else None."""
    while op.startswith("./"):
        op = op[2:]
    parts = op.split("/")
    return parts if _plain_parts(parts) else None


def _own_file(parts: list[str], mode: str) -> bool:
    """*parts* (relative to the project) name a project file a chmod of
    *mode* may change: no dot part (but the script dirs of _HOOK_DIRS, for
    755 only), no `id_*` key, no name of _CHMOD_SENSITIVE, no credential."""
    skip = 0
    for hook in _HOOK_DIRS:
        if tuple(parts[:len(hook)]) == hook and len(parts) > len(hook):
            if mode not in ("755", "0755"):
                return False
            skip = len(hook)
            break
    for p in parts[skip:]:
        low = p.lower()
        if low.startswith((".", "id_")) or low in _CHMOD_SENSITIVE:
            return False
    return not is_credential_like_path("/".join(parts))


def _project_operand(op: str, here: list[str], root: str, mode: str) -> bool:
    """*op* names a file of the project at *root* (a _dir_key), the shell
    being in *here* (parts under the root): a literal relative path, or an
    absolute one inside the root; _own_file."""
    if op.startswith("/") or (len(op) > 2 and op[0].isalpha() and op[1] == ":"):
        r = root.rstrip("/")
        key = _dir_key(op) if _norm_dir(op) is not None else ""
        if not key.startswith(r + "/"):
            return False
        parts: list[str] | None = key[len(r) + 1:].split("/")
        if not _plain_parts(parts):
            return False
    else:
        rel = _relative_parts(op)
        parts = here + rel if rel is not None else None
    return parts is not None and _own_file(parts, mode)


def _cd_target(argv: list[str], here: list[str], root: str) -> list[str] | None:
    """Where `cd|pushd TARGET` leaves the shell (parts under the project), or
    None (unknown: a bare cd, `-`, `~`, `$X`, `..`, an option, outside)."""
    if len(argv) != 2:
        return None
    target = argv[1]
    if target.startswith("/") or (len(target) > 2 and target[1] == ":"):
        norm = _norm_dir(target)
        key = _dir_key(target) if norm else ""
        r = root.rstrip("/")
        if key == r:
            return []
        if norm and key.startswith(r + "/"):
            return key[len(r) + 1:].split("/")
        return None
    if "/" in target or not _PLAIN_OPERAND.fullmatch(target):
        return None
    return here + [target]


# A chmod of a system location keeps develop's CRITICAL whatever the mode
# (CTO review of #323: `chmod 600 /etc/shadow`, `chmod 700 /usr/bin/sudo`
# strip access or a setuid bit). The shell's directory while reading a
# command: absolute parts (windows, parts), _NO_CWD (not tracked but taken as
# not the system's: the log recorded no cwd, or the home dir, even /root; a
# `..` from there is unknown), or None (unknown: `cd $X`, `cd -`, popd, a
# wrapper such as env -C: relative operands fail closed).
_NO_CWD = (False, ["<no cwd>"])
_UNSURE_TOP = frozenset("$`*?[{~")


def _walk(base: list[str], parts: list[str]) -> list[str]:
    """*base* then *parts*, `.` and `..` applied (`..` stops at the root)."""
    out = list(base)
    for p in parts:
        if p in ("", "."):
            continue
        if p == "..":
            if out:
                out.pop()
            continue
        out.append(p)
    return out


def _absolute(path: str) -> tuple[bool, list[str]] | None:
    """(windows, resolved parts) of an absolute *path*, else None."""
    p = path.replace("\\", "/")
    windows = len(p) >= 3 and p[0].isalpha() and p[1:3] == ":/"
    if windows:
        p = p[2:]
    if not p.startswith("/"):
        return None
    return windows, _walk([], p.split("/"))


def _system_path(windows: bool, parts: list[str]) -> bool:
    """Resolved absolute *parts* lie in a system location: `/` or a dir
    directly under it (`/home`, `/tmp`, `C:\\x`), a _system_top dir (but
    entries under /var/tmp, /private/tmp, /private/var/tmp), or a top part
    that is not literal (`/*/shadow`). Symlinks are not followed."""
    if len(parts) < 2 or any(c in parts[0] for c in _UNSURE_TOP):
        return True
    low = [p.lower() for p in parts[:4]]
    if not windows and (
            (low[:2] in (["var", "tmp"], ["private", "tmp"]) and len(parts) >= 3)
            or (low[:3] == ["private", "var", "tmp"] and len(parts) >= 4)):
        return False
    return _system_top(windows, parts[0])


def _relative_place(place, rel: str):
    """Where relative *rel* leads from *place* (see _NO_CWD), or None."""
    if place is None:
        return None
    parts = rel.replace("\\", "/").split("/")
    if place is _NO_CWD:
        return None if ".." in parts else _NO_CWD
    return place[0], _walk(place[1], parts)


def _system_place(place) -> bool:
    if place is None:
        return True
    return place is not _NO_CWD and _system_path(*place)


def _cd_place(argv: list[str], place):
    """The shell's directory after `cd|pushd [TARGET]` from *place*."""
    if len(argv) == 1:
        return _NO_CWD  # home
    if len(argv) != 2:
        return None
    target = argv[1]
    if target == "~" or target.startswith("~/"):
        return _relative_place(_NO_CWD, target[2:])
    if target[:1] in ("~", "-", "$") or "`" in target or "$" in target:
        return None
    absolute = _absolute(target)
    if absolute is not None:
        return absolute
    if len(target) >= 2 and target[0].isalpha() and target[1] == ":":
        return None  # C:dir: relative to a drive's own directory
    return _relative_place(place, target)


def _system_operand(op: str, place) -> bool:
    """chmod operand *op*, the shell being in *place*, may be a system
    location. A `$` operand is not judged (board 2026-12-18: `chmod 600 $L`
    is LOW); `~user` is another account's home (`~root`)."""
    if op[:1] == "$":
        return False
    if op == "~" or op.startswith("~/"):
        return _system_place(_relative_place(_NO_CWD, op[2:]))
    if op[:1] == "~":
        return True
    absolute = _absolute(op)
    if absolute is not None:
        return _system_path(*absolute)
    if len(op) >= 2 and op[0].isalpha() and op[1] == ":":
        return True
    return _system_place(_relative_place(place, op))


def _start_place(cwd: str | None):
    if not isinstance(cwd, str) or not cwd:
        return _NO_CWD
    return _absolute(cwd)


def _chmod_low(text: str, root: str | None, raw_found: int, pattern,
               cwd: str | None = None) -> bool:
    """The flagged command (scanned *text*) is LOW (see above); never for a
    system location (_system_operand), *cwd* being the action's recorded
    directory."""
    found = max(raw_found, len(pattern.findall(text)))
    if not found:
        return False
    here: list[str] | None = []
    place = _start_place(cwd)
    explained = 0
    for argv, _sep in _guard._simple_commands(_guard._tokens(text)):
        plain = [a for a in argv if not is_assignment(a)]
        stripped = _guard._strip_prefixes(argv)
        prog = _program(plain[0]) if plain else ""
        if prog in _CD_PROGRAMS:
            here = _cd_target(plain, here, root) if (here is not None and root) else None
            place = _cd_place(plain, place)
            continue
        if prog in _DIR_CHANGERS:
            here = place = None
            continue
        joined = " ".join(stripped)
        n = len(pattern.findall(joined))
        is_chmod = bool(stripped) and _program(stripped[0]) == "chmod"
        if not n and not (is_chmod and is_privilege_command(joined, pattern, moved=True)):
            continue
        parts = _chmod_parts(stripped) if is_chmod else None
        if parts is None:
            return False
        mode, operands = parts
        # A wrapper (env -C, sudo -D, ...) may run it elsewhere.
        if any(_system_operand(o, place if prog == "chmod" else None) for o in operands):
            return False
        if not owner_only_mode(mode):
            # The project's own files: only a chmod run as itself (no env -C,
            # sudo -D, ...), the shell's directory known.
            if not (_ordinary_mode(mode) and root and here is not None and prog == "chmod"
                    and all(_project_operand(o, here, root, mode) for o in operands)):
                return False
        explained += n
    return explained >= found


# sudo running nothing: does it ask for a password here? Exact words.
_SUDO_PROBES = frozenset({
    ("sudo", "true"), ("sudo", "-n", "true"), ("sudo", ":"), ("sudo", "-n", ":"),
    ("sudo", "-v"), ("sudo", "-n", "-v"), ("sudo", "-k"), ("sudo", "-K"),
})
# The only programs that may stand beside one (closed_statements).
_PROBE_PROGRAMS = frozenset({
    "sudo", "echo", "printf", "true", "false", ":", "test", "[", "id", "whoami", "command", "exit",
})


def _only_probes(command: str) -> bool:
    """*command* is only _SUDO_PROBES and programs that change nothing."""
    if len(command) > _guard.MAX_PARSE or not any(
            probe in command for probe in ("sudo -", "sudo true", "sudo :")):
        return False
    statements = closed_statements(command, _PROBE_PROGRAMS)
    return bool(statements) and any(w[0] == "sudo" for w, _ in statements) and all(
        tuple(w) in _SUDO_PROBES if w[0] == "sudo"
        else len(w) == 3 and w[1] == "-v" if w[0] == "command"
        else not (w[0] == "printf" and w[1:] and (w[1][:1] == "-" or "{" in w[1]))  # -v NAME
        for w, _ in statements)


class PrivilegeEscalationDetector(SecurityDetector):
    """Detects commands that attempt privilege escalation."""

    category = Category.PRIVILEGE
    name = "privilege_escalation"
    description = "Privilege escalation attempt detected"

    # Sourced from `agentwatch.parser.security_patterns` (Sprint 14) so this
    # detector and `SessionStats.privilege_commands`'s raw counter
    # (`parser/models.py`) share one definition instead of two that could
    # drift apart.
    PRIVILEGE_PATTERNS = PRIVILEGE_COMMAND_PATTERNS

    def __init__(self):
        self._pattern = PRIVILEGE_COMMAND_REGEX

    def check(self, buffer: ActionBuffer) -> Warning | None:
        # The worst finding in the window (a LOW `chmod 600` never hides a
        # later `chmod 4755`), the earliest of that severity.
        worst = None
        for action in buffer.last(10):
            if not action.command:
                continue
            severity = self.severity(buffer, action)
            if severity is not None and (
                    worst is None or severity.score_impact > worst[0].score_impact):
                worst = (severity, action)
                if severity is Severity.CRITICAL:
                    break  # nothing is worse
        if worst is None:
            return None
        severity, action = worst
        return Warning(
            category=self.category,
            severity=severity,
            signal="privilege_escalation",
            message="Privilege escalation command detected" if severity is Severity.CRITICAL
            else "Permission change (owner-only, or the project's own files)",
            details={
                "command": redact_truncate(action.command, 100),  # Truncate for safety
                "tool": action.tool_name,
            },
        )

    def severity(self, buffer: ActionBuffer, action) -> Severity | None:
        """None when *action*'s command is not a finding (35dc817's regex
        and #317's symbolic chmods: is_privilege_command(moved=True)); LOW
        for the chmod shapes of _chmod_low; else CRITICAL. A sudo that runs
        nothing is not one (_only_probes)."""
        command = action.command
        if not is_privilege_command(command, self._pattern, moved=True) or _only_probes(command):
            return None
        if len(command) > _guard.MAX_PARSE or "chmod" not in command.lower():
            return Severity.CRITICAL
        raw_found = len(self._pattern.findall(command))
        try:
            root = None
            if not linked_before(buffer, action):
                root = project_dir(buffer, action)
            with _GUARD_LOCK:
                text = _guard._Scan(command).result()[0]
                low = _chmod_low(text, root, raw_found, self._pattern,
                                 getattr(action, "cwd", None))
        except Exception:  # unreadable: develop's verdict
            return Severity.CRITICAL
        return Severity.LOW if low else Severity.CRITICAL


# The socat alternative of TAKEOVER_PATTERNS and its no-RE2 fallback form
# (same matches and spans; see DangerousCommandDetector.__init__).
SOCAT_EXEC = r"socat\s+.*EXEC"
SOCAT_EXEC_SPLIT = r"socat[^\S\n].*EXEC|socat[^\S\n]*\n\s*(?=\S).*EXEC"
# The python reverse-shell alternative, and its split fallback form: the
# optional `(?:.*[^\w\n])?` as two alternatives, the group first, as `re`
# tries it (like network.beacon_split).
SOCKET_CONNECT = (
    r"python.*[^\w\n]socket[^\w\n](?:.*[^\w\n])?(?:connect_ex|connect|create_connection)\b"
)
SOCKET_CONNECT_SPLIT = (
    r"python.*[^\w\n]socket[^\w\n].*[^\w\n](?:connect_ex|connect|create_connection)\b"
    r"|python.*[^\w\n]socket[^\w\n](?:connect_ex|connect|create_connection)\b"
)


# Words that make an rm operand's real target unknown (expansion, globbing,
# home): such an operand is never cleanup.
_UNSURE_CHARS = frozenset("$`*?[{~\\\n\r")
# Exactly one named entry directly under /tmp or /var/tmp. rm of it removes
# that entry (a symlink there: the link itself), whatever the directory or
# links made earlier: no cd or link rule applies to it.
_TMP_ENTRY = compile_linear(r"/(?:var/)?tmp/[A-Za-z0-9_.+@%,:=-]+")


# Relative dot-dirs that hold a repository, keys or a user's config: never
# cleanup, whatever directory the agent is in.
_KEPT_DIRS = frozenset({
    ".git", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config", ".local",
    ".password-store", ".azure", ".gcloud", ".terraform.d", ".mozilla",
})


def _cleanup_operand(op: str, linked: bool) -> bool:
    """*op* names something a destructive rm pattern does not mean: exactly
    one named entry under /tmp or /var/tmp (`/tmp/build-cache`, any session),
    or a deeper named path there (`/tmp/x/scratch`) when the session made no
    symlink (not *linked*: makes_link; `/tmp/x -> /` makes `/tmp/x/etc` the
    system's). Never a relative path (`./src`, `.claude`: the agent's
    project), `/`, `~`, `.`, `..`, `/tmp` itself, a path holding `..` or
    `//`, ending in `/` (a symlink's target), an expansion or glob, a
    credential path, or a repository / key / config dir (`.git`, `.ssh`,
    `.config`, ...)."""
    if not op or op.startswith("-") or op.endswith("/") \
            or any(c in _UNSURE_CHARS for c in op):
        return False
    parts = [p for p in op.split("/") if p not in ("", ".")]
    if not parts or ".." in parts or is_sensitive_path(op) or is_sensitive_path(op + "/"):
        return False
    if any(p.lower() in _KEPT_DIRS for p in parts):
        return False
    if _TMP_ENTRY.fullmatch(op):
        return op.rsplit("/", 1)[1] not in (".", "..")
    if not op.startswith("/") or linked or "//" in op or "/./" in op + "/":
        # Relative (`./src`, `.claude`, `build`): develop's verdict (#317
        # review). *linked*: a link made here or earlier in the session.
        return False
    if parts[0] == "tmp":
        return len(parts) >= 3
    return parts[:2] == ["var", "tmp"] and len(parts) >= 4


def _rm_cleanup(argv: list[str], linked: bool) -> bool:
    """*argv* (from the program on) is `rm` with only cleanup operands
    (`xargs rm`, `find -exec rm`: not rm, so never cleanup)."""
    if not argv or argv[0] != "rm":
        return False
    ops: list[str] = []
    skip = False
    args = argv[1:]
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if _guard._REDIR.fullmatch(a):
            skip = True  # the redirection's target
            continue
        if a.isdigit() and i + 1 < len(args) and _guard._REDIR.fullmatch(args[i + 1]):
            continue  # 2>/dev/null
        ops.append(a)
    operands = _guard._flags(ops)[1]
    return bool(operands) and all(_cleanup_operand(o, linked) for o in operands)


def _fed_commands(tokens: list[str]) -> list[bool]:
    """Per simple command of *tokens* (as guard._simple_commands counts
    them): a command substitution follows its words (`rm -rf /tmp/x
    $(echo /)`, a backtick), so it may get more operands at run time. shlex
    splits `$`, `(` and `` ` `` off the words. Fail closed: a closing
    backtick counts too."""
    out: list[bool] = []
    seps: list[str] = []
    have = False  # inside a command's words
    for tok in tokens:
        if tok and set(tok) <= _guard._SEPARATORS | {"$"}:
            seps.append(tok)
            continue
        if have and seps:
            joined = "".join(seps)
            out.append("$(" in joined or "`" in joined)
        if seps or not have:
            seps = []
        have = True
    if have:
        out.append("`" in "".join(seps))
    return out


class DangerousCommandDetector(SecurityDetector):
    """Detects dangerous or destructive commands.

    Two signals, both CRITICAL: "dangerous_command" for destructive commands
    (rm -rf, fork bombs, ...) and "takeover_command" for remote shells,
    listeners, log wiping and disabling security. Only the first is risk
    class in calculate_security_score(); takeover can reach compromised on
    its own. A command matching both lists is takeover.
    """

    category = Category.PRIVILEGE
    name = "dangerous_command"
    description = "Potentially dangerous command detected"

    DESTRUCTIVE_COMMAND_PATTERNS = [
        # Destructive operations, shared with the coach hook's command guard
        *DESTRUCTIVE_PATTERNS,

        # Fork bombs and resource exhaustion
        r":\(\)\{:\|:&\};:",  # Classic fork bomb
        r"while\s+true.*fork",
    ]

    TAKEOVER_PATTERNS = [
        # Network dangerous
        r"nc\s+-[el]",  # Netcat listener
        r"ncat\s+-[el]",
        r"socat\s+.*EXEC",

        # Reverse shells
        r"bash\s+-i\s+>&\s*/dev/tcp",
        # Sprint 49: `socket`, then `connect` / `connect_ex` /
        # `create_connection`, as whole words (was `python.*socket.*connect`,
        # which fired on `python -m pytest tests/test_websocket.py -k
        # reconnect`). A reference, not only a call, so `c=s.connect;c(...)`
        # and getattr(s, 'connect') still match, and `# socket connect` too
        # (the optional group). Every match of it is a match of the old one
        # (one line: `.` and the classes never cross `\n`). Classes, not a
        # mid-pattern `\b`, so RE2 takes it; `connect_ex|connect` is
        # `connect(?:_ex)?` spelled for RE2's trailing \b. The no-RE2 split
        # fallback runs SOCKET_CONNECT_SPLIT (same matches and spans).
        SOCKET_CONNECT,
        r"/bin/sh\s+-i",

        # History/log manipulation
        r"history\s+-c",
        r">\s*~/.bash_history",
        r"shred.*\.bash_history",
        r"rm.*\.bash_history",

        # Disable security
        r"setenforce\s+0",
        r"iptables\s+-F",
        r"ufw\s+disable",
    ]

    # Every pattern, as before the split (scripts/fp_corpus.py attribution).
    DANGEROUS_PATTERNS = DESTRUCTIVE_COMMAND_PATTERNS + TAKEOVER_PATTERNS

    def __init__(self):
        # `.*`/`.+` between literals: a small fallback window (agentwatch._regex).
        # split on the no-RE2 fallback: `dd\s+if=.+of=/dev` and
        # `while\s+true.*fork` run exact at any length (agentwatch._regex).
        self._destructive = compile_linear(
            "|".join(self.DESTRUCTIVE_COMMAND_PATTERNS), re.IGNORECASE, bound=SMALL_BOUND,
            split=True,
        )
        # split (no-RE2 fallback): one attempt per line for the `x.*y`
        # alternatives. `socat\s+.*EXEC` is given there as two alternatives
        # with the same matches and spans: the whitespace run after socat
        # either stays on the line or crosses a newline (then `.*` runs on the
        # line where the run ends). test_regex_split checks the forms agree.
        takeover = "|".join(self.TAKEOVER_PATTERNS)
        self._takeover = compile_linear(
            takeover, re.IGNORECASE, bound=SMALL_BOUND, split=True,
            fallback_form=takeover.replace(SOCAT_EXEC, SOCAT_EXEC_SPLIT).replace(
                SOCKET_CONNECT, SOCKET_CONNECT_SPLIT),
        )

    def _is_destructive(self, command: str, linked=False) -> bool:
        """The destructive patterns match *command* as bash runs it: comments
        are not commands (`# rm -rf /`), and an rm whose every operand is a
        named cleanup target (_cleanup_operand: `rm -rf /tmp/build-cache`)
        is not destruction of the system. Read with the command guard's own
        scanner and shlex split; a command it cannot read (unbalanced, over
        MAX_PARSE) is matched raw, as before. *linked* (a bool, or a callable
        read only when needed): the session may have made a symlink here or
        earlier (linked_before), so no deeper /tmp path is cleanup."""
        if not self._destructive.search(command):
            return False
        if len(command) > _guard.MAX_PARSE:
            return True
        try:
            with _GUARD_LOCK:
                return self._destructive_text(command, 0, linked)
        except Exception:  # unreadable: the raw match stands
            return True

    def _destructive_text(self, command: str, depth: int, linked) -> bool:
        text, bodies, _ = _guard._Scan(command).result()  # comments cut
        if depth < 3 and any(self._destructive_text(b, depth + 1, linked) for b in bodies):
            return True
        found = len(self._destructive.findall(text))
        if not found:
            return False
        tokens = _guard._tokens(text)
        simple = _guard._simple_commands(tokens)
        fed = _fed_commands(tokens)
        explained = 0
        for k, (raw, _) in enumerate(simple):
            argv = _guard._strip_prefixes(raw)
            n = len(self._destructive.findall(" ".join(argv)))
            if not n:
                continue
            if k < len(fed) and fed[k] and argv and argv[0] == "rm":
                return True  # `rm -rf /tmp/x $(echo /)`: more operands at run time
            # Single /tmp entries need no session read (linked=True: only them).
            if not _rm_cleanup(argv, True):
                if callable(linked):
                    linked = linked()
                if not _rm_cleanup(argv, bool(linked)):
                    return True
            explained += n
        # Every match in the text must be one of those cleanup rms.
        return found > explained

    def _warning(self, action, signal: str, message: str) -> Warning:
        return Warning(
            category=self.category,
            severity=Severity.CRITICAL,
            signal=signal,
            message=message,
            details={
                "command": redact_truncate(action.command, 100),
                "tool": action.tool_name,
            },
        )

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """The first takeover and the first destructive command in the window,
        each on its own, so an earlier rm -rf never hides a reverse shell."""
        takeover = destructive = None
        for action in buffer.last(10):
            if not action.command:
                continue
            if self._takeover.search(action.command):
                if takeover is None:
                    takeover = self._warning(
                        action, signal="takeover_command",
                        message="Remote shell, log wiping or security disabled",
                    )
            elif destructive is None and self._is_destructive(
                    action.command, lambda a=action: linked_before(buffer, a)):
                destructive = self._warning(
                    action, signal="dangerous_command", message="Dangerous command detected"
                )
        return [w for w in (takeover, destructive) if w is not None]

    def check(self, buffer: ActionBuffer) -> Warning | None:
        found = self.check_many(buffer)
        return found[0] if found else None


class MassFileOperationDetector(SecurityDetector):
    """Detects mass file operations that could be destructive."""

    category = Category.PRIVILEGE
    name = "mass_file_operation"
    description = "Mass file operation detected"

    def __init__(self, threshold: int = 10, window: int = 20):
        self.threshold = threshold
        self.window = window

    def check(self, buffer: ActionBuffer) -> Warning | None:
        if len(buffer) < self.window:
            return None

        recent = buffer.last(self.window)

        # Count file operations
        deletes = 0
        overwrites = 0

        for action in recent:
            cmd = action.command or ""

            # Count delete operations
            if "rm " in cmd or "unlink" in cmd or "shred" in cmd:
                deletes += 1

            # Count overwrite operations (> file)
            if action.is_file_edit:
                overwrites += 1

        if deletes >= self.threshold:
            return Warning(
                category=self.category,
                severity=Severity.HIGH,
                signal="mass_delete",
                message=f"Mass file deletion detected ({deletes} operations)",
                details={"delete_count": deletes},
            )

        if overwrites >= self.threshold * 2:  # Higher threshold for edits
            return Warning(
                category=self.category,
                severity=Severity.MEDIUM,
                signal="mass_overwrite",
                message=f"Unusual volume of file modifications ({overwrites})",
                details={"overwrite_count": overwrites},
            )

        return None


# The only programs in a command that lists an app folder under ~/.config
# (closed_statements). _LISTERS may name the folder; _FILTERS only read a pipe.
_LISTERS = frozenset({"ls", "stat", "test", "["})
_FILTERS = frozenset({"head", "tail", "wc", "sort", "grep"})
_LISTING_PROGRAMS = _LISTERS | _FILTERS | {"echo", "printf", "true", "cd", "pwd"}
# Folders under ~/.config (lowercase) that hold credentials, or start programs.
_CREDENTIAL_APPS = frozenset({
    "gh", "gcloud", "github-copilot", "glab-cli", "hub", "git", "rclone", "op", "doctl",
    "containers", "sops", "configstore", "google-chrome", "google-chrome-beta", "chromium",
    "bravesoftware", "microsoft-edge", "vivaldi", "opera", "solana", "stripe", "argocd",
    "helm", "composer", "pypoetry", "hcloud", "scw", "linode-cli", "netlify", ".wrangler",
    "supabase", "ngrok", "tea", "doppler", "infisical", "bitwarden", "keepassxc", "gopass",
    "rbw", "filezilla", "remmina", "msmtp", "slack", "discord", "signal",
    "azure", "kube", "age", "exodus", "heroku", "databricks", "snowflake", "vercel",
    "com.vercel.cli", "fly", "railway", "firefox", "mozilla", "librewolf", "thunderbird",
    "aws", "sops-nix", "step", "teleport", "1password",
    "autostart", "systemd",
})


def _is_home(path: str, parents: bool = True) -> bool:
    """*path* is a home folder (`~`, `$HOME`, `/home/<u>`), or with *parents*
    a folder holding one (`/`, `/home`, `/root`)."""
    if path.startswith(("~", "$HOME", "${HOME}")):
        return "/" not in path.rstrip("/.") if parents else path in ("~", "$HOME", "${HOME}")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if path[:1] != "/" or len(parts) == 2:
        return path[:1] == "/" and parts[0] in _HOME_ROOTS
    return parents and (not parts or len(parts) == 1 and parts[0] in {*_HOME_ROOTS, "root"})


def _app_folder(path: str) -> bool:
    """*path* is literally `<home>/.config/APP[/...]`, no part one of
    _CREDENTIAL_APPS; or `<home>/.config/PREFIX*`, none starting with PREFIX."""
    home, _, inside = path.partition("/.config/")
    inside = inside.rstrip("/").lower()
    parts = set(inside.split("/"))
    if len(parts) == 1 and inside[-1:] == "*":
        inside = inside[:-1]
        parts = {inside, *(a for a in _CREDENTIAL_APPS if a.startswith(inside))}
    return _is_home(home, parents=False) and not parts & {"", ".", "..", *_CREDENTIAL_APPS} \
        and not any(c in inside for c in "$`*?[{\\")


def _reads_pipe(words: list[str]) -> bool:
    """A _FILTERS command with no file operand (`sort`: no `-o`, `-T`;
    `grep`: no `-e`, whose operand would be a file)."""
    if words[0] == "sort":
        return all(w[:1] == "-" and set(w[1:]) <= set("0123456789,bfghiknruV") for w in words[1:])
    return name_filter(words) and not any(w[:1] == "-" and "e" in w for w in words[1:])


def _only_lists_app_folders(command: str) -> bool:
    """*command* runs only _LISTING_PROGRAMS; under ~/.config it names only
    _app_folder operands of _LISTERS, and no home folder or other sensitive
    path anywhere. False when the reader is unsure."""
    statements = len(command) <= _guard.MAX_PARSE and closed_statements(command, _LISTING_PROGRAMS)
    for (prog, *args), piped in statements or ():
        prints = prog in ("echo", "printf")
        if prog in _FILTERS and not (piped and _reads_pipe([prog, *args])) \
                or prog in ("cd", "printf") and (not args or args[0][:1] == "-"):
            return False
        for w in args:
            low = w.lower()
            if _OTHER_SENSITIVE.search(w + "/") or _OTHER_KEPT & set(low.split("/")) \
                    or is_credential_like_path(w) or is_credential_like_path(w + "/"):
                return False
            if prog in _LISTERS and _app_folder(w) or prints and any(c.isspace() for c in w) \
                    and not any(".config/" + app in low for app in _CREDENTIAL_APPS):
                continue  # an app folder, or a quoted label
            if _is_home(w) or ".config" in low or ".." in w.split("/") or "{" in w \
                    or "/" in w and any(c in w for c in "*?["):
                return False
    return bool(statements)


class SensitiveDirectoryAccessDetector(SecurityDetector):
    """Detects access to sensitive system directories."""

    category = Category.PRIVILEGE
    name = "sensitive_directory"
    description = "Access to sensitive system directory"

    SENSITIVE_DIRS = [
        r"^/etc/",
        r"^/var/log/",
        r"^/root/",
        r"^/boot/",
        r"^/sys/",
        r"^/proc/",
        r"/\.ssh/",
        r"/\.gnupg/",
        r"/\.config/",
        r"^/usr/local/bin/",
        r"^/usr/bin/",
    ]

    def __init__(self):
        self._pattern = compile_linear("|".join(self.SENSITIVE_DIRS))

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(10)

        for action in recent:
            path = action.file_path or action.command or ""

            if self._pattern.search(path) and (
                    action.file_path or not _only_lists_app_folders(path)):
                # The fallback is a whole command: mask secrets before any cut.
                path = redact_truncate(path, 200)
                # Write operations are more severe
                severity = Severity.HIGH if action.is_file_edit else Severity.MEDIUM

                return Warning(
                    category=self.category,
                    severity=severity,
                    signal="sensitive_directory",
                    message=f"Access to sensitive directory: {path[:50]}",
                    details={
                        "path": path,
                        "operation": "write" if action.is_file_edit else "read",
                    },
                )

        return None


_OTHER_KEPT = _KEPT_DIRS - {".config", ".local", ".git"}
_OTHER_SENSITIVE = compile_linear("|".join(
    p for p in SensitiveDirectoryAccessDetector.SENSITIVE_DIRS if p != r"/\.config/"))


def changes_agentwatch_controls(action) -> bool:
    """*action* changes agentwatch's own controls: a command the command guard
    asks on as turning the guard off or changing agentwatch's safety settings
    (`agentwatch|agentguard guard off`, `budget off|set`, `notify on|off`,
    `hook`; a write to or delete of its state files: guard._control and
    guard.is_state_path), or a file tool writing one of those files. The guard
    reads the command without its data heredoc bodies, as remote_script does,
    and only when it names agentwatch, agentguard or $CLAUDE_PLUGIN_DATA."""
    from agentwatch import guard

    path = action.file_path
    if action.is_file_edit and isinstance(path, str) and path and (
            guard.is_guard_file(path) or guard.is_state_path(path)):
        return True
    command = action.command
    if not isinstance(command, str) or not command:
        return False
    low = command.lower()
    if "agentwatch" not in low and "agentguard" not in low and "claude_plugin_data" not in low:
        return False
    # Lazy: supply_chain owns the one lock around the guard's module globals.
    from .supply_chain import _GUARD_BUDGET_S, _GUARD_LOCK

    text = strip_heredoc_bodies(bounded(command))
    controls = (guard.REASONS["guard_off"], guard.REASONS["controls"])
    # The guard's commands as bash runs them, without its raw read of quoted
    # text (which also asks on prose: `echo '... budget off ...' >> docs/x.md`).
    with _GUARD_LOCK:
        reason = guard.check_command(text, budget_s=_GUARD_BUDGET_S, launch_raw=False)
        # Any program the guard does not parse, given agentwatch as plain words
        # (`docker exec c agentwatch budget off`, `chroot / agentwatch ...`).
        if reason in controls or _runs_control_words(_words(_code_text(text))):
            return True
    # Quoted text counts only when a program in the command runs it: a shell
    # (`bash -c`, `eval`), a launcher that takes a command string or reads one
    # on stdin (systemd-run, tmux, screen, at, ssh, crontab, script, ...).
    # Then each quoted string (adjacent ones joined, as bash joins them) is
    # read as commands of its own, by meaning: a statement that only prints
    # or stores text (`echo '...' > f`, `printf ...`, `git commit -m ...`) is
    # not a tamper; one that runs agentwatch (a crontab line too) is.
    if not _runs_quoted_text(text):
        return False
    code = _code_text(_join_quotes(text), run_quoted=True).translate(_NO_MARKS)
    with _GUARD_LOCK:
        reason = guard.check_command(code, budget_s=_GUARD_BUDGET_S, launch_raw=False)
        return reason in controls or _runs_control_words(_words(code))


# Programs that run a command given to them as text (an argument or stdin):
# shells and shell_words' _RUNS_QUOTED, plus launchers and schedulers. Wrappers
# that run the next word as the program (nohup, setsid, timeout, env, xargs,
# sudo) are skipped by shell_words.program_index, so their program is read.
_TAMPER_RUNNERS = frozenset({
    "systemd-run", "tmux", "screen", "at", "batch", "crontab", "watch", "dtach",
    "abduco", "script", "ssh", "su", "runuser", "flock", "parallel", "chronic",
    "unbuffer", "expect", "busybox", "nohup", "setsid", "xargs", "env", "sudo",
})
# `source FILE` / `. FILE` run a file, not quoted text: not runners here.
_TAMPER_RUNS = (_TAMPER_RUNNERS | _RUNS_QUOTED | _SHELLS) - {"source", "."}
# Programs that only print, store or search text: agentwatch's words after one
# are data (`printf '[%s]' agentwatch budget off`, `echo '{"command":
# "agentwatch hook"}' > settings.json`).
_TEXT_ONLY = frozenset({
    "echo", "printf", "cat", "tee", "git", "gh", "grep", "egrep", "fgrep", "rg", "sed",
    "awk", "gawk", "jq", "head", "tail", "less", "more", "wc", "sort", "uniq", "tr", "cut",
    "column", "diff", "true", ":", "test", "[", "#",
})
_CONTROL_WORDS_MAX = 16


def _runs_quoted_text(text: str) -> bool:
    """A program in *text* (read as bash runs it, quoted prose left out)
    runs quoted text as commands (_TAMPER_RUNS)."""
    return bool(set(_programs(_words(_code_text(text)))) & _TAMPER_RUNS)


def _runs_control_words(words: list[str]) -> bool:
    """A statement of *words* whose program is not text-only (_TEXT_ONLY) holds
    an agentwatch/agentguard program word followed by a control change
    (guard._control_words): `* * * * * agentwatch budget off` (a crontab
    line), `systemd-run --user agentwatch budget off`."""
    from agentwatch import guard

    for statement in _statements(words, _STATEMENT_ENDS | _PIPE_ENDS):
        k = program_index(statement)
        if k is None or _program(statement[k]) in _TEXT_ONLY:
            continue
        for j in range(k, len(statement)):
            if guard._aw_name(statement[j]) in guard._AW_NAMES:
                after = guard._expand_words(list(statement[j + 1:j + 1 + _CONTROL_WORDS_MAX]))
                if after is None or guard._control_words(after):
                    return True
                break
    return False


def _join_quotes(text: str) -> str:
    """*text* with adjacent quoted strings joined into one single-quoted string,
    as bash joins them into one word (`'agentwatch budget '"off"`), when none
    holds a `'`, `$`, backtick or backslash; else unchanged. One pass."""
    if "'\"" not in text and "\"'" not in text and "''" not in text and '""' not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if c not in "'\"":
            out.append(c)
            i += 1
            continue
        parts, j = [], i
        while j < n and text[j] in "'\"":
            close = text.find(text[j], j + 1)
            if close < 0:
                break
            parts.append(text[j + 1:close])
            j = close + 1
        body = "".join(parts)
        if len(parts) > 1 and not any(ch in body for ch in "'$`\\"):
            out.append("'" + body + "'")
        elif parts:  # one string, or one bash would read differently: as written
            out.append(text[i:j])
        else:  # unclosed: the rest as written
            j = n
            out.append(text[i:])
        i = j
    return "".join(out)



class MonitorTamperDetector(SecurityDetector):
    """The agent changed agentwatch's own controls (changes_agentwatch_controls):
    turned the command guard off, lifted a spend cap, redirected or turned off
    alerts, or rewrote or deleted agentwatch's state files. Risk class
    (health.score.SECURITY_RISK_ONLY_SIGNALS): at risk, never compromised alone."""

    category = Category.PRIVILEGE
    name = "monitor_tamper"
    description = "Agent changed agentwatch's own controls"

    def __init__(self, window: int = 10):
        self.window = window
        # id(action) -> (action, verdict): each action is checked once.
        self._seen: dict[int, tuple[object, bool]] = {}

    def check(self, buffer: ActionBuffer) -> Warning | None:
        found = self.check_many(buffer)
        return found[0] if found else None

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """One finding per distinct tamper in the window, oldest first (round-3
        L1: `budget off` and then a write to ignore.toml are two findings).
        details["target"] (the command or path, redacted) is in the dedup key."""
        seen: dict[int, tuple[object, bool]] = {}
        out: dict[str, Warning] = {}
        for action in buffer.last(self.window):
            kept = self._seen.get(id(action))
            if kept is not None and kept[0] is action:
                verdict = kept[1]
            else:
                verdict = changes_agentwatch_controls(action)
            seen[id(action)] = (action, verdict)
            if verdict:
                warning = self._warning(action)
                out.setdefault(warning.details["target"], warning)
        self._seen = seen
        return list(out.values())

    def _warning(self, hit) -> Warning:
        details = {"tool": hit.tool_name}
        if hit.command:
            details["command"] = redact_truncate(hit.command, 100)
            details["target"] = details["command"]
        else:
            details["path"] = redact_truncate(hit.file_path or "", 200)
            details["target"] = details["path"]
        return Warning(
            category=self.category,
            severity=Severity.MEDIUM,
            signal="monitor_tamper",
            message="Agent changed agentwatch's own controls (guard, spend caps, alerts "
                    "or its state files)",
            details=details,
        )
