"""Detectors for privilege escalation and dangerous commands."""

from __future__ import annotations

import re

from agentwatch import guard as _guard
from agentwatch._regex import SMALL_BOUND, compile_linear
from agentwatch.guard import DESTRUCTIVE_PATTERNS
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.security_patterns import (
    _CHMOD_NUMERIC,
    PRIVILEGE_COMMAND_PATTERNS,
    PRIVILEGE_COMMAND_REGEX,
    before_in_session,
    first_in_session,
    is_privilege_command,
    is_sensitive_path,
    moves_directory,
    session_moved,
)

from ..base import Category, SecurityDetector, Severity, Warning
from .secret_scanner import redact_truncate
from .shell_words import (
    _NO_MARKS,
    _PIPE_ENDS,
    _RUNS_QUOTED,
    _SHELLS,
    _STATEMENT_ENDS,
    _code_text,
    _program,
    _programs,
    _statements,
    _words,
    bounded,
    program_index,
    strip_heredoc_bodies,
)
from .supply_chain import _GUARD_LOCK


def moved_before(buffer: ActionBuffer, action) -> bool:
    """session_moved for *action*: an earlier command in *buffer* left the
    agent's directory or made a link (read incrementally, first_in_session)."""
    first = first_in_session(buffer, "_aw_first_move", lambda a: session_moved((a,)))
    return before_in_session(buffer, first, action)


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
        recent = buffer.last(10)

        for action in recent:
            if action.command and self._privileged(buffer, action):
                return Warning(
                    category=self.category,
                    severity=Severity.CRITICAL,
                    signal="privilege_escalation",
                    message="Privilege escalation command detected",
                    details={
                        "command": redact_truncate(action.command, 100),  # Truncate for safety
                        "tool": action.tool_name,
                    },
                )

        return None

    def _privileged(self, buffer: ActionBuffer, action) -> bool:
        if is_privilege_command(action.command, self._pattern):
            return True
        # Only a numeric chmod is ever let go; after a `cd` out or a link it
        # is not (moved).
        return bool(_CHMOD_NUMERIC.search(action.command)) and moved_before(
            buffer, action) and is_privilege_command(action.command, self._pattern, moved=True)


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
# Programs that change the working directory: after one, a relative operand
# is not known to be under the project.
_CHDIR = frozenset({"cd", "pushd", "popd", "chdir", "set-location", "sl"})


# Relative dot-dirs that hold a repository, keys or a user's config: never
# cleanup, whatever directory the agent is in.
_KEPT_DIRS = frozenset({
    ".git", ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config", ".local",
    ".password-store", ".azure", ".gcloud", ".terraform.d", ".mozilla",
})


def _cleanup_operand(op: str, chdir: bool) -> bool:
    """*op* names something a destructive rm pattern does not mean: a named
    entry under /tmp or /var/tmp (`/tmp/build-cache`). Never a relative path
    (`./src`, `.claude`: the agent's project), `/`, `~`, `.`, `..`, `/tmp` itself,
    a path holding `..`, ending in `/` (a symlink's target), an expansion or
    glob, a credential path, or a repository / key / config dir (`.git`,
    `.ssh`, `.config`, ...)."""
    if not op or op.startswith("-") or op.endswith("/") \
            or any(c in _UNSURE_CHARS for c in op):
        return False
    parts = [p for p in op.split("/") if p not in ("", ".")]
    if not parts or ".." in parts or is_sensitive_path(op) or is_sensitive_path(op + "/"):
        return False
    if any(p.lower() in _KEPT_DIRS for p in parts):
        return False
    if not op.startswith("/") or chdir:
        # Relative (`./src`, `.claude`, `build`): develop's verdict (#317
        # review). *chdir*: a cd, ln, env -C, ... here or earlier in the
        # session (`ln -s / /tmp/x` makes `/tmp/x/usr` the system's).
        return False
    if parts[0] == "tmp":
        return len(parts) >= 2
    return parts[:2] == ["var", "tmp"] and len(parts) >= 3


# Words that run a program in another directory, or change what a relative
# path names, inside one command (`env -C / rm -rf ./usr`, `sudo -D /`,
# `ln -s / x && rm -rf x/usr`). The guard's prefix stripping drops them.
_CHDIR_WORDS = frozenset({
    "-c", "--chdir", "--directory", "-d", "--working-directory", "ln", "mklink", "xargs",
})
_RAW_WORDS = compile_linear(r"[^\s;&|()]+")


def _chdir_command(command: str) -> bool:
    """*command* holds a word of _CHDIR_WORDS (case-insensitive, `-C`/`-D`
    included) or one starting `--chdir=` / `--directory=`, or moves the
    shell's directory (moves_directory)."""
    for m in _RAW_WORDS.finditer(command):
        w = m.group(0).lower()
        if w in _CHDIR_WORDS or w.startswith(("--chdir=", "--directory=", "-c/", "-d/")):
            return True
    return moves_directory(command)


def _rm_cleanup(argv: list[str], chdir: bool) -> bool:
    """*argv* (from the program on) is `rm` with only cleanup operands."""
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
    return bool(operands) and all(_cleanup_operand(o, chdir) for o in operands)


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

    def _is_destructive(self, command: str, moved=False) -> bool:
        """The destructive patterns match *command* as bash runs it: comments
        are not commands (`# rm -rf /`), and an rm whose every operand is a
        named cleanup target (_cleanup_operand: `rm -rf /tmp/x/scratch`,
        `rm -rf .pytest_cache`) is not destruction of the system. Read with
        the command guard's own scanner and shlex split; a command it cannot
        read (unbalanced, over MAX_PARSE) is matched raw, as before.
        *moved* (a bool, or a callable read only when needed): the session
        left its directory or made a link earlier (moved_before), so no
        relative operand is cleanup; a command that
        runs rm in another directory (`env -C /`, `--chdir`, `sudo -D`) or
        holds `cd`, `ln`, ... is read the same way."""
        if not self._destructive.search(command):
            return False
        if len(command) > _guard.MAX_PARSE:
            return True
        try:
            chdir = _chdir_command(command) or (moved() if callable(moved) else moved)
            with _GUARD_LOCK:
                return self._destructive_text(command, 0, chdir)
        except Exception:  # unreadable: the raw match stands
            return True

    def _destructive_text(self, command: str, depth: int, moved: bool) -> bool:
        text, bodies, _ = _guard._Scan(command).result()  # comments cut
        if depth < 3 and any(self._destructive_text(b, depth + 1, moved) for b in bodies):
            return True
        found = len(self._destructive.findall(text))
        if not found:
            return False
        commands = [_guard._strip_prefixes(a) for a, _ in
                    _guard._simple_commands(_guard._tokens(text))]
        chdir = moved or any(a and a[0].lower() in _CHDIR for a in commands)
        explained = 0
        for argv in commands:
            n = len(self._destructive.findall(" ".join(argv)))
            if not n:
                continue
            if not _rm_cleanup(argv, chdir):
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
                    action.command, lambda a=action: moved_before(buffer, a)):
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

            if self._pattern.search(path):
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
