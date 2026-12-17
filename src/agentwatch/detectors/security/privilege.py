"""Detectors for privilege escalation and dangerous commands."""

from __future__ import annotations

import re

from agentwatch._regex import SMALL_BOUND, compile_linear
from agentwatch.guard import DESTRUCTIVE_PATTERNS
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.security_patterns import (
    PRIVILEGE_COMMAND_PATTERNS,
    PRIVILEGE_COMMAND_REGEX,
)

from ..base import Category, SecurityDetector, Severity, Warning
from .secret_scanner import redact_truncate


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
            if action.command and self._pattern.search(action.command):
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
            elif destructive is None and self._destructive.search(action.command):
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
    from .shell_words import bounded, strip_heredoc_bodies
    from .supply_chain import _GUARD_BUDGET_S, _GUARD_LOCK

    text = strip_heredoc_bodies(bounded(command))
    with _GUARD_LOCK:
        reason = guard.check_command(text, budget_s=_GUARD_BUDGET_S)
    return reason in (guard.REASONS["guard_off"], guard.REASONS["controls"])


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
        seen: dict[int, tuple[object, bool]] = {}
        hit = None
        for action in buffer.last(self.window):
            kept = self._seen.get(id(action))
            if kept is not None and kept[0] is action:
                verdict = kept[1]
            else:
                verdict = changes_agentwatch_controls(action)
            seen[id(action)] = (action, verdict)
            if verdict and hit is None:
                hit = action
        self._seen = seen
        if hit is None:
            return None
        details = {"tool": hit.tool_name}
        if hit.command:
            details["command"] = redact_truncate(hit.command, 100)
        elif hit.file_path:
            details["path"] = redact_truncate(hit.file_path, 200)
        return Warning(
            category=self.category,
            severity=Severity.MEDIUM,
            signal="monitor_tamper",
            message="Agent changed agentwatch's own controls (guard, spend caps, alerts "
                    "or its state files)",
            details=details,
        )
