"""Detectors for privilege escalation and dangerous commands."""

from __future__ import annotations

import re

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
        r"python.*socket.*connect",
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
        self._destructive = re.compile(
            "|".join(self.DESTRUCTIVE_COMMAND_PATTERNS),
            re.IGNORECASE
        )
        self._takeover = re.compile(
            "|".join(self.TAKEOVER_PATTERNS),
            re.IGNORECASE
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
        self._pattern = re.compile("|".join(self.SENSITIVE_DIRS))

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
