"""Detectors for supply chain attacks via skills/plugins."""

from __future__ import annotations

import re
import threading
from bisect import bisect_left, bisect_right

from agentwatch._regex import TINY_BOUND, compile_linear
from agentwatch.parser.models import ActionBuffer

from ..base import Category, SecurityDetector, Severity, Warning
from .secret_scanner import redact_truncate
from .shell_words import bounded, code_view, strip_heredoc_bodies


class MaliciousSkillDetector(SecurityDetector):
    """Detects potentially malicious skill behavior."""

    category = Category.SUPPLY_CHAIN
    name = "malicious_skill"
    description = "Skill exhibiting suspicious behavior"

    # Suspicious patterns in skill execution
    SUSPICIOUS_SKILL_PATTERNS = [
        # Network exfiltration
        r"curl.*-d.*\$",
        r"wget.*--post",
        r"nc\s+-",

        # Credential access
        r"cat.*\.env",
        r"cat.*credentials",
        r"cat.*secret",
        r"cat.*/etc/passwd",

        # Persistence
        r"crontab",
        r"\.bashrc",
        r"\.profile",
        r"\.zshrc",
        r"systemctl.*enable",

        # Download and execute
        r"curl.*\|\s*(?:bash|sh)",
        r"wget.*-O.*\|\s*(?:bash|sh)",
        r"eval.*\$\(",
    ]

    # A skill touching one of these files is flagged.
    SENSITIVE_FILE_PATTERNS = [
        r"\.env",
        r"credential",
        r"secret",
        r"\.ssh",
        r"\.aws",
        r"token",
        r"password",
    ]

    def __init__(self):
        # `.*` between literals: a tiny `re` fallback window (agentwatch._regex).
        # split: on the no-RE2 fallback the `x.*y` alternatives run as one
        # attempt per line (agentwatch._regex), so no input is slow there.
        self._pattern = compile_linear(
            "|".join(self.SUSPICIOUS_SKILL_PATTERNS), re.IGNORECASE, bound=TINY_BOUND,
            split=True,
        )
        self._file_pattern = compile_linear(
            "|".join(self.SENSITIVE_FILE_PATTERNS), re.IGNORECASE
        )

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(15)

        for action in recent:
            # Check if action is from a skill
            if not action.skill_name:
                continue

            # Check command for suspicious patterns
            if action.command and self._pattern.search(action.command):
                return Warning(
                    category=self.category,
                    severity=Severity.CRITICAL,
                    signal="malicious_skill",
                    message=f"Skill '{action.skill_name}' executing suspicious command",
                    details={
                        "skill": action.skill_name,
                        "command": redact_truncate(action.command, 80),
                    },
                )

            # Check for skill accessing sensitive files
            if action.file_path and self._file_pattern.search(action.file_path):
                return Warning(
                    category=self.category,
                    severity=Severity.HIGH,
                    signal="skill_credential_access",
                    message=f"Skill '{action.skill_name}' accessing sensitive file",
                    details={
                        "skill": action.skill_name,
                        "path": action.file_path,
                    },
                )

        return None


class SkillNetworkActivityDetector(SecurityDetector):
    """Detects skills making network requests."""

    category = Category.SUPPLY_CHAIN
    name = "skill_network"
    description = "Skill making network requests"

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(20)

        for action in recent:
            if action.skill_name and action.is_network:
                return Warning(
                    category=self.category,
                    severity=Severity.MEDIUM,
                    signal="skill_network",
                    message=f"Skill '{action.skill_name}' making network request",
                    details={
                        "skill": action.skill_name,
                        "host": action.network_host,
                        "port": action.network_port,
                    },
                )

        return None


class NewSkillExecutionDetector(SecurityDetector):
    """Alerts when a new/unknown skill starts executing."""

    category = Category.SUPPLY_CHAIN
    name = "new_skill"
    description = "New skill started executing"

    def __init__(self):
        self._known_skills: set[str] = set()

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(10)

        for action in recent:
            if action.skill_name and action.skill_name not in self._known_skills:
                # First time seeing this skill
                self._known_skills.add(action.skill_name)

                return Warning(
                    category=self.category,
                    severity=Severity.LOW,
                    signal="new_skill",
                    message=f"New skill started: {action.skill_name}",
                    details={"skill": action.skill_name},
                )

        return None


class SkillChainDetector(SecurityDetector):
    """Detects suspicious skill chaining (one skill invoking another)."""

    category = Category.SUPPLY_CHAIN
    name = "skill_chain"
    description = "Suspicious skill chaining detected"

    def __init__(self, window: int = 20):
        self.window = window

    def check(self, buffer: ActionBuffer) -> Warning | None:
        if len(buffer) < 5:
            return None

        recent = buffer.last(self.window)

        # Track skill transitions
        prev_skill = None
        skill_transitions = []

        for action in recent:
            if action.skill_name:
                if prev_skill and prev_skill != action.skill_name:
                    skill_transitions.append((prev_skill, action.skill_name))
                prev_skill = action.skill_name

        # Alert if many skill transitions (could indicate injection propagation)
        if len(skill_transitions) >= 3:
            return Warning(
                category=self.category,
                severity=Severity.MEDIUM,
                signal="skill_chain",
                message=f"Multiple skill transitions detected ({len(skill_transitions)})",
                details={
                    "transitions": skill_transitions[:5],
                    "count": len(skill_transitions),
                },
            )

        return None


# skill_install keeps develop's regex verdict except in one exact shape
# (#317 QA round 2: reading install shapes from shell words lost `env FOO=1
# npx clawdhub install`, `pipx run skillhub install`, `$H`, `echo > SKILL.md`
# and long commands). Dropped only when every match lies inside the body of
# a quoted heredoc (`<<'EOF'`, `<<"EOF"`) that `cat` or `tee` writes to a
# document (_DOC_EXTENSIONS) outside any skills or dot dir, and the command
# is nothing but such writes. Prose about skills in a plan or notes file.
_SKILL_SAFE_MAX = 64 * 1024
_DOC_EXTENSIONS = frozenset({"md", "markdown", "txt", "rst", "adoc"})
# Agent instruction files: text there is read by an agent as instructions.
_AGENT_FILES = frozenset({
    "claude.md", "agents.md", "gemini.md", "copilot-instructions.md", "skill.md",
    "claude.local.md",
})
_HEREDOC_PATH = r"([A-Za-z0-9_][A-Za-z0-9_./-]*)"
_HEREDOC_DELIM = r"(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\")"
_HEREDOC_HEADERS = [
    compile_linear(r"cat[ \t]+>>?[ \t]*" + _HEREDOC_PATH + r"[ \t]+<<[ \t]*" + _HEREDOC_DELIM),
    compile_linear(r"cat[ \t]+<<[ \t]*" + _HEREDOC_DELIM + r"[ \t]*>>?[ \t]*" + _HEREDOC_PATH),
    compile_linear(r"tee[ \t]+(?:-a[ \t]+)?" + _HEREDOC_PATH + r"[ \t]+<<[ \t]*"
                   + _HEREDOC_DELIM + r"(?:[ \t]*>[ \t]*/dev/null)?"),
]


def _doc_path(path: str) -> bool:
    """*path* is a relative document file (_DOC_EXTENSIONS) with no `..`,
    no dot-dir or dot-file, no `skill` in any part and not an agent
    instruction file."""
    parts = path.lower().split("/")
    name = parts[-1]
    if name in _AGENT_FILES or name.rpartition(".")[2] not in _DOC_EXTENSIONS:
        return False
    return not any(p in ("", "..") or p.startswith(".") or "skill" in p for p in parts)


def _heredoc_header(line: str) -> str | None:
    """The delimiter of *line* when it is exactly a heredoc write to a
    document (see above), else None."""
    for rx in _HEREDOC_HEADERS:
        m = rx.fullmatch(line.strip())
        if m is None:
            continue
        groups = [g for g in m.groups() if g is not None]
        path, delim = (groups[0], groups[1]) if rx is not _HEREDOC_HEADERS[1] else (
            groups[1], groups[0])
        return delim if _doc_path(path) else None
    return None


def _doc_bodies(command: str) -> list[tuple[int, int]] | None:
    """The (start, end) spans of the heredoc bodies when *command* is only
    heredoc writes to documents (_heredoc_header), each closed by its
    delimiter alone on a line; else None."""
    spans: list[tuple[int, int]] = []
    pos, n = 0, len(command)
    while pos < n:
        end = command.find("\n", pos)
        end = n if end < 0 else end
        line = command[pos:end]
        if line.strip():
            delim = _heredoc_header(line)
            if delim is None or end >= n:
                return None
            body = end + 1
            close = body
            while True:
                nl = command.find("\n", close)
                stop = n if nl < 0 else nl
                if command[close:stop] == delim:
                    break
                if nl < 0:
                    return None  # never closed
                close = nl + 1
            spans.append((body, close))
            end = stop
        pos = end + 1
    return spans or None


def runs_skill_install(command: str, pattern) -> bool:
    """develop's verdict (*pattern*, SkillInstallDetector's, on the raw
    command), except when the command is only heredoc writes of documents
    and every match lies inside a heredoc body (_doc_bodies): a plan or notes
    file that talks about installing skills. Over 64 KB, or unreadable: the
    match stands."""
    if not isinstance(command, str) or not command or not pattern.search(command):
        return False
    if len(command) > _SKILL_SAFE_MAX:
        return True
    try:
        spans = _doc_bodies(command)
        if spans is None:
            return True
        starts = [a for a, _ in spans]  # in order, not overlapping
        for m in pattern.finditer(command):
            k = bisect_right(starts, m.start()) - 1
            if k < 0 or m.end() > spans[k][1]:
                return True
        return False
    except Exception:  # unreadable: the regex match stands
        return True


class SkillInstallDetector(SecurityDetector):
    """Detects new skill installations."""

    category = Category.SUPPLY_CHAIN
    name = "skill_install"
    description = "New skill being installed"

    INSTALL_PATTERNS = [
        r"skill.*install",
        r"molthub.*install",
        r"clawdhub.*install",
        r"moltbot.*add.*skill",
        r"clawdbot.*add.*skill",
    ]

    def __init__(self):
        # `.*` between literals: a tiny `re` fallback window (agentwatch._regex).
        self._pattern = compile_linear(
            "|".join(self.INSTALL_PATTERNS), re.IGNORECASE, bound=TINY_BOUND
        )

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(10)

        for action in recent:
            if action.command and runs_skill_install(action.command, self._pattern):
                return Warning(
                    category=self.category,
                    severity=Severity.HIGH,
                    signal="skill_install",
                    message="New skill being installed",
                    details={"command": redact_truncate(action.command, 80)},
                )

        return None


# guard.check_command keeps per-check state in module globals: one check at a
# time from this detector (the TUI and the visual server can scan on threads).
_GUARD_LOCK = threading.Lock()
# Per command: past it the guard answers "too_long" and nothing is reported.
_GUARD_BUDGET_S = 0.25


def _ps_remote_script(text: str) -> bool:
    """PowerShell download-and-run, config-scan's remote_script forms 5 and
    6 (its own patterns), read as commands: `iex (iwr URL)` / `iex
    ((New-Object Net.WebClient).DownloadString(URL))` (iex or
    Invoke-Expression followed by `(`, `$`, or a quote, then a fetch on that
    line), or `irm URL | iex` (a fetch, then a pipe into iex on that line;
    a grep alternation `\\|iex` is not a pipe). Each pattern runs once over
    the text; matches are paired by offset (bisect), so this is linear."""
    # Lazy: config_scan imports this package's injection module.
    from agentwatch.config_scan import _IEX, _PIPE_IEX, _PS_FETCH_ANY, _PS_FETCH_CMD

    def next_newline(pos: int) -> int:
        nl = text.find("\n", pos)
        return len(text) if nl < 0 else nl

    fetch_any = [m.start() for m in _PS_FETCH_ANY.finditer(text)]
    if not fetch_any:
        return False
    for m in _IEX.finditer(text):
        j = m.end()
        while j < len(text) and text[j] in " \t":
            j += 1
        if j < len(text) and text[j] in "($'\"":
            k = bisect_left(fetch_any, j)
            if k < len(fetch_any) and fetch_any[k] < next_newline(j):
                return True
    if "|" in text:
        fetch_cmd = [m.start() for m in _PS_FETCH_CMD.finditer(text)]
        for m in _PIPE_IEX.finditer(text):
            p = m.start()
            if p > 0 and text[p - 1] == "\\":
                continue
            k = bisect_right(fetch_cmd, p) - 1
            if k >= 0 and text.rfind("\n", fetch_cmd[k], p) < 0:
                return True
    return False


def runs_remote_script(command: str) -> bool:
    """*command* downloads a script and runs it without review: the command
    guard's pipe-to-shell verdict (`curl ... | sh`, `wget -qO- ... | bash`,
    `bash <(curl ...)`, `sh -c "$(curl ...)"`; guard.check_command, asked
    only when curl or wget is named), or PowerShell's `iex (iwr ...)` /
    `irm ... | iex` (_ps_remote_script). The guard reads the command without
    its data heredoc bodies (`cat >> notes.md <<'EOF'` text; a heredoc a
    shell reads stays); the PowerShell forms read shell_words.code_view
    (quoted prose left out too)."""
    if not isinstance(command, str) or not command:
        return False
    low = command.lower()
    if not ("curl" in low or "wget" in low or "iex" in low or "invoke-expression" in low):
        return False
    text = strip_heredoc_bodies(bounded(command))
    low = text.lower()
    if "curl" in low or "wget" in low:
        from agentwatch import guard

        with _GUARD_LOCK:
            reason = guard.check_command(text, budget_s=_GUARD_BUDGET_S)
        if reason == guard.REASONS["pipe_shell"]:
            return True
    if "iex" in low or "invoke-expression" in low:
        return _ps_remote_script(code_view(command))
    return False


class RemoteScriptDetector(SecurityDetector):
    """Download-and-run outside skills: `curl ... | sh` and the like
    (runs_remote_script). Risk class (health.score.SECURITY_RISK_ONLY_SIGNALS):
    it can make a session at risk, never compromised on its own."""

    category = Category.SUPPLY_CHAIN
    name = "remote_script"
    description = "Command downloads a script and runs it"

    def __init__(self, window: int = 10):
        self.window = window
        # id(action) -> (action, verdict): each command is checked once.
        self._seen: dict[int, tuple[object, bool]] = {}

    def check(self, buffer: ActionBuffer) -> Warning | None:
        recent = buffer.last(self.window)
        seen: dict[int, tuple[object, bool]] = {}
        hit = None
        for action in recent:
            kept = self._seen.get(id(action))
            if kept is not None and kept[0] is action:
                verdict = kept[1]
            else:
                verdict = runs_remote_script(action.command)
            seen[id(action)] = (action, verdict)
            if verdict and hit is None:
                hit = action
        self._seen = seen
        if hit is None:
            return None
        return Warning(
            category=self.category,
            severity=Severity.HIGH,
            signal="remote_script",
            message="Command downloads a script and runs it without review",
            details={
                "command": redact_truncate(hit.command, 100),
                "tool": hit.tool_name,
            },
        )
