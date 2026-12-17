"""Detectors for supply chain attacks via skills/plugins."""

from __future__ import annotations

import re
import threading
from bisect import bisect_left, bisect_right

from agentwatch._regex import TINY_BOUND, compile_linear
from agentwatch.parser.models import ActionBuffer

from ..base import Category, SecurityDetector, Severity, Warning
from . import shell_words as _sw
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


# Programs whose first argument names the tool run (`npx clawdhub install x`)
# or the script run (`bash skills/x/install.sh`).
_SKILL_RUNNERS = frozenset({
    "npx", "bunx", "pnpx", "pnpm", "yarn", "uvx", "pipx", "claude", "openclaw",
    "bash", "sh", "zsh", "source", ".",
})
_SKILL_HUBS = ("skill", "molthub", "clawdhub")
_SKILL_BOTS = ("moltbot", "clawdbot")


def _install_statement(words: list[str], pattern) -> bool:
    """*words* (one pipeline element) runs a skill install: its program, or
    a runner's first argument, names a skill tool or hub (`skill`,
    `molthub`, `clawdhub`) with a later `install` word, or a bot
    (`moltbot`, `clawdbot`) with `add` and then a skill word; or that word
    is itself an install path (`skills/x/install.sh`, *pattern* on it)."""
    p = next((k for k, w in enumerate(words) if not (
        _sw._program(w) in _sw._PREFIXES or w.startswith("-") or w.isdigit())), None)
    if p is None:
        return False
    args = [w for w in words[p + 1:] if not w.startswith("-")]
    prog = _sw._program(words[p])
    heads = [(words[p], args)]
    if prog in _SKILL_RUNNERS and args:
        heads.append((args[0], args[1:]))
    for head, rest in heads:
        low = head.lower()
        rest_low = [w.lower() for w in rest]
        if any(h in low for h in _SKILL_HUBS):
            if pattern.search(head) or "install" in rest_low:
                return True
        if any(b in low for b in _SKILL_BOTS) and "add" in rest_low:
            if any("skill" in w for w in rest_low[rest_low.index("add") + 1:]):
                return True
    return False


# Programs that place files: their path arguments into a skills dir install
# a skill (`cp -r x ~/.claude/skills/`, `git clone URL skills/x`).
_PLACERS = frozenset({
    "cp", "mv", "ln", "rsync", "install", "git", "unzip", "tar", "curl", "wget", "scp",
    "copy-item", "move-item",
})
_CHDIRS = frozenset({"cd", "pushd", "set-location", "sl"})
# Package managers whose install / add runs a package's install scripts.
_PKG_TOOLS = frozenset({
    "npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv", "poetry", "pipx", "gem", "cargo",
    "go", "composer", "bundle",
})
_PKG_VERBS = frozenset({"install", "i", "add", "ci", "sync", "get"})


def _skill_path(word: str) -> bool:
    """*word* is a path with a component holding `skill` (`~/.claude/skills/x`,
    `skills`, `my-skill`); not quoted prose (shell_words joins its words)."""
    if _sw._JOIN in word:
        return False
    return any("skill" in part for part in word.lower().replace("\\", "/").split("/"))


def _runs_installer(prog: str, args: list[str]) -> bool:
    """`./install.sh`, `sh install.sh`, `make install`, `npm install`, ..."""
    if prog.startswith("install"):
        return True
    if prog in _sw._SHELLS and args and _sw._program(args[0]).startswith("install"):
        return True
    if prog == "make":
        return "install" in args
    return prog in _PKG_TOOLS and any(a.lower() in _PKG_VERBS for a in args)


def _install_segment(items: list, pattern, state: list[bool]) -> bool:
    """*state*[0]: an earlier statement entered or filled a skills dir (a
    `cd` there, or a copy / clone into it); then a later installer counts."""
    for statement in _sw._split(items, _sw._STATEMENT_ENDS):
        for element in _sw._split(statement, frozenset({"|"})):
            words = [w for w in element if isinstance(w, str)]
            if _install_statement(words, pattern):
                return True
            p = next((k for k, w in enumerate(words) if not (
                _sw._program(w) in _sw._PREFIXES or w.startswith("-") or w.isdigit())), None)
            if p is not None:
                prog = _sw._program(words[p])
                args = [w for w in words[p + 1:] if not w.startswith("-")]
                if state[0] and _runs_installer(prog, args):
                    return True
                if prog == "git" and args[:1] != ["clone"] \
                        and args[:2] != ["submodule", "add"]:
                    prog = ""  # only a clone places files
                if (prog in _CHDIRS or prog in _PLACERS) and any(_skill_path(a) for a in args):
                    if prog in _PLACERS:
                        return True  # files placed into a skills dir
                    state[0] = True
            if any(isinstance(c, list) and _install_segment(c, pattern, state) for c in element):
                return True
    return False


def runs_skill_install(command: str, pattern) -> bool:
    """*command* matches the install *pattern* (SkillInstallDetector's) and,
    read as shell words (quoted prose and data heredocs left out), one of
    its statements has an install shape: a skill tool or hub run with an
    install word (_install_statement), files placed into a skills dir, or an
    installer run after a `cd` into one. Markdown or an issue body that
    mentions skills and installing is not an install. If the words cannot
    be read, the regex match stands."""
    if not isinstance(command, str) or not command or not pattern.search(command):
        return False
    try:
        return _install_segment(_sw._tree(_sw.command_words(command)), pattern, [False])
    except Exception:  # shell_words changed or failed: keep the finding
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
