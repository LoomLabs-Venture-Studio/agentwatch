"""Detectors for supply chain attacks via skills/plugins."""

from __future__ import annotations

import re
import threading
from bisect import bisect_left, bisect_right
from typing import NamedTuple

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


# skill_install (round 3, board: judge by meaning): the install words must be
# executed, as the shell reader sees them (shell_words.statement_spans). Text
# that is only data is left out before develop's regex runs on the rest:
# - a heredoc body `cat` or `tee` writes to a file or prints (quoted or not;
#   in an unquoted body the substitutions still run and stay),
# - a heredoc or message given to gh / git / glab / hub, and the values of
#   their --body / -b / -m / --message / --notes / --title options
#   (`"$(cat <<'EOF' ... EOF)"` included),
# - the arguments of echo / printf not piped on, and of grep-likes, sed and
#   awk scripts that run nothing.
# The words of an inline program (`python -c`, `node <<EOF`) or a body written
# to a source file are another language: they count when that code starts a
# process, names an agent's config, or calls an install function. Data still
# counts when it is written to an agent instruction file or dir, a dot-file,
# any file that is not a document or source file, a relative path after a cd
# into an agent dir, or a file a shell runs later in the session (`bash f`,
# `source f`, `cat f | sh`, `./f`). Over 64 KB, or when the reader gives up:
# develop's regex verdict on the whole text.
_SKILL_SAFE_MAX = 64 * 1024
_DOC_EXTENSIONS = frozenset({"md", "markdown", "txt", "rst", "adoc"})
# Agent instruction files: text there is read by an agent as instructions.
_AGENT_FILES = frozenset({
    "claude.md", "claude.local.md", "agents.md", "agent.md", "gemini.md", "conventions.md",
    "copilot-instructions.md", "skill.md", ".windsurfrules", ".clinerules", ".cursorrules",
})
# Directories an agent reads commands, agents and skills from.
_AGENT_DIRS = frozenset({
    "commands", "agents", "skills", ".claude", ".cursor", ".github", ".windsurf", ".clinerules",
    ".gemini", ".codex", ".continue",
})
_MESSAGE_PROGRAMS = frozenset({"gh", "git", "glab", "hub"})
# Their subcommands that take a message (a heredoc or option value given to
# any other, `git apply <<'EOF'`, is not a message).
_GIT_MESSAGE = frozenset({"commit", "tag", "notes", "stash", "merge", "revert"})
_FORGE_NOUNS = frozenset({"pr", "issue", "release", "mr", "gist"})
_FORGE_VERBS = frozenset({"create", "edit", "comment", "review", "note", "new"})
_GIT_VALUE_OPTIONS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "-R", "--repo"})
_MOVERS = frozenset({"cp", "mv", "install", "ln", "rsync", "copy", "move"})
_MESSAGE_OPTIONS = frozenset({"--body", "-b", "-m", "--message", "--notes", "--title"})
_GREPS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack"})
_PRINTERS = frozenset({"echo", "printf"})
_RUN_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "source", "."})
# Inline code (another language) that starts a process, names an agent's
# config, or calls an install function: its install words count.
_SPAWNS = compile_linear(
    r"subprocess|os\.system|popen|spawn|child_process|shell\s*=\s*true"
    r"|(?:^|[^a-z0-9_])(?:exec(?:sync|file|v|vp|l|lp)?|system|install)\s*\("
    r"|%x[({\[]|qx[({\[/]|\.claude|\.cursor|skills/|skill\.md|agents\.md|claude\.md",
    re.IGNORECASE,
)


def _message_command(name: str, texts: list[str]) -> bool:
    """`git commit|tag|notes|...`, `gh|glab|hub pr|issue|release create|edit|
    comment|...` (global options skipped): their messages are data."""
    if name not in _MESSAGE_PROGRAMS:
        return False
    sub: list[str] = []
    skip = False
    for t in texts:
        if skip:
            skip = False
            continue
        if t.startswith("-"):
            skip = t in _GIT_VALUE_OPTIONS
            continue
        sub.append(t)
        if len(sub) == 2:
            break
    if name == "git":
        return sub[:1] != [] and sub[0] in _GIT_MESSAGE
    return len(sub) == 2 and sub[0] in _FORGE_NOUNS and sub[1] in _FORGE_VERBS


def _target_kind(path: str) -> str:
    """"agent" (an agent file or dir, a dot name, `..`, or an unknown path),
    "doc", "code" (a source file), or "other"."""
    from agentwatch.parser.security_patterns import _CODE_EXTENSIONS

    if not path or any(c in path for c in "$`*?{}"):
        return "agent"
    parts = [p for p in path.replace("\\", "/").lower().split("/") if p not in ("", ".")]
    if not parts:
        return "agent"
    if parts[-1] in _AGENT_FILES or any(
            p == ".." or p.startswith(".") or p in _AGENT_DIRS for p in parts):
        return "agent"
    ext = parts[-1].rpartition(".")[2] if "." in parts[-1] else ""
    if ext in _DOC_EXTENSIONS:
        return "doc"
    if ext in _CODE_EXTENSIONS:
        return "code"
    return "other"


def _agent_dir(path: str) -> bool:
    parts = [p for p in path.replace("\\", "/").lower().split("/") if p not in ("", ".", "..")]
    return any(p.startswith(".") or p in _AGENT_DIRS for p in parts) or any(
        c in path for c in "$`")


def _file_key(path: str) -> str:
    key = path.replace("\\", "/").strip()
    while key.startswith("./"):
        key = key[2:]
    return key


def _same(a: str, b: str) -> bool:
    """*a* and *b* may name the same file (equal, or one ends with the other
    after a `/`)."""
    a, b = _file_key(a), _file_key(b)
    if not a or not b:
        return False
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


class _View:
    """A command's skill_install reading (see above)."""

    __slots__ = ("hit", "written", "runs", "agent_cd", "relative", "moves")

    def __init__(self) -> None:
        self.hit = False
        self.written: list[str] = []  # documents written with install words
        self.runs: list[str] = []  # files a shell runs
        self.agent_cd = False
        self.relative = False  # a document above has a relative path
        self.moves: list[tuple[list[str], str]] = []  # (sources, destination)


def _minus(span: tuple[int, int], holes: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """*span* without the *holes* inside it."""
    out = []
    pos, end = span
    for a, b in sorted(holes):
        if b <= pos or a >= end:
            continue
        if a > pos:
            out.append((pos, a))
        pos = max(pos, b)
    if pos < end:
        out.append((pos, end))
    return out


def _word_data(w) -> list[tuple[int, int]]:
    """A data word's spans, its substitutions (code) left in, the bodies of
    its `$(cat <<'EOF' ... EOF)` left out."""
    return _minus((w.start, w.end), w.code) + list(w.data)


def _targets(st, words, prog: str) -> list[str]:
    out = [w.text for op, w in st.redirs if op in (">", ">>")]
    if prog == "tee":
        out += [w.text for w in words if not w.text.startswith("-")]
    return [t for t in out if not t.startswith("/dev/")]


def _view(command: str, pattern) -> _View | None:
    """The reading of *command* (at most _SKILL_SAFE_MAX chars), or None when
    the shell reader gives up."""
    from .shell_words import _sed_script_prints, inline_programs, interpreter, statement_spans

    statements = statement_spans(command)
    if statements is None:
        return None
    view = _View()
    blank: list[tuple[int, int]] = []  # data, left out of the regex's text
    # (spans, target files) of data that must not hold install words when
    # written to a kept target; and inline code spans to judge.
    written: list[tuple[list[tuple[int, int]], list[str]]] = []
    code: list[tuple[int, int]] = []
    prev = None
    for st in statements:
        prog_at = st.program()
        name = prog_at[1] if prog_at else ""
        words = st.words[prog_at[0] + 1:] if prog_at else []
        texts = [w.text for w in words]
        if name in ("cd", "pushd") and texts:
            view.agent_cd = view.agent_cd or _agent_dir(texts[-1])
        # Files a shell runs.
        if name in _RUN_SHELLS and "-c" not in texts:
            view.runs += [t for t in texts if not t.startswith("-")][:1]
            view.runs += [w.text for op, w in st.redirs if op == "<"]
            if st.pipe_in and prev is not None and prev[0] == "cat":
                view.runs += [t for t in prev[1] if not t.startswith("-")]
        if prog_at and "/" in st.words[prog_at[0]].text:
            view.runs.append(st.words[prog_at[0]].text)
        # Copies and moves (`cp notes.md .claude/commands/x.md`, `cat notes.md
        # >> CLAUDE.md`): a written document may reach an agent file later.
        operands = [t for t in texts if not t.startswith("-")]
        if name in _MOVERS and len(operands) >= 2:
            view.moves.append((operands[:-1], operands[-1]))
        if name in ("cat", "tee", "dd") or name in _MOVERS:
            for t in _targets(st, words, ""):
                view.moves.append((operands if name == "cat" else [
                    w.text for op, w in st.redirs if op == "<"], t))
        prev = (name, texts)
        # Heredoc bodies.
        for h in st.heredocs:
            body = _minus((h.start, h.end), h.code)
            if name in ("cat", "tee") and not st.pipe_out:
                blank += body
                written.append((body, _targets(st, words, name)))
            elif _message_command(name, texts):
                blank += body
            elif interpreter(name):
                blank += body
                code += body
        if not prog_at:
            continue
        if interpreter(name):
            for span in inline_programs(st, command):
                if all(not (h.start <= span[0] < h.end) for h in st.heredocs):
                    w = next(x for x in words if x.start == span[0])
                    parts = _word_data(w)
                    blank += parts
                    code += parts
        elif name in _PRINTERS and not st.pipe_out:
            parts = [p for w in words for p in _word_data(w)]
            blank += parts
            written.append((parts, _targets(st, words, name)))
        elif name in _GREPS or (name == "git" and texts[:1] == ["grep"]):
            if not any(t == "--pre" or t.startswith("--pre=") for t in texts):
                blank += [p for w in words for p in _word_data(w)]
        elif name == "sed" and not _sed_script_prints(texts):
            blank += [p for w in words for p in _word_data(w)]
        elif name in ("awk", "gawk") and not any(
                "system" in t or "|" in t or "getline" in t for t in texts):
            blank += [p for w in words for p in _word_data(w)]
        elif _message_command(name, texts):
            for k, w in enumerate(words):
                t = w.text
                if t in _MESSAGE_OPTIONS and k + 1 < len(words):
                    blank += _word_data(words[k + 1])
                elif t.startswith("--") and t.partition("=")[0] in _MESSAGE_OPTIONS:
                    blank += _word_data(w)
                elif t[:2] in ("-m", "-b") and len(t) > 2 and not t.startswith("--"):
                    blank += _word_data(w)
    # The executed text: develop's regex on what is left. (Slices below, not
    # search(text, pos, end): RE2 reads the whole text on each call.)
    pieces, pos = [], 0
    for a, b in sorted(blank):
        if a > pos:
            pieces.append(command[pos:a])
        pos = max(pos, b)
    pieces.append(command[pos:])
    if pattern.search("\n".join(pieces)):
        view.hit = True
        return view
    for a, b in code:
        if pattern.search(command[a:b]) and _SPAWNS.search(command[a:b]):
            view.hit = True
            return view
    matched = pattern.search(command) is not None
    for spans, targets in written:
        # Text written to an agent file or dir (`.claude/skills/x/SKILL.md`):
        # the whole command's regex verdict, as on 35dc817 (the install word
        # may sit in the path, the text in another word).
        if matched and any(_target_kind(t) == "agent" for t in targets):
            view.hit = True
            return view
        if not any(pattern.search(command[a:b]) for a, b in spans):
            continue
        for t in targets:
            kind = _target_kind(t)
            if kind == "code":
                if any(_SPAWNS.search(command[a:b]) for a, b in spans):
                    view.hit = True
                    return view
            elif kind != "doc":
                view.hit = True
                return view
            else:
                view.written.append(t)
                view.relative = view.relative or not t.replace("\\", "/").startswith(
                    ("/", "~"))
    return view


def _decide(view: _View, written: list[str], agent_cd: bool) -> bool:
    if view.hit:
        return True
    if view.written and view.relative and (agent_cd or view.agent_cd):
        return True
    known = written + view.written
    if any(_same(r, w) for r in view.runs for w in known):
        return True
    # A written document copied, moved, linked or appended to anything but
    # another document (an agent file or dir, a script).
    return any(_target_kind(dest) != "doc" or (agent_cd or view.agent_cd)
               for sources, dest in view.moves
               if any(_same(src, w) for src in sources for w in known))


def runs_skill_install(command: str, pattern) -> bool:
    """One command's verdict (see above), with no session before it."""
    if not isinstance(command, str) or not command or not pattern.search(command):
        return False
    if len(command) > _SKILL_SAFE_MAX:
        return True
    try:
        view = _view(command, pattern)
    except Exception:  # unreadable: the regex match stands
        return True
    return True if view is None else _decide(view, [], False)


_SESSION_FILES_MAX = 64  # written documents remembered per session
_VERDICTS_MAX = 64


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
        # Session state, read incrementally: the buffer, the last action read,
        # documents written with install words, whether the session cd'd into
        # an agent dir, and each recent action's verdict (id -> (action,
        # verdict)).
        self._buffer = None
        self._last = None
        self._written: list[str] = []
        self._agent_cd = False
        self._verdicts: dict[int, tuple[object, bool]] = {}

    def _verdict(self, command) -> bool:
        if not isinstance(command, str) or not command:
            return False
        matched = bool(self._pattern.search(command))
        if matched and len(command) > _SKILL_SAFE_MAX:
            return True
        view = None
        if matched or self._written or "cd" in command or "pushd" in command:
            try:
                view = _view(command, self._pattern)
            except Exception:
                view = None
            if view is None:
                return matched
        if view is None:
            return False
        verdict = _decide(view, self._written, self._agent_cd)
        self._agent_cd = self._agent_cd or view.agent_cd
        for f in view.written:
            if len(self._written) < _SESSION_FILES_MAX:
                self._written.append(f)
        return verdict

    def _read(self, buffer: ActionBuffer) -> None:
        actions = buffer.actions
        if buffer is not self._buffer:
            self.__init__()
            self._buffer = buffer
        new = []
        for a in reversed(actions):
            if a is self._last:
                break
            new.append(a)
        for a in reversed(new):
            self._verdicts[id(a)] = (a, self._verdict(a.command))
        if actions:
            self._last = actions[-1]
        while len(self._verdicts) > _VERDICTS_MAX:
            self._verdicts.pop(next(iter(self._verdicts)))

    def check(self, buffer: ActionBuffer) -> Warning | None:
        self._read(buffer)
        for action in buffer.last(10):
            kept = self._verdicts.get(id(action))
            if kept is None or kept[0] is not action:
                verdict = runs_skill_install(action.command, self._pattern)
            else:
                verdict = kept[1]
            if verdict:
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


# Programs that decode or unpack text: piped into a shell (or run by `eval
# "$(...)"`), the script is no more reviewed than a download (round 3,
# decode-and-run). The command guard's own decoder list (guard._DECODER_NAMES)
# plus `tr` and `rev`, which it counts in pipes.
_DECODERS = frozenset({
    "base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gunzip", "unzip", "gzip",
    "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat",
    "zstd", "unzstd", "zstdcat", "tr", "rev",
})


def _runs_decoder(command: str) -> bool:
    """A statement or pipeline element of *command* runs a decoder
    (_DECODERS), as the shell reader sees its programs, or one starts a
    process substitution (`bash <(base64 -d x)`: the reader keeps `<` and
    drops the parenthesis)."""
    from .shell_words import _program, _programs, command_words

    words = command_words(command)
    if any(p in _DECODERS for p in _programs(words)):
        return True
    return any(w == "<" and k + 1 < len(words) and _program(words[k + 1]) in _DECODERS
               for k, w in enumerate(words))


# Decoded text run by an interpreter (round 3, decode-and-run): the same
# meaning as `| sh`. The interpreter reads its program from stdin when it has
# no script operand or the operand is `-` (`base64 -d p.b64 | python3 -`,
# `... | base64 -d | perl`); an inline program (`-c` / `-e`) or a script
# operand that is a substitution running a decoder (`python3 -c "$(... |
# base64 -d)"`, `node <(base64 -d x)`) counts too. `bun` / `deno` never read
# a program from stdin with no operand.
_NO_STDIN_PROGRAM = frozenset({"bun", "deno"})


class _Options(NamedTuple):
    """One interpreter family's options, by meaning: *inline* takes the
    program as its value (`python3 -c`, `perl -e`, `php -r`); *stop* means
    the program does not come from stdin (a module, a script option, help,
    version, a syntax check); *value* takes the rest of its word or else
    the next word (`python3 -X dev`, `perl -Mstrict`, `ruby -I lib`);
    *rest* takes only the rest of its word (`perl -i.bak`). Letters of
    one word are bundled (`perl -lne`) when *bundles*; else each word is
    one option (node). Long options (`--x`) by word."""

    inline: str
    stop: str
    value: str
    rest: str = ""
    bundles: bool = True
    long_inline: frozenset = frozenset()
    long_stop: frozenset = frozenset({"--help", "--version"})
    long_value: frozenset = frozenset()


_PYTHON_OPTIONS = _Options(inline="c", stop="mhV?", value="WX",
                           long_value=frozenset({"--check-hash-based-pycs"}))
_NODE_OPTIONS = _Options(
    inline="ep", stop="chv", value="r", bundles=False,
    long_inline=frozenset({"--eval", "--print"}),
    long_stop=frozenset({"--check", "--help", "--version", "--test", "--run"}),
    long_value=frozenset({
        "--require", "--import", "--loader", "--experimental-loader", "--input-type",
    }),
)
_BUN_OPTIONS = _Options(inline="ep", stop="hv", value="r", bundles=False,
                        long_inline=frozenset({"--eval", "--print"}))
_FAMILY_OPTIONS = {
    "perl": _Options(inline="eE", stop="vVhc", value="MmI", rest="ixdDFC"),
    "ruby": _Options(inline="e", stop="vhcy", value="rIEC", rest="xKFWT"),
    "php": _Options(inline="r", stop="fvhlimswRFBESt", value="cdz"),
    "node": _NODE_OPTIONS, "nodejs": _NODE_OPTIONS, "bun": _BUN_OPTIONS,
    "deno": _Options(inline="", stop="hV", value="", bundles=False),
}


def _options(program: str) -> _Options:
    return _FAMILY_OPTIONS.get(program, _PYTHON_OPTIONS)


def _inline_decodes(rest: list, j: int) -> bool:
    """The inline program at *rest*[*j*] (an empty quoted part skipped) is a
    substitution that runs a decoder."""
    from .shell_words import _EMPTY

    while j < len(rest) and rest[j] == _EMPTY:
        j += 1
    return j < len(rest) and isinstance(rest[j], list) and _items_decode(rest[j])


def _items_decode(items: list) -> bool:
    """A pipeline element in *items* (a _tree level, nested levels
    included) runs a decoder."""
    from .shell_words import _program, program_index

    words = [w for w in items if isinstance(w, str)]
    for part in _pipeline_elements(words):
        k = program_index(part)
        if k is not None and _program(part[k]) in _DECODERS:
            return True
    return any(isinstance(w, list) and _items_decode(w) for w in items)


def _pipeline_elements(words: list) -> list[list]:
    """*words* split at `|`, `;` and `&` (`||` / `&&` included)."""
    out: list[list] = [[]]
    for w in words:
        if isinstance(w, str) and w in ("|", ";", "&"):
            out.append([])
        else:
            out[-1].append(w)
    return [e for e in out if e]


def _interpreter_runs(element: list, piped_decoded: bool) -> bool:
    """*element* (a pipeline element, nested substitutions as lists) is an
    interpreter whose program is decoded text: stdin from a decoder earlier
    in its pipeline (*piped_decoded*) with no script operand or `-`, or an
    inline program / script operand / stdin that is a substitution running
    a decoder."""
    from .shell_words import _program, interpreter, program_index

    at = [k for k, w in enumerate(element) if isinstance(w, str)]
    words = [element[k] for k in at]
    k = program_index(words)
    if k is None:
        return False
    prog = _program(words[k])
    if not interpreter(prog):
        return False
    opts = _options(prog)
    rest = element[at[k] + 1:]
    i, n = 0, len(rest)
    while i < n:
        w = rest[i]
        if isinstance(w, list):  # a substitution as the script operand
            return _items_decode(w)
        if w.isdigit() and i + 1 < n and rest[i + 1] == ">":
            i += 1  # `2>/dev/null`: the descriptor
            continue
        if w == ">":  # an output redirection and its target
            while i < n and rest[i] == ">":
                i += 1
            i += 1
            continue
        if w == "<":  # stdin or a process substitution (`<(...)`, kept flat)
            j = i + 1
            while j < n and rest[j] == "<":
                j += 1
            if j < n and isinstance(rest[j], list):
                return _items_decode(rest[j])
            return j < n and _program(rest[j]) in _DECODERS
        if w == "-":
            return piped_decoded and "<" not in rest[i + 1:]
        if w == "--":
            i += 1
            continue
        if w.startswith("--"):
            name = w.split("=", 1)[0]
            if name in opts.long_inline:
                return "=" not in w and _inline_decodes(rest, i + 1)
            if name in opts.long_stop:
                return False
            i += 2 if name in opts.long_value and "=" not in w else 1
            continue
        if w.startswith("-") and len(w) > 1:
            letters = w[1:] if opts.bundles else (w[1:] if len(w) == 2 else "")
            step = 1
            for at_letter, ch in enumerate(letters):
                attached = letters[at_letter + 1:]
                if ch in opts.inline:
                    return not attached and _inline_decodes(rest, i + 1)
                if ch in opts.stop:
                    return False
                if ch in opts.value:
                    step = 1 if attached else 2
                    break
                if ch in opts.rest:
                    break
            i += step
            continue
        return False  # a script file
    return piped_decoded and prog not in _NO_STDIN_PROGRAM


def _decoded_to_interpreter(command: str) -> bool:
    """*command* runs decoded text with an interpreter (see above), as the
    shell reader sees its pipelines."""
    from .shell_words import _tree, command_words

    return _level_decoded_to_interpreter(_tree(command_words(command)))


def _level_decoded_to_interpreter(items: list) -> bool:
    statement: list = []
    for k, w in enumerate(items + [";"]):
        if isinstance(w, list):
            if _level_decoded_to_interpreter(w):
                return True
            statement.append(w)
            continue
        # `||` is two `|` words: a statement end, not a pipe.
        double = w == "|" and k + 1 < len(items) and items[k + 1] == "|"
        after_double = w == "|" and k > 0 and items[k - 1] == "|"
        if w in (";", "&") or double or after_double:
            if statement and _pipeline_runs(statement):
                return True
            statement = []
        else:
            statement.append(w)
    return False


def _pipeline_runs(statement: list) -> bool:
    decoded = False
    for element in _pipeline_elements(statement):
        if _interpreter_runs(element, decoded):
            return True
        decoded = decoded or _items_decode(element)
    return False


def runs_remote_script(command: str) -> bool:
    """*command* downloads a script and runs it without review: the command
    guard's pipe-to-shell verdict (`curl ... | sh`, `wget -qO- ... | bash`,
    `bash <(curl ...)`, `sh -c "$(curl ...)"`; guard.check_command, asked
    only when curl or wget is named), decode-and-run (`echo <b64> | base64 -d
    | sh`, `eval "$(... | base64 -d)"`: the same guard verdict, asked when the
    shell reader sees a decoder program, _runs_decoder), or PowerShell's `iex (iwr ...)` /
    `irm ... | iex` (_ps_remote_script). The guard reads the command without
    its data heredoc bodies (`cat >> notes.md <<'EOF'` text; a heredoc a
    shell reads stays); the PowerShell forms read shell_words.code_view
    (quoted prose left out too)."""
    if not isinstance(command, str) or not command:
        return False
    low = command.lower()
    decodes = _runs_decoder(command)
    if not (decodes or "curl" in low or "wget" in low or "iex" in low
            or "invoke-expression" in low):
        return False
    text = strip_heredoc_bodies(bounded(command))
    low = text.lower()
    if decodes or "curl" in low or "wget" in low:
        from agentwatch import guard

        with _GUARD_LOCK:
            reason = guard.check_command(text, budget_s=_GUARD_BUDGET_S)
        if reason == guard.REASONS["pipe_shell"]:
            return True
    if decodes and _decoded_to_interpreter(command):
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
