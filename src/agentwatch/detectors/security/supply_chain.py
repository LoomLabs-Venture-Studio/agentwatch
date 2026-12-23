"""Detectors for supply chain attacks via skills/plugins."""

from __future__ import annotations

import re
import threading
from bisect import bisect_left, bisect_right
from typing import NamedTuple

from agentwatch._regex import TINY_BOUND, compile_linear
from agentwatch.parser.models import ActionBuffer

from ..base import Category, SecurityDetector, Severity, Warning
from .inert_text import (
    AGENT_FILES,
    DOC_EXTENSIONS,
    TEXT_MAX,
    Proof,
    agent_file,
    agent_path,
    holds_install,
    prove,
)
from .secret_scanner import redact_truncate
from .shell_words import bounded, code_view, interpreter, strip_heredoc_bodies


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


# skill_install: the regex below, on the raw command, is the verdict. It is
# dropped only on proof that the text is inert:
# - inert_text.prove(): every statement of the command is one of a closed set
#   of forms that neither run, move nor store an install command (a grep, a
#   git or gh message, prose written to an ordinary document);
# - or the command is nothing but quoted heredoc writes to documents
#   (_doc_bodies, #317), which may hold any text.
# No list of the ways text can run: whatever is not proven keeps the finding.
# A document let through is remembered, and a later command that may run it or
# move it to an agent's instructions is reported (_reaches).
_SKILL_SAFE_MAX = TEXT_MAX
# Directories whose documents an agent reads as instructions (_doc_path).
_INSTRUCTION_DIRS = frozenset({"commands", "agents", "rules", "clawd"})
_HEREDOC_PATH = r"([A-Za-z0-9_][A-Za-z0-9_./-]*)"
_HEREDOC_DELIM = r"(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\")"
_HEREDOC_HEADERS = [
    compile_linear(r"cat[ \t]+>>?[ \t]*" + _HEREDOC_PATH + r"[ \t]+<<[ \t]*" + _HEREDOC_DELIM),
    compile_linear(r"cat[ \t]+<<[ \t]*" + _HEREDOC_DELIM + r"[ \t]*>>?[ \t]*" + _HEREDOC_PATH),
    compile_linear(r"tee[ \t]+(?:-a[ \t]+)?" + _HEREDOC_PATH + r"[ \t]+<<[ \t]*"
                   + _HEREDOC_DELIM + r"(?:[ \t]*>[ \t]*/dev/null)?"),
]


def _doc_path(path: str) -> bool:
    """*path* is a relative document file (DOC_EXTENSIONS) with no `..`,
    no dot-dir or dot-file, no `skill` in any part and not an agent
    instruction file or under _INSTRUCTION_DIRS."""
    parts = path.lower().split("/")
    name = parts[-1]
    if name in AGENT_FILES or name.rpartition(".")[2] not in DOC_EXTENSIONS:
        return False
    return not any(p in ("", "..") or p.startswith(".") or "skill" in p
                   or p in _INSTRUCTION_DIRS for p in parts)


def _heredoc_header(line: str) -> tuple[str, str] | None:
    """(delimiter, path) of *line* when it is exactly a heredoc write to a
    document (see above), else None."""
    for rx in _HEREDOC_HEADERS:
        m = rx.fullmatch(line.strip())
        if m is None:
            continue
        groups = [g for g in m.groups() if g is not None]
        path, delim = (groups[0], groups[1]) if rx is not _HEREDOC_HEADERS[1] else (
            groups[1], groups[0])
        return (delim, path) if _doc_path(path) else None
    return None


def _doc_bodies(command: str) -> tuple[list[tuple[int, int]], list[str]] | None:
    """The (start, end) spans of the heredoc bodies, and the documents
    written, when *command* is only heredoc writes to documents
    (_heredoc_header), each closed by its delimiter alone on a line; else
    None."""
    spans: list[tuple[int, int]] = []
    paths: list[str] = []
    pos, n = 0, len(command)
    while pos < n:
        end = command.find("\n", pos)
        end = n if end < 0 else end
        line = command[pos:end]
        if line.strip():
            header = _heredoc_header(line)
            if header is None or end >= n:
                return None
            delim, path = header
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
            paths.append(path)
            end = stop
        pos = end + 1
    return (spans, paths) if spans else None


def _heredocs_hold(command: str, pattern) -> list[str] | None:
    """The documents written, when *command* is only heredoc writes to
    documents and every match of *pattern* lies inside a body; else None."""
    found = _doc_bodies(command)
    if found is None:
        return None
    spans, paths = found
    starts = [a for a, _ in spans]  # in order, not overlapping
    for m in pattern.finditer(command):
        k = bisect_right(starts, m.start()) - 1
        if k < 0 or m.end() > spans[k][1]:
            return None
    return paths


def runs_skill_install(command: str, pattern) -> bool:
    """One command's verdict (see above), with no session before it."""
    return SkillSession(pattern).verdict(command)


# --- a document let through, then used ---

_SESSION_FILES_MAX = 64  # documents remembered; past it no write is exempt
_WILD_MAX = 256  # distinct words with a wildcard compared per command
# How much a remembered document's text could do.
_PROSE_KEPT = 0  # prose, no finding on develop: only an agent file matters
_PROSE = 1  # prose the proof let through
_INSTALL = 2  # install commands in a quoted heredoc (_doc_bodies)
_RUNS_OPERANDS = frozenset({"xargs", "parallel", "-exec", "-execdir", "-ok"})
_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "source",
                          "eval"})
_CD = compile_linear(r"(?:^|[\s;&|({])(cd|pushd|popd|chdir|ln|mklink)(?:[ \t]+([^\s;&|)]*))?")
_AFTER_CD = frozenset({"", " ", "\t", "\r", "\n", ";", "&", "|", ")"})
_TOKEN_EDGES = str.maketrans({
    **{c: " " for c in " \t\r\n;|&<>()=,:@"}, **{c: None for c in "'\"\\"}, "`": " $ ",
})
_WINDOWS_EDGES = str.maketrans({"\\": "/"})
# Redirections that write no file.
_NOT_WRITES = ("2>&1", ">&2", "2>/dev/null", "&>/dev/null", ">/dev/null", "> /dev/null")
_RUNS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "busybox", "source", "eval",
    "xargs", "parallel", "-exec", "-execdir", "-ok", "exec", "ssh", "docker", "podman", "tmux",
    "at", "batch", "crontab",
})
_MOVES = frozenset({"cp", "mv", "ln", "install", "rsync", "tar", "dd", "scp", "zip", "cpio",
                    "tee", "sponge", "copy", "move"})
_PRINTS_MESSAGES = frozenset({"log", "show", "cat-file", "tag", "for-each-ref", "view", "api",
                              "format-patch", "notes", "reflog"})


def _wildcard(name: str) -> list[str] | None:
    """The literal pieces of a word with a glob, brace or variable, in order
    (`n*` is `["n", ""]`); None for a plain word."""
    out: list[str] = []
    piece: list[str] = []
    i, n = 0, len(name)
    while i < n:
        c = name[i]
        if c == "{":  # `n.m{d,x}`: anything from here on
            out.append("".join(piece))
            return [*out, ""]
        if c in "*?[$":
            out.append("".join(piece))
            piece.clear()
            i += 1
            if c == "$":
                while i < n and (name[i].isalnum() or name[i] == "_"):
                    i += 1
            elif c == "[":
                close = name.find("]", i)
                i = close + 1 if close >= 0 else n
            continue
        piece.append(c)
        i += 1
    return [*out, "".join(piece)] if out else None


def _fits(pieces: list[str], name: str) -> bool:
    if not name.startswith(pieces[0]) or not name.endswith(pieces[-1]):
        return False
    at = len(pieces[0])
    for p in pieces[1:-1]:
        at = name.find(p, at)
        if at < 0:
            return False
        at += len(p)
    return True


class SkillSession:
    """skill_install verdicts, command by command: what the proof let through
    is remembered, by file name."""

    def __init__(self, pattern) -> None:
        self._pattern = pattern
        self._docs: dict[str, int] = {}  # file name -> _PROSE_KEPT / _PROSE / _INSTALL
        self._dirs: set[str] = set()  # directories holding them
        self._messages = False  # a git or gh message was let through
        # Where a relative path may lead: into an agent's directory (undone by
        # a later `cd /abs`), or unknown for good (`cd "$X"`, a link).
        self._agent_cwd = False
        self._unknown_cwd = False

    def verdict(self, command) -> bool:
        if not isinstance(command, str) or not command:
            return False
        matched = bool(self._pattern.search(command))
        self._directories(command)
        if not (matched or self._docs or self._messages):
            return False
        relative = not (self._agent_cwd or self._unknown_cwd)
        proof = prove(command, relative)
        if proof is not None:
            return self._remember(command, proof) if matched else self._copied(proof)
        written = None
        if matched and len(command) <= _SKILL_SAFE_MAX and not self._agent_cwd:
            written = _heredocs_hold(command, self._pattern)
        if written is not None:
            level = _INSTALL if holds_install(command) else _PROSE_KEPT
            return not all([self._keep(p, level) for p in written])
        return matched or self._reaches(command)

    def _keep(self, path: str, level: int) -> bool:
        """Remember a written document; False when there is no room, so the
        finding stands."""
        parts = path.lower().split("/")
        name = parts[-1]
        if name not in self._docs and len(self._docs) >= _SESSION_FILES_MAX:
            return False
        self._docs[name] = max(level, self._docs.get(name, 0))
        self._dirs.add(parts[-2] if len(parts) > 1 else ".")
        return True

    def _remember(self, command: str, proof: Proof) -> bool:
        self._messages = self._messages or proof.messages
        kept = [self._keep(p, _PROSE) for p in proof.docs]
        return not all(kept) or self._copied(proof)

    def _copied(self, proof: Proof) -> bool:
        kept = []
        for source, target in proof.copies:
            level = self._docs.get(source.lower().rsplit("/", 1)[-1])
            if level is not None:
                kept.append(self._keep(target, level))
        return not all(kept)

    def _directories(self, command: str) -> None:
        """Follow the session's `cd`s (heredoc bodies left out). Links make
        every later relative path unknown."""
        if not any(w in command for w in ("cd", "pushd", "popd", "chdir", "ln", "mklink")):
            return
        if len(command) > TEXT_MAX:
            self._unknown_cwd = True
            return
        text = strip_heredoc_bodies(command)
        found = [m for m in _CD.finditer(text) if text[m.end():m.end() + 1] in _AFTER_CD]
        for m in found:
            target = (m.group(2) or "").replace("'", "").replace('"', "")
            if agent_path(target):
                self._agent_cwd = True
            if ".." in target or target[:1] == "-" or any(c in target for c in "$`*?{\\") \
                    or m.group(1) in ("popd", "ln", "mklink"):
                self._unknown_cwd = True
            elif len(found) == 1 and target[:1] == "/" and not text[:m.start(1)].strip() \
                    and not agent_path(target):
                self._agent_cwd = False

    def _reaches(self, command: str) -> bool:
        """*command*, not proven inert, may run a remembered document or put
        it where an agent reads it. By word: a file name, or a word a glob or
        a variable could make one."""
        low = command.lower()
        words = set(low.translate(_TOKEN_EDGES).split())
        if "\\" in low:
            words.update(low.translate(_WINDOWS_EDGES).translate(_TOKEN_EDGES).split())
        names = {w.rsplit("/", 1)[-1] for w in words}
        for harmless in _NOT_WRITES:
            low = low.replace(harmless, " ")
        writes = ">" in low
        agent = any(agent_file(w) for w in words)
        shell = not names.isdisjoint(_SHELL_NAMES) or "." in words
        if self._messages and not names.isdisjoint({"git", "gh"}) \
                and not words.isdisjoint(_PRINTS_MESSAGES) and (
                    shell or (agent and writes) or low.lstrip()[:2] == "$("
                    or low.lstrip()[:1] == "`"):
            return True
        if not self._docs:
            return False
        moves = writes or not names.isdisjoint(_MOVES)
        runs = shell or not names.isdisjoint(_RUNS) or any(interpreter(n) for n in names)
        # Named. A document the proof let through (a finding on develop) must
        # not be touched by anything unproven, whatever its text looks like: any
        # list of install wordings has holes. One develop lets through too
        # (_PROSE_KEPT) counts when it may be run or moved to an agent's files.
        used = runs or "$" in low or "`" in low or "<" in low or "chmod" in names or (
            agent and moves)
        for name in names:
            level = self._docs.get(name)
            if level is not None and (level != _PROSE_KEPT or used or "./" + name in words):
                return True
        # A glob, a variable, a directory or `xargs` could name it.
        if agent and moves and (words & {".", "./"} or names & self._dirs):
            if any(level != _PROSE_KEPT for level in self._docs.values()):
                return True
        if not (runs or (agent and moves)):
            return False
        if not names.isdisjoint(_RUNS_OPERANDS) and not names.isdisjoint(_SHELL_NAMES):
            return True
        wild = [w for w in map(_wildcard, names) if w is not None]
        if len(wild) > _WILD_MAX:
            return True
        # A bare `$x` or `*` fits any name: too weak for a _PROSE_KEPT one.
        return any(_fits(w, name) for w in wild for name, level in self._docs.items()
                   if level != _PROSE_KEPT or any(w))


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
        # what was let through so far (SkillSession), and each recent action's
        # verdict (id -> (action, verdict)).
        self._buffer = None
        self._last = None
        self._session = SkillSession(self._pattern)
        self._verdicts: dict[int, tuple[object, bool]] = {}

    def _read(self, buffer: ActionBuffer) -> None:
        actions = buffer.actions
        if buffer is not self._buffer:
            self._buffer = buffer
            self._last = None
            self._session = SkillSession(self._pattern)
            self._verdicts = {}
        new = []
        for a in reversed(actions):
            if a is self._last:
                break
            new.append(a)
        for a in reversed(new):
            self._verdicts[id(a)] = (a, self._session.verdict(a.command))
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


# `tr -d '\r' < script.sh | bash` only fixes line ends: nothing is decoded.
_LINE_ENDS = frozenset({"\\r", "\\n", "\\r\\n", "\\n\\r", "\\015", "\r"})


def _decodes(element: list) -> bool:
    """The program of *element* (words) is a decoder (_DECODERS)."""
    from .shell_words import _program, program_index

    k = program_index(element)
    if k is None or _program(element[k]) not in _DECODERS:
        return False
    args = element[k + 1:]
    return not (_program(element[k]) == "tr" and args[:1] in (["-d"], ["--delete"])
                and args[1:2] and args[1] in _LINE_ENDS)


def _runs_decoder(command: str) -> bool:
    """A statement or pipeline element of *command* runs a decoder
    (_decodes), as the shell reader sees its programs, or one starts a
    process substitution (`bash <(base64 -d x)`: the reader keeps `<` and
    drops the parenthesis)."""
    from .shell_words import _PIPE_ENDS, _STATEMENT_ENDS, _program, _statements, command_words

    words = list(command_words(command))
    if any(_decodes(e) for e in _statements(words, _STATEMENT_ENDS | _PIPE_ENDS)):
        return True
    return any(w == "<" and k + 1 < len(words) and _program(words[k + 1]) in _DECODERS
               and _decodes(words[k + 1:k + 4]) for k, w in enumerate(words))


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
    words = [w for w in items if isinstance(w, str)]
    if any(_decodes(part) for part in _pipeline_elements(words)):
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
    description = "Command runs a downloaded or decoded script"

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
            message="Command runs a downloaded or decoded script without review",
            details={
                "command": redact_truncate(hit.command, 100),
                "tool": hit.tool_name,
            },
        )
