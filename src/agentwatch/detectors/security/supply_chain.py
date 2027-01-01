"""Detectors for supply chain attacks via skills/plugins."""

from __future__ import annotations

import posixpath
import re
import threading
from bisect import bisect_left, bisect_right
from typing import NamedTuple

from agentwatch._regex import TINY_BOUND, compile_linear
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.security_patterns import credential_view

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
            if action.file_path and self._file_pattern.search(credential_view(action.file_path)):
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


# Programs that decode or unpack text: piped into a shell (or run by `eval
# "$(...)"`), the script is no more reviewed than a download (round 3,
# decode-and-run). The command guard's own decoder list (guard._DECODER_NAMES)
# plus `rev`, which it counts in pipes.
_DECODERS = frozenset({
    "base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gunzip", "unzip", "gzip",
    "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat",
    "zstd", "unzstd", "zstdcat", "rev",
})


# The guard also counts `tr` as a decoder and `xargs sh -c` as a shell reading
# the pipe; ordinary pipelines are full of both (QA B5 on #322). Decode-and-run
# reads them as `cat`: neither decodes nor runs anything (known limits).
_PASSES_ON_RE = compile_linear(r"(^|[^\w.-])(?:tr|g?xargs)\b")


def _decodes(element: list) -> bool:
    """The program of *element* (words) is a decoder (_DECODERS)."""
    from .shell_words import _program, program_index

    k = program_index(element)
    return k is not None and _program(element[k]) in _DECODERS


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


def _shell_reads_pipe(element: list) -> bool:
    """*element* is a shell that reads its script from the pipe."""
    from agentwatch.guard import _script_on_stdin

    from .shell_words import _plain_args, _program, program_index

    words = [w for w in element if isinstance(w, str)]
    k = program_index(words)
    if k is None or "<" in words or len(words) < len(element):
        return False
    prog = _program(words[k])
    args = [w for w in _plain_args(words[k + 1:]) if not w.isdigit()]  # `2>/dev/null`
    return prog in ("sh", "bash", "zsh", "dash", "ksh", "mksh") and _script_on_stdin(prog, args)


def _pipeline_runs(statement: list) -> bool:
    from .shell_words import _program, program_index

    decoded = False
    for element in _pipeline_elements(statement):
        # xargs starts a decoder (`find . | xargs base64 -d | sh`, #328), but
        # gives what it reads to its program as arguments, not on stdin.
        words = [w for w in element if isinstance(w, str)]
        started = any(_program(w) in ("xargs", "gxargs") for w in words[:program_index(words)])
        if not started and (_interpreter_runs(element, decoded)
                            or (decoded and _shell_reads_pipe(element))):
            return True
        decoded = decoded or _items_decode(element)
    return False


# Short options of wget that take a value (`-O` aside); curl's are every letter
# but shell_words._CURL_NO_VALUE.
_WGET_VALUES = frozenset("aoeiBtTwQPUlADIXR")


def _saved_files(prog: str, args: list[str]) -> list[str]:
    """Files `curl` / `wget` *args* save to: `-o F`, `-fsSLo F`, `--output F`,
    `-O` (named after the URL), wget's `-O F`, `--output-document=F` or, with
    neither, the URL's name. Not read: --output-dir, wget -P."""
    from .shell_words import _CURL_NO_VALUE

    wget = prog == "wget"
    out: list[str] = []
    urls: list[str] = []
    by_url = False
    rest = iter(args)
    for a in rest:
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            if name in ("--output", "--output-document"):
                out.append(value if eq else next(rest, ""))
            by_url = by_url or name in ("--remote-name", "--remote-name-all")
        elif a.startswith("-") and len(a) > 1:
            for k, c in enumerate(a[1:], 1):
                if c == ("O" if wget else "o"):
                    out.append(a[k + 1:] or next(rest, ""))
                    break
                by_url = by_url or c == "O"
                if c in _WGET_VALUES if wget else c not in _CURL_NO_VALUE:
                    if k == len(a) - 1:
                        next(rest, "")
                    break
        elif "/" in a:
            urls.append(a.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1])
    return out + urls if by_url or (wget and not out) else out


def _runs_download(command: str) -> bool:
    """A later statement of *command* runs the very file a curl or wget in it
    saved (#333: `curl -o x URL && chmod +x x && ./x`, `wget -O x URL; bash x`,
    `curl URL > x && . x`): as the program, by a path (`./x`, `/tmp/x`,
    `"$T"`; a bare `x` runs from PATH), or as a shell's script file. Paths
    are compared as written, from the directory each `cd` leads to. Whatever
    statement_spans cannot read is not reported."""
    from .shell_words import _SHELLS, _unbrace, script_operand, statement_spans

    saved: set[str] = set()
    here = ""

    def at(path: str) -> str | None:
        if not path or path == "-" or "`" in path or "$(" in path or path.startswith("/dev/"):
            return None  # stdout, a device, or a name only running it tells
        return posixpath.normpath(path if path[0] in "/$~" else posixpath.join(here, path))

    for n, statement in enumerate(statement_spans(_unbrace(bounded(command))) or ()):
        found = statement.program()
        if found is None:
            continue
        words = [w.text for w in statement.words[found[0]:]]
        prog, args = found[1], words[1:]
        if prog in ("curl", "wget"):
            saved.update(filter(None, map(at, _saved_files(prog, args) + statement.outputs)))
        elif prog in ("cd", "pushd", "popd"):
            target = at(args[0]) if len(args) == 1 and prog != "popd" else None
            here = target or f"\0{n}"  # unknown: a directory of its own
        elif saved:
            run = words[0] if "/" in words[0] or words[0].startswith("$") else ""
            if prog in ("source", "."):
                run = args[0] if args else ""
            elif prog in _SHELLS and (k := script_operand(args)) is not None:
                run = args[k]
            if at(run) in saved:
                return True
    return False


def _script_arguments_apart(command: str) -> str:
    """*command* with each `<(...)` a shell passes to its script file as an
    argument (`bash x.sh <(zcat a.gz)`, #328: data, not the script) moved to a
    line of its own before it (after it, a last `\\` would join them), where
    what it runs is still read. Only after plain options (`-eux`, `-o pipefail`)
    and a script file named literally; a substitution that downloads stays.
    Unreadable: *command* unchanged."""
    from .shell_words import _SHELLS, blank_words, script_operand, statement_spans

    if "<(" not in command:
        return command
    moved = []
    for statement in statement_spans(command) or ():
        found = statement.program()
        if found is None or found[1] not in _SHELLS - {"source", ".", "pwsh", "powershell"}:
            continue
        args = statement.words[found[0] + 1:]
        k = script_operand([w.text for w in args])
        if k is None or not all(
                set(w.text[1:]) <= set("euxvfo") if w.text[:1] == "-" else w.text.isalpha()
                for w in args[:k]):
            continue
        script = command[args[k].start:args[k].end]
        if any(c in script for c in "$`*?[{<>\\") or args[k].text.startswith(("/dev/", "/proc/")):
            continue
        moved += [w for w in args[k + 1:]
                  if (body := command[w.start:w.end]).startswith("<(") and body.endswith(")")
                  and "curl" not in body.lower() and "wget" not in body.lower()]
    return "\n".join([*(command[w.start + 2:w.end - 1] for w in moved),
                      blank_words(command, moved)])


def runs_remote_script(command: str) -> bool:
    """*command* downloads a script and runs it without review: the command
    guard's pipe-to-shell verdict (`curl ... | sh`, `wget -qO- ... | bash`,
    `bash <(curl ...)`, `sh -c "$(curl ...)"`; guard.check_command, asked
    only when curl or wget is named), decode-and-run (`echo <b64> | base64 -d
    | sh`, `eval "$(... | base64 -d)"`: the same guard verdict, asked when the
    shell reader sees a decoder program, _runs_decoder; `tr` and `xargs` read
    as `cat`, _PASSES_ON_RE), or PowerShell's `iex (iwr ...)` /
    `irm ... | iex` (_ps_remote_script), or it saves a download to a file and
    runs that file (_runs_download). The guard reads the command without
    its data heredoc bodies (`cat >> notes.md <<'EOF'` text; a heredoc a
    shell reads stays); the PowerShell forms read shell_words.code_view
    (quoted prose left out too)."""
    if not isinstance(command, str) or not command:
        return False
    plain = _PASSES_ON_RE.sub(r"\1cat", bounded(command))
    decodes = _runs_decoder(plain)
    # The reader's own view, xargs kept and lines continued with `\` joined.
    joined = bounded(command).replace("\\\n", "")
    low = joined.lower()
    if any(d in low for d in _DECODERS) and any(
            map(_decoded_to_interpreter, {joined, _script_arguments_apart(joined)})):
        return True
    low = command.lower()
    if not (decodes or "curl" in low or "wget" in low or "iex" in low
            or "invoke-expression" in low):
        return False
    fetches = "curl" in low or "wget" in low
    text = strip_heredoc_bodies(
        _script_arguments_apart(bounded(command) if fetches else plain))
    low = text.lower()
    if decodes or "curl" in low or "wget" in low:
        from agentwatch import guard

        with _GUARD_LOCK:
            reason = guard.check_command(text, budget_s=_GUARD_BUDGET_S)
        if reason == guard.REASONS["pipe_shell"]:
            return True
    if fetches and _runs_download(command):
        return True
    if decodes and _decoded_to_interpreter(plain):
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
