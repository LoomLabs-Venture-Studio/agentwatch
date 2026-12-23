"""Proof that install words in a command are inert text (skill_install).

The question is never "does this text run?" (a list of the ways text can run
always has holes) but "is every statement of this command one of a few forms
known not to run, move or store it where it could be run?". prove() answers
with a Proof only when:

- the whole command reads under a small, strict shell grammar (_read). Groups,
  loops, `$(...)`, backticks, process substitution, `&`, `<`, assignments,
  `$'...'`, a heredoc terminator that is not exact: all unsure;
- every statement is in the closed table (_CHECKS) with only options known to
  be harmless: greps, `sed -n` prints and plain filters whose output ends at
  the terminal; `git commit|tag` and `gh pr|issue|release` messages; `echo`,
  `cat <<` or `tee <<` into a plain document (plain_doc, an allowlist); and
  neutral neighbours (`cd /x`, `git add|push`, `mkdir`);
- no text it stores (a document, a message) holds an install command
  (holds_install): prose about skills only.

Anything else is None, and the caller keeps its regex verdict. One pass over
the text, no backtracking.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple

from agentwatch._regex import compile_linear

TEXT_MAX = 64 * 1024


class _UnsureError(Exception):
    """The command is not proven inert."""


class Proof(NamedTuple):
    docs: list[str]  # documents written
    copies: list[tuple[str, str]]  # documents copied or moved (source, target)
    messages: bool  # a git / gh message was stored


# --- the reader -------------------------------------------------------------

class _Word:
    __slots__ = ("text", "var", "glob")

    def __init__(self) -> None:
        self.text = ""  # quotes removed; a `$NAME` stays as written
        self.var = False
        self.glob = False

    def literal(self) -> str:
        if self.var or self.glob:
            raise _UnsureError
        return self.text


class _Statement:
    __slots__ = ("words", "targets", "body", "pipe_in", "pipe_out")

    def __init__(self, pipe_in: bool) -> None:
        self.words: list[_Word] = []
        self.targets: list[_Word] = []  # files stdout is written to
        self.body: str | None = None  # its heredoc
        self.pipe_in = pipe_in
        self.pipe_out = False


_NAME_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_NAME = _NAME_START | frozenset("0123456789")
_ENDS = frozenset(" \t\n;|&>")


def _expansion(text: str, i: int) -> int:
    """End of the plain `$NAME`, `${NAME}` or `$?` at *i*, or of a lone `$`.
    Every other `$` form can run code or build unknown text."""
    j, n = i + 1, len(text)
    if j < n and text[j] == "{":
        j += 1
        if j >= n or text[j] not in _NAME_START:
            raise _UnsureError
        while j < n and text[j] in _NAME:
            j += 1
        if j >= n or text[j] != "}":
            raise _UnsureError
        return j + 1
    if j < n and text[j] in "(['\"`":
        raise _UnsureError
    if j < n and text[j] in _NAME_START:
        while j < n and text[j] in _NAME:
            j += 1
        return j
    return j + 1 if j < n and text[j] in "?#$!0123456789@*-" else j


def _delimiter(text: str, i: int) -> tuple[str, bool, bool, int]:
    """(delimiter, quoted, `<<-`, end) of the heredoc whose `<<` is at *i*."""
    n = len(text)
    i += 2
    tabs = text.startswith("-", i)
    i += tabs
    while i < n and text[i] in " \t":
        i += 1
    quote = text[i] if i < n and text[i] in "'\"" else ""
    i += bool(quote)
    start = i
    while i < n and text[i] in _NAME:
        i += 1
    delim = text[start:i]
    if not delim or delim[0] not in _NAME_START:
        raise _UnsureError
    if quote:
        if not text.startswith(quote, i):
            raise _UnsureError
        i += 1
    if i < n and text[i] not in _ENDS:
        raise _UnsureError
    return delim, bool(quote), tabs, i


def _heredoc_body(
    text: str, i: int, delim: str, quoted: bool, tabs: bool, nested: bool = False,
) -> tuple[str, int]:
    """(body, offset after the terminator's text) of the heredoc whose body
    starts at *i*. The terminator must be exact, as bash wants it; a line
    that only looks like it (`  EOF`, `EOF)`, `EOF `) is unsure, and so is
    an unquoted body the shell would change (`$(...)`, a line ending in a
    backslash). *nested* (inside `$(...)`): bash can end the body at any line
    starting with the delimiter (seen by fuzzing), so any such line is."""
    start, n = i, len(text)
    while True:
        nl = text.find("\n", i)
        stop = n if nl < 0 else nl
        line = text[i:stop]
        if (line.lstrip("\t") if tabs else line) == delim:
            body = text[start:i]
            break
        near = line.strip()
        if near.startswith(delim) and (
                nested or not near[len(delim):].strip(" \t)`'\";&|")):
            raise _UnsureError
        if nl < 0:
            raise _UnsureError  # never closed
        i = nl + 1
    if not quoted:
        if "`" in body or "\\\n" in body:
            raise _UnsureError
        k = body.find("$")
        while k >= 0:
            k = body.find("$", _expansion(body, k))
    return body, stop


def _cat_heredoc(text: str, i: int) -> tuple[str, int]:
    """`$(cat <<'EOF' ... EOF )` at *i*, inside double quotes, and nothing
    else in it: (body, end). The usual way to pass a long message."""
    j, n = i + 2, len(text)
    while j < n and text[j] in " \t":
        j += 1
    if not text.startswith("cat", j):
        raise _UnsureError
    j += 3
    while j < n and text[j] in " \t":
        j += 1
    if not text.startswith("<<", j) or text.startswith("<<<", j):
        raise _UnsureError
    delim, quoted, tabs, j = _delimiter(text, j)
    while j < n and text[j] in " \t":
        j += 1
    if not text.startswith("\n", j):
        raise _UnsureError
    body, j = _heredoc_body(text, j + 1, delim, quoted, tabs, nested=True)
    while j < n and text[j] in " \t\n":
        j += 1
    if not text.startswith(")", j):
        raise _UnsureError
    return body, j + 1


def _double_quoted(text: str, i: int, word: _Word) -> tuple[str, int]:
    """(text, end) of the double-quoted string whose text starts at *i*."""
    out: list[str] = []
    n = len(text)
    while True:
        if i >= n:
            raise _UnsureError
        c = text[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "`":
            raise _UnsureError
        if c == "\\":
            nxt = text[i + 1:i + 2]
            if nxt != "\n":
                out.append(nxt if nxt in '$`"\\' else c + nxt)
            i += 2
            continue
        if c == "$":
            if text.startswith("$(", i):
                body, i = _cat_heredoc(text, i)
                out.append(body)
                continue
            end = i + 1 if text[i + 1:i + 2] in ("'", '"') else _expansion(text, i)
            word.var = word.var or end > i + 1
            out.append(text[i:end])
            i = end
            continue
        out.append(c)
        i += 1


def _read(text: str) -> list[_Statement]:
    """The statements of *text*, or _UnsureError."""
    if len(text) > TEXT_MAX or any((c < " " and c not in "\n\t") or c == "\x7f" for c in text):
        raise _UnsureError
    out: list[_Statement] = []
    cur = _Statement(False)
    word: _Word | None = None
    parts: list[str] = []
    target = False  # the next word is a redirection's target
    pending: list[tuple[_Statement, str, bool, bool]] = []

    def end_word() -> None:
        nonlocal word, target
        if word is None:
            return
        word.text = "".join(parts)
        parts.clear()
        if target:
            if word.var or word.glob or word.text != "/dev/null":
                cur.targets.append(word)
            target = False
        else:
            cur.words.append(word)
        word = None

    def end_statement(pipe: bool) -> None:
        nonlocal cur
        end_word()
        if target:
            raise _UnsureError
        if cur.words:
            cur.pipe_out = pipe
            out.append(cur)
        elif pipe or cur.pipe_in or cur.targets or cur.body is not None:
            raise _UnsureError
        cur = _Statement(pipe)

    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            end_word()
            i += 1
        elif c == "\n":
            end_word()
            if not (cur.pipe_in and not cur.words):  # `a |` goes on to the next line
                end_statement(False)
            i += 1
            for statement, delim, quoted, tabs in pending:
                body, i = _heredoc_body(text, i, delim, quoted, tabs)
                statement.body = body
                if i < n:
                    i += 1  # the terminator's newline
            pending.clear()
        elif c == "#" and word is None:
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
        elif c == ";":
            if text.startswith(";;", i):
                raise _UnsureError
            end_statement(False)
            i += 1
        elif c == "|":
            if text.startswith("||", i):
                end_statement(False)
                i += 2
            elif text.startswith("|&", i):
                raise _UnsureError
            else:
                end_statement(True)
                i += 1
        elif c == "&":
            if text.startswith("&&", i):
                end_statement(False)
                i += 2
            elif text.startswith("&>", i) and not text.startswith("&>>", i):
                end_word()
                i = _dev_null(text, i + 2)
            else:
                raise _UnsureError
        elif c == ">":
            fd = "".join(parts) if word is not None else ""
            if word is not None and fd.isdigit() and text[i - len(fd):i] == fd:
                word = None  # `2>`: a descriptor
                parts.clear()
            else:
                fd = ""
            end_word()
            if target or fd not in ("", "1", "2"):
                raise _UnsureError
            i += 1
            if text[i:i + 1] == "&":  # `2>&1`, `>&2`
                if text[i + 1:i + 2] not in ("1", "2") or text[i + 2:i + 3] not in (
                        "", " ", "\t", "\n", ";", "|", ">", "&"):
                    raise _UnsureError
                i += 2
            elif fd == "2":
                i = _dev_null(text, i + text.startswith(">", i))
            else:
                i += text.startswith(">", i)
                if text[i:i + 1] in ("(", "|", "&", ">", "<"):
                    raise _UnsureError
                target = True
        elif c == "<":
            if not text.startswith("<<", i) or text.startswith("<<<", i):
                raise _UnsureError
            if word is not None and "".join(parts).isdigit():
                raise _UnsureError
            end_word()
            if target or (pending and pending[-1][0] is cur):
                raise _UnsureError
            delim, quoted, tabs, i = _delimiter(text, i)
            pending.append((cur, delim, quoted, tabs))
        elif c in "()`{}":
            raise _UnsureError
        else:
            if c == "\\" and text.startswith("\n", i + 1):
                i += 2  # a line continuation joins the lines
                continue
            if word is None:
                word = _Word()
            if c == "\\":
                if i + 1 >= n:
                    raise _UnsureError
                parts.append(text[i + 1])
                i += 2
            elif c == "'":
                close = text.find("'", i + 1)
                if close < 0:
                    raise _UnsureError
                parts.append(text[i + 1:close])
                i = close + 1
            elif c == '"':
                body, i = _double_quoted(text, i + 1, word)
                parts.append(body)
            elif c == "$":
                end = _expansion(text, i)
                word.var = True
                parts.append(text[i:end])
                i = end
            else:
                word.glob = word.glob or c in "*?["
                parts.append(c)
                i += 1
    end_statement(False)
    if pending:
        raise _UnsureError
    return out


def _dev_null(text: str, i: int) -> int:
    """End of the `/dev/null` at *i* (blanks skipped)."""
    while text[i:i + 1] in (" ", "\t"):
        i += 1
    end = i + len("/dev/null")
    if not text.startswith("/dev/null", i) or text[end:end + 1] not in (
            "", " ", "\t", "\n", ";", "|", ">", "&"):
        raise _UnsureError
    return end


# --- documents and stored text ------------------------------------------------

DOC_EXTENSIONS = frozenset({"md", "markdown", "txt", "rst", "adoc"})
# Agent instruction files: text there is read by an agent as instructions.
AGENT_FILES = frozenset({
    "claude.md", "claude.local.md", "agents.md", "agent.md", "gemini.md", "conventions.md",
    "copilot-instructions.md", "skill.md", "warp.md", "agents.override.md", "claude.md.txt",
    "llms.txt",
    # Moltbot's workspace files (`~/clawd/`).
    "soul.md", "heartbeat.md", "tools.md", "identity.md", "bootstrap.md", "memory.md",
})
# Directories an agent reads commands, agents, rules and skills from.
AGENT_DIRS = frozenset({
    "commands", "agents", "skills", "rules", "prompts", "clawd", "plugins", "plugin", "hooks",
})
_AGENT_DOTS = frozenset({
    ".claude", ".cursor", ".github", ".windsurf", ".gemini", ".codex", ".continue", ".clinerules",
    ".windsurfrules", ".cursorrules", ".moltbot", ".clawdbot", ".openclaw", ".agents", ".kilo",
    ".opencode", ".aider.conf.yml",
})
# Agents by name: `claude -p "$(cat plan.md)"` gives one a document.
AGENT_NAMES = frozenset({
    "claude", "gemini", "codex", "cursor-agent", "copilot", "aider", "opencode", "moltbot",
    "clawdbot", "openclaw", "goose", "llm", "ollama", "agy", "kilo", "cline",
})
# A word of a file name that may name an agent's instructions.
_AGENT_WORDS = AGENT_DIRS | frozenset({
    "agent", "claude", "gemini", "copilot", "cursor", "codex", "windsurf", "cline", "aider",
    "warp", "llms", "llm", "ai", "moltbot", "clawdbot", "openclaw", "rule", "prompt", "command",
    "memory", "soul", "heartbeat", "tools", "tool", "identity", "bootstrap", "instructions",
    "instruction", "conventions", "convention", "persona", "personas", "context", "system",
    "override", "hook", "guidelines", "user",
})
# A word that says a file is an ordinary document (or `/tmp/...`): the target
# is allowed for what it is, not because it is on no list of agent files.
_DOC_WORDS = frozenset({
    "readme", "changelog", "changes", "history", "news", "plan", "plans", "note", "notes", "todo",
    "roadmap", "contributing", "design", "spec", "specs", "summary", "report", "reports",
    "release", "releases", "body", "pr", "issue", "issues", "doc", "docs", "draft", "drafts",
    "comment", "comments", "message", "msg", "migration", "guide", "guides", "faq", "review",
    "analysis", "findings", "results", "checklist", "proposal", "rfc", "adr", "desc",
    "description",
})
_PATH_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./~+-")


def _name_words(part: str) -> list[str]:
    return "".join(c if c.isalpha() else " " for c in part).split()


def agent_path(path: str) -> bool:
    """*path* is, or is under, a dot name, an agent's directory or one of its
    instruction files."""
    parts = [p for p in path.replace("\\", "/").lower().split("/") if p not in ("", ".", "..")]
    if ".claude" in parts[:-2]:
        i = parts.index(".claude")
        if parts[i + 1] == "worktrees":  # a checkout (`.claude/worktrees/<name>`)
            del parts[i:i + 3]
    return any(p.startswith(".") or p in AGENT_DIRS or p in AGENT_FILES for p in parts)


def agent_file(path: str) -> bool:
    """*path* names an agent's own instruction file or directory (narrower
    than agent_path: not every dot name)."""
    if "/" not in path and "." not in path:
        return False
    parts = path.lower().split("/")
    return any(p in _AGENT_DOTS or p in AGENT_FILES or (p in AGENT_DIRS and "/" in path)
               for p in parts)


def plain_doc(path: str) -> bool:
    """*path* is a literal document path that is ordinary by its own words:
    under `/tmp`, or named (or under a directory named) README, PLAN, notes,
    docs, ... and nothing in it may name an agent's instructions."""
    if not path or not set(path) <= _PATH_CHARS or agent_path(path):
        return False
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    if not parts or ".." in parts or "~" in path[1:]:
        return False
    name = parts[-1]
    if name.count(".") != 1 or name.rpartition(".")[2] not in DOC_EXTENSIONS:
        return False
    stem = _name_words(name.partition(".")[0])
    dirs = [_name_words(p) for p in parts[:-1]]
    in_docs = any(w in _DOC_WORDS for words in dirs for w in words)
    named = [w for words in dirs for w in words] + [w for w in stem if w != "skills"]
    if any(w in _AGENT_WORDS for w in named):
        return False
    if any(w.startswith("skill") for w in stem) and not in_docs:
        return False  # `docs/skills.md` is a page, `skill-x.md` may be a skill
    return in_docs or path.startswith(
        ("/tmp/", "/var/tmp/", "/private/tmp/")) or any(
        w in _DOC_WORDS for w in stem)


# Programs that run a skill CLI given as an argument (`npx skills install x`).
_RUNNERS = frozenset({
    "npx", "bunx", "uvx", "pipx", "pnpx", "dlx", "npm", "pnpm", "yarn", "bun", "uv", "deno",
    "sudo", "doas", "env", "exec", "run", "xargs", "nohup", "time", "command", "eval", "sh",
    "bash", "zsh", "python", "python3", "node",
})
# Words before "skills install" that are prose, not a program.
_ARTICLES = frozenset({"how", "the", "when", "why", "where", "our", "your", "these", "those", "all",
                       "new", "each", "any", "other", "some"})
_AGENT_CLIS = frozenset({"claude", "gemini", "codex", "openclaw", "agent"})
_CLI_INSTALLS = (("molthub", "install"), ("clawdhub", "install"),
                 ("moltbot", "add", "skill"), ("clawdbot", "add", "skill"))
# The two ways a line is cut into commands: quotes dropped (`npx "skill"
# install`), and quotes as edges (`bash -c "skill install x"`). `$` stays.
_CUT = {**{ord(c): ";" for c in ";|&()`<>"}, **{ord(c): None for c in "{}\\"}}
_DROP_QUOTES = {**_CUT, ord("'"): None, ord('"'): None}
_CUT_QUOTES = {**_CUT, ord("'"): ";", ord('"'): ";"}


def _in_order(line: str, words: tuple[str, ...]) -> bool:
    at = 0
    for w in words:
        at = line.find(w, at)
        if at < 0:
            return False
        at += len(w)
    return True


def _install_segment(words: list[str]) -> bool:
    """One command's words install a skill: `skill install x` as the command
    itself (after assignments, a prompt and options), or a skill word, or a
    variable, after a package runner or an agent's CLI."""
    i = 0
    while i < len(words) and (words[i] in ("$", "!", "%") or (
            "=" in words[i] and not words[i].startswith("-"))):
        i += 1
    installs = [k for k, w in enumerate(words) if "install" in w]
    if i >= len(words) or not installs:
        return False
    first = words[i]
    if "skill" not in first and first not in _ARTICLES and first[-1].isalnum() \
            and any(map(str.isalpha, first)) and i + 1 < len(words) and "skill" in words[i + 1]:
        i += 1  # `moltbot skills install x`: a CLI with a skill command
    if ("skill" in words[i] and words[i][-1].isalnum()) or words[i].startswith("$"):
        k = i + 1
        while k < len(words) and words[k].startswith("-"):
            k += 1
        if k < len(words) and words[k].startswith("install"):
            return True
    run = False
    for k, w in enumerate(words[:installs[-1]]):
        if run and ("skill" in w or w.startswith("$")):
            return True
        if w in _AGENT_CLIS and "skill" in words[k + 1]:
            return True
        run = run or w.rsplit("/", 1)[-1] in _RUNNERS
    return False


def holds_install(text: str) -> bool:
    """*text* holds an install command: a skill CLI by name anywhere on a
    line (_CLI_INSTALLS), or `skill ... install` where it is a command
    (_install_segment). "docs: how skills install their hooks",
    "skill_install" and "the skills. Install them" are prose: no shell
    installs anything from them, wherever the text ends up. Lines joined by
    a backslash are one line. Linear."""
    for line in text.replace("\\\n", "").casefold().split("\n"):
        if "install" not in line and "skill" not in line:
            continue
        if any(_in_order(line, words) for words in _CLI_INSTALLS):
            return True
        if "install" in line and any(
                _install_segment(segment.split())
                for cut in (_DROP_QUOTES, _CUT_QUOTES)
                for segment in line.translate(cut).split(";")):
            return True
    return False


# --- the closed table ---------------------------------------------------------

class _Options(NamedTuple):
    """The options of one program known to be harmless: short flags, short
    letters taking a value, long flags, long names taking a value."""

    flags: str = ""
    values: str = ""
    long_flags: frozenset[str] = frozenset()
    long_values: frozenset[str] = frozenset()

    def read(self, words: list[_Word]) -> tuple[list[_Word], list[tuple[str, str]]]:
        """(operands, (option, value) pairs); any other option is unsure, as
        is a word a glob could turn into one."""
        operands: list[_Word] = []
        given: list[tuple[str, str]] = []
        i, n = 0, len(words)
        while i < n:
            word = words[i]
            text = word.text
            i += 1
            if word.glob and text[:1] in ("*", "?", "["):
                raise _UnsureError
            if text == "--":
                operands += words[i:]
                break
            if not text.startswith("-") or text == "-":
                operands.append(word)
                continue
            if text.startswith("--"):
                name, eq, value = text.partition("=")
                if eq and name in self.long_values:
                    given.append((name, value))
                elif not eq and name in self.long_flags:
                    given.append((name, ""))
                elif not eq and name in self.long_values and i < n:
                    given.append((name, words[i].text))
                    i += 1
                else:
                    raise _UnsureError
                continue
            for k, c in enumerate(text[1:], 2):
                if c in self.flags:
                    given.append(("-" + c, ""))
                    continue
                if c not in self.values:
                    raise _UnsureError
                if text[k:]:
                    given.append(("-" + c, text[k:]))
                elif i < n:
                    given.append(("-" + c, words[i].text))
                    i += 1
                else:
                    raise _UnsureError
                break
        return operands, given


def _names(text: str) -> frozenset[str]:
    return frozenset("--" + w for w in text.split())


_DIGITS = "0123456789"
_GREP_FLAGS = _names(
    "color count ignore-case line-number recursive files-with-matches files-without-match "
    "only-matching quiet no-messages with-filename no-filename extended-regexp fixed-strings "
    "perl-regexp word-regexp invert-match text")
_GREP_VALUES = _names(
    "include exclude exclude-dir color context after-context before-context max-count regexp")
_GREP = _Options("abcEFGhHiIlLnoPqrRsvwx" + _DIGITS, "ABCem", _GREP_FLAGS, _GREP_VALUES)
_FILTERS: dict[str, _Options] = {
    "grep": _GREP, "egrep": _GREP, "fgrep": _GREP,
    "rg": _Options(
        "abcFhHiIlLnNoPqsSuUvwx0." + _DIGITS, "ABCegmMtTr",
        _GREP_FLAGS | _names("hidden no-ignore files heading no-heading multiline pcre2 json "
                             "stats vimgrep trim"),
        _GREP_VALUES | _names("glob iglob type type-not max-depth sort")),
    "cat": _Options("AbeEnstTuv"),
    "head": _Options("qv" + _DIGITS, "nc"),
    "tail": _Options("qv" + _DIGITS, "nc"),
    "wc": _Options("clLmw"),
    "cut": _Options("s", "bcdf"),
    "tr": _Options("cCds"),
    "sort": _Options("bdfghiMnrRuV", "kt"),
    "uniq": _Options("cdiu"),
    "ls": _Options("aAcdfFghHiklLmnoprRsStuUvwxXZ1", "", _names("color")),
}
_SED = _Options("nEr")
_SED_ADDRESS = r"(?:\d+|\$|\+\d+|/(?:[^/\\\n]|\\.)*/)"
_SED_COMMAND = rf"[ \t]*(?:{_SED_ADDRESS}(?:,{_SED_ADDRESS})?)?!?[pdq=][ \t]*"
_SED_PRINT = compile_linear(rf"{_SED_COMMAND}(?:;{_SED_COMMAND})*")

_LOG = _Options(
    "pswubz" + _DIGITS, "nGSU",
    _names("stat shortstat numstat oneline name-only name-status cached staged graph all decorate "
           "no-color color patch no-patch check first-parent merges no-merges reverse"),
    _names("format pretty since until author grep max-count unified color date diff-filter"))
_REFS = _names("show-current short abbrev-ref show-toplevel verify")
_REMOTE = _Options("uqv", "", _names("set-upstream tags no-verify force-with-lease quiet prune"))
_MESSAGE_VALUES = _names("message file author date")
_GIT: dict[str, _Options] = {
    "commit": _Options(
        "aqsn", "mF", _names("all amend no-edit allow-empty no-verify signoff quiet"),
        _MESSAGE_VALUES),
    "tag": _Options("a", "mF", frozenset(), _MESSAGE_VALUES),
    "grep": _Options("aciEFGhHIlLnoPqvw" + _DIGITS, "ABCem",
                     _names("cached untracked count name-only line-number ignore-case heading "
                            "break show-function"), _names("max-depth")),
    "add": _Options("Aufv", "", _names("all update force")),
    "status": _Options("sbuv", "", _names("short branch porcelain")),
    "diff": _LOG, "log": _LOG, "show": _LOG,
    "push": _REMOTE, "fetch": _REMOTE,
    "branch": _Options("", "", _REFS), "rev-parse": _Options("", "", _REFS),
    "checkout": _Options("", "b"), "switch": _Options("", "c"),
}
_GH = _Options(
    "d", "tbnFBHRlarqsL",
    _names("draft approve request-changes comment comments prerelease latest"),
    _names("title body notes body-file notes-file base head repo label assignee reviewer "
           "milestone target latest json jq add-label remove-label search state limit"))
_GH_VERBS = frozenset({"create", "edit", "comment", "review", "view", "list", "checks", "ready",
                       "status", "diff"})
_MESSAGE_OPTIONS = frozenset({"-m", "--message", "-t", "--title", "-b", "--body", "-n", "--notes"})
_FILE_OPTIONS = frozenset({"-F", "--file", "--body-file", "--notes-file"})
_REMOTE_CHARS = _PATH_CHARS | frozenset("@")


class _Prover:
    """Checks statements in order, collecting what they store."""

    def __init__(self, relative: bool) -> None:
        self.relative = relative  # a relative path is known to be in no agent dir
        self.docs: list[str] = []
        self.copies: list[tuple[str, str]] = []
        self.stored: list[str] = []
        self.messages = False

    def doc(self, word: _Word) -> str:
        path = word.literal()
        if not plain_doc(path) or not (self.relative or path[0] in "/~"):
            raise _UnsureError
        return path

    def statement(self, st: _Statement) -> None:
        name = st.words[0].literal()
        check = _CHECKS.get(name)
        if check is None:
            raise _UnsureError
        if st.targets and (name not in _WRITERS or st.pipe_in or st.pipe_out
                           or len(st.targets) > 1):
            raise _UnsureError
        if st.body is not None and name not in _BODY_READERS:
            raise _UnsureError
        if (st.pipe_in or st.pipe_out) and name not in _PIPED:
            raise _UnsureError
        check(self, name, st)

    def message(self, st: _Statement, given: list[tuple[str, str]]) -> None:
        texts = [v for o, v in given if o in _MESSAGE_OPTIONS]
        stdin = any(o in _FILE_OPTIONS and v == "-" for o, v in given)
        if stdin != (st.body is not None):
            raise _UnsureError
        self.stored += texts
        if st.body is not None:
            self.stored.append(st.body)
        self.messages = self.messages or bool(texts) or stdin

    def echo(self, name: str, st: _Statement) -> None:
        texts = [w.text for w in st.words[1:]]
        if name == "printf" and texts[:1] and texts[0].startswith("-"):
            raise _UnsureError  # `printf -v PATH`
        if not st.targets:
            return
        # The text a file gets must be the text read here.
        if any("\\" in t for t in texts) or (
                texts and texts[0][:1] == "-" and texts[0][1:].isalpha()):
            raise _UnsureError
        if name == "printf" and (len(texts) != 1 or "%" in texts[0]):
            raise _UnsureError
        self.docs.append(self.doc(st.targets[0]))
        self.stored.append(" ".join(texts))

    def filter(self, name: str, st: _Statement) -> None:
        operands, _ = _FILTERS[name].read(st.words[1:])
        if name == "uniq" and len(operands) > 1:
            raise _UnsureError  # `uniq IN OUT` writes OUT
        if name in ("rg", "sort") and any(w.text.startswith("$") for w in operands):
            raise _UnsureError  # its value may be `--pre=...`
        if st.body is not None:
            if any(w.text != "-" for w in operands):
                raise _UnsureError
            if st.targets:
                self.docs.append(self.doc(st.targets[0]))
                self.stored.append(st.body)
        elif st.targets:
            raise _UnsureError

    def tee(self, name: str, st: _Statement) -> None:
        operands, _ = _Options("a").read(st.words[1:])
        if st.body is None or st.targets or len(operands) != 1:
            raise _UnsureError
        self.docs.append(self.doc(operands[0]))
        self.stored.append(st.body)

    def sed(self, name: str, st: _Statement) -> None:
        operands, _ = _SED.read(st.words[1:])
        if not operands or _SED_PRINT.fullmatch(operands[0].literal()) is None:
            raise _UnsureError

    def cd(self, name: str, st: _Statement) -> None:
        if len(st.words) != 2:
            raise _UnsureError
        path = st.words[1].literal()
        if not path or path[0] == "-":
            raise _UnsureError
        if ".." in path or agent_path(path):
            self.relative = False

    def paths(self, name: str, st: _Statement) -> None:
        _Options("fpv" if name == "mkdir" else "fv").read(st.words[1:])

    def copy(self, name: str, st: _Statement) -> None:
        operands, _ = _Options("fpv" if name == "cp" else "fv").read(st.words[1:])
        if len(operands) != 2:
            raise _UnsureError
        self.copies.append((self.doc(operands[0]), self.doc(operands[1])))

    def neutral(self, name: str, st: _Statement) -> None:
        pass

    def git(self, name: str, st: _Statement) -> None:
        words = st.words[1:]
        if words[:1] and words[0].text == "--no-pager":
            words = words[1:]
        if len(words) > 2 and words[0].text == "-C":
            words[1].literal()
            words = words[2:]
        sub = words[0].literal() if words else ""
        options = _GIT.get(sub)
        if options is None:
            raise _UnsureError
        operands, given = options.read(words[1:])
        if sub in ("commit", "tag"):
            if not any(o in _MESSAGE_OPTIONS or o in _FILE_OPTIONS or o == "--no-edit"
                       for o, _ in given):
                raise _UnsureError  # opens an editor
            self.message(st, given)
        elif st.body is not None:
            raise _UnsureError
        elif sub == "grep" and any(w.text.startswith("$") for w in operands):
            raise _UnsureError  # its value may be `-Osh`
        elif sub in ("push", "fetch"):
            if any(not set(w.literal()) <= _REMOTE_CHARS for w in operands):
                raise _UnsureError  # `ext::sh -c ...`
        elif sub in ("checkout", "switch") and (operands or not given):
            raise _UnsureError  # only a new branch: no file changes

    def gh(self, name: str, st: _Statement) -> None:
        words = st.words[1:]
        if len(words) < 2 or words[0].text not in ("pr", "issue", "release") \
                or words[1].text not in _GH_VERBS:
            raise _UnsureError
        _, given = _GH.read(words[2:])
        self.message(st, given)


_Check = Callable[[_Prover, str, _Statement], None]
_CHECKS: dict[str, _Check] = {
    **{name: _Prover.filter for name in _FILTERS},
    "echo": _Prover.echo, "printf": _Prover.echo, "tee": _Prover.tee, "sed": _Prover.sed,
    "cd": _Prover.cd, "mkdir": _Prover.paths, "rm": _Prover.paths,
    "cp": _Prover.copy, "mv": _Prover.copy,
    "true": _Prover.neutral, "pwd": _Prover.neutral,
    "git": _Prover.git, "gh": _Prover.gh,
}
_WRITERS = frozenset({"echo", "printf", "cat"})
_BODY_READERS = frozenset({"cat", "tee", "git", "gh"})
# Statements allowed in a pipeline: all print, and nothing in the table that
# reads a pipe writes, so the text ends at the terminal.
_PIPED = frozenset(_FILTERS) | frozenset({"echo", "printf", "sed", "git", "gh"})


def prove(command: str, relative: bool = True) -> Proof | None:
    """The Proof that no text in *command* can run (see the module text), or
    None. *relative*: a relative path is known not to be in an agent's
    directory (no `cd` there, or to an unknown place, before)."""
    try:
        prover = _Prover(relative)
        for st in _read(command):
            prover.statement(st)
    except _UnsureError:
        return None
    # Together, so a command split over two writes is seen too.
    if any(holds_install(t) for t in prover.stored) or holds_install(" ".join(prover.stored)):
        return None
    return Proof(prover.docs, prover.copies, prover.messages)
