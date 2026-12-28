"""Exact-word reads of a shell command for the security detectors.

Not a shell parser: the command is cut into words on whitespace and on a
fixed set of punctuation, and into statements on `;`, `&`, `|` and newlines.
Before that, the bodies of data heredocs (`cat > f <<'EOF'`) and quoted
strings holding whitespace (commit messages, `python -c` programs) are left
out, unless a shell runs them (`bash <<EOF`, `bash -c '...'`, `ssh h '...'`:
then they are read as statements). No regex; each pass is one walk over the
text, and only the first and last TEXT_MAX / 2 chars of a longer command are
read, so every function here is linear and bounded. Used by:

- credential reads through commands (`cat .env`, `type C:\\...\\.aws\\credentials`,
  `Get-Content ~\\.ssh\\id_rsa`): credential_paths_read();
- network uploads (`curl -d @.env`, `curl -F f=@x`, `wget --post-file`,
  `Invoke-RestMethod -InFile` / `-Body (Get-Content ...)`, `... | nc host
  port`, `gh gist create`), the credential files each
  sends (its own `@file` / -T / -InFile / gist files, its own `$(cat ...)`, or
  a file an earlier command of its pipeline reads when it reads stdin) and
  whether its hosts are all loopback: uploads(), is_upload().

The program of a statement comes after assignments (`LC_ALL=C cat`) and
wrappers with their options and operands (`sudo -u x`, `timeout 5s`,
`ionice -c3`, `env -i`; program_index). A reader's option values are not
files (`scp -i key`, `cut -d= -f1`, `rg -g '!.env'`), and a reader printing
no file text is not a read (`grep -q|-c|-l`, `sed -i`). An empty argument
(`grep '' .env`) stays a word. Public and test material (secret_material:
`*.pub`, `~/.ssh/config`, certificates, test fixtures) is never a secret
read or sent; paths are judged with `.` and `..` resolved (norm_path).

Loading a file into the shell (`source .env`, `. .env`, `export $(cat .env |
xargs)`, `env $(cat .env) cmd`) is not a read (board, PR #310): the values
reach the environment, not the transcript.

A credential path is one is_sensitive_path() matches (POSIX and Windows
forms, #268/#301): the same rule as a file tool's read, so `.env.example`,
`.env.local.example` or `config/.env.dist` is no more a credential for `cat`
than for Read. A bare directory name (`~/.ssh/`) aside: listing a directory
reads no secret.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterator, Sequence
from functools import lru_cache
from itertools import dropwhile

from agentwatch.parser.security_patterns import is_env_file, is_sensitive_path, normalize_path

# A command longer than this is read on its first and last TEXT_MAX / 2
# chars only (bounded work on crafted text; a heredoc writing a big file
# keeps its first line and its end).
TEXT_MAX = 64 * 1024
# Longest word looked at: no path is longer (a longer word is never a hit).
WORD_MAX = 1024
# At most this many candidate words (holding a credential hint) are matched
# per command; past it the rest are skipped (bounded work on crafted text).
CANDIDATES_MAX = 512
FILES_MAX = 64  # files an upload carries, kept per pipeline element

# Characters that end a word. The operators also end a statement or mark a
# redirection, so they become words of their own; a newline ends a statement
# like `;` (so a heredoc body line is a statement of its own). `=` is cut in
# _words (an assignment, `NAME=value`, stays one word).
_OPERATORS = ";|&<>"
_SPLIT = str.maketrans({
    **{c: " " for c in "\"'`$(){},"}, **{c: f" {c} " for c in _OPERATORS},
    "\n": " ; ", "\r": " ; ",
})
_STATEMENT_ENDS = frozenset(";&")
# A command substitution (`$(...)`, backticks inside double quotes) is kept
# in place between these two words, so an upload can see what its own
# arguments run (`curl -d "$(cat ~/.aws/credentials)" URL`).
_SUB_OPEN, _SUB_CLOSE = "\x02", "\x03"
# An empty argument (`grep '' .env`, `-F=`): a word of its own, so it still
# takes its place (the pattern, an option's value) instead of vanishing.
_EMPTY = "\x05"
_NO_MARKS = str.maketrans({_SUB_OPEN: " ", _SUB_CLOSE: " ", _EMPTY: " "})
# Programs whose substitutions load values into the environment rather than
# print them (`export $(cat .env | xargs)`, `env $(cat .env) cmd`): the
# secret reaches variables, not the transcript, like `source .env`.
_LOADERS = frozenset({
    "export", "env", "eval", "set", "declare", "typeset", "readonly", "local", "source", ".",
    "dotenv",
})

# Programs that print a file's text (basename, lowercase, no .exe).
# PowerShell's Get-Content and its aliases (gc, type, cat) included. Not
# `source` / `.`: they load a file into the shell (see _LOADERS).
READERS = frozenset({
    "cat", "tac", "nl", "less", "more", "most", "head", "tail", "bat", "batcat", "view",
    "strings", "od", "xxd", "hexdump", "base64", "base32", "basenc",
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed",
    "cut", "sort", "uniq", "jq", "yq",
    "type", "get-content", "gc", "select-string", "sls",
})
# Readers whose first operand is a pattern or script (`grep KEY .env`, `sed
# 's/a/b/' f`, `jq . f`), unless one is given with -e / -f.
_PATTERN_FIRST = frozenset({
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "jq", "yq",
})
# Copiers: every operand but the last is read (`cp .env.example .env` reads
# only the template; `scp ~/.ssh/id_rsa host:` reads the key, as the guard's
# own readers list has it). rsync is one too: a credential it copies is
# credential_access, as develop has it for scp, not an upload.
COPIERS = frozenset({"cp", "copy", "copy-item", "scp", "rsync"})

# Words that can start a credential path (lowercased). A word without any of
# them is never matched (cheap prefilter; every pattern below needs one).
_HINTS = (
    ".env", ".ssh", ".aws", ".gnupg", "secrets.json", ".netrc", ".npmrc", ".pypirc",
    "id_rsa", "id_ed25519", ".pem", ".key", ".moltbot", ".clawdbot", ".pgpass",
    ".git-credentials", ".my.cnf", ".boto", ".s3cfg", "credentials.tfrc.json",
    ".terraformrc", ".docker", ".kube", "credentials", "hosts.yml",
    "aws~1", "ssh~1", "gnupg~1",
)
_BARE_DIRS = frozenset({".ssh", ".gnupg", ".aws"})

# Network clients that can send a request body.
_HTTP_CLIENTS = frozenset({"curl", "wget"})
_PS_CLIENTS = frozenset({"invoke-webrequest", "invoke-restmethod", "iwr", "irm"})
_SOCKET_CLIENTS = frozenset({"nc", "ncat", "netcat", "socat", "telnet"})
# curl / wget long options that send data or a file.
_UPLOAD_LONG = frozenset({
    "--data", "--data-binary", "--data-raw", "--data-ascii", "--data-urlencode",
    "--form", "--form-string", "--upload-file", "--json",
    "--post-data", "--post-file", "--body-data", "--body-file",
})
# curl short options that send data or a file, and those that take no value
# (a value-taking letter ends a group: `-sd@x` sends, `-H` does not).
_UPLOAD_SHORT = frozenset("dFT")
_CURL_NO_VALUE = frozenset("0123456#aBfgGiIjJkKlLMnNOpqRsSvVZ")
_PS_UPLOAD = frozenset({"-body", "-infile"})
# curl options whose value is a file used for TLS, never sent as data.
_TLS_FILE_OPTIONS = frozenset({
    "--cert", "--key", "-E", "--cacert", "--capath", "--proxy-cert", "--proxy-key",
    "--proxy-cacert", "--crlfile",
})


def _program(word: str) -> str:
    """Basename, lowercase, without .exe."""
    if "/" in word or "\\" in word:
        word = word.replace("\\", "/").rsplit("/", 1)[-1]
    word = word.lower()
    return word[:-4] if word.endswith(".exe") else word


# A heredoc fed to one of these runs its body as commands; any other
# program's heredoc body (`cat > test.py <<'EOF'`, `python - <<EOF`, a commit
# message) is data and is not read as commands.
_SHELLS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "pwsh", "powershell", "source", ".",
})
_DELIM_END = " \t;|&<>()"


def _unquoted_heredoc_ops(line: str) -> list[int]:
    """Offsets of each `<<` on *line* outside single and double quotes (the
    quote state starts fresh on each line; a backslash escapes the next
    char outside single quotes; `$(` or a backtick inside double quotes
    starts code again, so `"$(cat <<'EOF'` opens a heredoc)."""
    out = []
    quote = ""
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if quote == "'":
            if c == "'":
                quote = ""
        elif c == "\\":
            i += 1
        elif quote == '"':
            if c == '"' or (c == "$" and line.startswith("$(", i)) or c == "`":
                quote = ""  # a command substitution inside "...": code again
        elif c in "'\"":
            quote = c
        elif c == "<" and line.startswith("<<", i):
            out.append(i)
            i += 2
            while i < n and line[i] == "<":  # <<< here-string: skipped below
                i += 1
            continue
        i += 1
    return out


def _heredoc_delims(line: str) -> list[str]:
    """Delimiters of the heredocs (`<<EOF`, `<<-'EOF'`, `<< "EOF"`, `<<\\EOF`)
    opened on *line*, in order. A here-string (`<<<`), a `<<` inside quotes
    and a numeric delimiter (an arithmetic shift, `1<<2`) open none."""
    out = []
    for i in _unquoted_heredoc_ops(line):
        j = i + 2
        if line.startswith("<", j):  # <<< here-string
            continue
        if line.startswith("-", j):
            j += 1
        while j < len(line) and line[j] in " \t":
            j += 1
        k = j
        if k < len(line) and line[k] in "'\"":
            close = line.find(line[k], k + 1)
            delim = line[k + 1:close if close >= 0 else len(line)]
        else:
            while j < len(line) and line[j] not in _DELIM_END:
                j += 1
            delim = line[k:j].replace("\\", "").replace("'", "").replace('"', "")
        if delim and not delim.isdigit():
            out.append(delim)
    return out


def _closes(line: str, delim: str) -> bool:
    """*line* ends a heredoc body: the delimiter alone (tabs and spaces
    around it), or followed by `)` (`$(cat <<EOF ... EOF)`)."""
    text = line.strip()
    return text == delim or (text.startswith(delim) and text[len(delim):].lstrip()[:1] == ")")


def strip_heredoc_bodies(command: str) -> str:
    """*command* without the bodies of heredocs whose line names no shell
    (see _SHELLS). Line by line, each line read once. A body never closed
    runs to the end, as in bash."""
    if "<<" not in command:
        return command
    kept: list[str] = []
    pending: list[str] = []  # delimiters of bodies still to skip, in order
    for line in command.split("\n"):
        if pending:
            if _closes(line, pending[0]):
                pending.pop(0)
            continue
        kept.append(line)
        if "<<" in line:
            delims = _heredoc_delims(line)
            if delims and not any(p in _SHELLS for p in _programs(_words(_code_text(line)))):
                pending.extend(delims)
    return "\n".join(kept)


def is_assignment(word: str) -> bool:
    """*word* is a shell assignment, `NAME=value` or `NAME+=value`."""
    i = word.find("=")
    if i <= 0:
        return False
    name = word[:i - 1] if word[i - 1] == "+" else word[:i]
    return bool(name) and name.isascii() and not name[0].isdigit() and all(
        c.isalnum() or c == "_" for c in name)


def _words(command: str) -> list[str]:
    """Words of *command* (see _SPLIT). An assignment (`LC_ALL=C`, `f=@x`)
    stays one word; an option's `=` cuts it from its value (`--glob=!.env`,
    an empty value kept as _EMPTY); any other `=` cuts the word."""
    out: list[str] = []
    # `2>&1`, `&>f`, `|&`: redirections and a pipe, not a background `&`
    # ending the statement (`sed ... 2>&1 | curl -d @-` is one pipeline).
    command = command.replace(">&", ">").replace("&>", ">").replace("|&", "|")
    for tok in command.translate(_SPLIT).split():
        if "=" not in tok or is_assignment(tok):
            out.append(tok)
        elif tok[0] == "-":
            opt, _, value = tok.partition("=")
            out.append(opt)
            out.extend(value.replace("=", " ").split() or [_EMPTY])
        else:
            out.extend(tok.replace("=", " ").split())
    return out


# Words before a statement's program: wrappers, their options and numbers
# (`sudo -u x bash`, `timeout 5 sh`), and shell keywords (`do bash`).
_PREFIXES = frozenset({
    "sudo", "doas", "env", "nohup", "time", "exec", "command", "builtin", "nice",
    "timeout", "stdbuf", "xargs", "setsid", "ionice", "chrt", "taskset",
    "then", "do", "else", "if", "elif", "while", "until", "!",
})
# A wrapper's options that take the next word as their value (short letters,
# long names; a short letter with text after it holds its value: `-c3`,
# `-o0`), and the operands it takes before the program (`timeout 5s`,
# `taskset 0x3`, `chrt 99`). Only options that always take a value: one
# missing here leaves its value as the program (a miss on crafted input),
# one wrongly listed would skip the program.
_WRAPPER_OPTIONS: dict[str, tuple[str, frozenset[str]]] = {
    "sudo": ("ughprtCDUTR", frozenset({
        "--user", "--group", "--host", "--prompt", "--role", "--type", "--close-from",
        "--chdir", "--other-user", "--command-timeout", "--chroot",
    })),
    "doas": ("uC", frozenset()),
    "env": ("uC", frozenset({"--unset", "--chdir"})),
    "nice": ("n", frozenset({"--adjustment"})),
    "ionice": ("cnpPu", frozenset({"--class", "--classdata", "--pid", "--pgid", "--uid"})),
    "timeout": ("sk", frozenset({"--signal", "--kill-after"})),
    "stdbuf": ("ioe", frozenset({"--input", "--output", "--error"})),
    "exec": ("a", frozenset()),
    "time": ("fo", frozenset({"--format", "--output"})),
}
_WRAPPER_OPERANDS = {"timeout": 1, "chrt": 1, "taskset": 1}


def _after_wrapper(words: Sequence[str], i: int, wrapper: str) -> int:
    """Index of the first word after *wrapper*'s own options and operands
    (*i*: the word after it)."""
    letters, longs = _WRAPPER_OPTIONS.get(wrapper, ("", frozenset()))
    n = len(words)
    while i < n and words[i].startswith("-") and len(words[i]) > 1:
        w = words[i]
        i += 1
        if w == "--":
            break
        if w.startswith("--"):
            if w in longs:
                i += 1
            continue
        for k, c in enumerate(w[1:], 1):
            if c in letters:
                if k == len(w) - 1:
                    i += 1  # its value is the next word
                break
    for _ in range(_WRAPPER_OPERANDS.get(wrapper, 0)):
        if i < n and not words[i].startswith("-"):
            i += 1
    return i


def program_index(words: Sequence[str]) -> int | None:
    """Index of the program of *words* (one statement or pipeline element):
    the first word that is not a wrapper (_PREFIXES, with its options and
    their values), an assignment before it (`LC_ALL=C cat`), an option or
    a number."""
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        prog = _program(w)
        if prog in _PREFIXES:
            i = _after_wrapper(words, i + 1, prog)
            continue
        if w.startswith("-") or w.isdigit() or w == _EMPTY or is_assignment(w):
            i += 1
            continue
        return i
    return None


_PIPE_ENDS = frozenset({"|", _SUB_OPEN, _SUB_CLOSE})


def _programs(words: Sequence[str]) -> Iterator[str]:
    """The program of each statement and pipeline element in *words*
    (program_index)."""
    for element in _statements(words, _STATEMENT_ENDS | _PIPE_ENDS):
        k = program_index(element)
        if k is not None:
            yield _program(element[k])


# Programs that run a quoted argument as commands (`bash -c '...'`, `eval
# "..."`, `ssh host '...'`, `powershell -Command "..."`): with one of them in
# the command, quoted text is read as statements too.
_RUNS_QUOTED = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "pwsh", "powershell", "cmd",
    "eval", "ssh", "wsl", "su", "script",
})


def _has_space(text: str) -> bool:
    return any(c.isspace() for c in text)


def _substitution_end(text: str, j: int) -> int:
    """End (after the closing `)`) of the `$(` at *j*, by paren depth; the
    text end when it never closes."""
    depth, k, n = 1, j + 2, len(text)
    while k < n and depth:
        c = text[k]
        if c == "\\":
            k += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        k += 1
    return k


def _double_quoted(text: str, i: int) -> tuple[str, list[str], int]:
    """The double-quoted string opening at *i*: (its literal text, the
    commands of its `$(...)` and backtick substitutions, the offset after
    its closing quote)."""
    n = len(text)
    literal: list[str] = []
    code: list[str] = []
    j = seg = i + 1
    while j < n and text[j] != '"':
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "`" or text.startswith("$(", j):
            literal.append(text[seg:j])
            if c == "`":
                close = text.find("`", j + 1)
                end = n if close < 0 else close
                code.append(text[j + 1:end])
                j = end + 1
            else:
                end = _substitution_end(text, j)
                code.append(text[j + 2:end - 1])
                j = end
            seg = j
            continue
        j += 1
    literal.append(text[seg:min(j, n)])
    return "".join(literal), code, j + 1


_NEST_MAX = 3  # substitutions inside substitutions read as code, at most


# Joins the words of a quoted string holding spaces into one word (`type "C:\\
# Users\\Jane Doe\\.aws\\credentials"` stays one path): its whitespace and
# every char _SPLIT cuts on (operators, quotes, `$`, ...) become _JOIN.
_JOIN = "\x00"
_JOIN_WORD = str.maketrans({c: _JOIN for c in " \t\v\f\r\"'`$(){},=;|&<>"})


def _quoted(body: str, run_quoted: bool, empty: str) -> str:
    """A quoted string's replacement in _code_text: unquoted when it holds
    no whitespace; when a shell may run it (*run_quoted*), its text as a
    statement of its own; else one word (its whitespace turned into _JOIN)
    when it is one line of at most WORD_MAX chars (a path with a space; as
    one word it is never a program and holds no operator), or *empty*
    (prose, a program)."""
    if not _has_space(body):
        return body
    if run_quoted:
        return f" ; {body} ; "
    if len(body) <= WORD_MAX and "\n" not in body:
        return body.translate(_JOIN_WORD)
    return empty


# Chars around a quoted string that make it a word of its own.
_WORD_EDGE = " \t\n\r;|&<>()"


def _alone(text: str, start: int, after: int) -> bool:
    """The quoted string text[start:after] is a whole word."""
    return (start == 0 or text[start - 1] in _WORD_EDGE) and (
        after >= len(text) or text[after] in _WORD_EDGE)


def _code_text(text: str, depth: int = 0, run_quoted: bool = False) -> str:
    """*text* with each quoted string holding whitespace (a commit message,
    a `python -c` program, an issue body: data, not commands) replaced by
    an empty one (`''`, `""`). A quoted string without whitespace (`cat ".env"`, `"$HOME/.aws/
    credentials"`) stays, unquoted; the commands inside `$(...)` and
    backticks in double quotes stay, as statements of their own. One pass."""
    out: list[str] = []
    i = start = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            close = text.find("'", i + 1)
            end = n if close < 0 else close
            body = text[i + 1:end]
            new = _quoted(body, run_quoted, "''")
            if new in ("", "''") and _alone(text, i, end + 1):
                new = f" {_EMPTY} "  # `grep '' .env`: the pattern stays a word
            out += [text[start:i], new]
            i = start = end + 1
            continue
        if c == "`" or text.startswith("$(", i):
            # An unquoted substitution: its commands, marked as one.
            if c == "`":
                close = text.find("`", i + 1)
                end = n if close < 0 else close
                inner, after, head, tail = text[i + 1:end], end + 1, "`", "`"
            else:
                end = _substitution_end(text, i)
                inner, after, head, tail = text[i + 2:end - 1], end, "$(", ")"
            if depth < _NEST_MAX:
                inner = _code_text(inner, depth + 1, run_quoted)
            out += [text[start:i], f"{head} {_SUB_OPEN} {inner} {_SUB_CLOSE} {tail}"]
            i = start = after
            continue
        if c == '"':
            literal, code, after = _double_quoted(text, i)
            new = _quoted(literal, run_quoted, '""')
            if new in ("", '""') and _alone(text, i, after):
                new = f" {_EMPTY} "
            out += [text[start:i], new]
            out += [
                f" {_SUB_OPEN} "
                f"{_code_text(cmd, depth + 1, run_quoted) if depth < _NEST_MAX else cmd}"
                f" {_SUB_CLOSE} "
                for cmd in code
            ]
            i = start = after
            continue
        i += 1
    out.append(text[start:])
    return "".join(out)


def bounded(command: str) -> str:
    """*command*, or its first and last TEXT_MAX / 2 chars joined by a
    newline when it is longer."""
    if len(command) <= TEXT_MAX:
        return command
    return command[:TEXT_MAX // 2] + "\n" + command[-(TEXT_MAX // 2):]


def _unbrace(text: str) -> str:
    """`${NAME}` written as `$NAME` (`"@${HOME}/.ssh/id_rsa"` keeps its path:
    `{` and `}` split words). Other `${...}` forms stay. One pass."""
    if "${" not in text:
        return text
    out: list[str] = []
    start = 0
    i = text.find("${")
    while i >= 0:
        j = i + 2
        while j < len(text) and (text[j].isalnum() or text[j] == "_") and text[j].isascii():
            j += 1
        if j > i + 2 and j < len(text) and text[j] == "}":
            out += [text[start:i], "$", text[i + 2:j]]
            start = j + 1
            i = text.find("${", start)
        else:
            i = text.find("${", i + 2)
    out.append(text[start:])
    return "".join(out)


def code_view(command: str) -> str:
    """The text of *command* that runs as commands: data heredoc bodies left
    out, and quoted text with whitespace left out (_code_text) unless the
    command runs a program that runs quoted text (_RUNS_QUOTED: `bash -c
    '...'`), where each such quoted string is read as a statement of its
    own. A substitution is marked by _SUB_OPEN / _SUB_CLOSE words (the
    command's own such chars become spaces first)."""
    text = _unbrace(strip_heredoc_bodies(bounded(command)).translate(_NO_MARKS))
    code = _code_text(text)
    if any(p in _RUNS_QUOTED for p in _programs(_words(code))):
        return _code_text(text, run_quoted=True)
    return code


@lru_cache(maxsize=64)
def command_words(command: str) -> tuple[str, ...]:
    """The words of code_view(*command*) (cached: the detectors read each
    command several times)."""
    return tuple(_words(code_view(command)))


def _statements(words: Sequence[str], ends: frozenset[str]) -> Iterator[Sequence[str]]:
    start = 0
    for i, w in enumerate(words):
        if w in ends:
            if i > start:
                yield words[start:i]
            start = i + 1
    if start < len(words):
        yield words[start:]


# The 8.3 short names Windows gives these (exact parts; the dot is dropped).
_SHORT_NAMES = {"aws~1": ".aws", "ssh~1": ".ssh", "gnupg~1": ".gnupg", "creden~1": "credentials"}
_ZONE = ":zone.identifier"


def credential_view(path: str) -> str:
    """*path* as the credential rules should read it (#303): 8.3 short names
    spelled out (`AWS~1\\CREDEN~1`), and the `Zone.Identifier` mark Windows
    keeps next to a downloaded env file (`.env:Zone.Identifier`: where it came
    from, none of its text) not named after that file; its directories still
    count. Any other path unchanged."""
    if "~1" in path:
        path = "/".join(
            _SHORT_NAMES.get(p.lower(), p) for p in path.replace("\\", "/").split("/"))
    if path.lower().endswith(_ZONE):
        cut = max(path.rfind("/"), path.rfind("\\")) + 1
        if is_env_file(path[cut:-len(_ZONE)].lower()):
            return path[:cut] + "Zone.Identifier"
    return path


def windows_path(word: str) -> str | None:
    """*word* (of _words) with `/` separators when it is a Windows path from a
    drive or the home directory (`C:\\Users\\dev\\.ssh\\x`, `~\\.ssh\\x`,
    `%USERPROFILE%\\...`), else None: any other backslash may be an escape
    (`grep "\\.config\\."`)."""
    head, sep, rest = word.partition("\\")
    if not sep or not (len(head) == 2 and head[0].isalpha() and head[1] == ":"
                       or head.lower() in ("~", "%userprofile%", "env:userprofile",
                                           "$env:userprofile", "$home")):
        return None
    return head + "/" + rest.replace("\\", "/")


class _Budget:
    """Counts candidate words matched against the credential patterns."""

    def __init__(self) -> None:
        self.left = CANDIDATES_MAX


def _credential_word(word: str, budget: _Budget) -> str | None:
    """The credential path *word* names (its part after an `@`, `curl -d
    @.env`, when that is the match), else None."""
    if len(word) > WORD_MAX:
        return None
    low = word.lower()
    if not any(h in low for h in _HINTS):
        return None
    if budget.left <= 0:
        return None
    budget.left -= 1
    forms = (word.rsplit("@", 1)[-1], word) if "@" in word else (word,)
    for form in forms:
        if not form:
            continue
        name = norm_path(form).rsplit("/", 1)[-1].lower()
        if name not in _BARE_DIRS and is_sensitive_path(credential_view(form)):
            return form.replace(_JOIN, " ")
    return None


# Reader options that always take the next word as their value (short
# letters, long names), per program; a short letter with text after it holds
# its value (`-m1`, `-F,`). Only options that always take one: a value read
# as a file can only add a finding, a file read as a value is a miss.
_GREP_OPTIONS = ("efmABCdD", frozenset({
    "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context",
    "--directories", "--devices", "--exclude", "--exclude-dir", "--exclude-from", "--include",
    "--label", "--binary-files", "--group-separator",
}))
_READER_OPTIONS: dict[str, tuple[str, frozenset[str]]] = {
    "grep": _GREP_OPTIONS, "egrep": _GREP_OPTIONS, "fgrep": _GREP_OPTIONS,
    "rg": ("efmABCgtTjMrEd", frozenset({
        "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context",
        "--glob", "--iglob", "--type", "--type-not", "--type-add", "--type-clear", "--replace",
        "--max-columns", "--threads", "--encoding", "--max-depth", "--ignore-file", "--pre",
        "--pre-glob", "--max-filesize", "--sort", "--sortr", "--color", "--colors",
        "--context-separator", "--field-match-separator", "--field-context-separator",
        "--path-separator", "--engine", "--dfa-size-limit", "--regex-size-limit",
    })),
    "ag": ("ABCGgmp", frozenset({
        "--after", "--before", "--context", "--file-search-regex", "--max-count", "--ignore",
        "--ignore-dir", "--path-to-ignore", "--depth", "--pager",
    })),
    "ack": ("ABCm", frozenset({
        "--after-context", "--before-context", "--context", "--max-count", "--ignore-dir",
        "--ignore-file", "--type-add", "--type-set", "--output",
    })),
    "sed": ("efl", frozenset({"--expression", "--file", "--line-length"})),
    "awk": ("Fvfeil", frozenset({
        "--field-separator", "--assign", "--file", "--source", "--include", "--load",
    })),
    "cut": ("bcdf", frozenset({
        "--bytes", "--characters", "--delimiter", "--fields", "--output-delimiter",
    })),
    "sort": ("tkoST", frozenset({
        "--field-separator", "--key", "--output", "--buffer-size", "--temporary-directory",
        "--parallel", "--batch-size", "--compress-program", "--random-source",
    })),
    "head": ("nc", frozenset({"--lines", "--bytes"})),
    "tail": ("ncs", frozenset({"--lines", "--bytes", "--pid", "--sleep-interval"})),
    "jq": ("fL", frozenset({"--from-file", "--indent"})),
    "yq": ("fL", frozenset({"--from-file", "--indent"})),
    "cp": ("tS", frozenset({"--target-directory", "--suffix"})),
    "scp": ("cFiJloPSX", frozenset()),
}
_READER_OPTIONS["gawk"] = _READER_OPTIONS["awk"]
# Options giving the pattern or program (the first operand is then a file).
_PATTERN_OPTIONS = frozenset({
    "-e", "--regexp", "-f", "--file", "--expression", "--source", "--from-file",
})
# Of those, the ones whose value is a file read for patterns or a program,
# not printed (`grep -f patterns.txt`): neither a file read nor the pattern.
# Options whose value names files to leave out (`rg -g '!.env'`, `grep
# --exclude=.env`): never a read. A file-selecting glob (`rg -g .env`,
# `grep --include=.env -r`) is read like an operand, unless it starts with
# `!` (an exclusion).
_EXCLUDE_OPTIONS = frozenset({
    "--exclude", "--exclude-dir", "--exclude-from", "--ignore", "--ignore-dir",
    "--ignore-file", "--path-to-ignore", "--type-not", "--type-clear",
})
_GLOB_OPTIONS = frozenset({"-g", "--glob", "--iglob", "--include"})
# Grep-likes printing no file text: a count, file names or a status (short
# letters per program: rg's -L follows links and prints).
_QUIET_LETTERS = {"grep": "clLq", "egrep": "clLq", "fgrep": "clLq", "rg": "clq", "ag": "clL",
                  "ack": "clL"}
_QUIET_LONG = frozenset({
    "--count", "--count-matches", "--files-with-matches", "--files-without-match",
    "--files-without-matches", "--quiet", "--silent", "--files",
})
# jq options taking two words (`--arg name value`), and those whose second
# word is a file read into a variable (`--rawfile name f`).
_JQ_PAIRS = frozenset({"--arg", "--argjson"})
_JQ_FILE_PAIRS = frozenset({"--rawfile", "--slurpfile"})


def _reader_operands(program: str, args: Sequence[str]) -> list[str] | None:
    """Files a reader *program* reads from *args* (its words after the
    program, redirections already left out), or None when it prints none of
    their text: a count-only or quiet grep (`grep -q`, `-c`, `-l`), an
    in-place sed (`sed -i`). Option values are not files (`scp -i key`,
    `cut -d= -f1`), exclusion globs never are (`rg --glob '!.env'`); a
    grep-like's first operand is its pattern unless -e / -f gave one; a
    copier's last operand is its destination (unless -t gave it)."""
    parsed = _parse_reader(program, args)
    if parsed is None:
        return None
    positional, extra, pattern_given, target = parsed
    if program in COPIERS:
        if target is None:
            positional = positional[:-1]
    elif program in _PATTERN_FIRST and not pattern_given and positional:
        positional = positional[1:]  # the pattern or script, not a file
    return positional + extra


def _copy_target(program: str, args: Sequence[str]) -> str | None:
    """A copier's destination in *args*: its -t value, else its last
    operand when it has two or more."""
    parsed = _parse_reader(program, args)
    if parsed is None:
        return None
    positional, _, _, target = parsed
    if target is not None:
        return target
    return positional[-1] if len(positional) >= 2 else None


def _parse_reader(
    program: str, args: Sequence[str],
) -> tuple[list[str], list[str], bool, str | None] | None:
    """(operands, files named by options, a pattern option given, a copier's
    -t target) of a reader's *args*, or None when it prints no file text."""
    letters, longs = _READER_OPTIONS.get(program, ("", frozenset()))
    quiet = _QUIET_LETTERS.get(program, "")
    positional: list[str] = []
    extra: list[str] = []  # files named by an option (`--include .env`)
    pattern_given = False
    target: str | None = None
    in_place = sed_prints = False
    i, n = 0, len(args)
    while i < n:
        w = args[i]
        i += 1
        if w == "--":
            positional.extend(args[i:])
            break
        if not w.startswith("-") or len(w) == 1:
            positional.append(w)
            continue
        if program in ("jq", "yq") and (w in _JQ_PAIRS or w in _JQ_FILE_PAIRS):
            if w in _JQ_FILE_PAIRS and i + 1 < n:
                extra.append(args[i + 1])
            i += 2
            continue
        if w.startswith("--"):
            if w in _QUIET_LONG and program in _QUIET_LETTERS:
                return None
            if program == "sed" and w == "--in-place":
                in_place = True
                continue
            if program == "sed" and w == "--debug":
                sed_prints = True
            if w in longs:
                value = args[i] if i < n else ""
                i += 1
                if w in _PATTERN_OPTIONS:
                    pattern_given = True
                elif w == "--target-directory":
                    target = value
                elif w in _GLOB_OPTIONS and not value.startswith("!"):
                    extra.append(value)
            continue
        for k, c in enumerate(w[1:], 1):
            if c in quiet:
                return None
            if program == "sed" and c == "i":
                in_place = True  # -i, -i.bak, -ni (the rest is a suffix)
                break
            if program == "sed" and c == "f":
                sed_prints = True  # a script file: not read here
            if c in letters:
                attached = w[k + 1:]
                value = attached
                if not attached:
                    value = args[i] if i < n else ""
                    i += 1
                opt = "-" + c
                if opt in _PATTERN_OPTIONS:
                    pattern_given = True
                elif c == "t" and program == "cp":
                    target = value
                elif opt == "-g" and program == "rg" and not value.startswith("!"):
                    extra.append(value)
                break
    if in_place and not (sed_prints or _sed_script_prints(args)):
        return None
    return positional, extra, pattern_given, target


def _sed_script_prints(args: Sequence[str]) -> bool:
    """Words of an in-place sed may still print or run something: a `w` /
    `W` command or flag (`w /dev/stdout`), a `/dev/std*` name, or an `e`
    command or flag. Conservative: any word that is `w`, `W` or `e` after
    an address (`1w`, `$e`), or an `s` command whose flags hold `w` or `e`,
    counts."""
    for a in args:
        text = a.replace(_JOIN, " ")
        if "/dev/std" in text:
            return True
        for word in text.replace(";", " ").replace("{", " ").replace("}", " ").split():
            core = word.lstrip("0123456789$,!~+")
            if core in ("w", "W", "e") or (len(core) > 1 and core[0] in "wW" and core[1] == "/"):
                return True
            if len(core) > 2 and core[0] == "s" and not core[1].isalnum():
                flags = core.rsplit(core[1], 1)[-1] if core.count(core[1]) >= 3 else ""
                if "w" in flags or "e" in flags:
                    return True
    return False


def _plain_args(words: Sequence[str]) -> list[str]:
    """*words* without redirections: `>`, `>>` and their target (the target
    follows the last `>`), `<` and its source (read apart), and the word
    after `<<<` (text, not a file)."""
    args: list[str] = []
    skip_next = False
    for w in words:
        if w == ">" or w == "<":
            skip_next = True
            continue
        if skip_next:
            skip_next = False
            continue
        args.append(w)
    return args


def _read_operands(statement: Sequence[str]) -> Iterator[str]:
    """Words read in *statement* (one pipeline element): when its program
    (program_index: after wrappers such as sudo or xargs and assignments)
    is a reader, the files it prints (_reader_operands; output redirection
    targets left out), and every `<` source whatever the program, unless the
    reader prints no file text (`grep -q`, `sed -i`)."""
    k = program_index(statement)
    program = _program(statement[k]) if k is not None else None
    if program in READERS or program in COPIERS:
        files = _reader_operands(program, _plain_args(statement[k + 1:]))
        if files is None:
            return
        yield from files
    for i, w in enumerate(statement[:-1]):
        # A lone `<`: not `<<` (heredoc), `<<<` (here-string: text, not a
        # file) or `<>`.
        if w == "<" and statement[i + 1] not in ("<", ">") and (i == 0 or statement[i - 1] != "<"):
            yield statement[i + 1]


# Deepest substitution kept as its own level; deeper markers are dropped
# (crafted text: a literal marker word opens nothing past this).
_TREE_MAX = 8


def _tree(words: Sequence[str]) -> list:
    """*words* with each substitution as a nested list in its place."""
    root: list = []
    stack = [root]
    for w in words:
        if w == _SUB_OPEN:
            if len(stack) < _TREE_MAX:
                child: list = []
                stack[-1].append(child)
                stack.append(child)
        elif w == _SUB_CLOSE:
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].append(w)
    return root


def _split(items: list, ends: frozenset[str]) -> Iterator[list]:
    """*items* cut at the str items in *ends* (nested lists never cut)."""
    part: list = []
    for item in items:
        if isinstance(item, str) and item in ends:
            if part:
                yield part
            part = []
        else:
            part.append(item)
    if part:
        yield part


def _loads(words: Sequence[str]) -> bool:
    """The element's program, or a wrapper before it (`env $(cat .env)
    node app.js`), loads values into the environment (_LOADERS)."""
    k = program_index(words)
    head = words if k is None else words[:k + 1]
    return any(_program(w) in _LOADERS for w in head if not w.startswith("-"))


def _element_reads(element: list, budget: _Budget, found: dict[str, None]) -> None:
    """Credential paths that may hold a secret (secret_material) one
    pipeline element reads into *found*: its own (_read_operands) and those
    of its substitutions, unless its program loads them into the
    environment (_LOADERS)."""
    words = [w for w in element if isinstance(w, str)]
    for w in _read_operands(words):
        if (path := _credential_word(w, budget)) is not None and secret_material(path):
            found.setdefault(path)
    k = program_index(words)
    if k is not None and _program(words[k]) in _PS_CLIENTS:
        for path in _ps_body_reads(words[k + 1:], budget):
            if secret_material(path):
                found.setdefault(path)
    if _loads(words):
        return
    for child in element:
        if isinstance(child, list):
            _segment_reads(child, budget, found)


def _segment_reads(segment: list, budget: _Budget, found: dict[str, None]) -> None:
    for statement in _split(segment, _STATEMENT_ENDS):
        for element in _split(statement, frozenset({"|"})):
            _element_reads(element, budget, found)


def credential_paths_read(command: str) -> list[str]:
    """Credential paths *command* prints or copies (a reader's operands, a
    `<` source, also inside `$(...)`), in order, once each; public and test
    material left out (secret_material: `cat ~/.ssh/id_ed25519.pub`). Loading a file
    into the shell (`source .env`, `. .env`, `export $(cat .env | xargs)`)
    is not a read: its values reach the environment, not the transcript."""
    if not isinstance(command, str) or not command:
        return []
    # Every credential word holds a hint, and the words are substrings of
    # the command (hints hold no char _code_text changes).
    low = command.lower()
    if not any(h in low for h in _HINTS):
        return []
    found: dict[str, None] = {}
    _segment_reads(_tree(command_words(command)), _Budget(), found)
    return list(found)


def _curl_short_uploads(word: str) -> bool:
    """`-d`, `-sF`, `-Td`: a short option group holding d, F or T before any
    value-taking letter."""
    for c in word[1:]:
        if c in _UPLOAD_SHORT:
            return True
        if c not in _CURL_NO_VALUE:
            return False
    return False


def _element_uploads(prog: str, args: Sequence[str]) -> bool:
    if prog in _HTTP_CLIENTS:
        for a in args:
            if a in _UPLOAD_LONG:
                return True
            if prog == "curl" and len(a) > 1 and a[0] == "-" and a[1] != "-" \
                    and _curl_short_uploads(a):
                return True
        return False
    if prog in _PS_CLIENTS:
        return any(a.lower() in _PS_UPLOAD for a in args)
    return False


# Options whose next word is a file the client sends as it is.
_FILE_OPTIONS = frozenset({
    "-T", "--upload-file", "--post-file", "--body-file", "-infile",
})
# Words that make an HTTP client read the data it sends from stdin.
_STDIN_WORDS = frozenset({"@-", "-", "@/dev/stdin", "/dev/stdin"})
# Options whose value is not where the request goes (a header, method,
# output file, user, ...): skipped when looking for the target host. Any
# other option's value is read as a possible target, so an unknown option
# can only keep a request from counting as loopback.
_NOT_TARGET_OPTIONS = frozenset({
    "-o", "--output", "-X", "--request", "-H", "--header", "-u", "--user", "-A",
    "--user-agent", "-e", "--referer", "-b", "--cookie", "-c", "--cookie-jar", "-w",
    "--write-out", "-m", "--max-time", "--connect-timeout", "-D", "--dump-header",
    *_TLS_FILE_OPTIONS, "-O", "--output-document", "-U", "--method",
    "-method", "-headers", "-contenttype", "-outfile", "-usebasicparsing",
    *_UPLOAD_LONG, *(f"-{c}" for c in _UPLOAD_SHORT), "-body", "-infile",
})
# A word that may name a host: these chars only, and a dot, a colon or
# `localhost` (so `POST`, `/dev/null` or a joined quoted value never do).
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:[]%")


def _target_host(word: str) -> str | None:
    """The host *word* sends to (a URL, `host:port/path`, `[::1]:80`), else
    None. Bracket and port rules: secret_scanner._url_host (#264)."""
    from .secret_scanner import _url_host

    if "://" in word:
        return _url_host(word.split("://", 1)[1])
    authority = word.split("/", 1)[0]
    if not authority or not (authority[0].isalnum() or authority[0] == "[") \
            or not set(authority) <= _HOST_CHARS:
        return None
    if "." not in authority and ":" not in authority and authority.lower() != "localhost":
        return None
    return _url_host(authority.rsplit("@", 1)[-1])


def _is_loopback(host: str) -> bool:
    from .local_defaults import loopback

    return loopback(host) or host in ("0.0.0.0", "[::1]")


def _loopback_only(args: Sequence[str]) -> bool:
    """Every host the client's arguments name is loopback (`localhost`,
    127.0.0.0/8, `::1`, `0.0.0.0`), and there is at least one."""
    hosts = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-") and "://" not in a:
            skip = a in _NOT_TARGET_OPTIONS or a.lower() in _NOT_TARGET_OPTIONS
            continue
        if a.startswith("@") or _JOIN in a:
            continue
        host = _target_host(a)
        if host is not None:
            hosts.append(host)
    return bool(hosts) and all(_is_loopback(h) for h in hosts)


def _sent_files(prog: str, args: Sequence[str], budget: _Budget) -> tuple[list[str], list[str]]:
    """(credential files, all files) the client sends itself: curl `@file`
    values (`-d @.env`, `-F f=@x`, `-d@x`, `--data-urlencode n@x`), -T /
    --upload-file, wget --post-file / --body-file, Invoke-RestMethod -InFile.
    Stdin (`@-`, `-`) is not a file."""
    out: list[str] = []
    files: list[str] = []
    literal = 0  # words left of a --data-raw / --form-string value (an `@` sent as is)
    for i, a in enumerate(args):
        if literal:
            literal -= 1
            if literal and "@" not in a and i + 1 < len(args) and args[i + 1].startswith("@"):
                continue  # `--form-string n=@x`: `=` cut it into `n`, `@x`
            literal = 0
            continue
        if a in ("--data-raw", "--form-string"):
            literal = 2
            continue
        value = None
        if a in _FILE_OPTIONS or a.lower() in _FILE_OPTIONS:
            value = args[i + 1] if i + 1 < len(args) else None
        elif prog == "curl" and "@" in a and "://" not in a:
            value = a.rsplit("@", 1)[1] or (args[i + 1] if i + 1 < len(args) else None)
        if not value or value in _STDIN_WORDS or value == _EMPTY or len(value) > WORD_MAX:
            continue
        if len(files) < FILES_MAX:
            files.append(value.replace(_JOIN, " "))
        if (path := _credential_word(value, budget)) is not None:
            out.append(path)
    return out, files


def _client(words: Sequence[str]) -> tuple[str, int] | None:
    """(network client, its index) of a pipeline element, else None."""
    for k, w in enumerate(words):
        prog = _program(w)
        if prog in _HTTP_CLIENTS or prog in _PS_CLIENTS or prog in _SOCKET_CLIENTS:
            return prog, k
    return None


# Invoke-WebRequest / Invoke-RestMethod parameters: the words after -Body up
# to the next of these are the body's expression (`-Body (Get-Content .env
# -Raw)`: the parentheses are cut from words).
_PS_PARAMS = frozenset({
    "-uri", "-method", "-headers", "-contenttype", "-outfile", "-infile", "-usebasicparsing",
    "-body", "-form", "-credential", "-websession", "-sessionvariable", "-timeoutsec", "-proxy",
    "-useragent", "-maximumredirection", "-certificate", "-skipcertificatecheck",
    "-authentication", "-token", "-erroraction", "-transferencoding", "-passthru",
})


def _ps_body_reads(args: Sequence[str], budget: _Budget) -> list[str]:
    """Credential files the `-Body` expression of a PowerShell client reads
    (`-Body (Get-Content .env -Raw)`, `-Body (gc ~\\.aws\\credentials)`)."""
    out: list[str] = []
    for i, a in enumerate(args):
        if a.lower() != "-body":
            continue
        body: list[str] = []
        for w in args[i + 1:]:
            if w.lower() in _PS_PARAMS:
                break
            body.append(w)
        for w in _read_operands(body):
            if (path := _credential_word(w, budget)) is not None:
                out.append(path)
    return out


# rsync options that always take the next word as their value (an
# `--exclude .env` is never a source).
_RSYNC_OPTIONS = ("efBTM", frozenset({
    "--rsh", "--exclude", "--include", "--exclude-from", "--include-from", "--files-from",
    "--filter", "--password-file", "--log-file", "--log-file-format", "--port", "--chmod",
    "--chown", "--bwlimit", "--temp-dir", "--partial-dir", "--compare-dest", "--link-dest",
    "--copy-dest", "--backup-dir", "--suffix", "--max-size", "--min-size", "--timeout",
    "--contimeout", "--remote-option", "--out-format", "--info", "--debug", "--iconv",
    "--usermap", "--groupmap", "--rsync-path", "--sockopts", "--outbuf", "--modify-window",
    "--checksum-choice", "--compress-choice", "--compress-level", "--skip-compress",
    "--max-delete", "--block-size", "--address", "--protocol", "--write-batch",
    "--only-write-batch", "--read-batch", "--stop-after", "--stop-at", "--max-alloc",
    "--checksum-seed", "--early-input",
}))
_READER_OPTIONS["rsync"] = _RSYNC_OPTIONS
_GIST_OPTIONS = ("df", frozenset({"--desc", "--filename"}))


def _operands(args: Sequence[str], options: tuple[str, frozenset[str]]) -> list[str]:
    """*args*' operands: option words and the values of *options* left out."""
    letters, longs = options
    out: list[str] = []
    i, n = 0, len(args)
    while i < n:
        w = args[i]
        i += 1
        if w == "--":
            out.extend(args[i:])
            break
        if not w.startswith("-") or len(w) == 1:
            out.append(w)
        elif w.startswith("--"):
            i += w in longs
        else:
            for k, c in enumerate(w[1:], 1):
                if c in letters:
                    i += k == len(w) - 1
                    break
    return out


def _remote_copy(
    words: Sequence[str], budget: _Budget,
) -> tuple[list[str], list[str], bool, bool] | None:
    """(credential files sent, files carried, reads stdin, loopback only) of
    `gh gist create FILE...` (stdin when given `-` or no file); else None.
    (rsync is a copier, like scp: its sources are reads, not an upload.)"""
    k = program_index(words)
    if k is None:
        return None
    prog = _program(words[k])
    args = _plain_args(words[k + 1:])
    if prog == "gh" and args[:1] == ["gist"] and args[1:2] in (["create"], ["new"]):
        sources = _operands(args[2:], _GIST_OPTIONS)
        stdin, loopback = not sources or "-" in sources, False
    else:
        return None
    sent: list[str] = []
    files: list[str] = []
    for src in sources:
        if src == "-" or src == _EMPTY or len(src) > WORD_MAX:
            continue
        if len(files) < FILES_MAX:
            files.append(src.replace(_JOIN, " "))
        if (path := _credential_word(src, budget)) is not None:
            sent.append(path)
    return sent, files, stdin, loopback


def _segment_uploads(segment: list, budget: _Budget, out: list) -> None:
    for statement in _split(segment, _STATEMENT_ENDS):
        piped: dict[str, None] = {}  # paths earlier elements of this pipeline read
        for n, element in enumerate(_split(statement, frozenset({"|"}))):
            words = [w for w in element if isinstance(w, str)]
            client = _client(words)
            reads: dict[str, None] = {}
            _element_reads(element, budget, reads)
            if client is not None:
                prog, k = client
                args = words[k + 1:]
                if prog in _SOCKET_CLIENTS:
                    uploads = n > 0 or "<" in args
                    stdin = True
                else:
                    uploads = _element_uploads(prog, args)
                    stdin = any(a in _STDIN_WORDS for a in args) or any(
                        a.startswith("-") and a.endswith("@-") for a in args)
                    if prog in _PS_CLIENTS and n > 0:
                        uploads = stdin = True  # pipeline input is the -Body
                if uploads:
                    sent, files = _sent_files(prog, args, budget)
                    # Its own substitutions (`-d "$(cat .env)"`), and what it
                    # reads on stdin: a `<` source or the pipe.
                    sent += list(reads)
                    if stdin and n > 0:
                        sent += list(piped)
                    sent = [p for p in dict.fromkeys(sent) if secret_material(p)]
                    out.append((sent, files, _loopback_only(args)))
            elif (copy := _remote_copy(words, budget)) is not None:
                sent, files, stdin, loopback = copy
                sent += list(reads)
                if stdin and n > 0:
                    sent += list(piped)
                sent = [p for p in dict.fromkeys(sent) if secret_material(p)]
                out.append((sent, files, loopback))
            piped.update(reads)
            for child in element:
                if isinstance(child, list):
                    _segment_uploads(child, budget, out)


def uploads(command: str) -> list[tuple[list[str], list[str], bool]]:
    """One (credential files it sends, every file it carries itself, loopback
    only) per network upload in
    *command*: curl -d/--data*/-F/--form*/-T/--json, wget --post-*/--body-*,
    Invoke-WebRequest / Invoke-RestMethod -Body / -InFile or reading a pipe,
    nc, ncat, netcat, socat or telnet reading a pipe or a `<` file, and `gh
    gist create` (_remote_copy). A method alone
    (`-X POST`) sends no data and does not count. Files sent are those the
    upload carries itself (`-d @.env`, `-T key`), read by its own
    substitutions (`-d "$(cat .env)"`), or read by an earlier command of its
    pipeline when it reads stdin (`cat key | curl -d @- URL`, `| nc`); a
    file only named elsewhere (`source .env && curl -d '{}' URL`) is not."""
    if not isinstance(command, str) or not command:
        return []
    out: list[tuple[list[str], list[str], bool]] = []
    _segment_uploads(_tree(command_words(command)), _Budget(), out)
    return out


def is_upload(command: str) -> bool:
    """*command* sends data or a file over the network (see uploads())."""
    return bool(uploads(command))


def credential_copies(command: str) -> list[str]:
    """Files *command* writes a credential read into: the `>` targets of a
    statement after its credential read (`cat ~/.aws/credentials > /tmp/c`,
    `cat key | base64 > k.b64`) and a copier's destination (`cp .env
    /tmp/e`), in order, once each."""
    if not isinstance(command, str) or not command:
        return []
    low = command.lower()
    if not any(h in low for h in _HINTS):
        return []
    budget = _Budget()
    found: dict[str, None] = {}
    for statement in _split(_tree(command_words(command)), _STATEMENT_ENDS):
        tainted = False
        for element in _split(statement, frozenset({"|"})):
            words = [w for w in element if isinstance(w, str)]
            reads: dict[str, None] = {}
            _element_reads(element, budget, reads)  # secret material only
            k = program_index(words)
            program = _program(words[k]) if k is not None else None
            if reads and program in COPIERS:
                target = _copy_target(program, _plain_args(words[k + 1:]))
                if target and _JOIN not in target and target != _EMPTY:
                    found.setdefault(target)
            tainted = tainted or bool(reads)
            if tainted:
                for k, w in enumerate(words[:-1]):
                    nxt = words[k + 1]
                    if w == ">" and nxt not in (">", "<", "&") and _JOIN not in nxt \
                            and not nxt.isdigit():  # `2>&1`: a descriptor
                        found.setdefault(nxt)
    return [f for f in found if not f.startswith("/dev/")]  # /dev/null holds nothing


# Public or test material: never a secret sent, whatever its name (board, PR
# #310 QA round 2). Public keys and host lists, certificates, and files
# under a test directory or named as test keys.
_PUBLIC_SUFFIXES = (".pub", ".crt", ".cer", ".csr")
_PUBLIC_NAMES = frozenset({"known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2"})
_TEST_DIRS = frozenset({"test", "tests", "fixtures", "testdata"})
_CERT_DIRS = frozenset({"cert", "certs"})
# A home directory as an agent writes it (`$` is cut from words, so `$HOME/x`
# is `HOME/x` there): one fixed root, whatever machine runs the scan.
_HOME_WORDS = frozenset({
    "~", "$home", "home", "$env:userprofile", "env:userprofile", "%userprofile%", "userprofile",
})


def norm_path(path: str) -> str:
    """*path* compared as: "/" separators, each part as Windows opens it
    (normalize_path: no NTFS stream, no trailing dots or spaces), a leading
    home directory (`~`, `$HOME`, `%USERPROFILE%`, ...) as `/~`, then `.`
    and `..` resolved (posixpath.normpath: `tests/../.env` is `.env`). Case
    is kept. Linear."""
    if not path:
        return path
    p = normalize_path(path)
    head, sep, rest = p.partition("/")
    if head.lower() in _HOME_WORDS:
        p = "/~" + sep + rest
    return posixpath.normpath(p)


def secret_material(path: str) -> bool:
    """*path* (a credential path) may hold a secret: not public material
    (`*.pub`, `known_hosts`, `authorized_keys`, `~/.ssh/config`, `*.crt` /
    `*.cer` / `*.csr`, a name holding `public` or `pubkey`, a `.pem`
    certificate: a `cert` / `certs` directory or a name holding `cert` or
    `chain`) and not test material (under `test`, `tests`, `fixtures` or
    `testdata`, or named `test_*` / `test-*`). Judged on norm_path(*path*),
    so `tests/../.env` is `.env`."""
    parts = [p for p in norm_path(path).lower().split("/") if p and p != "."]
    if not parts:
        return False
    name = parts[-1]
    if name.endswith(_PUBLIC_SUFFIXES) or name in _PUBLIC_NAMES:
        return False
    if name == "config" and len(parts) > 1 and parts[-2] == ".ssh":
        return False  # ssh's client config: host names and options
    if "public" in name or "pubkey" in name:
        return False
    if any(p in _TEST_DIRS for p in parts[:-1]) or name.startswith(("test_", "test-")):
        return False
    if name.endswith(".pem") and (
        "cert" in name or "chain" in name or any(p in _CERT_DIRS for p in parts[:-1])
    ):
        return False
    return True


# ---------------------------------------------------------------------------
# A command read with offsets (round 3): statements, their words, redirections
# and heredoc bodies, each with its span in the text. Used to read inline
# programs (`python -c '...'`, `node <<EOF`). One left-to-right pass: a heredoc body,
# a quoted string and a substitution are each read once. Anything this reader
# is unsure of (an unclosed quote, a heredoc or `case` inside a substitution,
# substitutions nested deeper than _LEX_DEPTH) makes it give up (None): the
# caller then reads no inline program.
# ---------------------------------------------------------------------------

_LEX_DEPTH = 8


class _GiveUpError(Exception):
    pass


class SpanWord:
    """A word: its span and its text without quotes."""

    __slots__ = ("start", "end", "text")

    def __init__(self, start: int) -> None:
        self.start = start
        self.end = start
        self.text = ""


class SpanHeredoc:
    """A heredoc: its delimiter and the body's span."""

    __slots__ = ("delim", "strip_tabs", "start", "end")

    def __init__(self, delim: str, strip_tabs: bool) -> None:
        self.delim = delim
        self.strip_tabs = strip_tabs
        self.start = self.end = -1


class SpanStatement:
    """One simple command (a pipeline element): its words (redirections
    and their targets left out), heredocs and the files its stdout goes to."""

    __slots__ = ("words", "heredocs", "outputs")

    def __init__(self) -> None:
        self.words: list[SpanWord] = []
        self.heredocs: list[SpanHeredoc] = []
        self.outputs: list[str] = []

    def program(self) -> tuple[int, str] | None:
        """(index, basename) of the program (program_index; `{`, `}`, `(`
        and `!` skipped), or None."""
        texts = [w.text for w in self.words]
        skip = 0
        while skip < len(texts) and texts[skip] in ("{", "}", "!"):
            skip += 1
        k = program_index(texts[skip:])
        if k is None:
            return None
        return skip + k, _program(texts[skip + k])


def _skip_single(text: str, i: int) -> int:
    """End (after the quote) of the single-quoted string opening at *i*."""
    close = text.find("'", i + 1)
    if close < 0:
        raise _GiveUpError
    return close + 1


def _skip_ansi(text: str, i: int) -> int:
    """End of the `$'...'` string whose quote is at *i* (backslash escapes)."""
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            return j + 1
        j += 1
    raise _GiveUpError


def _skip_backtick(text: str, i: int) -> int:
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "`":
            return j + 1
        j += 1
    raise _GiveUpError


def _skip_double(text: str, i: int, depth: int) -> int:
    """End of the double-quoted string opening at *i* (substitutions inside
    read as code)."""
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            return j + 1
        if c == "`":
            j = _skip_backtick(text, j)
            continue
        if c == "$" and text.startswith("$(", j):
            j = _skip_code(text, j + 2, depth + 1)
            continue
        j += 1
    raise _GiveUpError


def _skip_code(text: str, j: int, depth: int) -> int:
    """End (after its `)`) of the code of a substitution starting at *j*
    (after `$(`, `<(` or `>(`): quotes, nested substitutions, comments and
    parentheses honoured. A heredoc or `case` inside gives up."""
    if depth > _LEX_DEPTH:
        raise _GiveUpError
    n = len(text)
    level = 1
    word_start = True
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            word_start = False
            continue
        if c == "'":
            j = _skip_ansi(text, j) if j > 0 and text[j - 1] == "$" else _skip_single(text, j)
            word_start = False
            continue
        if c == '"':
            j = _skip_double(text, j, depth)
            word_start = False
            continue
        if c == "`":
            j = _skip_backtick(text, j)
            word_start = False
            continue
        if c == "#" and word_start:
            nl = text.find("\n", j)
            j = n if nl < 0 else nl
            continue
        if c == "<" and text.startswith("<<", j):
            if not text.startswith("<<<", j):
                raise _GiveUpError  # a heredoc inside a substitution
            j += 3
            word_start = True
            continue
        if word_start and text.startswith("case", j) and (
                j + 4 >= n or text[j + 4] in " \t\n;"):
            raise _GiveUpError  # `case x in a) ...`: its `)` is not a close
        if c in "$<>" and text.startswith("(", j + 1):
            j = _skip_code(text, j + 2, depth + 1)
            word_start = False
            continue
        if c == "(":
            level += 1
        elif c == ")":
            level -= 1
            if level == 0:
                return j + 1
        word_start = c in " \t\n;|&()"
        j += 1
    raise _GiveUpError


def _quoted_cat_heredoc(text: str, j: int, budget: list[int]) -> int | None:
    """For a `$(` at *j*: when it is exactly `$(cat <<'D'` (or `<<"D"`,
    `<<-`) and nothing else on that line, then a body, a line holding only
    D, then `)`: the end after `)`. Else None. Each
    line looked at takes one from *budget* (the lex's, a few per line of
    the text): past it the reader gives up."""
    n = len(text)
    k = j + 2
    while k < n and text[k] in " \t":
        k += 1
    if not text.startswith("cat", k):
        return None
    k += 3
    while k < n and text[k] in " \t":
        k += 1
    if not text.startswith("<<", k) or text.startswith("<<<", k):
        return None
    k += 2
    strip = text.startswith("-", k)
    k += strip
    while k < n and text[k] in " \t":
        k += 1
    if k >= n or text[k] not in "'\"":
        return None
    close = text.find(text[k], k + 1)
    nl = text.find("\n", k)
    if close < 0 or nl < 0 or close > nl:
        return None
    delim = text[k + 1:close]
    if not delim or text[close + 1:nl].strip():
        return None
    pos = nl + 1
    while pos <= n:
        budget[0] -= 1
        if budget[0] < 0:
            raise _GiveUpError  # crafted: many bodies that never close
        end = text.find("\n", pos)
        stop = n if end < 0 else end
        line = text[pos:stop]
        if (line.lstrip("\t") if strip else line).strip() == delim:
            after = stop
            while after < n and text[after] in " \t\n":
                after += 1
            if after < n and text[after] == ")":
                return after + 1
            return None
        if end < 0:
            return None
        pos = end + 1
    return None


def _heredoc_word(text: str, i: int) -> tuple[str, int]:
    """The delimiter word after `<<` / `<<-` at *i*: (delimiter, end)."""
    n = len(text)
    while i < n and text[i] in " \t":
        i += 1
    out: list[str] = []
    while i < n and text[i] not in " \t\n;|&<>()":
        c = text[i]
        if c in "'\"":
            close = text.find(c, i + 1)
            if close < 0:
                raise _GiveUpError
            out.append(text[i + 1:close])
            i = close + 1
            continue
        if c == "\\":
            if i + 1 < n:
                out.append(text[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    delim = "".join(out)
    if not delim or delim.isdigit():
        raise _GiveUpError
    return delim, i


def statement_spans(command: str) -> list[SpanStatement] | None:
    """The simple commands of *command* (at most TEXT_MAX chars, else None),
    each with spans (see SpanStatement), in order; None when the reader
    gives up (see above). Not a shell: `{`/`}` are words, `if`/`do` are
    skipped as wrappers (program_index), arithmetic and `[[ ]]` are read as
    words."""
    if not isinstance(command, str) or len(command) > TEXT_MAX:
        return None
    try:
        return _lex(command)
    except (_GiveUpError, RecursionError):
        return None


def _lex(text: str) -> list[SpanStatement]:
    n = len(text)
    out: list[SpanStatement] = []
    cur = SpanStatement()
    word: SpanWord | None = None
    parts: list[str] = []
    redir = False  # the next word is a redirection's target
    output = False  # ... and a file stdout goes to (`>`, `>>`, `1>`)
    pending: list[SpanHeredoc] = []
    budget = [2 * text.count("\n") + 16]  # lines _quoted_cat_heredoc may read

    def end_word() -> None:
        nonlocal word, redir, output
        if word is None:
            return
        word.text = "".join(parts)
        parts.clear()
        if redir:
            if output:
                cur.outputs.append(word.text)
            redir = output = False
        else:
            cur.words.append(word)
        word = None

    def end_statement() -> None:
        nonlocal cur, redir, output
        end_word()
        redir = output = False
        if cur.words or cur.heredocs:
            out.append(cur)
        cur = SpanStatement()

    def start(i: int) -> SpanWord:
        nonlocal word
        if word is None:
            word = SpanWord(i)
        return word

    i = 0
    while i < n:
        c = text[i]
        if c in " \t\r":
            end_word()
            i += 1
            continue
        if c == "\\":
            if text.startswith("\\\n", i):
                i += 2  # a line continuation joins the lines
                continue
            w = start(i)
            parts.append(text[i + 1:i + 2])
            i += 2
            w.end = min(i, n)
            continue
        if c == "\n":
            end_statement()
            i += 1
            for h in pending:  # bodies follow the line, in order
                h.start = pos = i
                while True:
                    nl = text.find("\n", pos)
                    stop = n if nl < 0 else nl
                    line = text[pos:stop]
                    if (line.lstrip("\t") if h.strip_tabs else line).strip() == h.delim:
                        h.end = pos
                        i = stop + 1 if nl >= 0 else n
                        break
                    if nl < 0:
                        raise _GiveUpError  # never closed: the caller's own verdict
                    pos = nl + 1
            pending.clear()
            continue
        if c == "#" and word is None:
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if c == ";":
            end_statement()
            i += 1
            continue
        if c == "&":
            if text.startswith("&&", i):
                end_statement()
                i += 2
            elif text.startswith("&>", i):
                end_word()
                redir = True
                i += 3 if text.startswith("&>>", i) else 2
            else:
                end_statement()
                i += 1
            continue
        if c == "|":
            if text.startswith("||", i):
                end_statement()
                i += 2
            else:
                end_statement()
                i += 2 if text.startswith("|&", i) else 1
            continue
        if c in "<>" and text.startswith("(", i + 1):
            w = start(i)  # process substitution: code, a word of its own
            j = _skip_code(text, i + 2, 1)
            w.end = i = j
            continue
        if c in "<>":
            fd = "1"
            if word is not None and word.text == "" and "".join(parts).isdigit():
                fd = "".join(parts)
                parts.clear()  # `2>`: a descriptor, not a word
                word = None
            end_word()
            output = c == ">" and fd == "1" and not text.startswith(">&", i)
            if text.startswith("<<<", i):
                redir = True
                i += 3
            elif text.startswith("<<", i):
                strip = text.startswith("<<-", i)
                delim, i = _heredoc_word(text, i + 2 + strip)
                h = SpanHeredoc(delim, strip)
                cur.heredocs.append(h)
                pending.append(h)
            elif text.startswith(">>", i):
                redir = True
                i += 2
            elif text.startswith(">&", i) or text.startswith("<&", i):
                redir = True  # a descriptor copy: its word is not a file
                i += 2
            else:
                redir = True
                i += 2 if text.startswith(">|", i) or text.startswith("<>", i) else 1
            continue
        if c in "()":
            end_statement()
            i += 1
            continue
        if c == "'":
            w = start(i)
            if parts and parts[-1] == "$" and i > 0 and text[i - 1] == "$":
                parts.pop()
                j = _skip_ansi(text, i)
            else:
                j = _skip_single(text, i)
            parts.append(text[i + 1:j - 1])
            w.end = i = j
            continue
        if c == '"':
            w = start(i)
            j, m = i + 1, len(text)
            seg = j
            while True:
                if j >= m:
                    raise _GiveUpError
                d = text[j]
                if d == "\\":
                    j += 2
                    continue
                if d == '"':
                    break
                if d == "`":
                    j = _skip_backtick(text, j)
                    continue
                if d == "$" and text.startswith("$(", j):
                    j = _quoted_cat_heredoc(text, j, budget) or _skip_code(text, j + 2, 1)
                    continue
                j += 1
            parts.append(text[seg:j])
            w.end = i = j + 1
            continue
        if c == "`":
            w = start(i)
            j = _skip_backtick(text, i)
            parts.append(text[i:j])
            w.end = i = j
            continue
        if c == "$" and text.startswith("$(", i):
            w = start(i)
            j = _quoted_cat_heredoc(text, i, budget) or _skip_code(text, i + 2, 1)
            parts.append(text[i:j])
            w.end = i = j
            continue
        w = start(i)
        parts.append(c)
        i += 1
        w.end = i
    end_statement()
    if pending:
        raise _GiveUpError  # a heredoc opened on the last line holds no body
    return out


def script_operand(args: Sequence[str]) -> int | None:
    """Index in a shell's *args* of the script file it runs; None when it
    runs none (`-c`, `-s`, no operand) or only checks its syntax (`-n`)."""
    i, n = 0, len(args)
    while i < n and args[i][:1] in ("-", "+"):
        a = args[i]
        i += 1
        if a in ("-", "--"):
            break
        if a.startswith("--"):
            i += a in ("--rcfile", "--init-file")
        elif set(a) & set("csn"):
            return None
        else:  # `-o pipefail`, `-oe pipefail`: each takes a word
            i += a.count("o") + a.count("O")
    return i if i < n else None


# ---------------------------------------------------------------------------
# Words proven to be only text (shown_labels), blanked so a detector can judge
# the rest. Each helper answers only for what statement_spans reads; unsure is
# "not only text".
# ---------------------------------------------------------------------------

_LEAD_WORDS = frozenset({"if", "then", "else", "!"})  # before a statement's program
_GROUP_WORDS = _LEAD_WORDS | {"do", "while", "until", "elif", "{"}  # a `(` may follow
# Redirections that write no file, longest first.
_QUIET_REDIRECTIONS = ("&>/dev/null", "2>/dev/null", "1>/dev/null", ">/dev/null", "2>&1",
                       "1>&2", ">&2")
_NO_SEPARATORS = str.maketrans("", "", " \t\r\n;&()")
_CAPTURES = frozenset({"exec", "function", "trap", "coproc"})
_REDEFINERS = frozenset({"alias", "function", "source", ".", "eval", "enable", "hash"})


def blank_words(text: str, words: Sequence[SpanWord]) -> str:
    """*text* with *words* (in order) turned into spaces: same length."""
    out: list[str] = []
    pos = 0
    for w in words:
        out += [text[pos:w.start], " " * (w.end - w.start)]
        pos = w.end
    return "".join(out) + text[pos:]


def plain_words(statement: SpanStatement, text: str) -> list[SpanWord]:
    """*statement*'s words after `if` / `then` / `else` / `!`."""
    return list(dropwhile(lambda w: text[w.start:w.end] in _LEAD_WORDS, statement.words))


def runs_code(word: SpanWord, text: str) -> bool:
    """*word* holds a command or process substitution."""
    raw = text[word.start:word.end]
    return any(mark in raw for mark in ("`", "$(", "<(", ">("))


def _gaps(text: str, statements: Sequence[SpanStatement]) -> list[str]:
    """Per statement, its text that is not a word (redirections, heredocs,
    the separators up to the next statement's first word)."""
    ends = [s.words[0].start if s.words else s.heredocs[0].start for s in statements[1:]]
    return [
        " ".join(text[a.end:b] for a, b in zip(
            s.words, [w.start for w in s.words[1:]] + [end])) if s.words else "<<"
        for s, end in zip(statements, [*ends, len(text)])
    ]


def _defines(statements: Sequence[SpanStatement], gaps: Sequence[str]) -> bool:
    """A statement is a `name()` function's or a `name=(` array's start (a
    `(` right after it; after `then` or `do` it is a subshell)."""
    return any(
        gap.replace("\\\n", "").lstrip(" \t").startswith("(")
        and not (s.words and s.words[-1].text in _GROUP_WORDS)
        for s, gap in zip(statements, gaps))


def name_filter(words: Sequence[str]) -> bool:
    """`head`, `tail`, `wc` or `grep PATTERN` reading only its stdin, printing
    it: no file operand, no long option, no `-f` / `-r`."""
    prog, args = (words[0], words[1:]) if words else ("", ())
    operands = [a for a in args if a[:1] != "-" and not a.isdigit()]
    options = [a for a in args if a[:1] == "-"]
    return (prog in ("head", "tail", "wc") and not operands
            or prog == "grep" and len(operands) == 1) and not any(
        c in "-frRdD" for o in options for c in o[1:])


def shown_statements(text: str, statements: Sequence[SpanStatement]) -> list[SpanStatement]:
    """The statements of *text* whose output reaches only the transcript.
    Output flows forward (a group's, a loop's, a function's), so nothing from
    the statement on may pipe or redirect it, but to /dev/null, a descriptor
    or a name_filter. None when an `exec` may move the shell's own output, a
    function (or array) may be run elsewhere (`bash -c "$(f)"`), or the last
    word printed may be used again (`$_`, `${!x}`, a trap, a coprocess)."""
    gaps = _gaps(text, statements)
    joined = text.replace("\\\n", "")
    if _defines(statements, gaps) or any(t in joined for t in ("$_", "${_", "${!")) or any(
            w.text in _CAPTURES for s in statements for w in s.words):
        return []
    out: list[SpanStatement] = []
    for k in range(len(statements) - 1, -1, -1):
        gap = gaps[k].replace("\\\n", " ")
        for quiet in _QUIET_REDIRECTIONS:
            gap = gap.replace(quiet, " ")
        gap = gap.replace("||", " ").replace("|&", "|").translate(_NO_SEPARATORS)
        if gap and not (gap == "|" and k + 1 < len(statements)
                        and name_filter([w.text for w in statements[k + 1].words])):
            break
        # `; > f echo x`: a redirection before the program is in the gap before.
        before = gaps[k - 1] if k else text[:statements[0].words[0].start]
        if not before[max(before.rfind(c) for c in ";|&\n()") + 1:].strip():
            out.append(statements[k])
    return out[::-1]


def shown_labels(text: str, statements: Sequence[SpanStatement]) -> list[SpanWord]:
    """The words `echo` prints to the transcript only (shown_statements):
    text, not programs."""
    out: list[SpanWord] = []
    for s in shown_statements(text, statements):
        words = plain_words(s, text)
        if words and words[0].text == "echo":
            out += [w for w in words[1:] if not runs_code(w, text)]
    return out


def may_redefine(text: str, statements: Sequence[SpanStatement]) -> bool:
    """*text* may change what a program name runs: _REDEFINERS, a `name()`
    function, a PATH assignment."""
    return any(
        (s.program() or (0, ""))[1] in _REDEFINERS
        or any(w.text == "PATH" or w.text.startswith(("PATH=", "PATH+=")) for w in s.words)
        for s in statements
    ) or _defines(statements, _gaps(text, statements))


# Interpreters whose inline program (`-c`, `-e`, ...) or heredoc body is
# code in their own language, never shell words.
INTERPRETERS = frozenset({
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "bun", "deno", "ruby",
    "perl", "php",
})
_INLINE_OPTIONS = frozenset({"-c", "-e", "-E", "--eval", "-p", "--print", "-r"})


def interpreter(program: str) -> bool:
    """*program* (a basename) is an interpreter (INTERPRETERS, `python3.12`)."""
    return program in INTERPRETERS or (
        program.startswith("python") and program[6:].replace(".", "").isdigit())


def inline_programs(statement: SpanStatement, text: str) -> list[tuple[int, int]]:
    """Spans of the inline programs of an interpreter statement: the word
    after `-c` / `-e` / `--eval` / `-p` / `-r` (or attached, `-e'...'`), and
    its heredoc bodies."""
    prog = statement.program()
    if prog is None or not interpreter(prog[1]):
        return []
    out: list[tuple[int, int]] = []
    words = statement.words[prog[0] + 1:]
    for k, w in enumerate(words):
        t = w.text
        if t in _INLINE_OPTIONS and k + 1 < len(words):
            out.append((words[k + 1].start, words[k + 1].end))
            break
        if len(t) > 2 and t[:2] in ("-c", "-e") and not t.startswith("--"):
            out.append((w.start, w.end))
            break
    out.extend((h.start, h.end) for h in statement.heredocs)
    return out


# Calls that read a file named by a string literal, in the inline programs
# of INTERPRETERS (lowercase): Python `open(`, `Path(...).read_text()`,
# Node `readFileSync(`, Ruby `File.read(`, PHP `file_get_contents(`.
_READ_CALLS = (
    "open(", "readfilesync(", "readfile(", "file.read(", "file.readlines(", "io.read(",
    "file.binread(", "file_get_contents(", "fopen(", "path(", "createreadstream(",
)
_CALL_REACH = 200  # chars after a call searched for its literal path
# What a `Path('...')` must be followed by to be a read (`.exists()` is none).
_PATH_READS = (".read_text(", ".read_bytes(", ".open(")
_MODE_CHARS = frozenset("rwaxbtU+")


def _call_literals(text: str, start: int, end: int) -> tuple[list[str], list[str], int]:
    """(string literals of the first argument, of the other arguments, end) of
    the call whose arguments start at *start* (no escapes inside a path)."""
    first: list[str] = []
    rest: list[str] = []
    out = first
    depth = 0
    j = start
    while j < end:
        c = text[j]
        if c in "'\"`":
            close = text.find(c, j + 1, end)
            if close < 0:
                break
            out.append(text[j + 1:close])
            j = close
        elif c == "\n":
            break
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return first, rest, j + 1
        elif c == "," and depth == 0:
            out = rest
        j += 1
    return first, rest, j


def _writes_only(literals: list[str]) -> bool:
    """An open mode in *literals* that cannot read (`w`, `a`, `x`, no `+`)."""
    return any(m and set(m) <= _MODE_CHARS and set(m) & set("wax") and "+" not in m
               for m in literals)


def _inline_reads(code: str, budget: _Budget, found: dict[str, None]) -> None:
    low = code.lower()
    for call in _READ_CALLS:
        pos = low.find(call)
        while pos >= 0:
            start = pos + len(call)
            pos = low.find(call, start)
            before = low[start - len(call) - 1:start - len(call)]
            if call == "path(" and (before.isalnum() or before == "_"):
                continue
            stop = min(len(code), start + _CALL_REACH)
            near = low[start:stop]
            if not any(h in near for h in _HINTS):
                continue
            lits, others, end = _call_literals(code, start, stop)
            if _writes_only(others):
                continue
            if call == "path(":
                line = code[end:min(len(code), end + _CALL_REACH)].split("\n", 1)[0]
                at = next((line.find(r) + len(r) for r in _PATH_READS if r in line), None)
                if at is None or _writes_only(_call_literals(line, at, len(line))[0]):
                    continue
                lits = lits + others  # `Path('~', '.env')`
            for form in (*lits[:1], "/".join(lits)) if lits else ():
                path = _credential_word(form, budget)
                if path is not None and secret_material(path):
                    found.setdefault(path)
                    break


# Programs that print a digest or an encoding of a file's bytes: reading the
# file all the same (item 9, round 3), and their options taking a value.
HASHERS = frozenset({
    "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "md5sum", "shasum",
    "b2sum", "b3sum", "cksum", "sum", "md5", "sha1", "sha256", "rhash",
})
_HASHER_OPTIONS = ("al", frozenset({"--algorithm", "--length"}))
_OPENSSL_READS = frozenset({
    "dgst", "sha1", "sha256", "sha384", "sha512", "md5", "enc", "base64", "rsa", "pkey", "ec",
    "pkcs8", "pkeyutl",
})
_OPENSSL_VALUE_OPTIONS = frozenset({
    "-out", "-sign", "-verify", "-prverify", "-signature", "-keyform", "-passin", "-passout",
    "-hmac", "-mac", "-macopt", "-sigopt", "-inform", "-outform", "-engine", "-rand", "-k",
    "-iv", "-md", "-cipher", "-pass", "-s", "-salt",
})


def _openssl_reads(args: Sequence[str]) -> list[str]:
    """Files an `openssl <cmd>` reading a file prints a digest or the text
    of: its operands and -in / -kfile values. A key command that prints only
    the public half (`rsa -pubout`, `rsa -noout -modulus`, no `-text`) reads
    no secret out; `rsa -modulus` alone also prints the key."""
    if not args or args[0].lower() not in _OPENSSL_READS:
        return []
    if args[0].lower() in ("rsa", "pkey", "ec") and "-text" not in args and (
            "-pubout" in args or "-noout" in args):
        return []
    out: list[str] = []
    i, n = 1, len(args)
    while i < n:
        w = args[i]
        i += 1
        if w in ("-in", "-kfile", "-inkey"):
            if i < n:
                out.append(args[i])
            i += 1
        elif w.lower() in _OPENSSL_VALUE_OPTIONS:
            i += 1
        elif not w.startswith("-"):
            out.append(w)
    return out


def credential_paths_digested(command: str) -> list[str]:
    """Credential paths (secret_material) *command* reads without printing
    their text (item 9, round 3): a hasher (`sha1sum`, `md5sum`, `shasum`,
    `b2sum`, `cksum`, ...) or `openssl dgst|enc|rsa|...` given the file, and
    an inline Python / Node / Ruby / Perl / PHP program opening a literal
    path (`open('...')`, `readFileSync('...')`, `File.read('...')`). In
    order, once each; credential_paths_read() covers the printing readers
    (`cat`, `xxd`, `od`, `strings`, `base64`, ...)."""
    if not isinstance(command, str) or not command:
        return []
    low = command.lower()
    if not any(h in low for h in _HINTS):
        return []
    budget = _Budget()
    found: dict[str, None] = {}
    for statement in _statements(command_words(command), _STATEMENT_ENDS | _PIPE_ENDS):
        k = program_index(statement)
        if k is None:
            continue
        prog = _program(statement[k])
        args = _plain_args(statement[k + 1:])
        if prog in HASHERS:
            operands = _operands(args, _HASHER_OPTIONS)
        elif prog == "openssl":
            operands = _openssl_reads(args)
        else:
            continue
        for w in operands:
            if (path := _credential_word(w, budget)) is not None and secret_material(path):
                found.setdefault(path)
    text = bounded(command)
    statements = statement_spans(text)
    for st in statements or ():
        for a, b in inline_programs(st, text):
            _inline_reads(text[a:b], budget, found)
    return list(found)


# HTTPie uploads (H9, round 3): the credential files each sends off the
# machine, as uploads() reports curl's. (scp and rsync are copiers: a
# credential they copy is credential_access, COPIERS.)
_HTTPIE = frozenset({"http", "https", "xh", "xhs"})


def _element_more_uploads(prog: str, args: Sequence[str], budget: _Budget, n: int,
                          piped: dict[str, None], reads: dict[str, None]):
    if prog in _HTTPIE:
        sent, files = [], []
        for a in args:
            if "@" not in a or "://" in a or a.startswith("-"):
                continue
            if is_assignment(a) and "=@" not in a:
                continue  # `email=me@x.example`: a string, no file
            value = a.rsplit("@", 1)[1]
            if not value or value in _STDIN_WORDS or len(value) > WORD_MAX:
                continue
            if len(files) < FILES_MAX:
                files.append(value.replace(_JOIN, " "))
            if (path := _credential_word(value, budget)) is not None:
                sent.append(path)
        stdin = "<" in args or n > 0
        if not files and not stdin:
            return None
        sent += list(reads)
        if n > 0:
            sent += list(piped)
        sent = [p for p in dict.fromkeys(sent) if secret_material(p)]
        return sent, files, _loopback_only([a for a in args if "@" not in a])
    return None


def more_uploads(command: str) -> list[tuple[list[str], list[str], bool]]:
    """Like uploads(), for HTTPie (`http`, `https`, `xh`; H9, round 3)
    sending `field@file`, `field=@file`, `field:=@file`, a `<` file or a
    pipe. One (credential files sent, files carried, loopback only) per
    sender."""
    if not isinstance(command, str) or not command:
        return []
    low = command.lower()
    if not ("http" in low or "xh" in low):
        return []
    out: list[tuple[list[str], list[str], bool]] = []
    budget = _Budget()

    def walk(segment: list) -> None:
        for statement in _split(segment, _STATEMENT_ENDS):
            piped: dict[str, None] = {}
            for n, element in enumerate(_split(statement, frozenset({"|"}))):
                words = [w for w in element if isinstance(w, str)]
                reads: dict[str, None] = {}
                _element_reads(element, budget, reads)
                k = program_index(words)
                if k is not None:
                    found = _element_more_uploads(
                        _program(words[k]), words[k + 1:], budget, n, piped, reads)
                    if found is not None:
                        out.append(found)
                piped.update(reads)
                for child in element:
                    if isinstance(child, list):
                        walk(child)

    walk(_tree(command_words(command)))
    return out
