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
  `Invoke-RestMethod -InFile`, `... | nc host port`): is_upload();
- credential paths a command names anywhere (`curl -d @~/.aws/credentials`):
  credential_paths_named().

A credential path is one is_sensitive_path() matches (POSIX and Windows
forms, #268/#301) or an exact credential file name of the docs-lookup check
(network._is_docs_credential_file: `.env*` except committed templates,
`.pgpass`, `.git-credentials`, ...), a bare directory name (`~/.ssh`) aside:
listing a directory reads no secret.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from functools import lru_cache

from agentwatch.parser.security_patterns import is_sensitive_path

from .network import _is_docs_credential_file, _norm_path

# A command longer than this is read on its first and last TEXT_MAX / 2
# chars only (bounded work on crafted text; a heredoc writing a big file
# keeps its first line and its end).
TEXT_MAX = 64 * 1024
# Longest word looked at: no path is longer (a longer word is never a hit).
WORD_MAX = 1024
# At most this many candidate words (holding a credential hint) are matched
# per command; past it the rest are skipped (bounded work on crafted text).
CANDIDATES_MAX = 512

# Characters that end a word. The operators also end a statement or mark a
# redirection, so they become words of their own; a newline ends a statement
# like `;` (so a heredoc body line is a statement of its own).
_OPERATORS = ";|&<>"
_SPLIT = str.maketrans({
    **{c: " " for c in "\"'`$(){},="}, **{c: f" {c} " for c in _OPERATORS},
    "\n": " ; ", "\r": " ; ",
})
_STATEMENT_ENDS = frozenset(";&")

# Programs that print or load a file's text (basename, lowercase, no .exe).
# PowerShell's Get-Content and its aliases (gc, type, cat) included.
READERS = frozenset({
    "cat", "tac", "nl", "less", "more", "most", "head", "tail", "bat", "batcat", "view",
    "strings", "od", "xxd", "hexdump", "base64", "base32", "basenc",
    "source", ".", "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed",
    "cut", "sort", "uniq",
    "type", "get-content", "gc", "select-string", "sls",
})
# Readers whose first operand is a pattern or script (`grep KEY .env`, `sed
# 's/a/b/' f`), unless one is given with -e / -f.
_PATTERN_FIRST = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk"})
_PATTERN_OPTIONS = frozenset({"-e", "--regexp", "-f", "--file", "--expression"})
# Copiers: every operand but the last is read (`cp .env.example .env` reads
# only the template; `scp ~/.ssh/id_rsa host:` reads the key, as the guard's
# own readers list has it).
COPIERS = frozenset({"cp", "copy", "copy-item", "scp"})

# Words that can start a credential path (lowercased). A word without any of
# them is never matched (cheap prefilter; every pattern below needs one).
_HINTS = (
    ".env", ".ssh", ".aws", ".gnupg", "secrets.json", ".netrc", ".npmrc", ".pypirc",
    "id_rsa", "id_ed25519", ".pem", ".key", ".moltbot", ".clawdbot", ".pgpass",
    ".git-credentials", ".my.cnf", ".boto", ".s3cfg", "credentials.tfrc.json",
    ".terraformrc", ".docker", ".kube",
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


def _words(command: str) -> list[str]:
    return command.translate(_SPLIT).split()


# Words before a statement's program: wrappers, their options and numbers
# (`sudo -u x bash`, `timeout 5 sh`), and shell keywords (`do bash`).
_PREFIXES = frozenset({
    "sudo", "doas", "env", "nohup", "time", "exec", "command", "builtin", "nice",
    "timeout", "stdbuf", "xargs", "then", "do", "else", "if", "elif", "while", "until", "!",
})


def _programs(words: Sequence[str]) -> Iterator[str]:
    """The program of each statement and pipeline element in *words*: its
    first word that is not a _PREFIXES word, an option or a number."""
    for element in _statements(words, _STATEMENT_ENDS | {"|"}):
        for w in element:
            prog = _program(w)
            if prog in _PREFIXES or w.startswith("-") or w.isdigit():
                continue
            yield prog
            break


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
            out += [text[start:i], _quoted(body, run_quoted, "''")]
            i = start = end + 1
            continue
        if c == '"':
            literal, code, after = _double_quoted(text, i)
            out += [text[start:i], _quoted(literal, run_quoted, '""')]
            out += [
                f" ; {_code_text(cmd, depth + 1, run_quoted) if depth < _NEST_MAX else cmd} ; "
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


def code_view(command: str) -> str:
    """The text of *command* that runs as commands: data heredoc bodies left
    out, and quoted text with whitespace left out (_code_text) unless the
    command runs a program that runs quoted text (_RUNS_QUOTED: `bash -c
    '...'`), where each such quoted string is read as a statement of its
    own."""
    text = strip_heredoc_bodies(bounded(command))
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
        if is_sensitive_path(form):
            return form.replace(_JOIN, " ")
        norm = _norm_path(form)
        if norm.rsplit("/", 1)[-1].lower() not in _BARE_DIRS and _is_docs_credential_file(norm):
            return form.replace(_JOIN, " ")
    return None


def _read_operands(statement: Sequence[str]) -> Iterator[str]:
    """Words read in *statement* (one pipeline element): when its program
    (_programs: the first word after wrappers such as sudo or xargs) is a
    reader, its operands (output redirection targets left out; a copier's
    last operand left out; a grep-like's pattern left out), and every `<`
    source whatever the program."""
    program = next(_programs(statement), None)
    if program in READERS or program in COPIERS:
        operands: list[str] = []
        started = skip_next = False
        for w in statement:
            # `>`, `>>`: the target follows the last `>`. `<`: a source is
            # read below; after `<<<` the word is text, not a file.
            if w == ">" or w == "<":
                skip_next = True
                continue
            if skip_next:
                skip_next = False
                continue
            if not started:
                started = _program(w) == program
                continue
            operands.append(w)
        if program in COPIERS:
            operands = operands[:-1]
        elif program in _PATTERN_FIRST and not any(o in _PATTERN_OPTIONS for o in operands):
            # The first operand is the pattern or script, not a file.
            first = next((k for k, o in enumerate(operands) if not o.startswith("-")), None)
            if first is not None:
                del operands[first]
        yield from operands
    for i, w in enumerate(statement[:-1]):
        # A lone `<`: not `<<` (heredoc), `<<<` (here-string: text, not a
        # file) or `<>`.
        if w == "<" and statement[i + 1] not in ("<", ">") and (i == 0 or statement[i - 1] != "<"):
            yield statement[i + 1]


def credential_paths_read(command: str) -> list[str]:
    """Credential paths a reader in *command* reads, in order, once each."""
    if not isinstance(command, str) or not command:
        return []
    budget = _Budget()
    found: dict[str, None] = {}
    for statement in _statements(command_words(command), _STATEMENT_ENDS | {"|"}):
        for w in _read_operands(statement):
            if (path := _credential_word(w, budget)) is not None:
                found.setdefault(path)
    return list(found)


def credential_paths_named(command: str) -> list[str]:
    """Credential paths named anywhere in *command*, in order, once each,
    except a curl TLS option's file (`--cert`, `--key`, ...: used for the
    connection, not sent) and an output redirection target."""
    if not isinstance(command, str) or not command:
        return []
    budget = _Budget()
    found: dict[str, None] = {}
    words = command_words(command)
    skip_next = False
    for w in words:
        if w in _TLS_FILE_OPTIONS or w == ">":  # `>>`: the target follows the last `>`
            skip_next = True
            continue
        if skip_next:
            skip_next = False
            continue
        if _JOIN in w:  # quoted text holding spaces: prose, not a path sent
            continue
        if (path := _credential_word(w, budget)) is not None:
            found.setdefault(path)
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


def is_upload(command: str) -> bool:
    """*command* sends data or a file over the network: curl's -d / --data* /
    -F / --form* / -T / --upload-file / --json, wget's --post-* / --body-*,
    Invoke-WebRequest / Invoke-RestMethod (iwr, irm) -Body / -InFile, or nc,
    ncat, netcat, socat or telnet reading a pipe or a `<` file. A method alone
    (`-X POST`) sends no data and does not count."""
    if not isinstance(command, str) or not command:
        return False
    for statement in _statements(command_words(command), _STATEMENT_ENDS):
        for n, element in enumerate(_statements(statement, frozenset({"|"}))):
            for k, w in enumerate(element):
                prog = _program(w)
                if prog in _HTTP_CLIENTS or prog in _PS_CLIENTS:
                    if _element_uploads(prog, element[k + 1:]):
                        return True
                    break
                if prog in _SOCKET_CLIENTS:
                    if n > 0 or "<" in element[k + 1:]:
                        return True
                    break
    return False
