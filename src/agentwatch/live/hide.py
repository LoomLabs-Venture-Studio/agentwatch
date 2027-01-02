"""Cut passwords, keys and typed-in data out of a command before it is shown.

secret_scanner knows what a token looks like. A plain password looks like any
other word, so here its place on the line decides: `docker login -p X`,
`sshpass -p X`, `mysql -pX`, `--token X`, `NAME=X cmd`, a header, a request
body, `echo X`. When it is not clear whether a word is a secret, it is
hidden: `-p` is shown only for programs known to mean something else by it.

Works on words, not on a full shell parse, so an unclosed quote or a cut line
is no problem. Quoted scripts (`bash -c '...'`, `ssh host "..."`) are read the
same way. Linear in the length of the text. Applying it twice changes nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from agentwatch.detectors.security.shell_words import _CURL_NO_VALUE, _program

MARK = "…"
_MAX_DEPTH = 4  # quotes inside quotes; deeper text is hidden

_SPACE = " \t\r\n\f\v"
# Plain `re`: each is one class, or anchored with disjoint neighbours.
_PLAIN = re.compile(r"""[^\s\\'"`;|&()<>]+""")
_IN_DOUBLE = re.compile(r"""[\\"'`()$]""")
_ENDS = re.compile(r"\|\||&&|\|&|;;|[;|&()`\n]")
_REDIRECT = re.compile(r"&>>?|[<>]+[&|]?")
_ASSIGN = re.compile(r"(?:\$env:)?[A-Za-z_][\w.-]*(?:\[[^\]=]*\])?\+?=")
_OPTION = re.compile(r"(--?[A-Za-z][\w.-]*|/[A-Za-z][\w-]*)(?:([=:])|$)")
_NOT_NAME = re.compile(r"[^\w.$-]+")
_LOGIN_AT_HOST = re.compile(r"([^/@\s:]+:)[^\s]+(@[^/@\s]*)")
_RUN = re.compile(MARK + "(?: " + MARK + ")+")
_FILE_FIELD = re.compile(r"[\w.-]*@[^@]*")

_NOT_SECRET = ("author", "passive", "passthrough", "bypass", "compass", "tokeniz")
_SECRET_PARTS = (
    "pass", "pwd", "secret", "token", "cred", "cookie", "bearer", "auth", "private", "psk",
    "jwt", "signature", "header", "license", "connectionstring", "connection-string",
    "connection_string",
)
_SECRET_WORDS = frozenset({"key", "keys", "pw", "pin", "otp", "sig", "pat", "sid", "sas", "dsn"})

_WRAPPERS = frozenset({
    "sudo", "doas", "env", "time", "timeout", "nohup", "nice", "ionice", "stdbuf", "exec",
    "command", "builtin", "setsid", "chrt", "taskset", "xargs", "watch", "&",
})
_BEFORE = _WRAPPERS | {"{", "}", "!", "if", "then", "else", "elif", "while", "until", "do"}
_DECLARE = frozenset({"export", "declare", "typeset", "local", "readonly", "set", "setx", "setenv"})
# `-p` / `-P` of these is a port, a path, a project, "parents" or "preserve".
_SAFE_P = frozenset({
    "[", "bsdtar", "cargo", "cp", "createdb", "cut", "df", "dropdb", "du", "egrep", "fd",
    "fgrep", "find", "git", "grep", "install", "ls", "lsof", "make", "mkdir", "mypy", "nc",
    "ncat", "netstat", "ninja", "patch", "pg_dump", "pg_dumpall", "pg_isready", "pg_restore",
    "pgrep", "pkill", "ps", "psql", "py.test", "pytest", "read", "rg", "rmdir", "rsync", "scp",
    "sed", "ss", "stat", "tar", "test", "top", "touch", "tsc", "type",
})
# These run other programs, whose `-p` may be a password: only what looks like
# a port, a variable or pytest's `no:name` is shown.
_RUNNERS = frozenset({
    "ssh", "docker", "podman", "nerdctl", "docker-compose", "python", "python3", "node", "perl",
    "npx", "npm", "pnpm", "yarn", "uv", "poetry", "go", "strace", "gdb",
})
_PORT_LIKE = re.compile(r"(?:[\d.:-]+(?:/(?:tcp|udp))?|no:[\w.]+|\$\{?\w+\}?)")
# The program text of `python -c '...'` or `perl -pe '...'` is typed-in data.
_INTERPRETER = re.compile(r"(?:python|ruby|perl|node|php|expect|osascript|lua)[\d.]*")
_CODE = re.compile(r"(-[A-Za-z0-9]{0,3}[ceE]|--eval|--print)(=?)")
_REGISTRY = frozenset({"docker", "podman", "nerdctl", "buildah", "skopeo", "helm", "oras", "crane"})
_MYSQL = ("mysql", "mariadb")
_STRICT_P = frozenset({
    "sshpass", "mycli", "7z", "7za", "7zr", "7zz", "rar", "unrar", "zip", "unzip"})
# Other short options that take a password.
_SHORT = {
    "redis-cli": "a", "valkey-cli": "a", "keydb-cli": "a", "openssl": "kK", "lftp": "u",
    "ldapsearch": "w", "ldapadd": "w", "ldapmodify": "w", "ldapdelete": "w", "ldapwhoami": "w",
    "ldappasswd": "wsa", "snmpwalk": "cAX", "snmpget": "cAX", "snmpset": "cAX",
    "smbclient": "U", "git": "c",
}
# Every word after one of these is hidden, except option names.
_ALL = frozenset({"convertto-securestring", "htpasswd", "net", "sqlplus", "wpa_passphrase"})
_SECRET_STORES = frozenset({
    "kubectl", "oc", "gh", "docker", "podman", "vault", "fly", "flyctl", "wrangler", "gcloud",
    "aws", "az", "doppler", "heroku", "op", "k", "supabase", "vercel"})
# A bare word like `password`, `auth` or `secret` in front of its value.
_BARE_NAME = re.compile(r"[A-Za-z_-]+")
_TYPED = frozenset({"echo", "printf", "print", "write-output", "write-host"})

_HTTPIE = frozenset({"http", "https", "httpie", "xh", "xhs"})
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_PS = frozenset({"invoke-webrequest", "invoke-restmethod", "iwr", "irm"})
_PS_SHOWN = frozenset({"-uri", "-infile", "-method", "-outfile"})

# How the value of an option is shown.
_HIDE, _DATA, _FORM, _SHOW, _PORT = "hide", "data", "form", "show", "port"
_ENV, _USER, _HEADER = "env", "user", "header"
_CURL = {
    **dict.fromkeys((
        "-u", "--user", "-U", "--proxy-user", "-H", "--header", "-b", "--cookie", "-x",
        "--proxy", "--preproxy", "--oauth2-bearer", "--proxy-header", "--pass", "--proxy-pass",
        "--tlspassword", "--tlsuser", "--proxy-tlspassword", "--aws-sigv4", "--data-raw",
        "--form-string", "--data-urlencode", "--url-query", "-E", "--cert", "--proxy-cert",
        "--key", "--proxy-key", "-Q", "--quote", "--variable", "--login-options"), _HIDE),
    **dict.fromkeys(("-d", "--data", "--data-ascii", "--data-binary", "--json"), _DATA),
    **dict.fromkeys(("-F", "--form"), _FORM),
    **dict.fromkeys((
        "-T", "--upload-file", "--url", "-o", "--output", "-X", "--request", "-A",
        "--user-agent", "-e", "--referer", "-c", "--cookie-jar", "-w", "--write-out", "-m",
        "--max-time", "--connect-timeout", "-D", "--dump-header", "--cacert", "--capath",
        "-K", "--config", "--resolve", "--connect-to", "--interface", "--retry"), _SHOW),
}
_WGET = ("--header", "--user", "--password", "--http-user", "--http-password", "--ftp-user",
         "--ftp-password", "--proxy-user", "--proxy-password", "--post-data", "--body-data")


def secret_name(name: str) -> bool:
    """Does a variable or option of this *name* hold a secret?"""
    name = name.lower()
    for word in _NOT_SECRET:
        name = name.replace(word, "")
    return (any(part in name for part in _SECRET_PARTS) or name.endswith("key")
            or not _SECRET_WORDS.isdisjoint(re.split(r"[^a-z0-9]+", name)))


@dataclass
class _Word:
    start: int
    end: int
    text: str  # without its quotes and escapes
    quoted: bool


@dataclass
class _Statement:
    words: list[_Word] = field(default_factory=list)
    given: set[int] = field(default_factory=set)  # words after `<<<`
    array: bool = False  # the values in `NAME=(a b)`


def hide_secrets(command: str) -> str:
    """*command* with every value that is, or may be, a secret or typed-in
    data replaced by ``…``. File names, hosts and option names stay."""
    return _RUN.sub(MARK, _hide(command, 0))


def _hide(text: str, depth: int) -> str:
    if depth > _MAX_DEPTH:
        return MARK
    out, pos = [], 0
    for statement in _statements(text):
        for word, shown in zip(statement.words, _shown(statement, text, depth)):
            if shown is not None:
                out += [text[pos:word.start], shown]
                pos = word.end
    return "".join(out) + text[pos:]


# --- words ------------------------------------------------------------------

def _statements(text: str) -> list[_Statement]:
    now = _Statement()
    found, i, n = [now], 0, len(text)
    here_string = False
    while i < n:
        c = text[i]
        if c == "\\" and text[i + 1:i + 2] == "\n":
            i += 2
        elif (m := _REDIRECT.match(text, i)) is not None:
            here_string = m.group() == "<<<"
            i = m.end()
        elif (m := _ENDS.match(text, i)) is not None:
            array = (text.endswith("=", 0, i) and m.group() == "(") if c == "(" else (
                now.array and c == "\n")
            now = _Statement(array=array)
            found.append(now)
            here_string = False
            i = m.end()
        elif c in _SPACE or c.isspace():
            i += 1
        else:
            word = _word(text, i)
            if here_string or i and text[i - 1] == ")" and word.text[:1] not in "/:.,=-":
                now.given.add(len(now.words))
                here_string = False
            now.words.append(word)
            i = word.end
    return found


def _word(text: str, start: int) -> _Word:
    """The word that begins at *start* (an unclosed quote runs to the end)."""
    i, n, parts, quoted = start, len(text), [], False
    while i < n:
        if (m := _PLAIN.match(text, i)) is not None:
            parts.append(m.group())
            i = m.end()
            continue
        c = text[i]
        if c == "\\":
            if text[i + 1:i + 2] == "\n":
                break
            parts.append(text[i + 1:i + 2] or c)
            i += 2
        elif c == "'":
            quoted = True
            if text[i - 1:i] == "$" and i > start:
                end = _ansi_end(text, i + 1)
            else:
                end = text.find("'", i + 1)
                end = n if end < 0 else end
            parts.append(text[i + 1:end])
            i = end + 1
        elif c == '"':
            quoted = True
            end = _double_end(text, i + 1)
            parts.append(_unescaped(text[i + 1:end]))
            i = end + 1
        else:
            break
    return _Word(start, min(i, n), "".join(parts), quoted)


def _ansi_end(text: str, i: int) -> int:
    while i < len(text) and text[i] != "'":
        i += 2 if text[i] == "\\" else 1
    return min(i, len(text))


def _double_end(text: str, i: int) -> int:
    """Where the double quote opened before *i* closes; quotes inside its
    `$(...)` are not the end."""
    inside = ['"']
    while (m := _IN_DOUBLE.search(text, i)) is not None:
        i, c = m.end(), m.group()
        if c == "\\":
            i += 1
        elif c == "'":
            if inside[-1] == "(":
                end = text.find("'", i)
                if end < 0:
                    break
                i = end + 1
        elif c == '"':
            if inside[-1] == '"':
                inside.pop()
                if not inside:
                    return m.start()
            else:
                inside.append('"')
        elif c == "$":
            if text[i:i + 1] == "(":
                inside.append("(")
                i += 1
        elif inside[-1] == "(":
            if c == "(":
                inside.append("(")
            elif c == ")":
                inside.pop()
    return len(text)


def _unescaped(text: str) -> str:
    return re.sub(r'\\(["\\$`])', r"\1", text) if "\\" in text else text


# --- what to hide -----------------------------------------------------------

def _shown(st: _Statement, text: str, depth: int) -> list[str | None]:
    """Per word of *st*: what to show in its place, None for as it is."""
    out: list[str | None] = []
    program = ""  # the statement's program
    leading = True
    declares = strict = registry = curl = wget = everything = login = False
    short: set[str] = set()
    want: str | None = None  # how the previous option's value is shown
    for n, w in enumerate(st.words):
        word = w.text
        name = _program(word)
        mode, want = want, None
        first = False
        if leading and mode is None and not word.startswith("-") and n not in st.given:
            if name in _BEFORE or word[:1].isdigit():
                declares |= name in _WRAPPERS
            elif not _ASSIGN.match(word):
                program, leading, first = name, False, True
                declares |= name in _DECLARE or name in _SECRET_STORES or name == "ssh"
                everything = name in _ALL
        # These count wherever they stand: `docker exec db mysql -pX`.
        if not word.startswith("-"):
            registry |= name in _REGISTRY
            strict |= name in _STRICT_P or name.startswith(_MYSQL)
            curl |= name == "curl"
            wget |= name == "wget"
            short.update(_SHORT.get(name, ""))

        shown: str | None = None
        if n in st.given or st.array and word != "$":
            shown = MARK
        elif first or word == MARK:
            pass
        elif program in _HTTPIE:
            shown = _httpie(word)
        else:
            shown, want = _generic(
                w, mode, program=program, declares=declares or leading, strict=strict,
                curl=curl, wget=wget, short=short, everything=everything,
                typed=program in _TYPED)
            if program in _PS and shown is None and not word.startswith("-") and (
                    "://" not in word and mode != _SHOW):
                shown = MARK
            low = word.lower()
            if low == "login":
                if registry:
                    strict = True
                else:
                    login = True
            elif login and not word.startswith("-"):
                shown = MARK  # `vault login X`
            elif not word.startswith("-") and shown is None and (
                    low == "identified" or secret_name(word) and (
                        _BARE_NAME.fullmatch(word) or "." in word and program == "git")):
                everything = True
        if shown is not None and text[w.end:w.end + 1] == "(" and (
                word == "$" or shown == word[:-1] + MARK and word[-1] == "$"):
            shown = None  # `-p $(cat f)`: what runs inside is looked at next
        if shown is None and w.quoted and len(word) > 1 and (
                any(c in word for c in ";|&(`<") or any(c.isspace() for c in word)):
            inner = _hide(word, depth + 1)
            if inner != word:
                raw = text[w.start:w.end]
                mark = raw[0] if raw[0] in "'\"" else ""
                shown = mark + inner + mark
        out.append(shown)
    return out


def _generic(w: _Word, mode: str | None, *, program: str, declares: bool, strict: bool,
             curl: bool, wget: bool, short: set[str], everything: bool,
             typed: bool) -> tuple[str | None, str | None]:
    """(what to show for *w* or None, how the next word is shown)."""
    word = w.text
    shown: str | None = None
    if mode == _HIDE or mode == _DATA and not word.startswith("@") or (
            mode == _FORM and not _is_file_form(word)) or (
            mode == _USER and any(c in word for c in ":%,")) or (
            mode == _HEADER and ":" in word) or typed or (
            mode == _PORT and word[0:1] != "-" and not _PORT_LIKE.fullmatch(word)):
        shown = MARK
    elif mode == _ENV and (m := _ASSIGN.match(word)):
        shown = m.group() + MARK
    if mode in (_DATA, _FORM, _SHOW):
        return shown, None  # never an option itself
    if word.startswith(("-", "/")) and len(word) > 1:
        # Looked at even when hidden: `--password --token X`.
        mine, want = _option(word, program, strict, curl, wget, short)
        if shown is None:
            shown = mine
        if shown is None and everything and (m := _OPTION.match(word)) and m.group(2):
            shown = word[:m.end()] + MARK
        if word.startswith("-") or mine or want:
            return shown if shown is not None else _inside(word), want
    if shown is not None:
        return shown, None
    if everything:
        return MARK, None
    if word == "=" or word.lower() in ("bearer", "basic"):
        return None, _HIDE
    if (m := _ASSIGN.match(word)) and (declares or m.group().startswith("$env:")):
        # `NAME=` with nothing after it: a `$(...)`, or PowerShell's `NAME= X`.
        return m.group() + MARK if word[m.end():] else None, None
    if any(c.isspace() for c in word):
        return None, None  # read word by word by the caller
    if curl and "@" in word and "://" not in word:
        return MARK + word[word.rindex("@"):], None
    return _inside(word), _HIDE if word[-1:] in ("=", ":") and secret_name(word[:-1]) else None


def _inside(word: str) -> str | None:
    """`name=X`, `name:X` and `user:X@host` in one word."""
    if any(c.isspace() for c in word) and not word.startswith("-"):
        return None
    start = 0
    for m in _NOT_NAME.finditer(word):
        end = m.start() + (word[m.start()] in "\"'") + 1  # after the "=" or ":"
        if word[end - 1:end] in ("=", ":") and end < len(word) and (
                not word.startswith("//", end)) and secret_name(word[start:m.start()]):
            return word[:end] + MARK
        start = m.end()
    if "://" not in word and (m := _LOGIN_AT_HOST.match(word)):
        return m.group(1) + MARK + m.group(2) + word[m.end():]
    return None


def _is_file_form(word: str) -> bool:
    return ("=@" in word or "=<" in word) and "header" not in word.lower()


def _option(word: str, program: str, strict: bool, curl: bool, wget: bool,
            short: set[str]) -> tuple[str | None, str | None]:
    """(what to show for the option *word* or None, how its value is shown)."""
    if word.lower().startswith("/p:"):  # xfreerdp
        return word[:3] + MARK, None
    dashes = len(word) - len(word.lstrip("-"))
    if _INTERPRETER.fullmatch(program):
        if (m := _CODE.fullmatch(word)) is not None:
            return None, _HIDE
        if word.startswith(("-c", "-e", "--eval=", "--print=")):
            return (word[:word.index("=") + 1] if dashes == 2 else word[:2]) + MARK, None
    if curl:
        if dashes == 2:
            # curl takes any unambiguous start of an option's name.
            how = _CURL.get(word) or next(
                (h for o, h in _CURL.items()
                 if h != _SHOW and len(word) > 4 and o.startswith(word)), None)
            if how:
                return None, how
        elif dashes == 1:
            for k, c in enumerate(word[1:], 1):
                if c in _CURL_NO_VALUE:
                    continue
                how, value = _CURL.get("-" + c, _SHOW), word[k + 1:]
                if not value:
                    return None, how
                hide = how == _HIDE or how == _DATA and not value.startswith("@") or (
                    how == _FORM and not _is_file_form(value))
                return word[:k + 1] + MARK if hide else None, None
            if program == "curl":
                return None, None
    m = _OPTION.match(word)
    name, joint = (m.group(1), m.group(2)) if m else (word, None)
    if wget and dashes == 2 and len(name) > 4 and any(o.startswith(name) for o in _WGET):
        return (name + joint + MARK, None) if joint else (None, _HIDE)
    bare = name.lstrip("-/")
    if (m and len(bare) > 1 and secret_name(bare) and not bare.lower().startswith("no-")
            and not bare.lower().endswith("stdin")):
        if joint:
            return word[:m.end()] + MARK, None
        if dashes:
            return None, _HIDE
    if name.lower() in ("-body", "--body"):
        return (word[:m.end()] + MARK, None) if joint else (None, _HIDE)
    if dashes == 2:
        if name in ("--env", "--build-arg"):
            if not joint:
                return None, _ENV
            inner = _ASSIGN.match(word, m.end())
            return word[:inner.end()] + MARK if inner else None, None
        if name in ("--user", "--proxy-user"):
            if not joint:
                return None, _USER
            return word[:m.end()] + MARK if any(c in word[m.end():] for c in ":%,") else None, None
    if dashes != 1:
        return None, None
    # Short options, maybe several in one word.
    if strict:
        at = next((k for k, c in enumerate(word) if c in "pP"), None)
        if at is not None:
            return (word[:at + 1] + MARK, None) if word[at + 1:] else (None, _HIDE)
    at = next((k for k, c in enumerate(word) if c in short), None)
    if at is not None:
        return (word[:at + 1] + MARK, None) if word[at + 1:] else (None, _HIDE)
    c, value = word[1], word[2:]
    if c in "pP" and program in _RUNNERS:
        if value and not _PORT_LIKE.fullmatch(value):
            return word[:2] + MARK, None
        return None, None if value else _PORT
    if c in "pP" and program not in _SAFE_P:
        return (word[:2] + MARK, None) if value else (None, _HIDE)
    if c == "H":
        return (word[:2] + MARK, None) if ":" in value else (None, None if value else _HEADER)
    if c in "uUa":
        return (word[:2] + MARK, None) if any(s in value for s in ":%,") else (
            None, None if value else _USER)
    if c == "e":
        inner = _ASSIGN.match(value)
        return (word[:2] + inner.group() + MARK, None) if inner else (
            None, None if value else _ENV)
    if len(word) <= 4 and word[-1] in "pP" and program not in _SAFE_P:
        return None, _PORT if program in _RUNNERS else _HIDE
    return None, None


def _httpie(word: str) -> str | None:
    """Only the method, URLs and `field@file` stay."""
    if word in _METHODS or "://" in word or (
            _FILE_FIELD.fullmatch(word) and not word.startswith("-")):
        return None
    return MARK
