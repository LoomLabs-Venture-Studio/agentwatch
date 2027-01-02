"""What went into the model and what a command sent off this computer.

Both come from the agents' own logs, one call at a time: a `read` row for each
file whose text a call handed to the model, a `sent` row for each file (or push
of commits) a command sends to another host. No file named in a log is opened
or looked at; a place is worked out from text alone, and only when the log
gives the working directory. The shell is read by the detectors' own readers
(shell_words.statement_spans, ledger, guard).

`uploaded` and `pushed` need proof: the log's own success record for the call,
and a command line whose exit status is the sender's (`git push | tail` is
not), or git's own report of the refs it updated. Anything else is
`attempted`, and detail.status says why: failed, running or unclear.

The same walk over a command finds the files it changes (logged.py); those go
to *on_change*, not into rows of this module.

Runs on the hub's one worker thread: no threads and no locks here.

Limits: a program that reads or sends files by itself (`python up.py`, sftp,
`find -exec cat`, docker push, npm publish) is not seen, nor is text that search tools, `@file`
mentions or edits put in front of the model. Commands that print a file inside
a `$(...)` or function are not read rows. Repeated copies of one file in one
command are one row.
"""

from __future__ import annotations

import hashlib
import ntpath
import posixpath
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from agentwatch import ledger
from agentwatch._regex import compile_linear
from agentwatch.detectors.security import shell_words as sw
from agentwatch.detectors.security.secret_scanner import one_line
from agentwatch.parser.security_patterns import is_sensitive_path

from . import logged
from .events import Event, iso, show_location, show_path
from .match import _epoch, shown_command

if TYPE_CHECKING:
    from agentwatch.parser.models import Action

MAX_ROWS = 20_000  # rows and calls remembered, to drop repeats
MAX_SESSIONS = 1_000
MAX_FILES = 64  # rows one command may make; the rest are one counted row
MAX_DEPTH = 3  # `bash -c '...'` inside `bash -c '...'`
MAX_PIPE = 16  # earlier steps of a pipeline whose files a sender may pass on
_EDGE = 4_000  # chars of a result looked at, from each end

SUCCEEDED, FAILED, RUNNING, UNCLEAR = "succeeded", "failed", "running", "unclear"
PARTLY = "partly refused"  # a push of several branches


# ---------------------------------------------------------------------------
# One command line -> the files it prints and sends
# ---------------------------------------------------------------------------

@dataclass
class _Part:
    """One file (or push) of a command."""

    kind: str  # "read", "file" or "commits"
    word: str | None  # the path as written; None: not a named file
    step: tuple[int, ...]  # which statement, for a stable row key
    base: str | None = "."  # its directory from the call's; None: unknown
    placed: bool = True  # False: a glob or a name the shell works out
    program: str = ""
    command: str | None = None
    hosts: tuple[str, ...] = ()
    range: str | None = None
    what: str | None = None
    note: str | None = None
    own_exit: bool = False  # exit status 0 of the line proves this statement's
    alone: bool = False  # the line is only this statement
    ran: bool = False  # it ran even when the line as a whole failed
    needs: tuple[str, ...] = ()  # ... unless one of these could not be read
    unsure: str | None = None  # why it may not have left this computer at all
    extra: int = 1  # files this row stands for
    tool: bool = False  # a read tool's argument, not a word of a command


@dataclass
class _Changed:
    """One file a command changes."""

    target: logged.Target
    base: str | None
    own_exit: bool


@dataclass
class _Line:
    parts: list[_Part] = field(default_factory=list)
    readable: bool = True  # False: some of it could not be read
    bodies: set[str] = field(default_factory=set)  # `$(...)` scripts already read
    changed: list[_Changed] = field(default_factory=list)


# `2>&1`, `2>/dev/null`, `2> err.txt`: stderr only, stdout still goes on.
_STDERR = compile_linear(r"2>>?[ \t]*(?:&1|[^\s;&|()]+)|1?>&2")
_CONDITIONS = frozenset({"!", "if", "then", "else", "elif", "while", "until", "do"})
_GROUP_ENDS = frozenset({"}", "done", "fi", "esac"})
# Programs that pass on text from a pipe, besides the readers.
_PASS_ON = sw.READERS | {"tee", "tr", "column", "fold", "fmt", "rev"}
# Programs whose piped output is text written in the command, not a file's.
_TEXT_ONLY = frozenset({"echo", "printf", "jq", "true", "yes"})
_SEARCHERS = frozenset({"rg", "ag", "ack"})
_GREPS = _SEARCHERS | {"grep", "egrep", "fgrep", "select-string", "sls"}
_SED_RANGE = compile_linear(r"(\d{1,9}),(\d{1,9}|\$)p")
_UNRESOLVED = frozenset("$`")
_GLOB = frozenset("*?[{")

_HTTP = sw._HTTP_CLIENTS | sw._PS_CLIENTS | sw._HTTPIE
_HTTP_FILE = frozenset({"-T", "--upload-file"})
_HTTP_DATA = frozenset({"-d", "--data", "--data-ascii", "--data-binary", "--json"})
_HTTP_ENCODE = frozenset({"--data-urlencode", "--url-query"})
_HTTP_FORM = frozenset({"-F", "--form"})
_HTTP_TEXT = frozenset({"--data-raw", "--form-string"})
# curl options whose value is a secret or data typed on the line.
_HTTP_HIDE = frozenset({
    "-u", "--user", "-U", "--proxy-user", "-H", "--header", "-b", "--cookie", "-x", "--proxy",
    "--oauth2-bearer", "--proxy-header", "--pass", "--tlspassword", "--aws-sigv4",
    *_HTTP_TEXT, *_HTTP_ENCODE,
})
# curl options taking a value that is no target, beyond shell_words' list.
_HTTP_VALUE = _HTTP_HIDE | sw._NOT_TARGET_OPTIONS | {
    "-K", "--config", "--connect-to", "--resolve", "--interface", "--retry", "--retry-delay",
    "--retry-max-time", "-Y", "-y", "-z", "-r", "--range", "--limit-rate", "-P", "-Q", "-t", "-C",
}
_WGET_FILE = frozenset({"--post-file", "--body-file"})
_WGET_HIDE = ("--header=", "--password=", "--http-password=", "--ftp-password=",
              "--proxy-password=", "--user=", "--post-data=", "--body-data=")
_SSH_OPTIONS = ("BbcDEeFIiJLlmOoPpQRSWw", frozenset())
_NC_OPTIONS = ("GIMOPTVWXeipqswx", frozenset())
_PUSH_OPTIONS = ("o", frozenset({"--push-option", "--repo", "--receive-pack", "--exec"}))
_RELEASE_OPTIONS = ("ntFR", frozenset({
    "--notes", "--title", "--notes-file", "--repo", "--target", "--discussion-category",
    "--notes-start-tag"}))
_CLOUD_OPTIONS = ("", frozenset({
    "--profile", "--region", "--endpoint-url", "--acl", "--exclude", "--include",
    "--storage-class", "--sse", "--sse-kms-key-id", "--content-type", "--cache-control",
    "--metadata", "--expires", "--output", "--project", "--account"}))
_LOCAL_VARS = ("$HOME", "${HOME}", "$PWD", "${PWD}", "$TMPDIR", "${TMPDIR}")
_BUCKETS = ("s3://", "gs://")


def read_line(command: str) -> _Line:
    """The files *command* prints to its output and sends to other hosts."""
    line = _Line()
    _walk(command, line, (), ".", True, True, ())
    line.parts += _roughly(command, line)
    return line


def _walk(command: str, line: _Line, at: tuple[int, ...], base: str | None, shown: bool,
          own: bool, needs: tuple[str, ...] | None) -> None:
    """Add *command*'s parts to *line*. *shown*: its output reaches the
    model; *own*: its exit status is the whole line's; *needs*: it ran unless
    one of these files or folders was missing (None: it may not have run)."""
    if ledger._DRIVE.search(command):  # C:\x: the reader would eat the backslashes
        command = command.replace("\\", "\\\\")
    statements = sw.statement_spans(command)
    if statements is None:
        line.readable = False
        return
    statements = [s for s in statements if s.words]
    if not statements:
        return
    gaps = _gaps(command, statements)
    defines = sw._defines(statements, gaps)
    hidden = _hidden_until(statements, gaps)
    moved = False
    joints = [_joint(g) for g in gaps]
    proves = _proving(statements, gaps, joints)
    passes = _passing(statements, gaps, joints)
    head = 0  # the first statement of this pipeline
    outer, chain = needs, needs
    for i, st in enumerate(statements):
        joint = joints[i]
        if i and joints[i - 1] != "pipe":
            head = i
        before = statements[max(head, i - MAX_PIPE):i]
        if i and joints[i - 1] == "then":
            chain = outer
        elif i and joints[i - 1] == "or":
            chain = None
        if st.words[0].text in _CONDITIONS:
            chain = None
        ran = chain
        words = [w.text for w in st.words]
        if joint == "and" and chain is not None:  # the next one runs if this succeeds
            sure = _program_of(st) in ledger._CD | (sw.READERS - _GREPS)
            chain = (*chain, *words[1:]) if sure and len(chain) + len(words) < 64 else None
        mine = own and not defines and proves[i]
        for w in st.outputs:
            # After the `)` of a group: where the group started, not its `cd`.
            late = ")" in command[st.words[-1].end:w.start]
            if w.text and not w.text.startswith("/dev/") and not _computed(w, command):
                line.changed.append(_Changed(logged.Target(w.text, note=logged.MAYBE_NEW),
                                             None if moved and late else base, mine))
        found = st.program()
        if found is not None:
            k, prog = found
            if prog == "sshpass":
                k, prog = next(((j, p) for j, w in enumerate(st.words)
                                if (p := sw._program(w.text)) in ("scp", "rsync", "ssh")), found)
            args = st.words[k + 1:]
            step = (*at, i)
            visible = shown and not defines and i > hidden and passes[i]
            if prog in ledger._CD:
                target = [w for w in args if not w.text.startswith("-")]
                moved = True
                base = (_join(base, target[0].text) if joint == "and" and len(target) == 1
                        and prog in ("cd", "chdir") and not before
                        and not _computed(target[0], command) else None)
            elif (script := ledger._wrapped(prog, [w.text for w in args])) is not None:
                if len(at) < MAX_DEPTH:
                    _walk(script, line, step, base, visible, mine, ran)
                else:
                    line.readable = False
            else:
                shared = _Part(
                    "file", None, step, base, program=prog, own_exit=mine,
                    command=_show(command, st, k, prog),
                    ran=ran is not None and not (prog in _GREPS and (
                        joint == "and" or i == len(statements) - 1)), needs=ran or (),
                    alone=len(statements) == 1 and own)
                if visible:
                    line.parts += _reads(shared, prog, args, st, command,
                                         _narrowed(statements, gaps, i))
                line.parts += _sends(shared, prog, args, st, command,
                                     before)
                line.changed += [_Changed(t, base, mine) for t in logged.targets(
                    prog, args, lambda w: _computed(w, command))]
        if moved and ")" in gaps[i]:
            base = None  # a cd in a subshell ends with it
    if len(at) < MAX_DEPTH and ("$(" in command or "`" in command or "<(" in command):
        found, bodies = ledger._simple_commands(command)
        line.readable &= bool(found or bodies)
        for n, body in enumerate(dict.fromkeys(bodies)):
            if body not in line.bodies:  # seen from outside and inside `bash -c "..."`
                line.bodies.add(body)
                _walk(body, line, (*at, -1 - n), None if moved else base, False, False, None)


def _program_of(st: sw.SpanStatement) -> str | None:
    found = st.program()
    return None if found is None else found[1]


def _gaps(text: str, statements: list) -> list[str]:
    """What stands after each statement, heredoc bodies and stderr cut."""
    out, pos = [], 0
    for h in (h for s in statements for h in s.heredocs):
        if h.start >= pos:
            out += [text[pos:h.start], " " * (h.end - h.start)]
            pos = h.end
    gaps = sw._gaps("".join(out) + text[pos:], statements)
    return [_STDERR.sub(" ", g.replace("\\\n", " ")) for g in gaps]


def _joint(gap: str) -> str:
    """How a statement is joined to the next one."""
    if "||" in gap:
        return "or"
    if "|" in gap.replace(">|", ">"):
        return "pipe"
    return "and" if "&&" in gap and ";" not in gap else "then"


def _proving(statements: list, gaps: list[str], joints: list[str]) -> list[bool]:
    """Per statement: exit status 0 of the whole line means that it ran and
    succeeded (nothing but `&&` after it, no `||` before it)."""
    end = gaps[-1].strip()
    chain = not end.endswith("&") and "|" not in end
    out = [False] * len(statements)
    for i in range(len(statements) - 1, -1, -1):
        chain = chain and (i == len(statements) - 1 or joints[i] == "and")
        out[i] = chain and not (i and joints[i - 1] == "or") and (
            statements[i].words[0].text not in _CONDITIONS)
    return out


def _hidden_until(statements: list, gaps: list[str]) -> int:
    """The last statement of a group whose output is piped or written to a
    file (`(cat a; cat b) > c`): nothing up to it is taken as shown."""
    last = -1
    for i, (st, gap) in enumerate(zip(statements, gaps)):
        tail = (gap.rsplit(")", 1)[1] if ")" in gap
                else gap if st.words[0].text in _GROUP_ENDS else "")
        if ">" in tail or _joint(tail) == "pipe":
            last = i
        if st.words[0].text == "exec" and ">" in gap:
            return len(statements)
    return last


def _passing(statements: list, gaps: list[str], joints: list[str]) -> list[bool]:
    """Per statement: its output reaches the model, if only through filters."""
    out = [False] * len(statements)
    after = False  # the next statement passes its input on to the model
    for i in range(len(statements) - 1, -1, -1):
        out[i] = ">" not in gaps[i] and (joints[i] != "pipe" or after)
        found = statements[i].program()
        after = out[i] and found is not None and found[1] in _PASS_ON and not (
            found[1] in sw.READERS and sw._reader_operands(
                found[1], [w.text for w in statements[i].words[found[0] + 1:]]) is None)
    return out


def _narrowed(statements: list, gaps: list[str], i: int) -> str | None:
    """The filter statement *i*'s output goes through, if any."""
    if _joint(gaps[i]) != "pipe":
        return None
    found = statements[i + 1].program() if i + 1 < len(statements) else None
    return None if found is None or found[1] in ("cat", "tee", "nl", "bat") else found[1]


def _computed(word: sw.SpanWord, text: str) -> bool:
    """The shell works *word* out (a variable but a leading $HOME, `$(...)`,
    an unquoted glob)."""
    raw = text[word.start:word.end]
    for home in ('"$HOME"/', '"${HOME}"/', "$HOME/", "${HOME}/", '"$HOME/', '"${HOME}/'):
        if raw.startswith(home):
            raw = ('"' if home.count('"') == 1 else "") + raw[len(home):]
            break
    if _UNRESOLVED & set(raw):
        return True
    quote, skip = "", False
    for c in raw:
        if skip:
            skip = False
        elif c == "\\" and quote != "'":
            skip = True
        elif quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in _GLOB:
            return True
    return False


def _join(base: str | None, path: str) -> str | None:
    if path.startswith(("/", "~", "$HOME", "${HOME}")) or ledger._WIN_ABS.match(path):
        return path
    return None if base is None or len(base) > 4096 else posixpath.join(base, path)


def _show(text: str, st: sw.SpanStatement, k: int, prog: str) -> str:
    """The statement as shown, from its program on, without values that are
    secrets or data typed on the line."""
    words = [text[w.start:w.end] for w in st.words[k:]]
    if prog == "curl":
        words = _hide_curl(words)
    elif prog == "wget":
        words = [next((h + "…" for h in _WGET_HIDE if w.startswith(h)),
                      "…" if words[n - 1:n] and words[n - 1] + "=" in _WGET_HIDE else w)
                 for n, w in enumerate(words)]
    elif prog in sw._HTTPIE:
        words = [w if n == 0 or "://" in w or "@" in w and not w.startswith("-") or w.isupper()
                 else "…" for n, w in enumerate(words)]
    elif prog in sw._PS_CLIENTS:
        keep = ("-uri", "-infile", "-method", "-outfile")
        words = [w if n == 0 or w.startswith("-") or words[n - 1].lower() in keep
                 or "://" in w else "…" for n, w in enumerate(words)]
    elif prog == "git":
        words = ["…" if n and words[n - 1] == "-c" else w for n, w in enumerate(words)]
    words += [f"< {text[w.start:w.end]}" for w in st.inputs]
    return shown_command(" ".join(words))


def _options(args: list[str]) -> Iterator[tuple[str | None, str, int, int]]:
    """curl's (option, value, index of the value's word, where it starts in
    that word); option None for a word that is none."""
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            if a in _HTTP_VALUE or a in _HTTP_FILE | _HTTP_FORM | _HTTP_DATA or a == "--url":
                i += 1
                if i < len(args):
                    yield a, args[i], i, 0
            else:
                yield a, "", i, 0
        elif a.startswith("-") and len(a) > 1:
            for n, c in enumerate(a[1:], 1):
                if c in sw._CURL_NO_VALUE:
                    yield "-" + c, "", i, 0
                elif a[n + 1:]:
                    yield "-" + c, a[n + 1:], i, n + 1
                    break
                else:
                    i += 1
                    if i < len(args):
                        yield "-" + c, args[i], i, 0
                    break
        else:
            yield None, a, i, 0
        i += 1


def _hide_curl(words: list[str]) -> list[str]:
    out = list(words)
    for opt, value, i, at in _options(words[1:]):
        bare = value.lstrip("'\"")
        if opt in _HTTP_HIDE or opt in _HTTP_DATA and not bare.startswith("@") or (
                opt in _HTTP_FORM and "=@" not in value and "=<" not in value):
            out[i + 1] = words[i + 1][:at] + "…"
    return out


# --- reads -------------------------------------------------------------------

def _reads(shared: _Part, prog: str, args: list, st: sw.SpanStatement, text: str,
           through: str | None) -> Iterator[_Part]:
    """The files a statement prints."""
    if prog == "type" and "\\" not in text:
        return  # the shell's own `type NAME`
    files = []
    words = [w.text for w in args]
    if prog in sw.READERS:
        found = sw._reader_operands(prog, words)
        if found is None:
            return
        files = _spans(found, args)
        files += st.inputs
    searching = prog in _SEARCHERS or prog in _GREPS and any(
        w in ("--recursive", "--dereference-recursive") or (
            w[:1] == "-" and w[1:2] != "-" and ("r" in w or "R" in w)) for w in words)
    part = f"part of it, through {through}" if through else _printed(prog, words)
    for w in files:
        name = w.text.rstrip("/").rsplit("/", 1)[-1]
        if not w.text or w.text in ("-", ".", "..") or w.text.endswith("/") or (
                w.text.startswith("/dev/")):
            continue
        if searching and "." not in name.lstrip(".") and not is_sensitive_path(w.text):
            continue  # most likely a folder searched, not a file
        yield replace(shared, kind="read", word=w.text, range=part,
                      placed=not _computed(w, text))


def _spans(found: list[str], args: list) -> list[sw.SpanWord]:
    """The words of *args* whose text is in *found*."""
    left = Counter(found)
    out = []
    for w in args:
        if left[w.text] > 0:
            left[w.text] -= 1
            out.append(w)
    return out


def _printed(prog: str, args: list[str]) -> str | None:
    """Which lines of its files a reader prints, when its options say so."""
    if prog in _GREPS:
        return "matching lines only"
    if prog == "sed" and "-n" in args:
        m = next((m for a in args if (m := _SED_RANGE.fullmatch(a))), None)
        if m is not None:
            return (f"from line {m.group(1)}" if m.group(2) == "$"
                    else f"lines {m.group(1)}-{m.group(2)}")
    if prog in ("head", "tail"):
        side, n = ("first" if prog == "head" else "last"), "10"
        for i, a in enumerate(args):
            if a[:1] == "-" and a[1:].isdigit():
                n = a[1:]
            elif a in ("-n", "--lines"):
                n = args[i + 1] if i + 1 < len(args) else ""
            elif a.startswith(("-n", "--lines=")):
                n = a[2:] if a.startswith("-n") else a[8:]
            elif a[:2] == "-c" or a.startswith("--bytes"):
                return "part of it"
        return f"{side} {n} lines" if n.isdigit() else "part of it"
    return None


# --- sends -------------------------------------------------------------------

def _sends(shared: _Part, prog: str, args: list, st: sw.SpanStatement, text: str,
           before: list) -> Iterator[_Part]:
    """The files or commits a statement sends to another host."""
    words = [w.text for w in args]
    files: list[str] = []
    targets: list[str | None] = []  # hosts; None: one that is not known
    stdin = False
    note = None
    if prog == "git":
        yield from _push(shared, words)
        return
    if prog == "curl":
        fails = False
        for opt, value, _, _ in _options(words):
            if opt in (None, "--url"):
                targets.append(value)
            elif opt in _HTTP_FILE:
                stdin |= value in ("-", ".")
                files += [value] if value not in ("-", ".") else []
            elif opt in ("-f", "--fail", "--fail-with-body"):
                fails = True
            else:
                name = None
                if opt in _HTTP_DATA and value.startswith("@"):
                    name = value[1:]
                elif opt in _HTTP_ENCODE and "@" in value and "=" not in value.split("@", 1)[0]:
                    name = value.split("@", 1)[1]
                elif opt in _HTTP_FORM:
                    name = value.partition("=")[2]
                    name = name[1:].split(";", 1)[0].strip('"') if name[:1] in "@<" else None
                stdin |= name == "-"
                files += [name] if name and name != "-" else []
        urls = [t for t in targets if "://" in t]
        targets = [sw._target_host(t) for t in urls or targets]
        note = None if fails else "curl was not told to fail on an HTTP error, so the " \
                                  "server may have refused it"
    elif prog == "wget":
        for i, a in enumerate(words):
            name, eq, value = a.partition("=")
            if name in _WGET_FILE:
                files.append(value if eq else words[i + 1] if i + 1 < len(words) else "")
            elif not a.startswith("-") and (i == 0 or words[i - 1] not in _HTTP_VALUE
                                            and words[i - 1] not in _WGET_FILE):
                targets.append(sw._target_host(a))
    elif prog in sw._PS_CLIENTS:
        low = [w.lower() for w in words]
        for i, a in enumerate(words[1:], 1):
            if low[i - 1] == "-infile":
                files.append(a)
            elif "://" in a or low[i - 1] == "-uri":
                targets.append(sw._target_host(a))
    elif prog in sw._HTTPIE:
        for a in words:
            name, mark, value = a.partition("@")
            if "://" in a or not a.startswith("-") and not mark and "=" not in a and "." in a:
                targets.append(sw._target_host(a))
            elif mark and not a.startswith("-") and (name.endswith("=") or "=" not in name):
                files.append(value.split(";", 1)[0])
        stdin = True
    elif prog in ("scp", "rsync"):
        if prog == "scp":
            operands = (sw._parse_reader("scp", words) or ([],))[0]
        else:
            operands = sw._operands(words, sw._RSYNC_OPTIONS)
            if "--dry-run" in words or any(
                    w[:1] == "-" and w[1:2] != "-" and "n" in w.split("e")[0] for w in words):
                return
        target = operands[-1] if len(operands) > 1 else ""
        remote = _remote(target)
        if remote is None:
            if not _UNRESOLVED & set(target) or target.startswith(_LOCAL_VARS):
                return  # a download or a copy on this computer
            shared = replace(shared, unsure="the shell works out where this goes; it may be a "
                                            "folder on this computer")
        targets.append(remote)
        files = [f for f in operands[:-1] if _remote(f) is None]
    elif prog in sw._SOCKET_CLIENTS or prog == "ssh":
        stdin = True
        operands = sw._operands(words, _SSH_OPTIONS if prog == "ssh" else _NC_OPTIONS)
        name = operands[0] if operands else ""
        if prog == "socat":
            name = next((o.split(":")[1] for o in operands if ":" in o), "")
        # `nc -l 9000 < f`: who connects is not in the command
        targets.append(None if name.isdigit() else _bare_host(name))
    elif prog == "gh" and words[:1] in (["gist"], ["release"]):
        if words[:2] in (["gist", "create"], ["gist", "new"]):
            files = sw._operands(words[2:], sw._GIST_OPTIONS)
        elif words[1:2] in (["upload"], ["create"]):
            files = sw._operands(words[2:], _RELEASE_OPTIONS)[1:]
            files = [f.split("#", 1)[0] for f in files]
        stdin = "-" in files
        files = [f for f in files if f != "-"]
        targets.append(None)
        note = "gh picks the host from its own settings"
    elif prog in ("aws", "gsutil", "gcloud", "rclone"):
        operands = sw._operands(words, _CLOUD_OPTIONS)
        verb = next((n for n, o in enumerate(operands) if o in (
            "cp", "mv", "sync", "rsync", "copy", "copyto", "move", "moveto")), None)
        if verb is None or len(operands) < verb + 3 or any(
                w in ("--dryrun", "--dry-run", "-n") for w in words):
            return
        *files, target = operands[verb + 1:]
        if prog == "rclone":
            remote = _remote(target)
            targets.append(None if remote is None else f"{remote} (rclone)")
            if remote is None:
                return
            files = [f for f in files if _remote(f) is None]
        else:
            if not target.startswith(_BUCKETS):
                return
            targets.append("/".join(target.split("/")[:3]))
            files = [f for f in files if not f.startswith(_BUCKETS)]
    else:
        return
    # A variable in the host: unknown, never a guess.
    hosts = [h if h and not any(c in h for c in "${}`\\…") else None for h in targets]
    if hosts and all(h is not None and sw._is_loopback(h) for h in hosts):
        return
    named = tuple(dict.fromkeys(h for h in hosts if h and not sw._is_loopback(h)))
    shared = replace(shared, hosts=named, note=note)
    whole = {w.text: w for w in args}
    for name in filter(None, files):
        placed = (not _computed(whole[name], text) if name in whole
                  else not (_UNRESOLVED | _GLOB) & set(name))
        if prog == "curl" and set("{[") & set(name):
            placed = False  # curl expands these itself, quoted or not
        yield replace(shared, word=name, placed=placed)
    # Files whose text is put in the command: curl -d "$(cat f)".
    for r in (text[w.start:w.end] for w in args):
        if prog in _HTTP and not r.startswith("'") and ("$(" in r or "`" in r):
            inner = r[r.find("$(") + 2:r.rfind(")")] if "$(" in r else r.strip("\"'").strip("`")
            for f, placed in _printed_files(inner):
                yield replace(shared, word=f, placed=placed)
    if not stdin:
        return
    named_any = False
    for s in [*before, st]:
        for f, placed in _statement_files(s, text, s is st):
            named_any = True
            yield replace(shared, word=f, placed=placed)
    if not named_any and before and (source := before[0].program()) is not None \
            and source[1] not in _TEXT_ONLY and not any(s.heredocs for s in before):
        yield replace(shared, word=None, what=f"the output of {one_line(source[1], 40)}")


def _statement_files(s: sw.SpanStatement, text: str, only_input: bool
                     ) -> Iterator[tuple[str, bool]]:
    """(file, placed) for each file whose text *s* passes on."""
    files = list(s.inputs)
    found = s.program()
    if not only_input and found is not None and found[1] in sw.READERS:
        args = s.words[found[0] + 1:]
        files += _spans(sw._reader_operands(found[1], [w.text for w in args]) or [], args)
    for w in files:
        if w.text and w.text != "-" and not w.text.startswith("/dev/"):
            yield w.text, not _computed(w, text)


def _printed_files(script: str) -> list[tuple[str, bool]]:
    return [f for s in sw.statement_spans(script) or () for f in _statement_files(s, script, False)]


def _bare_host(word: str) -> str | None:
    host = word.split("://", 1)[-1].rsplit("@", 1)[-1].split("/", 1)[0]
    return sw._target_host(host) or host.lower() or None


def _remote(word: str) -> str | None:
    """The host of `user@host:path`, `host::module` or `scheme://host/`, ""
    when it cannot be known; None for a local path."""
    if "://" in word:
        return None if word.startswith("file://") else _bare_host(word) or ""
    head, colon, _ = word.partition(":")
    if word.startswith("["):  # [::1]:path
        head, colon = word.partition("]")[0][1:], ":"
    if not colon or "/" in head or ledger._WIN_ABS.match(word):
        return None
    return head.rsplit("@", 1)[-1].lower()


def _push(shared: _Part, words: list[str]) -> Iterator[_Part]:
    """`git push`: commits, never a file."""
    while words and words[0].startswith("-"):  # git -C dir / -c k=v
        words = words[2:] if words[0] in ("-C", "-c") else words[1:]
    if words[:1] != ["push"]:
        return
    words = words[1:]
    letters = {c for w in words if w[:1] == "-" and w[1:2] != "-" for c in w[1:]}
    if "--dry-run" in words or "n" in letters or "--delete" in words or "d" in letters:
        return  # nothing is sent
    remote, *refs = sw._operands(words, _PUSH_OPTIONS) or [""]
    if refs and all(r.startswith(":") for r in refs):
        return  # only deletes branches
    if remote.startswith(("/", ".", "~", "file://")):
        return  # a repository on this computer
    host = _remote(remote)
    if host and sw._is_loopback(host):
        return
    names = [r.lstrip("+").split(":", 1)[0] for r in refs if not r.startswith(":")]
    what = (f"commits on {', '.join(names[:3])}" + (" and more" if len(names) > 3 else "")
            if names else "tags" if "--tags" in words else "commits")
    known = host and not any(c in host for c in "$`{}")
    yield replace(shared, kind="commits", what=what, hosts=(host,) if known else ())


def _roughly(command: str, line: _Line) -> list[_Part]:
    """What the detectors' word reader finds and the exact one did not: every
    file when that one gave up, else only credential files sent (`-Body
    (Get-Content .env)`). It cuts `$` and quotes out of names, so none is
    placed."""
    sent = {p.word.rsplit("/", 1)[-1] for p in line.parts if p.kind == "file" and p.word}
    parts = []
    for n, (secret, files, local) in enumerate(
            [*sw.uploads(command), *sw.more_uploads(command)]):
        names = dict.fromkeys(secret if line.readable else [*secret, *files])
        if not local:
            parts += [_Part("file", f, (-99, n), None, False,
                            note="this command could not be read in full")
                      for f in names if f.rsplit("/", 1)[-1] not in sent]
    if not line.readable:
        parts += [_Part("read", f, (-99,), None, False) for f in sw.credential_paths_read(command)]
    return parts


# ---------------------------------------------------------------------------
# One logged call
# ---------------------------------------------------------------------------

def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _arguments(agent: str, a: Action) -> dict:
    """The call's arguments, where each agent's parser keeps them."""
    raw = _dict(a.raw)
    if agent == "codex":
        from agentwatch.parser.codex import _coerce_json

        payload = _dict(raw.get("payload", raw))
        return _dict(_coerce_json(payload.get("arguments"))) or _dict(
            payload.get("action")) or _dict(_dict(payload.get("item")).get("arguments"))
    if agent == "agy":
        from agentwatch.parser.agy import _decode

        for call in raw.get("tool_calls") or ():
            args = {k: _decode(v) for k, v in _dict(_dict(call).get("args")).items()}
            if _dict(call).get("name") == a.tool_name and (
                    a.file_path in args.values() if a.file_path
                    else args.get("CommandLine") == a.command):
                return args
        return {}
    for found in (_dict(raw.get("data")).get("arguments"), raw.get("args"),
                  _dict(raw.get("state")).get("input"),
                  _dict(raw.get("tool_call")).get("input"), raw.get("input")):
        if isinstance(found, dict):
            return found
    return {}


def _call_id(agent: str, a: Action) -> str | None:
    if agent == "agy":
        return None  # its steps hold several calls and give them no ids
    raw = _dict(a.raw)
    payload = _dict(raw.get("payload"))
    for found in (_dict(raw.get("data")).get("toolCallId"), payload.get("call_id"),
                  _dict(payload.get("item")).get("id"), raw.get("toolCallId"),
                  raw.get("callID"), raw.get("call_id"), raw.get("id")):
        if isinstance(found, str) and found:
            return found
    return None


def _result(a: Action) -> str:
    text = a.incoming_message
    if text is None:
        text = _dict(a.raw).get("content")
    return text if isinstance(text, str) else ""


_CODEX_EXIT = compile_linear(r"(?m)^(?:Process exited with code|Exit code:) (-?\d{1,10})\s*$")
_COPILOT_EXIT = compile_linear(
    r"<(?:shellId: \S{1,40} completed|exited) with exit code (-?\d{1,10})>")
_CLAUDE_EXIT = compile_linear(r"Exit code (\d{1,10})\b")
_CLINE_EXIT = compile_linear(r"Command failed with exit code (\d{1,10})")
_BACKGROUND = ("running in background with ID", "running in the background")


def _exit_code(agent: str, a: Action, text: str) -> int | None:
    """The exit status the log records for a command, None when it has none."""
    raw = _dict(a.raw)
    m: Any = None
    if agent in ("claude-code", "claude-desktop"):
        m = _CLAUDE_EXIT.match(text)  # only failures have one
    elif agent == "codex":
        item = _dict(_dict(raw.get("payload")).get("item"))
        if item:
            return _int(item.get("exit_code"))
        if a.tool_name == "write_stdin":
            return None  # typed into a shell: the status is not the line's
        if text.startswith("{") and len(text) < 1 << 20:
            from agentwatch.parser.codex import _coerce_json

            return _int(_dict(_dict(_coerce_json(text)).get("metadata")).get("exit_code"))
        # The header before the command's own output.
        head, mark, _ = text[:_EDGE].partition("\nOutput:")
        m = _CODEX_EXIT.search(head) if mark else None
    elif agent == "copilot" and "content" in raw:
        for m in _COPILOT_EXIT.finditer(text[-_EDGE:]):
            pass  # the last one: the command's own output comes first
    elif agent == "copilot-vscode":
        from agentwatch.parser.copilot_vscode import _exit_code as recorded

        return _int(recorded(raw))
    elif agent == "agy" and "content" in raw:
        from agentwatch.parser import agy

        m = agy._EXIT_CODE.match(text)
    elif agent == "gemini":
        from agentwatch.parser import gemini

        return next((int(c) for c in reversed(gemini._EXIT_CODE.findall(text[-_EDGE:]))), None)
    elif agent in ("opencode", "kilo-code"):
        return _int(_dict(_dict(raw.get("state")).get("metadata")).get("exit"))
    elif agent == "cline":
        m = _CLINE_EXIT.search(text[:_EDGE])
    return None if m is None else int(m.group(1))


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _outcome(agent: str, a: Action) -> str:
    """How the call ended, as far as the log proves it. `Action.success` is
    True until a parser learns better, so alone it proves nothing."""
    from agentwatch.parser.models import ToolType

    if not a.success:
        return FAILED
    raw, text, shell = _dict(a.raw), _result(a), a.tool_type is ToolType.BASH
    if agent in ("claude-code", "claude-desktop") and raw.get("type") == "tool_use":
        if not a.result_revision:
            return RUNNING
        background = _dict(raw.get("input")).get("run_in_background") is True or any(
            b in text[:_EDGE] for b in _BACKGROUND)
        return RUNNING if shell and background else SUCCEEDED
    if shell:
        code = _exit_code(agent, a, text)
        if code is not None:
            return SUCCEEDED if code == 0 else FAILED
    if agent == "codex":
        item = _dict(_dict(raw.get("payload")).get("item"))
        if item:
            return {"in_progress": RUNNING, "completed": SUCCEEDED}.get(
                str(item.get("status")), UNCLEAR if shell else SUCCEEDED)
        if shell:
            head = text[:_EDGE].partition("\nOutput:")[0]
            return RUNNING if "Process running with session ID" in head else UNCLEAR
        # A picture's result has no text; a refusal has.
        refused = text[:40].lower().startswith(("unable", "failed", "error"))
        return FAILED if refused else SUCCEEDED if text or a.tool_name == "view_image" else UNCLEAR
    if agent == "cline":
        done = a.incoming_message is not None and (
            a.tool_name != "execute_command" or " Result:\nCommand executed." in text[:_EDGE])
        return SUCCEEDED if done else UNCLEAR
    if not shell:
        done = {"copilot": "content" in raw, "agy": "content" in raw, "copilot-vscode": True,
                "gemini": raw.get("status") == "success",
                "opencode": _dict(raw.get("state")).get("status") == "completed"}
        if done.get("opencode" if agent == "kilo-code" else agent):
            return SUCCEEDED
    return SUCCEEDED if raw.get("success") is True else UNCLEAR


def _git_says(text: str) -> tuple[str | None, list[str], bool]:
    """(status, hosts, to a folder on this computer) from `git push`'s own
    report; status None when there is no report."""
    hosts: list[str] = []
    local = False
    good = bad = to = False
    if len(text) > 2 * _EDGE:
        text = text[:_EDGE] + "\n" + text[-_EDGE:]
    for line in text.splitlines():
        if line.startswith("To "):
            to = True
            host = _remote(line[3:].strip())
            if host:
                hosts.append(host)
            local |= host is None
        elif to and " -> " in line:
            refused = line.lstrip().startswith("!")
            bad |= refused
            good |= not refused and (".." in line or "[new " in line)
        elif line.strip() == "Everything up-to-date":
            return "nothing to send", hosts, local
        elif line.startswith("error: failed to push"):
            bad = True
    if good and bad:
        return PARTLY, list(dict.fromkeys(hosts)), local
    return FAILED if bad else SUCCEEDED if good else None, list(dict.fromkeys(hosts)), local


def _span(agent: str, args: dict) -> str | None:
    """The lines a read call asked for, if it named any."""
    def num(*keys: str) -> int | None:
        return next((v for k in keys if isinstance(v := args.get(k), int)
                     and not isinstance(v, bool) and v >= 0), None)

    pages = args.get("pages")
    if isinstance(pages, str) and pages:
        return f"pages {pages}"
    start = num("start_line", "StartLine", "startLine")
    end = num("end_line", "EndLine", "endLine")
    view = args.get("view_range")
    if isinstance(view, list) and len(view) == 2 and all(type(v) is int for v in view):
        start, end = view[0], view[1] if view[1] >= 0 else None
    if start is not None or end is not None:
        return f"from line {start}" if end is None else f"lines {start or 1}-{end}"
    offset, limit = num("offset"), num("limit")
    if offset is None and limit is None:
        return None
    if offset is None:
        return f"first {limit} lines"
    if agent not in ("claude-code", "claude-desktop"):  # from 0 or 1: not the same everywhere
        return f"offset {offset}" + (f", {limit} lines" if limit is not None else "")
    offset = max(offset, 1)
    return f"from line {offset}" if limit is None else f"lines {offset}-{offset + limit - 1}"


def _absolute(path: str, base: str | None, literal: bool) -> str | None:
    """*path* made absolute from text alone, or None when that is a guess.
    *literal*: a tool's argument, where `$` and `[` are part of the name."""
    windows = ledger._WIN_ABS.match(path)
    if windows:
        return ntpath.normpath(path)
    if literal and not path.startswith("~"):
        if path.startswith("/"):
            return posixpath.normpath(path)
        if base is None:
            return None
        mod = ntpath if ledger._WIN_ABS.match(base) else posixpath
        return mod.normpath(mod.join(base, path))
    if base is None:
        if not path.startswith(("/", "~", "$HOME", "${HOME}")):
            return None
        base = "/"
    return ledger._absolute(path, base)


def _is_secret(*paths: str | None) -> bool:
    """One of these names is a credential file's (or a folder of them)."""
    return any(p and sw.secret_material(p) and (
        is_sensitive_path(p) or is_sensitive_path(p.rstrip("/") + "/")) for p in paths)


class SentCollector:
    """Logged actions in, `read` and `sent` events out (see the module)."""

    def __init__(self, emit: Callable[[Event], None],
                 clock: Callable[[], float] = time.time) -> None:
        self._emit_event = emit
        self.clock = clock
        # Called with (agent, action, [logged.Change], the log says it succeeded)
        # for each call that changed files, as far as its log shows.
        self.on_change: Callable[..., None] | None = None
        self._rows: OrderedDict[str, int] = OrderedDict()  # key -> what it last said
        self._calls: OrderedDict[str, bool] = OrderedDict()  # key -> read in full
        self._cwds: OrderedDict[tuple, str] = OrderedDict()
        self._roots: OrderedDict[tuple, str] = OrderedDict()
        self._counts: OrderedDict[tuple, list[int]] = OrderedDict()  # calls, scanned

    def on_actions(self, agent: str, actions: Iterable[Action], cwd: Any = None) -> None:
        """Logged *actions* of *agent*, in any order, again when one changed.
        *cwd*: the session's working directory, for logs that do not record it."""
        from agentwatch.parser.models import is_tool_call

        for a in actions:
            who = (agent, a.session_id)
            here = str(cwd) if cwd is not None else a.cwd
            if here:
                _keep(self._roots, who, self._roots.get(who, here), MAX_SESSIONS)
            if a.cwd:
                _keep(self._cwds, who, a.cwd, MAX_SESSIONS)
            elif here:
                _keep(self._cwds, who, self._cwds.get(who, here), MAX_SESSIONS)
            if not is_tool_call(a):
                continue
            call = call_key(agent, a)
            try:
                complete = self._scan(agent, a, call)
            except Exception as exc:  # one odd call must not stop the feed
                complete = False
                self._gap(agent, a, type(exc).__name__)
            self._count(who, call, complete)

    def coverage(self) -> dict[str, Any]:
        """Tool calls seen and read in full, per session, JSON-ready."""
        return {"sessions": [
            {"agent": agent, "session": one_line(session, 200) if session else None,
             "project": self._project((agent, session)), "calls": calls, "scanned": scanned}
            for (agent, session), (calls, scanned) in self._counts.items()]}

    # ------------------------------------------------------------------

    def _count(self, who: tuple, call: str, complete: bool) -> None:
        counts = self._counts.get(who) or [0, 0]
        known = self._calls.get(call)
        counts[0] += known is None
        counts[1] += int(complete) - int(bool(known))
        _keep(self._calls, call, complete, MAX_ROWS)
        _keep(self._counts, who, counts, MAX_SESSIONS)

    def _project(self, who: tuple) -> str | None:
        root = self._roots.get(who)
        name = root.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] if root else ""
        return one_line(name, 200) or None

    def _gap(self, agent: str, a: Action, why: str) -> None:
        self._emit_event(Event(
            key="sent:gap:" + _key(agent, a.session_id), ts=iso(self.clock()), kind="gap",
            op="error", project=self._project((agent, a.session_id)), agent=agent,
            session=a.session_id, match="log", tone="warn",
            detail={"evidence": f"a logged call could not be read ({why})"}))

    def _directory(self, agent: str, a: Action, args: dict) -> str | None:
        """The directory the call ran in, None when the log leaves it open."""
        session = a.cwd or self._cwds.get((agent, a.session_id))
        own = next((v for k in ("workdir", "working_directory", "Cwd")
                    if isinstance(v := args.get(k), str) and v), None)
        if agent == "gemini" and a.command:
            own = args.get("dir_path") or args.get("directory")
        if agent == "codex" and a.cwd is None and own is None:
            item = _dict(_dict(_dict(a.raw).get("payload")).get("item"))
            own = item.get("cwd")
            if isinstance(own, str) and own.startswith("file://"):
                from agentwatch.parser.codex import _uri_to_path

                own = _uri_to_path(own)
        return _absolute(own, session, True) if isinstance(own, str) and own else session

    def _scan(self, agent: str, a: Action, call: str) -> bool:
        """Emit the call's rows; False when part of it could not be read."""
        from agentwatch.parser.models import ToolType

        shell = a.tool_type is ToolType.BASH and bool(a.command)
        if not shell and a.tool_type is not ToolType.READ:
            self._tell(agent, a, [], None)
            return True
        args = _arguments(agent, a)
        base = self._directory(agent, a, args)
        status = _outcome(agent, a)
        if not shell:
            if status == SUCCEEDED:
                for path, span in _files(agent, a, args):
                    self._row(agent, a, call, _Part("read", path, (0,), range=span, tool=True),
                              base, status, True)
            return True
        line = read_line(str(a.command))
        self._tell(agent, a, line.changed, base)
        text = _result(a)
        pushes = sum(p.kind == "commits" for p in line.parts)
        lost = [x for x in text[:_EDGE].splitlines() if any(n in x for n in _NOT_READ)][:20]
        ended = _exit_code(agent, a, text) is not None
        seen: set[tuple] = set()
        rows: dict[str, int] = {}
        for part in line.parts:
            same = (part.kind, part.word, part.step if part.kind != "read" else None)
            if same in seen:
                continue
            seen.add(same)
            if part.kind == "read" and not _was_read(part, status, ended, text, lost):
                continue
            kind = "read" if part.kind == "read" else "sent"
            rows[kind] = rows.get(kind, 0) + 1
            if rows[kind] <= MAX_FILES:
                self._row(agent, a, call, part, base, status, pushes == 1)
        for kind, n in rows.items():
            if n > MAX_FILES:
                rest = _Part("read" if kind == "read" else "file", None, (-98,),
                             what=f"{n - MAX_FILES} more files", extra=n - MAX_FILES)
                self._row(agent, a, call, rest, base, status, False)
        return line.readable

    def _tell(self, agent: str, a: Action, changed: list[_Changed], base: str | None) -> None:
        """Hand the files of a call that did not fail and has ended to on_change."""
        status = _outcome(agent, a)
        if self.on_change is None or status not in (SUCCEEDED, UNCLEAR) or (
                a.command and not changed and not a.is_file_edit):
            return
        out = []
        for c in changed:
            at = base if c.base == "." else _absolute(c.base, base, False) if c.base else None
            path = _absolute(c.target.word, at, False)
            if path:
                sources = (_absolute(s, at, False) for s in c.target.sources)
                out.append(logged.Change(c.target, path, tuple(filter(None, sources)), c.own_exit))
        if out or not changed:
            self.on_change(agent, a, out, status == SUCCEEDED)

    def _row(self, agent: str, a: Action, call: str, part: _Part, base: str | None,
             status: str, only_push: bool) -> None:
        who = (agent, a.session_id)
        full = None
        if part.word is not None and part.placed and part.base is not None:
            at = base if part.base == "." else _absolute(part.base, base, False)
            full = _absolute(part.word, at, part.tool)
        path = None
        if part.word is not None:
            path = show_path(_slashes(full or ledger.scrub_urls(part.word)), self._roots.get(who))
        secret = _is_secret(part.word, full, path)
        detail: dict[str, Any] = {"tool": a.tool_name}
        if part.command:
            detail["command"] = part.command
        if part.what:
            detail["what"] = part.what
        if part.kind == "read":
            op, tone = "read", "warn" if secret else "ok"
            detail["range"] = part.range
            own = part.tool or part.own_exit and status == SUCCEEDED
            detail["evidence"] = (
                "the call's result is in the log" if own else
                "the result is in the log, though the command line failed" if status == FAILED else
                "the result is in the log; its exit status is not this command's own")
            if part.range and part.tool:
                detail["evidence"] += "; the range is the one the call asked for"
        else:
            op, tone = self._verdict(part, status, _result(a), only_push, detail)
            tone = "bad" if secret else tone
            if secret:
                detail["why"] = "the name is a credential file's; agentwatch did not open it"
        detail["bytes_sent"] = None  # no log gives the size of what was handed over
        stamp = a.completed_at if part.kind == "read" and a.completed_at else a.timestamp
        if stamp is None:
            detail["note"] = "the log gives no time; this is when it was read"
        event = Event(
            key=f"{'read' if part.kind == 'read' else 'sent'}:"
                + _key(call, part.kind, part.step if part.kind != "read" else None, part.word),
            ts=iso(self.clock() if stamp is None else _epoch(stamp)),
            kind="read" if part.kind == "read" else "sent", op=op, path=path,
            location=show_location(_slashes(full)) if full else None,
            project=self._project(who), agent=agent, session=a.session_id, match="log",
            tone=tone, count=part.extra, detail=detail)
        says = hash((event.op, event.tone, event.path, event.location, repr(event.detail)))
        if self._rows.get(event.key) != says:
            self._emit_event(event)
        _keep(self._rows, event.key, says, MAX_ROWS)

    def _verdict(self, part: _Part, status: str, text: str, only_push: bool,
                 detail: dict[str, Any]) -> tuple[str, str]:
        """(op, tone) of a send, with its status, host and evidence."""
        hosts = list(part.hosts)
        said, local = None, False
        if part.kind == "commits" and status != RUNNING and only_push:
            said, seen, local = _git_says(text)
            hosts = seen or hosts
        if said is not None:
            status = said
            evidence = {SUCCEEDED: "git reported the branches or tags it updated",
                        FAILED: "git reported that the push was refused",
                        PARTLY: "git updated some branches or tags and was refused others",
                        }.get(said, "git reported that everything was up to date")
        elif part.unsure and status == SUCCEEDED:
            status, evidence = UNCLEAR, part.unsure
        elif status == SUCCEEDED and not part.own_exit:
            status = UNCLEAR
            evidence = "the command line succeeded, but its exit status is not this command's own"
        elif status == SUCCEEDED:
            evidence = "the log shows the command ended without an error"
            if part.note:
                evidence += f"; {part.note}"
        elif status == FAILED and not part.alone:
            status = UNCLEAR
            evidence = "the command line failed; the log does not show which part of it did"
        elif status == FAILED:
            evidence = "the log shows the command failed; some of it may have been sent"
        elif status == RUNNING:
            evidence = "the log does not show an end of this command yet"
        else:
            evidence = part.note or "the log does not show how this command ended"
        if local and not hosts:
            evidence += "; the remote is a folder on this computer"
        detail["host"] = ", ".join(hosts) or None
        detail["status"] = status
        detail["evidence"] = evidence
        if status == SUCCEEDED:
            return ("pushed" if part.kind == "commits" else "uploaded"), "ok"
        return "attempted", "neutral"


def _slashes(path: str) -> str:
    return path.replace("\\", "/") if ledger._WIN_ABS.match(path) else path


def _key(*parts: Any) -> str:
    """A short id that redaction leaves alone."""
    return hashlib.sha256(repr(parts).encode("utf-8", "replace")).hexdigest()[:20]


def call_key(agent: str, a: Action) -> str:
    """One id per logged call, the same when its Action is delivered again."""
    return _key(agent, a.session_id, _call_id(agent, a) or (
        str(a.timestamp), a.tool_name, a.file_path, a.command))


def _keep(store: OrderedDict, key: Any, value: Any, limit: int) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > limit:
        store.popitem(last=False)


def _files(agent: str, a: Action, args: dict) -> Iterator[tuple[str, str | None]]:
    """(path, range) of each file a read tool was given."""
    if "dir" in a.tool_name.lower():
        return
    many = next((args[k] for k in ("files", "file_paths", "paths")
                 if isinstance(args.get(k), list)), None)
    if many is None:
        path = a.file_path or args.get("notebook_path")
        many = [{**args, "path": path}]
    done = set()
    for item in many[:MAX_FILES]:
        item = {"path": item} if isinstance(item, str) else _dict(item)
        path = next((v for k in ("path", "file_path", "filePath")
                     if isinstance(v := item.get(k), str) and v), None)
        if path and "://" not in path and "\0" not in path and path not in done:
            done.add(path)
            yield path, _span(agent, item)


_NOT_READ = ("No such file", "Permission denied", "Is a directory", "cannot open", "can't open",
             "can't read", "cannot find")


def _was_read(part: _Part, status: str, ended: bool, text: str, lost: list[str]) -> bool:
    """A command's result holds the text it printed from this file. *lost*: its
    lines about files that could not be read; *ended*: the log gives an exit status."""
    if not text.strip() or status == RUNNING:
        return False
    if status == FAILED and not (ended and part.ran and not any(
            n and n in line for n in part.needs for line in lost)):
        return False  # refused, or it may not have got as far as this file
    name = part.word or ""
    return not any(name in line for line in lost)
