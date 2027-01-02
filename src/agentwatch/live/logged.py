"""Which files a logged call wrote, moved or deleted, from its log.

Two steps, on the read/sent worker's thread:
- targets(): text only. The words of one shell statement (sent.py's walk over
  shell_words.statement_spans) that name files it changes. Deletes come from
  ledger.py and the Windows programs from guard.py, as `agentwatch ledger` and
  the command guard read them.
- resolve(): looks at the disk (lstat, readlink; no file is opened) to follow
  links, to tell a folder `cp` copies into from a file it writes, and to check
  a change that the log alone does not prove.

Not seen: names the shell works out (`$FILE`, a glob), files a program writes
on its own (`make`, `git checkout`, `tar x`), and a bare `> file` line.
"""

from __future__ import annotations

import os
import posixpath
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from agentwatch import guard, ledger
from agentwatch.detectors.security import shell_words as sw

from . import match as m

if TYPE_CHECKING:
    from agentwatch.parser.models import Action

MAX_TARGETS = 64  # per call
LOG_ONLY = "known from the agent's log only; agentwatch did not see this change on disk"
MAYBE_NEW = "the log does not say whether the file is new"

_ERRORS = ("No such file", "Permission denied", "cannot ", "can't ", "not permitted")

# Options that take a value, per program (see shell_words._operands).
_COPY = ("tS", frozenset({"--target-directory", "--suffix"}))
_OPTIONS = {
    "cp": _COPY, "mv": _COPY, "ln": _COPY,
    "install": ("tSmog", _COPY[1] | {"--mode", "--owner", "--group"}),
    "rsync": sw._RSYNC_OPTIONS,
    "scp": sw._READER_OPTIONS["scp"],
    "sed": sw._READER_OPTIONS["sed"],
    "perl": ("eEImM", frozenset()),
    "tee": ("", frozenset({"--output-error"})),
    "truncate": ("sr", frozenset({"--size", "--reference"})),
    "touch": ("drt", frozenset({"--date", "--reference", "--time"})),
    "chmod": ("", frozenset({"--reference"})),
    "shred": ("ns", frozenset({"--iterations", "--size", "--random-source"})),
}
_OPTIONS["chown"] = _OPTIONS["chgrp"] = _OPTIONS["chmod"]
_DELETERS = (ledger._RM | ledger._CMD_DEL | ledger._PS_DEL) - {"rmdir"}  # an empty folder


@dataclass(frozen=True)
class Target:
    """A file as a command names it."""

    word: str
    op: str = "edited"
    sources: tuple[str, ...] = ()  # what is put there, if that may be a folder
    into: bool = False  # it is a folder
    note: str | None = None
    moved: bool = False  # the one source is gone from where it was
    link: bool = False  # a link of that name is replaced, not written through


@dataclass(frozen=True)
class Change:
    """A Target with the directory it is relative to worked out from text."""

    target: Target
    path: str  # absolute, links not followed
    sources: tuple[str, ...] = ()  # absolute
    sure: bool = False  # the log proves that this part ran and succeeded


@dataclass(frozen=True)
class Logged:
    """A change of one file on this computer, for FileCollector."""

    path: str  # links followed, as watched paths are
    op: str
    ts: float
    evidence: str = LOG_ONLY
    note: str | None = None
    old: str | None = None  # where it was before a move
    folder: bool = False


# --- text -------------------------------------------------------------------

def targets(prog: str, args: list[sw.SpanWord], computed: Callable[[sw.SpanWord], bool]
            ) -> Iterator[Target]:
    """The files the statement `prog args` changes, without its redirections.
    *computed*: does the shell work this word out?"""
    words = [w.text for w in args]
    unknown = {w.text for w in args if computed(w)}
    for t in _targets(prog, words):
        if t.word and t.word not in unknown and not t.word.startswith("/dev/"):
            known = tuple(s for s in t.sources if s not in unknown)
            if known != t.sources:
                yield replace(t, sources=known, into=True,
                              note="more files, named by a pattern or a variable")
            else:
                yield t


def _targets(prog: str, words: list[str]) -> Iterator[Target]:
    if prog in _DELETERS:
        flags = guard._flags(words)[0] if prog in ledger._RM else ()
        note = "`rm -f` also succeeds when there was no such file" \
            if {"f", "--force"} & set(flags) else None
        yield from (Target(p, "deleted", note=note) for p in ledger._operands(prog, words))
    elif prog == "git":
        if "-C" not in words:
            yield from (Target(p, "deleted") for p in ledger._git(words)[1])
    elif prog in ("cp", "mv", "ln", "install", "rsync", "scp"):
        yield from _copies(prog, words)
    elif prog in ("tee", "truncate", "touch"):
        yield from (Target(p, note=MAYBE_NEW) for p in _operands(prog, words) if p != "-")
    elif prog in ("chmod", "chown", "chgrp"):
        named = any(w.startswith("--reference") for w in words)
        yield from (Target(p, note="only its permissions or owner changed")
                    for p in _operands(prog, words)[0 if named else 1:])
    elif prog == "shred":
        gone = any(w in ("--remove", "-u") or w[:1] == "-" != w[1:2] and "u" in w for w in words)
        yield from (Target(p, "deleted" if gone else "edited") for p in _operands(prog, words))
    elif prog in ("sed", "perl"):
        # Letters whose value, if any, is the rest of the word or the next one.
        code, valued = ("ef", "efl") if prog == "sed" else ("eE", "eEmMI")
        short = [w[1:] for w in words if w[:1] == "-" and w[1:2] not in ("-", "")]
        heads = [w[:next((n + 1 for n, c in enumerate(w) if c in "i" + valued), len(w))]
                 for w in short]
        if any(h.endswith("i") for h in heads) or any(w.startswith("--in-place") for w in words):
            script = any(h[-1:] in code for h in heads if h) or any(
                w.startswith(("--expression", "--file")) for w in words)
            operands = [p for p in _operands(prog, words) if p]  # BSD: sed -i '' ...
            yield from (Target(p) for p in (operands if script else operands[1:]))
    elif prog == "dd":
        yield from (Target(w[3:], note=MAYBE_NEW) for w in words if w.startswith("of="))
    elif prog in ("curl", "wget"):
        yield from _downloads(prog, words)
    elif prog in guard._WIN_PROGS:
        for path, gone, _ in guard._win_targets(prog, words):
            yield Target(path, "deleted" if gone else "edited", note=None if gone else MAYBE_NEW)


def _operands(prog: str, words: list[str]) -> list[str]:
    return sw._operands(words, _OPTIONS[prog])


def _copies(prog: str, words: list[str]) -> Iterator[Target]:
    short = [w for w in words if w[:1] == "-" and w[1:2] != "-"]
    if prog == "rsync" and ("--dry-run" in words or any("n" in w.split("e")[0] for w in short)):
        return
    if prog == "install" and ("-d" in words or "--directory" in words):
        return
    given = None if prog in ("rsync", "scp") else (  # cp's reader knows -t DIR
        sw._parse_reader("cp", words) or (None,) * 4)[3]
    *sources, last = _operands(prog, words) or [""]
    if given is not None:
        sources, last = [*sources, last], given
    if not sources or not last:
        return
    remote = prog in ("rsync", "scp")
    if remote and _is_remote(last):
        return
    here = [s for s in sources if not (remote and _is_remote(s))]
    names = [s.rpartition(":")[2] if s not in here else s for s in sources]
    many = prog == "rsync" and any(n.endswith("/") or n.startswith("-") for n in names)
    yield Target(last, sources=() if many else tuple(names),
                 into=many or given is not None or len(names) > 1, moved=prog == "mv",
                 link=prog in ("ln", "mv"), note="the files of a folder" if many else MAYBE_NEW)
    if prog == "mv":
        yield from (Target(s, "deleted", note="moved") for s in sources)


def _is_remote(word: str) -> bool:
    head, colon, _ = word.partition(":")
    return bool(colon) and "/" not in head and not ledger._WIN_ABS.match(word)


def _downloads(prog: str, words: list[str]) -> Iterator[Target]:
    """`curl -o FILE`, `wget -O FILE`; a name taken from the URL is not read."""
    letter, name, plain = ("o", "--output", sw._CURL_NO_VALUE) if prog == "curl" else (
        "O", "--output-document", frozenset("qcNSnvx"))
    for i, w in enumerate(words):
        after = words[i + 1] if i + 1 < len(words) else ""
        head, found, rest = w[1:].partition(letter)
        if w == name:
            path = after
        elif w.startswith(name + "="):
            path = w[len(name) + 1:]
        elif w[:1] == "-" and w[1:2] != "-" and found and set(head) <= set(plain):
            path = rest or after
        else:
            continue
        if path and path != "-":
            yield Target(path, note=MAYBE_NEW)


# --- disk -------------------------------------------------------------------

def resolve(call: m.Call, action: Action, changes: list[Change], sure: bool) -> list[Logged]:
    """The files *call* changed. *changes*: those its command names; a file
    tool's own are in *call*. *sure*: the log says that the call succeeded."""
    at = m._epoch(action.completed_at or action.timestamp)
    text = action.incoming_message or ""
    lost = [x for x in text[:65_536].splitlines() if any(e in x for e in _ERRORS)][:20]
    found: dict[tuple[str, bool], Logged] = {}

    def add(path: str, op: str, proven: bool, link: bool = False, **more) -> None:
        if len(found) >= MAX_TARGETS:
            return
        path = _real(path, link or op == "deleted")
        evidence = LOG_ONLY
        if not proven:
            # The log does not show whether this part ran: does the disk fit?
            if not _fits(path, op, call.start) or any(
                    os.path.basename(path) in line for line in lost):
                return
            evidence = "the log has the command but not whether this part of it worked; " + (
                "the file is not there now" if op == "deleted" else "the file's own time fits")
        folder = op != "deleted" and os.path.isdir(path) and not os.path.islink(path)
        found.setdefault((path, op == "deleted"), Logged(path, op, at, evidence, folder=folder,
                                                         **more))

    if call.command is None:
        for path in sorted(call.paths | call.deletes):
            if path not in call.paths or path in call.deletes and not os.path.lexists(path):
                add(path, "deleted", sure)
            elif text.startswith("File created successfully"):
                add(path, "created", sure)
            else:
                add(path, "edited", sure)
    for c in changes:
        t, proven = c.target, sure and c.sure
        if t.op == "deleted":
            add(c.path, "deleted", proven, note=t.note)
            continue
        names = [s.rstrip("/").rsplit("/", 1)[-1] for s in t.sources]
        # Not into the folder that a link made by this very call leads to.
        made = t.link and os.path.islink(c.path) and _fits(c.path, t.op, call.start)
        inside = t.into or t.word.endswith("/") or len(names) == 1 and not made and (
            os.path.isdir(c.path) and os.path.lexists(os.path.join(c.path, names[0])))
        old = _real(c.sources[0], True) if t.moved and len(c.sources) == 1 else None
        if inside and names:
            for name in names:
                add(posixpath.join(c.path, name) if "\\" not in c.path
                    else os.path.join(c.path, name), t.op, proven, t.link, note=t.note,
                    old=old if len(names) == 1 else None)
        else:
            add(c.path, t.op, proven, t.link, note=t.note, old=old)
    return list(found.values())


def _real(path: str, link: bool) -> str:
    """*path* with links followed. *link*: a link itself is meant (`rm link`)."""
    path = path.rstrip("/") or "/"
    if link:
        folder, name = os.path.split(path)
        return os.path.join(os.path.realpath(folder), name)
    return os.path.realpath(path)


def _fits(path: str, op: str, since: float) -> bool:
    """Could *op* have happened to *path* after *since*?"""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return op == "deleted"
    return op != "deleted" and max(st.st_ctime, st.st_mtime) >= since - m.LEAD_S
