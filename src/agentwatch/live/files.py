"""FileCollector: every file change under the watched folders, as it happens.

One thread per watched folder (_Tree) turns watchfiles' events into changes.
An event is only a hint that a path is dirty (a batch is an unordered set);
what happened comes from comparing ``lstat`` with the listing kept in memory.
One worker thread owns the rows, matches them to logged agent calls (match.py)
and makes every ``emit`` call, so updates of a row stay in order.

Files are never opened: only ``scandir``, ``lstat`` and ``readlink``.

watchfiles hides two failures (checked 2027-01-02 with 1.3.0 on Linux): an
inotify queue overflow (27,854 of 80,000 touched files were reported, no error)
and hitting the watch limit on folders made after the start. So each folder is
also re-listed after a burst and now and then; what that finds is shown and
counted as missed by the live watch.

It also stops for good at the first event on a name that is not valid UTF-8,
and setting up the watch makes one. The folders above such a name are then
listed a few times a second instead, and everything else is watched as usual.
"""

from __future__ import annotations

import fnmatch
import itertools
import os
import queue
import re
import stat
import sys
import threading
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from watchfiles import Change, watch

from agentwatch._regex import compile_linear
from agentwatch.detectors.security.secret_scanner import one_line

from . import match as m
from .events import TEXT_LIMIT, Event, iso, show_location, show_path, under

if TYPE_CHECKING:
    from agentwatch.parser.models import Action

DEBOUNCE_MS = 50
STEP_MS = 10
TICK_MS = 100

# How long a change may wait for its log record before it is called
# unexplained. The record itself lands 50-60 ms after the change, but
# LogWatcher hands it over up to 1.6 s (watchfiles' default debounce) plus a
# 1 s poll tick later: 2.7 s, rounded up.
GRACE_S = 3.0
# Changes of one file this close together are one save.
MERGE_S = 0.25
# A new file with a temp-like name waits this long for its rename. Longer than
# a batch (DEBOUNCE_MS) and its handling; rows cannot be taken back.
HOLD_S = 0.3
# The two halves of a rename are seen at most this far apart.
RENAME_S = 2.0
# A row whose match did not change is updated at most this often.
UPDATE_S = 0.5
# Changes in a noise folder are matched in slices this long.
SLICE_S = 0.5

MAX_BASELINE = 150_000  # files listed, all folders together (~400 B each)
BASELINE_S = 20.0
MAX_ROWS = 20_000
MAX_CALLS = 5_000
MAX_SLICES = 200  # per noise folder; older ones only keep their verdict
MAX_FOLDERS = 2_000  # noise folder rows
MAX_WALK = 50_000  # files counted in one new noise folder

BURST = 500  # changes in one batch after which the folder is listed again
RELIST_S = 60.0
RETRY_S = 60.0
LOOK_S = 0.3  # how often folders above a name that is not UTF-8 are listed
CHUNK = 256

NOISE = frozenset({
    "node_modules", "bower_components", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".hypothesis", ".tox", ".nox", ".eggs", ".cache", ".npm",
    ".yarn", ".pnpm-store", ".gradle", ".next", ".nuxt", ".turbo", ".parcel-cache",
    ".svelte-kit", ".terraform", ".ipynb_checkpoints", ".hg", ".svn",
})
# Claude Code's own bookkeeping inside its config dir. It rewrites .claude.json
# every few seconds.
_CLAUDE_STATE = frozenset({
    "todos", "tasks", "shell-snapshots", "statsig", "file-history", "telemetry", "debug",
    "session-env", "sessions", "cache", "paste-cache", "backups", "history.jsonl",
    ".claude.json",
})
_GIT_STORE = frozenset({"objects", "logs", "refs"})
_AGENT_FILES = frozenset({
    "claude.md", "claude.local.md", "agents.md", "gemini.md", ".mcp.json"})
_AGENT_CONFIG = frozenset({
    (".cursor", "mcp.json"), (".vscode", "mcp.json"), (".gemini", "settings.json"),
    (".codex", "config.toml"), (".codex", "hooks.json")})

# Names programs save through: foo.tmp, one.txt.tmp.6456.825c0681ff0a, foo~,
# .foo.swp, .#foo, sed -i, GLib, Python's tempfile, vim's probe file.
_TEMP_NAME = compile_linear(
    r"\.tmp(?:[.-]|$)|~$|\.sw[a-z]$|^\.#|^sed[A-Za-z0-9]{6}$|^tmp[a-z0-9_]{8}$"
    r"|^\.goutputstream-|^4913$|\.part$|\.crdownload$")

Emit = Callable[[Event], Any]


class Sig(NamedTuple):
    """What tells two states of a file apart without opening it."""

    size: int
    mtime: int
    ctime: int  # 0 on Windows, where it is the creation time
    ino: int


# A file that existed but was not in the listing.
UNKNOWN = Sig(-1, 0, 0, 0)


@dataclass
class _Change:
    """It happened between *first* and *last* (equal when the time is known)."""

    path: str
    before: Sig | None
    after: Sig | None
    first: float
    last: float
    note: str | None = None
    noise: str | None = None  # the folder it is counted under


def _sig(path: str) -> tuple[Sig | None, bool]:
    """(*path*'s Sig, is it a directory); a symlink is a file. (None, False)
    when it is gone."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return None, False
    ctime = 0 if sys.platform == "win32" else st.st_ctime_ns
    return Sig(st.st_size, st.st_mtime_ns, ctime, st.st_ino), stat.S_ISDIR(st.st_mode)


def _is_dir(entry: os.DirEntry) -> bool:
    junction = getattr(entry, "is_junction", None)  # Python 3.12+
    return entry.is_dir(follow_symlinks=False) and not (junction and junction())


def _utf8(name: str) -> bool:
    try:
        name.encode()
    except UnicodeEncodeError:
        return False
    return True


def _show_odd(path: str, root: str | None = None) -> str:
    """show_path() of a name that is not valid UTF-8."""
    return show_path(os.fsencode(path).decode("utf-8", "replace"), root)


def _tilde(text: object) -> str:
    home = os.path.expanduser("~")
    return str(text).replace(home, "~") if len(home) > 1 else str(text)


def too_broad(path: str) -> str | None:
    """Why *path* must not be watched with everything below it, else None."""
    home = os.path.realpath(os.path.expanduser("~"))
    if os.path.dirname(path) == path:
        return "the whole disk is not watched"
    if m.norm(path) == m.norm(home):
        return "the home folder itself is not watched"
    if under(home, path):
        return "holds the home folder"
    return None


def classify(path: str, root: str) -> tuple[str | None, bool]:
    """(the noise folder *path* is counted under or None, is it sensitive).

    Git hooks, git config and agent config files are sensitive: always a row
    of their own, wherever they are.
    """
    rel = path[len(root.rstrip(os.sep)) + 1:]
    parts = rel.split(os.sep) if rel else []
    if not parts:
        return None, False
    name = parts[-1].lower()
    parent = (parts[-2] if len(parts) > 1 else os.path.basename(root)).lower()
    if name in _AGENT_FILES or (parent, name) in _AGENT_CONFIG or (
            parent.startswith(".claude") and name.startswith("settings")
            and name.endswith(".json")):
        return None, True

    def upto(i: int) -> str:
        return os.path.join(root, *parts[:i + 1])

    low = [p.lower() for p in parts]
    git = low.index(".git") if ".git" in low[:-1] else None
    if git is not None:
        rest = low[git + 1:]
        nested = rest[0] in ("modules", "worktrees")  # git dirs inside this one
        if rest[0] == "hooks" and len(rest) > 1 or nested and "hooks" in rest[2:-1] or (
                rest[-1] in ("config", "config.worktree") and (nested or len(rest) == 1)):
            return None, True
    for i, part in enumerate(parts):
        if part in NOISE:
            return upto(i), False
        if i == git:
            return upto(i + 1 if low[i + 1] in _GIT_STORE else i), False
        above = parts[i - 1] if i else os.path.basename(root)
        if part in _CLAUDE_STATE and above.startswith(".claude"):
            return upto(i), False
    return None, False


def _listed(folder: str, root: str) -> bool:
    """Is *folder* kept in the listing? Noise folders are not, except `.git`
    (for its hooks and config) without its object, log and ref stores."""
    bucket, _ = classify(os.path.join(folder, "_"), root)
    return bucket is None or (os.path.basename(bucket).lower() == ".git"
                              and os.path.basename(folder).lower() not in _GIT_STORE)


def _own_files() -> list[tuple[str, str]]:
    """(folder, file name pattern) of the agents' logs and of agentwatch's own
    state: writing those is what being watched looks like, not a change."""
    from agentwatch.agents import agy
    from agentwatch.agents.cline import LEGACY_EXTENSION_ID, cline_sessions_dir
    from agentwatch.agents.copilot import _sessions_root
    from agentwatch.agents.gemini import _gemini_dir
    from agentwatch.agents.kilo import KiloAdapter
    from agentwatch.agents.opencode import OpencodeAdapter
    from agentwatch.cc_stats import projects_dirs
    from agentwatch.coach import state_dir, user_state_dir
    from agentwatch.discovery import _codex_sessions_root
    from agentwatch.history import data_dir
    from agentwatch.vscode_paths import default_user_dir

    def many() -> Iterable[tuple[Path, str]]:
        yield user_state_dir(), "*"
        yield state_dir(), "*"
        yield data_dir(), "*"
        for d in projects_dirs():
            yield d, "*.jsonl"
        yield _codex_sessions_root(), "rollout-*"
        yield _codex_sessions_root().parent, "*.sqlite*"
        yield _gemini_dir() / "tmp", "*.json*"
        yield agy.AGY_HOME / "brain", "transcript.jsonl"
        yield _sessions_root(), "events.jsonl"
        yield cline_sessions_dir(), "*.json"
        for adapter in (OpencodeAdapter(), KiloAdapter()):
            db = adapter.db_path()
            yield db.parent, db.name + "*"
        for app in ("Code", "Cursor"):
            user = default_user_dir(app)
            yield user, "state.vscdb*"
            yield user / "workspaceStorage", "*.jsonl"
            yield user / "globalStorage" / LEGACY_EXTENSION_ID, "*.json"

    return [(os.path.realpath(d), pattern) for d, pattern in many()]


def _is_own_file(path: str, own: list[tuple[str, str]]) -> bool:
    name = os.path.basename(path)
    if name.startswith(".aider."):
        return True
    if name.endswith(".jsonl") or os.sep + "subagents" + os.sep in path or (
            os.sep + "tool-results" + os.sep in path):
        if _CLAUDE_LOG.search(path.replace(os.sep, "/")):
            return True
    return any(fnmatch.fnmatch(name, pattern) and under(path, folder) for folder, pattern in own)


def _watched_inodes() -> set[int] | None:
    """The inodes this process has inotify watches on (Linux), else None."""
    found: set[int] = set()
    try:
        for fd in os.listdir("/proc/self/fdinfo"):
            try:
                with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="ignore") as f:
                    for line in f:
                        if line.startswith("inotify "):
                            found.add(int(line.split("ino:", 1)[1].split()[0], 16))
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return None
    return found


class _Tree:
    """Watches one folder: keeps its listing and posts changes to the worker."""

    def __init__(self, owner: FileCollector, root: str) -> None:
        self.thread = threading.Thread(
            target=self.run, name="agentwatch-files-watch", daemon=True)
        self.owner = owner
        self.root = root
        self.halt = threading.Event()
        self.state = "listing"
        self.reason: str | None = None
        self.files = 0
        self.complete = True
        self.dirs: dict[str, dict[str, Sig]] = {}
        self.inodes: dict[str, int] = {}
        self.unreadable: set[str] = set()
        self.links_out: dict[str, str] = {}
        # Folders whose own name is not valid UTF-8: not watched, not opened.
        self.odd: frozenset[str] = frozenset()
        self._odd_said: frozenset[str] = frozenset()
        self._odd_tries = 0
        # The folders above such names, listed instead of watched, with the
        # inodes of the watched folders in them.
        self._near: dict[str, dict[str, int]] = {}
        # Of those, the files in noise folders, which are not in `dirs`.
        self._near_files: dict[str, dict[str, Sig]] = {}
        self._look_due = 0.0
        self.ignored = 0
        self.own = [(d, p) for d, p in owner._own if under(d, root) or under(root, d)]
        self._counted: dict[str, float] = {}  # noise file -> when last counted
        self._forgot = float("-inf")  # when _counted was last cut
        self._bursts: dict[str, float] = {}  # noise folder -> start of a burst in it
        self._recheck: dict[str, float] = {}  # new folder -> when to list it again
        self._recheck_done: set[str] = set()  # listed once already
        self._suspects: list[str] = []  # found by re-listing: maybe missed
        self._suspects_due = 0.0
        self._relist_due = 0.0
        self._denied = False
        self._since = owner.clock()  # the last time events were read
        self._listed_at = self._since

    # --- thread -----------------------------------------------------------

    def run(self) -> None:
        while not self.halt.is_set():
            try:
                wait = self._watch_once()
            except Exception as exc:  # never die: say so and start again
                self._unwatched("error", f"watching failed: {_tilde(exc)}")
                wait = RETRY_S
            self.halt.wait(wait)

    def _watch_once(self) -> float:
        """Watch until told to stop or something breaks; seconds to wait then."""
        try:
            ident = self._ident()
        except OSError:
            self._unwatched("unwatched", "the folder is gone")
            return 1.0
        if self.reason is None and not self._near:
            self.state = "listing"
        if not self.dirs:
            self._baseline()
        if sys.platform.startswith("linux"):
            # inotify watchers walk through links: never into the home folder.
            for link, target in self.links_out.items():
                why = too_broad(target)
                if why and os.path.islink(link):
                    self._unwatched("unwatched", f"holds a link to {show_path(target)}: {why}")
                    return RETRY_S
        self._near_files = {d: f for d, f in self._near_files.items() if d in self._near}
        for folder in self._near:
            self._near[folder], files, _, _ = self._folders_in(folder)
            if folder not in self.dirs and folder not in self._near_files:
                self._near_files[folder] = files
                self._post(self._dirty({
                    os.path.join(folder, name): {Change.modified} for name, sig in files.items()
                    if sig.ctime / 1e9 >= self._since}, self.owner.clock()))
        tops = self._tops()
        batches = watch(
            *tops, watch_filter=None, debounce=DEBOUNCE_MS, step=STEP_MS,
            stop_event=self.halt, rust_timeout=TICK_MS, yield_on_timeout=True,
            raise_interrupt=False, ignore_permission_denied=self._denied)
        try:
            for n, batch in enumerate(batches):
                now = self.owner.clock()
                if batch and self._ident_or_none() != ident:
                    # Moved away: the system still reports what is written in
                    # its new place. Only deletions can be from before.
                    batch = {c for c in batch if c[0] == Change.deleted}
                if batch:
                    self._batch(batch, now)
                if n == 0:
                    # The watch exists now: what changed since the first listing?
                    self._post(self._sync(self.root, now))
                    self._since = now
                    self._started(tops)
                    continue
                if self._ident_or_none() != ident:
                    self._unwatched("unwatched", "the folder was moved, deleted or replaced")
                    return 0.1
                if self._near and time.monotonic() >= self._look_due and self._look(now):
                    return 0.0
                self._housekeeping(len(batch), now)
                self._since = now
        except (OSError, RuntimeError) as exc:
            return self._failed(exc)
        finally:
            batches.close()
        return 0.1

    def _ident(self) -> tuple[int, int]:
        st = os.stat(self.root)
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(self.root)
        return st.st_dev, st.st_ino

    def _ident_or_none(self) -> tuple[int, int] | None:
        try:
            return self._ident()
        except OSError:
            return None

    def _baseline(self) -> None:
        for _ in self._sync(self.root, self._since, until=time.monotonic() + BASELINE_S):
            pass
        self._listed_at = self._since
        if not self.complete and not self.halt.is_set():
            self.owner._gap("limit", self.root, 1, slot="list", evidence=(
                f"the starting list stopped at {self.files} files: some later changes "
                "cannot be told apart as new or edited"))
        self._report_unreadable()

    # --- names that are not UTF-8 -------------------------------------------

    def _find_odd(self) -> bool:
        """Look for such names everywhere; True when that changes what must be
        listed instead of watched."""
        above, odd, stack = set(), set(), [self.root]
        while stack and not self.halt.is_set():
            folder = stack.pop()
            try:
                with os.scandir(folder) as it:
                    for entry in it:
                        is_dir = _is_dir(entry)
                        if not _utf8(entry.name):
                            above.add(folder)
                            if is_dir:
                                odd.add(entry.path)
                        elif is_dir:
                            stack.append(entry.path)
            except OSError:
                continue
        return self._set_near(above, odd)

    def _set_near(self, above: set[str], odd: set[str]) -> bool:
        self.odd = frozenset(odd)
        near = set()
        for folder in above:
            while folder not in near:
                near.add(folder)
                if folder == self.root:
                    break
                folder = os.path.dirname(folder)
        if near == self._near.keys():
            return False
        self._near = {d: self._near.get(d, {}) for d in near}
        return True

    def _folders_in(self, folder: str) -> tuple[dict[str, int], dict[str, Sig], set[str], bool]:
        """(inodes of the folders in *folder* to watch, its files, its folders
        with a bad name, does it hold any bad name)."""
        dirs: dict[str, int] = {}
        files: dict[str, Sig] = {}
        odd: set[str] = set()
        bad = False
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            entries = []
        for entry in entries:
            good = _utf8(entry.name)
            bad |= not good
            sig, is_dir = _sig(entry.path)
            if sig is None:
                continue
            if not is_dir or not _is_dir(entry):
                files[entry.name] = sig
            elif not good:
                odd.add(entry.path)
            elif entry.path not in self._near:
                dirs[entry.name] = sig.ino
        return dirs, files, odd, bad

    def _tops(self) -> list[str]:
        """The folders watched with all below them."""
        if not self._near:
            return [self.root]
        return [os.path.join(d, name) for d, names in self._near.items() for name in names]

    def _look(self, now: float) -> bool:
        """List the folders above such names; True: set up the watch again."""
        began = time.monotonic()
        kinds: dict[str, set[Change]] = {}
        above, odd, again = set(), set(), False
        for folder, known in self._near.items():
            dirs, files, here, bad = self._folders_in(folder)
            odd |= here
            if bad:
                above.add(folder)
            for name in known.keys() | dirs.keys():
                if known.get(name) != dirs.get(name):
                    again = True
                    kinds[os.path.join(folder, name)] = {
                        Change.added if name in dirs else Change.deleted}
            old = self.dirs.get(folder)
            if old is None:  # a noise folder
                old = self._near_files.get(folder, {})
                self._near_files[folder] = files
                kinds.update((os.path.join(folder, name), {Change.modified})
                             for name in old.keys() | files.keys()
                             if old.get(name) != files.get(name))
                continue
            for name in old.keys() | files.keys():
                path = os.path.join(folder, name)
                if old.get(name) == files.get(name) or name not in old and (
                        not self.complete or self._ignored(path, count=False)
                        or classify(path, self.owner._root_of(path))[0] is not None):
                    continue
                kinds[path] = {Change.modified if name in old else Change.added}
        self._post(self._dirty(kinds, now))
        again |= self._set_near(above, odd)
        self._report_odd()
        cost = time.monotonic() - began
        self._look_due = time.monotonic() + max(LOOK_S, 20 * cost)
        return again

    def _report_odd(self) -> None:
        if self.odd == self._odd_said:
            return
        self._odd_said = self.odd
        if self.odd:
            self.owner._gap("unwatched", self.root, len(self.odd), slot="names", evidence=(
                f"{len(self.odd)} folder(s) not watched, the name is not valid UTF-8, first: "
                + _show_odd(min(self.odd), self.root)))
        else:
            self.owner._watched_again(self.root, "names")

    def _started(self, tops: list[str]) -> None:
        self.state, self.reason = "watching", None
        self._relist_due = time.monotonic() + RELIST_S
        self.owner._watched_again(self.root)
        self._check_watches(tops)
        self._report_odd()

    def _failed(self, exc: Exception) -> float:
        text = str(exc)
        low = text.lower()
        if "unable to decode path" in low:
            new = self._find_odd()
            self._odd_tries = 0 if new else self._odd_tries + 1
            if self._odd_tries <= 5:  # else it is somewhere we cannot find it
                return 0.0 if new else 0.1 * 2 ** self._odd_tries
        elif self._near and isinstance(exc, FileNotFoundError):
            return 0.1  # a folder went away while the watch was being set up
        if "watch limit reached" in low or "too many open files" in low or "no space left" in low:
            self._unwatched("limit", "the system's limit on watched folders is reached")
            return RETRY_S
        if not self._denied:
            # A folder inside we may not read, or one deleted while the watch
            # was being set up. Retry without those; _check_watches() then
            # catches a limit error, which that mode hides.
            self._denied = True
            return 0.0
        self._unwatched("error", f"cannot watch: {_tilde(text)}")
        return RETRY_S

    def _unwatched(self, op: str, reason: str) -> None:
        known = self.reason == reason
        self.state, self.reason = "unwatched", reason
        if not known:  # not once per retry
            self.owner._gap(op, self.root, 1, evidence=reason)

    def _report_unreadable(self) -> None:
        if self.unreadable:
            self.owner._gap("error", self.root, len(self.unreadable), slot="denied", evidence=(
                f"no permission to list {len(self.unreadable)} folder(s), first: "
                + show_path(min(self.unreadable), self.root)))

    def _check_watches(self, tops: list[str]) -> None:
        """Report folders the system did not give us a watch for."""
        if not sys.platform.startswith("linux"):
            return
        watched = _watched_inodes()
        if watched is None or not any(self.inodes.get(top) in watched for top in tops):
            return  # cannot tell (e.g. a file system with its own numbers)
        missing = [d for d, ino in self.inodes.items() if ino not in watched]
        for folder in [d for d in missing if not os.path.isdir(d)]:
            del self.inodes[folder]
        missing = [d for d in missing if d in self.inodes and d not in self.unreadable
                   and d not in self._near]
        if missing:
            self.owner._gap("limit", self.root, len(missing), slot="partial", evidence=(
                f"{len(missing)} folder(s) are not watched live (the system's limit on "
                "watched folders is reached): listed about once a minute, dependency and "
                "cache folders not at all"))

    # --- listing ----------------------------------------------------------

    def _sync(self, top: str, now: float, *, until: float | None = None,
              noise: bool = False, dry: bool = False) -> Iterable[_Change]:
        """List *top*, yielding how it differs from the kept listing and
        updating that (not if *dry*). With *noise*, files in noise folders are
        yielded too. *until* marks the first listing and its time limit."""
        stack = [top]
        seen = set()
        while stack:
            if self.halt.is_set():
                return
            if until is not None and time.monotonic() > until:
                self.complete = False
                return
            folder = stack.pop()
            old = self.dirs.get(folder)
            try:
                with os.scandir(folder) as it:
                    entries = list(it)
            except OSError as exc:
                if not isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                    self.unreadable.add(folder)  # still there, as is all below it
                    seen.add(folder)
                continue
            self.unreadable.discard(folder)
            seen.add(folder)
            # A folder is listed whole or not at all.
            full = len(entries) - len(old or ()) > self.owner._room()
            new: dict[str, Sig] = {}
            for entry in entries:
                path = entry.path
                try:
                    is_dir = _is_dir(entry)
                except OSError:
                    continue
                root = self.owner._root_of(path)
                if is_dir:
                    if not _utf8(entry.name):
                        self.odd |= {path}  # opening it would end the watch
                    elif _listed(path, root):
                        stack.append(path)
                    elif noise:
                        yield from self._walk_noise(path, now)
                    continue
                if self._ignored(path, count=False):
                    continue
                bucket, _ = classify(path, root)
                if bucket is not None:
                    if noise:
                        yield from self._noise(path, bucket, now, again=False)
                    continue
                sig, _ = _sig(path)
                if sig is None:
                    continue
                if until is not None and entry.is_symlink():
                    target = os.path.realpath(path)
                    if os.path.isdir(target) and not under(target, self.root):
                        self.links_out[path] = target
                before = old.get(entry.name) if old is not None else None
                if before is not None:
                    new[entry.name] = sig
                    if (before.size, before.mtime, before.ino) != (sig.size, sig.mtime, sig.ino):
                        yield _Change(path, before, sig, *self._times(sig, now))
                elif not full:
                    new[entry.name] = sig
                    if old is not None or self.complete:
                        yield _Change(path, None, sig, *self._times(sig, now))
            if not dry:
                if full:
                    self.complete = False
                if old is not None or not full:
                    self._keep(folder, new)
                    here, _ = _sig(folder)
                    self.inodes[folder] = here.ino if here else 0
            for name in (old or {}).keys() - new.keys():
                yield _Change(os.path.join(folder, name), old[name], None,
                              *self._times(None, now))
        for folder in [d for d in self.dirs if d not in seen and under(d, top)
                       and not any(under(d, u) for u in self.unreadable)]:
            yield from self._drop(folder, now, dry)

    def _keep(self, folder: str, files: dict[str, Sig]) -> None:
        self.files += len(files) - len(self.dirs.get(folder, ()))
        self.dirs[folder] = files

    def _drop(self, folder: str, now: float, dry: bool = False) -> Iterable[_Change]:
        """*folder* is gone: its listed files are deleted."""
        files = self.dirs.get(folder, {})
        if not dry:
            self.dirs.pop(folder, None)
            self.inodes.pop(folder, None)
            self.files -= len(files)
        for name, sig in files.items():
            yield _Change(os.path.join(folder, name), sig, None, *self._times(None, now))

    def _list_new(self, folder: str, now: float) -> Iterable[_Change]:
        """Everything in a new folder. Files written before the system watched
        it have no event, so it is listed again until nothing more turns up."""
        if _listed(folder, self.owner._root_of(folder)):
            changes = self._sync(folder, now, noise=True)
        else:
            changes = self._walk_noise(folder, now)
        again = folder not in self._recheck_done
        for change in changes:
            again = True
            yield change
        if again:
            self._recheck[folder] = now + HOLD_S
            self._recheck_done.add(folder)
        else:
            self._recheck_done.discard(folder)

    def _walk_noise(self, top: str, now: float) -> Iterable[_Change]:
        for count, path in enumerate(_walk(top, self.inodes)):
            if self.halt.is_set():
                return
            if count >= MAX_WALK:
                self.owner._gap("limit", self.root, 1, slot="walk", evidence=(
                    f"only the first {MAX_WALK} files of a new folder were counted: "
                    + show_path(top, self.root)))
                return
            bucket, _ = classify(path, self.owner._root_of(path))
            if bucket is not None:
                yield from self._noise(path, bucket, now, again=False)
            elif path not in self._counted:
                self._counted[path] = now
                sig, _ = _sig(path)
                yield _Change(path, None, sig, *self._times(sig, now))

    def _noise(self, path: str, bucket: str, now: float, again: bool = True) -> list[_Change]:
        """A change counted under *bucket*, unless it was just counted (or, if
        not *again*, ever): a walk and an event can both see it."""
        seen = self._counted.get(path)
        if seen is not None and (not again or now - seen < 1.0):
            return []
        if len(self._counted) >= 2 * MAX_WALK:
            self._forgot = now
            self._counted = {p: t for p, t in self._counted.items() if now - t < 2.0}
            if len(self._counted) >= 2 * MAX_WALK:
                self._counted.clear()
        self._counted[path] = now
        return [_Change(path, None, None, *self._times(None, now), noise=bucket)]

    # --- events -----------------------------------------------------------

    def _times(self, sig: Sig | None, now: float) -> tuple[float, float]:
        """(first, last) possible time of a change seen *now*. A file's ctime,
        which programs cannot set, is the exact time if it falls since the last
        look; a deletion or a moved-in file has none. Normally the last look
        was a moment ago; if not, the whole span is given, so that a call can
        only explain the change if it covers all of it."""
        if sig is not None and self._since - 0.2 <= sig.ctime / 1e9 <= now:
            return sig.ctime / 1e9, sig.ctime / 1e9
        return (now if now - self._since < 1.0 else self._since), now

    def _ignored(self, path: str, count: bool = True) -> bool:
        if not _is_own_file(path, self.own):
            return False
        self.ignored += count
        return True

    def _batch(self, batch: set[tuple[Change, str]], now: float) -> None:
        kinds: dict[str, set[Change]] = {}
        parents: dict[str, str] = {}
        for change, raw in batch:
            folder, name = os.path.split(raw)
            if folder not in parents:
                # A folder linked from inside the root can be reported under
                # the link's name; one outside the root is not ours to show.
                parents[folder] = os.path.realpath(folder)
            path = os.path.join(parents[folder], name)
            if path != self.root and under(path, self.root):
                kinds.setdefault(path, set()).add(change)
        self._post(self._dirty(kinds, now))

    def _dirty(self, kinds: dict[str, set[Change]], now: float) -> Iterable[_Change]:
        """What really happened to the paths in *kinds*."""
        gone: set[str] = set()
        fresh: set[str] = set()  # new folders, listed with all they hold
        for path in sorted(kinds, key=len):
            changes = kinds[path]
            if self._ignored(path):
                continue
            root = self.owner._root_of(path)
            sig, is_dir = _sig(path)
            if is_dir:
                files = self.dirs.get(os.path.dirname(path), {})
                was = files.pop(os.path.basename(path), None)
                if was is not None:  # a file is gone, replaced by this folder
                    self.files -= 1
                    yield _Change(path, was, None, *self._times(None, now))
                if Change.added in changes and not self._below(path, fresh):
                    fresh.add(path)
                    yield from self._list_new(path, now)
                continue
            if path in self.dirs:  # a folder is gone, maybe replaced by a file
                gone.add(m.norm(path))
                if sig is None:
                    continue
            bucket, _ = classify(path, root)
            if bucket is not None:
                yield from self._noise(path, bucket, now)
                if len(kinds) >= BURST:
                    self._bursts.setdefault(bucket, self._since - 1.0)
                continue
            folder, name = os.path.split(path)
            files = self.dirs.get(folder)
            before = files.get(name) if files is not None else None
            if before is not None and before == sig:
                continue  # already shown
            note = None
            listed = _listed(folder, root)
            # In a fully listed folder, a name we do not know is new.
            known = listed and (self.complete or (files is not None and self.owner._room() > 0))
            if before is None and not known:
                if Change.added not in changes:
                    before = UNKNOWN
                elif sig is not None:
                    note = "not in the starting list: may have existed before"
            elif before is None and sig is None and Change.added not in changes:
                continue  # an empty folder, or already shown
            elif before is not None and sig is not None and (
                    before.size, before.mtime, before.ino) == (sig.size, sig.mtime, sig.ino):
                note = "only permissions, owner or times changed"
            if sig is None:
                if files is not None and files.pop(name, None) is not None:
                    self.files -= 1
            elif listed:
                if files is not None and name in files:
                    files[name] = sig
                elif self.owner._room() > 0 and (files is not None or self.complete):
                    self.dirs.setdefault(folder, {})[name] = sig
                    self.files += 1
                else:
                    self.complete = False
            yield _Change(path, before, sig, *self._times(sig, now), note=note)
        if gone:
            for folder in list(self.dirs):
                if self._below(m.norm(folder), gone):
                    yield from self._drop(folder, now)

    def _below(self, path: str, tops: set[str]) -> bool:
        """Is *path* one of *tops* or inside one?"""
        while path not in tops:
            if len(path) <= len(self.root):
                return False
            path = os.path.dirname(path)
        return True

    def _housekeeping(self, size: int, now: float) -> None:
        for path, due in list(self._recheck.items()):
            if now >= due:
                del self._recheck[path]
                if os.path.isdir(path):
                    self._post(self._list_new(path, now))
                else:
                    self._recheck_done.discard(path)
        clock = time.monotonic()
        if size >= BURST:
            self._relist_due = min(self._relist_due, clock + 1.0)
        elif size and clock < self._relist_due + RELIST_S:
            return  # busy: list when it is quiet, but not never
        if self._suspects:
            if clock >= self._suspects_due:
                self._show_missed(now)
        elif clock >= self._relist_due:
            # Compare with the listing. Events may be on their way, so what
            # differs is only looked at again, and called missed, a second later.
            self._suspects = [c.path for c in self._sync(self.root, now, dry=True)]
            self._suspects_due = time.monotonic() + 1.0
            self._check_bursts(now)
            if not self._suspects:
                self._listed_at = now
            self._check_watches(self._tops())
            self._report_unreadable()
            self._odd_tries = 0
            cost = time.monotonic() - clock
            self._relist_due = time.monotonic() + max(RELIST_S, 100 * cost)

    def _check_bursts(self, now: float) -> None:
        """After a burst in a noise folder, which is not in the listing: count
        the files written since it began that had no event."""
        bursts, self._bursts = self._bursts, {}
        for folder, since in bursts.items():
            if self._forgot >= since:
                self.owner._gap("overflow", self.root, 1, slot="noise", evidence=(
                    "too many changes to check for missed ones, the count is approximate: "
                    + show_path(folder, self.root)))
                continue
            missed = []
            for count, path in enumerate(_walk(folder, self.inodes)):
                if count >= MAX_WALK:
                    self.owner._gap("limit", self.root, 1, slot="walk", evidence=(
                        f"only {MAX_WALK} files were checked for missed changes, the count "
                        "is a minimum: " + show_path(folder, self.root)))
                    break
                if path not in self._counted:
                    sig, _ = _sig(path)
                    if sig is not None and sig.ctime / 1e9 >= since:
                        missed += self._noise(path, folder, now)
            self._post(missed)
            self.owner._missed(self.root, len(missed))

    def _show_missed(self, now: float) -> None:
        paths, self._suspects = self._suspects, []
        since, self._since = self._since, self._listed_at
        missed = list(self._dirty({p: {Change.modified} for p in paths}, now))
        self._since, self._listed_at = since, now
        self._post(missed)
        self.owner._missed(self.root, len(missed))

    def _post(self, changes: Iterable[_Change]) -> None:
        changes = iter(changes)
        while chunk := list(itertools.islice(changes, CHUNK)):
            self.owner._put(("changes", chunk), self.halt)


def _walk(top: str, inodes: dict[str, int]) -> Iterable[str]:
    """Every file below *top*; notes its folders in *inodes*."""
    stack = [top]
    while stack:
        try:
            folder = stack.pop()
            if len(inodes) < MAX_BASELINE:
                inodes[folder] = os.lstat(folder).st_ino
            with os.scandir(folder) as it:
                for entry in it:
                    if _is_dir(entry):
                        if _utf8(entry.name):
                            stack.append(entry.path)
                    else:
                        yield entry.path
        except OSError:
            continue


# --- rows -------------------------------------------------------------------

@dataclass
class _Row:
    """One changed file."""

    key: str
    path: str
    root: str
    sensitive: bool
    first: float
    last: float
    before: Sig | None
    after: Sig | None
    due: float
    note: str | None = None
    old_path: str | None = None  # where the file was before a rename
    verdict: m.Verdict = m.PENDING
    emitted: float = float("-inf")

    @property
    def op(self) -> str:
        if self.after is None:
            return "deleted"
        return "created" if self.before is None else "edited"


@dataclass
class _Slice:
    """Changes in one noise folder within SLICE_S, matched together."""

    first: float
    last: float
    due: float
    count: int = 0
    paths: set[str] = field(default_factory=set)
    verdict: m.Verdict = m.PENDING


@dataclass
class _Folder:
    """One noise folder's row."""

    key: str
    path: str
    root: str
    is_file: bool = False  # a bookkeeping file that is rewritten all the time
    slices: deque[_Slice] = field(default_factory=deque)
    old: Counter[m.Verdict] = field(default_factory=Counter)
    count: int = 0
    last: float = 0.0
    emitted: float = float("-inf")
    shown: bool = False  # does the emitted row still hold?
    waiting: bool = False  # slices still to be matched


class FileCollector:
    """Emits a `changed` event per file change under *roots* and a `gap` event
    for whatever could not be watched.

    *emit* is called from one thread only and may be slow: nothing is lost,
    the watch then waits. Use an instance once: start(), then stop().
    """

    def __init__(self, roots: Iterable[str | Path], emit: Emit,
                 clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._emit_fn = emit
        self._lock = threading.Lock()  # guards _roots, _trees and the totals
        self._queue: queue.Queue = queue.Queue(maxsize=2_000)
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._started_at = clock()
        self._roots: list[str] = []
        self._trees: dict[str, _Tree] = {}
        self._refused: dict[str, str] = {}
        self._old_trees: list[_Tree] = []
        self._events_missed = 0
        self._failures = 0  # exceptions from *emit*
        self._own = _own_files()
        # Worker thread only:
        self._seq = itertools.count(1)
        # OrderedDict: taking the oldest out of a big plain dict is slow.
        self._rows: OrderedDict[str, _Row] = OrderedDict()
        self._by_path: dict[str, list[_Row]] = {}
        self._pending: OrderedDict[str, _Row] = OrderedDict()
        self._stale: dict[str, _Row] = {}
        self._folders: dict[str, _Folder] = {}
        self._held: dict[str, tuple[_Change, float]] = {}
        self._recent: deque[_Change] = deque(maxlen=2_000)  # files written just now
        self._calls: OrderedDict[tuple, m.Call] = OrderedDict()
        self._gaps: dict[tuple[str, str], tuple[str, str]] = {}
        self._cwds: dict[tuple[str, str | None], str] = {}
        # A file keeps its inode, size and mtime in a rename. By those: where
        # it is gone from and the row where it turned up, in either order.
        self._left: OrderedDict[tuple, tuple[str, float]] = OrderedDict()
        self._arrived: OrderedDict[tuple, tuple[_Row, float]] = OrderedDict()
        self._cut_short = 0  # rows pushed out while still waiting for a match
        self._cut_shown = (0, float("-inf"))
        self._pick(roots)

    # --- public -----------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._worker is not None or self._stop.is_set():
                return
            self._started_at = self.clock()
            self._worker = threading.Thread(
                target=self._work, name="agentwatch-files", daemon=True)
            self._worker.start()
        self._apply()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            trees = [*self._trees.values(), *self._old_trees]
            worker = self._worker
        for tree in trees:
            tree.halt.set()
        threads = [tree.thread for tree in trees]
        if worker is not None:
            threads.append(worker)
        end = time.monotonic() + 5.0
        for thread in threads:
            if thread is not threading.current_thread() and thread.ident is not None:
                thread.join(max(0.0, end - time.monotonic()))

    def set_roots(self, roots: Iterable[str | Path]) -> None:
        """Watch *roots* from now on. Folders that stay keep their listing."""
        self._pick(roots)
        if self._worker is not None and not self._stop.is_set():
            self._apply()

    def on_actions(self, agent: str, actions: Iterable[Action],
                   cwd: str | Path | None = None) -> None:
        """Logged *actions* of *agent*, in any order, again when one changed.
        *cwd*: the session's working directory, for logs that do not record it."""
        if self._stop.is_set():
            return
        now = self.clock()
        actions = list(actions)
        with self._lock:
            if cwd is not None:
                for a in actions:
                    self._cwds.setdefault((agent, a.session_id), str(cwd))
            if len(self._cwds) > MAX_CALLS:
                self._cwds.clear()
            calls = m.to_calls(agent, actions, now, self._started_at, self._cwds)
        if calls:
            self._put(("calls", calls), self._stop)

    def coverage(self) -> dict[str, Any]:
        """What is and is not watched, JSON-ready."""
        with self._lock:
            roots, refused = list(self._roots), dict(self._refused)
            trees, missed = dict(self._trees), self._events_missed
        out: dict[str, Any] = {"roots": [], "unwatched": []}
        for root, why in refused.items():
            out["unwatched"].append({"path": show_path(root), "reason": why})
        for root in roots:
            tree = next((t for r, t in trees.items() if under(root, r)), None)
            odd = sorted(d for d in tree.odd if self._root_of(d) == root) if tree else []
            out["unwatched"] += [
                {"path": _show_odd(d), "reason": "its name is not valid UTF-8"} for d in odd[:20]]
            if tree is None or tree.state == "unwatched":
                out["unwatched"].append({
                    "path": show_path(root),
                    "reason": one_line(tree.reason, TEXT_LIMIT) if tree else "not started"})
            else:
                out["roots"].append({
                    "path": show_path(root),
                    "project": one_line(os.path.basename(root), TEXT_LIMIT),  # as in events
                    "state": tree.state, "complete": tree.complete,
                    "unreadable": len(tree.unreadable), "links_out": len(tree.links_out)})
        out["files"] = sum(t.files for t in trees.values())
        out["missed"] = missed
        # Writes to agent logs and agentwatch's own state, left out on purpose.
        out["ignored"] = sum(t.ignored for t in trees.values())
        return out

    # --- roots ------------------------------------------------------------

    def _pick(self, roots: Iterable[str | Path]) -> None:
        good, refused = [], {}
        for root in dict.fromkeys(os.path.realpath(os.path.expanduser(r)) for r in roots):
            why = too_broad(root)
            if why:
                refused[root] = why
            else:
                good.append(root)
        with self._lock:
            # Deepest first, so _root_of() finds the nearest one.
            self._roots = sorted(good, key=len, reverse=True)
            self._refused = refused

    def _apply(self) -> None:
        new = []
        with self._lock:
            if self._stop.is_set():
                return
            tops = [r for r in self._roots
                    if not any(o != r and under(r, o) for o in self._roots)]
            for root in [r for r in self._trees if r not in tops]:
                tree = self._trees.pop(root)
                tree.halt.set()
                self._old_trees.append(tree)
            self._old_trees = [t for t in self._old_trees if t.thread.is_alive()]
            for root in tops:
                if root not in self._trees:
                    self._trees[root] = _Tree(self, root)
                    new.append(self._trees[root])
            refused = dict(self._refused)
            for tree in new:
                tree.thread.start()
        for root, why in refused.items():
            self._gap("unwatched", root, 1, evidence=why)

    def _root_of(self, path: str) -> str:
        """The nearest watched folder *path* is in, else the path's own folder."""
        return self._root_or_none(path) or os.path.dirname(path)

    def _root_or_none(self, path: str) -> str | None:
        return next((r for r in self._roots if under(path, r)), None)

    def _room(self) -> int:
        """How many more files the listings may hold."""
        return MAX_BASELINE - sum(t.files for t in list(self._trees.values()))

    # --- to the worker ----------------------------------------------------

    def _put(self, item: tuple, halt: threading.Event) -> None:
        while not halt.is_set() and not self._stop.is_set():
            try:
                self._queue.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def _gap(self, op: str, root: str, count: int, *, evidence: str, slot: str = "") -> None:
        self._put(("gap", op, root, slot or op, count, evidence), self._stop)

    def _missed(self, root: str, count: int) -> None:
        if count:
            with self._lock:
                self._events_missed += count
                total = self._events_missed
            self._gap("overflow", root, total, evidence=(
                f"{total} change(s) had no event and were found by listing the folder again"))

    def _watched_again(self, root: str, *slots: str) -> None:
        self._put(("back", root, slots or ("unwatched", "limit", "error")), self._stop)

    # --- worker -----------------------------------------------------------

    def _work(self) -> None:
        end = None
        while True:
            if self._stop.is_set():
                end = end or time.monotonic() + 1.0  # finish what is queued, briefly
                if time.monotonic() > end:
                    return
            try:
                wait = 0.05 if self._pending or self._held or self._stale else 0.25
                item = self._queue.get(timeout=wait)
            except queue.Empty:
                if self._stop.is_set():
                    return
                item = None
            try:
                if item is not None:
                    getattr(self, "_on_" + item[0])(*item[1:])
                self._tick()
            except Exception as exc:  # never die: say so and go on
                try:
                    self._on_gap("error", "", "worker", 1, f"{type(exc).__name__}: {exc}")
                except Exception:
                    self._failures += 1

    def _emit(self, event: Event) -> None:
        try:
            self._emit_fn(event)
        except Exception:  # the receiver's bug must not stop the watch
            self._failures += 1

    def _on_gap(self, op: str, root: str, slot: str, count: int, evidence: str) -> None:
        key, _ = self._gaps.get((root, slot), (f"gap-{next(self._seq)}", ""))
        self._gaps[root, slot] = (key, op)
        self._emit(Event(
            key=key, ts=iso(self.clock()), kind="gap", op=op,
            path=show_path(root) if root else None,
            location=show_location(root) if root else None,
            project=os.path.basename(root) or None, tone="warn", count=count,
            detail={"evidence": evidence}))

    def _on_back(self, root: str, slots: tuple[str, ...]) -> None:
        for (where, slot), (key, op) in list(self._gaps.items()):
            if where == root and slot in slots:
                del self._gaps[where, slot]
                self._emit(Event(
                    key=key, ts=iso(self.clock()), kind="gap", op=op, path=show_path(root),
                    location=show_location(root),
                    project=os.path.basename(root) or None, tone="neutral",
                    detail={"evidence": "was not fully watched for a while; watched again"}))

    def _on_changes(self, changes: list[_Change]) -> None:
        now = self.clock()
        self._recent.extend(c for c in changes if c.after is not None)
        calls = self._near(min(c.first for c in changes), max(c.last for c in changes))
        for c in changes:
            path = c.path
            if c.noise is not None:
                self._add_noise(c, now)
            elif c.after is None and (c.before is None or path in self._held):
                # Gone before we saw it, or a held temp file now gone: wait
                # for the file it was renamed to. `before` is its last state.
                held = self._held.pop(path, None)
                self._held[path] = (
                    _Change(path, held[0].after if held else None, None, c.first, c.last),
                    now + HOLD_S)
            elif path in self._held:
                held = self._held[path]
                self._held[path] = (
                    _Change(path, None, c.after, held[0].first, c.last), held[1])
            elif c.before is None and _TEMP_NAME.search(os.path.basename(path)) \
                    and not self._row_to_join(c, calls):
                self._held[path] = (c, now + HOLD_S)
            else:
                self._add(c, now, calls)

    def _tick(self) -> None:
        now = self.clock()
        for path, (c, due) in list(self._held.items()):
            if c.after is None and self._renamed_onto(c):
                del self._held[path]
            elif now >= due:
                del self._held[path]
                if c.after is None:
                    c = _Change(path, None, None, c.first, c.last)
                self._add(c, now, self._near(c.first, c.last))
        # Oldest first, so the first one not due ends it.
        due_rows = list(itertools.takewhile(
            lambda r: now >= r.due, self._pending.values()))
        if due_rows:
            calls = self._near(min(r.first for r in due_rows), max(r.last for r in due_rows))
            for row in due_rows:
                self._settle(row, self._explain(row, calls), now)
        for key, row in list(self._stale.items()):
            if now - row.emitted >= UPDATE_S:
                del self._stale[key]
                self._show(row, now)
        for folder in self._folders.values():
            self._tick_folder(folder, now)
        count, when = self._cut_shown
        if self._cut_short != count and now - when >= UPDATE_S:
            self._cut_shown = (self._cut_short, now)
            self._on_gap("overflow", "", "rows", self._cut_short, (
                f"more than {MAX_ROWS} changes at once: the oldest were matched early"))

    def _renamed_onto(self, temp: _Change) -> bool:
        """Was this vanished file renamed over (or to) a file we have seen?"""
        folder, name = os.path.split(temp.path)
        for c in reversed(self._recent):
            if c.last < temp.first - 2.0 or c.path == temp.path:
                continue
            if temp.before is not None:  # its state while it existed
                if temp.before.ino and c.after.ino == temp.before.ino:
                    return True
                continue
            target = os.path.split(c.path)
            replaced = c.before is None or c.before.ino != c.after.ino
            if target[0] == folder and replaced and (
                    _TEMP_NAME.search(name) or target[1] in name):
                return True
        return False

    # --- file rows ---------------------------------------------------------

    def _row_to_join(self, c: _Change, calls: list[m.Call]) -> _Row | None:
        """The row this change continues: the same save, still unsettled or
        explained by the same call."""
        rows = self._by_path.get(m.norm(c.path))
        row = rows[-1] if rows else None
        if row is None or c.last - row.last > MERGE_S or row.verdict.match == "none":
            return None
        if row.verdict.match == "pending":
            return row
        longer = m.explain((m.norm(c.path),), c.after is None, min(row.first, c.first),
                           max(row.last, c.last), calls, self._root_or_none)
        return row if _who(longer) == _who(row.verdict) else None

    def _add(self, c: _Change, now: float, calls: list[m.Call]) -> None:
        row = self._row_to_join(c, calls)
        if row is not None:
            row.first, row.last = min(row.first, c.first), max(row.last, c.last)
            row.after = c.after
            row.note = c.note if row.note == c.note else None
        else:
            root = self._root_of(c.path)
            row = _Row(f"file-{next(self._seq)}", c.path, root, classify(c.path, root)[1],
                       c.first, c.last, c.before, c.after, now + GRACE_S, c.note)
            self._make_room(now)
            self._rows[row.key] = row
            self._by_path.setdefault(m.norm(c.path), []).append(row)
            self._pending[row.key] = row
        if row.before is None and row.after is None:
            row.note = "existed only briefly"
        self._join_rename(c, row, now)
        verdict = self._explain(row, calls)
        if verdict.match == "tool" or row.verdict.match != "pending":
            self._settle(row, verdict, now)
        elif row.emitted == float("-inf"):
            self._show(row, now)
        else:
            self._stale[row.key] = row

    def _join_rename(self, c: _Change, row: _Row, now: float) -> None:
        """Note the old path on the row of a renamed file. A rename stays two
        rows: a delete and a create."""
        if c.before and c.after and c.before.ino == c.after.ino:
            return  # changed in place
        if c.before and c.before.ino:
            key = c.before[:2] + (c.before.ino,)
            there, when = self._arrived.pop(key, (None, 0.0))
            if there is not None and c.last - when <= RENAME_S and there.path != c.path:
                there.old_path = c.path
                if there.key in self._rows:
                    self._show(there, now)
            else:
                self._left[key] = (c.path, c.last)
        if c.after and c.after.ino:
            key = c.after[:2] + (c.after.ino,)
            path, when = self._left.pop(key, (None, 0.0))
            if path is not None and c.last - when <= RENAME_S and path != c.path:
                row.old_path = path
            else:
                self._arrived[key] = (row, c.last)
        for known in (self._left, self._arrived):
            while len(known) > MAX_ROWS:
                known.popitem(last=False)

    def _make_room(self, now: float) -> None:
        while len(self._rows) >= MAX_ROWS:
            key = next(iter(self._rows))
            row = self._rows[key]
            if key in self._pending:
                self._settle(row, self._explain(row, self._near(row.first, row.last)), now)
                self._cut_short += 1
            self._stale.pop(key, None)
            del self._rows[key]
            rows = self._by_path[m.norm(row.path)]
            rows.remove(row)
            if not rows:
                del self._by_path[m.norm(row.path)]

    def _explain(self, row: _Row, calls: list[m.Call]) -> m.Verdict:
        return m.explain((m.norm(row.path),), row.after is None, row.first, row.last,
                         calls, self._root_or_none)

    def _settle(self, row: _Row, verdict: m.Verdict, now: float) -> None:
        self._pending.pop(row.key, None)
        same = _who(verdict) == _who(row.verdict)
        row.verdict = verdict
        if same:
            self._stale[row.key] = row
        else:
            self._stale.pop(row.key, None)
            self._show(row, now)

    def _show(self, row: _Row, now: float) -> None:
        row.emitted = now
        v = row.verdict
        if v.match == "pending":
            tone = "neutral"
        elif v.match == "none":
            tone = "bad" if row.sensitive else "warn"
        else:
            tone = "warn" if row.sensitive else "neutral" if v.open else "ok"
        evidence = v.evidence or (
            "no logged call explains this change" if v.match == "none" else None)
        detail: dict[str, Any] = {
            k: text for k, text in (("tool", v.tool), ("command", v.command),
                                    ("evidence", evidence), ("note", row.note),
                                    ("status", "open" if v.open else None)) if text}
        if row.before is not None:  # None: it existed, size unknown
            detail["size_before"] = None if row.before == UNKNOWN else row.before.size
        if row.after is not None:
            detail["size_after"] = row.after.size
            if row.old_path is not None:
                detail["old_location"] = show_location(row.old_path)
        self._emit(Event(
            key=row.key, ts=iso(row.last), kind="changed", op=row.op,
            path=show_path(row.path, row.root), location=show_location(row.path),
            project=os.path.basename(row.root), agent=v.agent, session=v.session,
            match=v.match, tone=tone, detail=detail))

    # --- noise rows ---------------------------------------------------------

    def _add_noise(self, c: _Change, now: float) -> None:
        folder = self._folders.get(c.noise)
        if folder is None:
            if len(self._folders) >= MAX_FOLDERS:
                del self._folders[next(iter(self._folders))]
            folder = self._folders[c.noise] = _Folder(
                f"folder-{next(self._seq)}", c.noise, self._root_of(c.noise),
                is_file=c.path == c.noise and os.path.isfile(c.path))
        part = folder.slices[-1] if folder.slices else None
        if part is None or part.verdict.match != "pending" or not (
                c.last - part.first <= SLICE_S):
            part = _Slice(c.first, c.last, now + GRACE_S)
            folder.slices.append(part)
            while len(folder.slices) > MAX_SLICES:
                old = folder.slices.popleft()
                if old.verdict.match == "pending":
                    old.verdict = self._explain_slice(old)
                if not self._merge_slice(old, folder.slices):
                    # Too late to change: nobody is named on an open call.
                    folder.old[m.Verdict(old.verdict.match) if old.verdict.open
                               else old.verdict] += old.count
        part.first, part.last = min(part.first, c.first), max(part.last, c.last)
        part.count += 1
        if len(part.paths) < CHUNK:
            part.paths.add(m.norm(c.path))
        folder.count += 1
        folder.last = max(folder.last, c.last)
        folder.waiting = True
        folder.shown = False

    def _merge_slice(self, old: _Slice, slices: Iterable[_Slice]) -> bool:
        """Add *old* to a later slice with the same explanation, so that a
        result that lands later still counts for it."""
        for part in slices:
            if part.verdict not in (old.verdict, m.PENDING):
                continue
            both = _Slice(min(old.first, part.first), max(old.last, part.last), part.due,
                          old.count + part.count,
                          set(itertools.islice(old.paths | part.paths, CHUNK)), part.verdict)
            if self._explain_slice(both) == old.verdict:
                part.first, part.last, part.count, part.paths = (
                    both.first, both.last, both.count, both.paths)
                return True
        return False

    def _explain_slice(self, part: _Slice) -> m.Verdict:
        calls = self._near(part.first, part.last)
        if len(part.paths) >= CHUNK:  # not every path is known: commands only
            calls = [c for c in calls if c.command is not None]
        v = m.explain(part.paths, False, part.first, part.last, calls, self._root_or_none)
        # Only who and how: one folder row sums up many calls.
        return m.Verdict(v.match, v.agent, v.session, open=v.open)

    def _tick_folder(self, folder: _Folder, now: float) -> None:
        if folder.waiting:
            folder.waiting = False
            for part in folder.slices:
                if part.verdict.match == "pending":
                    if now >= part.due:
                        part.verdict = self._explain_slice(part)
                        folder.shown = False
                    else:
                        folder.waiting = True
        if folder.shown or now - folder.emitted < UPDATE_S:
            return
        verdicts = Counter(folder.old)
        for part in folder.slices:
            verdicts[part.verdict] += part.count
        waiting = verdicts.pop(m.PENDING, 0)
        unexplained = verdicts.get(m.NONE, 0)
        evidence = None
        if unexplained:
            verdict = m.NONE
            evidence = f"{unexplained} of {folder.count} changes have no matching logged call"
        elif waiting:
            verdict = m.PENDING
        elif len(verdicts) == 1:
            verdict = next(iter(verdicts))
            evidence = "every change fits this agent's logged calls" if verdict.agent else \
                "more than one agent session could have made these changes"
        else:
            # All explained, but not by one session and one kind of evidence.
            who = {(v.agent, v.session) for v in verdicts}
            agent, session = who.pop() if len(who) == 1 else (None, None)
            verdict = m.Verdict("command", agent, session, open=any(v.open for v in verdicts))
            evidence = "every change fits a logged call" if agent else \
                "more than one agent session could have made these changes"
        if verdict.open:
            evidence = ("no result in the log yet for a command that explains changes here: it "
                        "may be running or still waiting for approval, so this is not certain")
        detail = {k: v for k, v in (("evidence", evidence), (
            "status", "open" if verdict.open else None)) if v}
        folder.shown = True
        folder.emitted = now
        self._emit(Event(
            key=folder.key, ts=iso(folder.last), kind="changed", op="edited",
            path=show_path(folder.path, folder.root) + ("" if folder.is_file else "/"),
            location=show_location(folder.path) + ("" if folder.is_file else "/"),
            project=os.path.basename(folder.root), agent=verdict.agent, session=verdict.session,
            match=verdict.match, count=folder.count, detail=detail,
            tone="ok" if verdict.match in ("tool", "command") and not verdict.open
            else "neutral"))

    # --- calls ---------------------------------------------------------------

    def _near(self, first: float, last: float) -> list[m.Call]:
        """The calls that touch the time from *first* to *last*."""
        return [c for c in self._calls.values()
                if c.start - m.LEAD_S <= last and c.last >= first]

    def _on_calls(self, calls: list[m.Call]) -> None:
        now = self.clock()
        since, until = float("inf"), float("-inf")
        for call in calls:
            old = self._calls.pop(call.key, None)
            if old is None and call.last < self._started_at:
                continue  # history
            for c in (old, call):
                if c is not None:
                    since, until = min(since, c.start), max(until, c.last)
            if old is not None and old.end is not None and (
                    call.end is not None and old.end <= call.end):
                # Logs without an end time get the time of delivery, and that
                # moves with every re-delivery: the first one is the closest.
                call = replace(call, start=old.start, end=old.end)
            self._calls[call.key] = call
        while len(self._calls) > MAX_CALLS:
            del self._calls[next(iter(self._calls))]
        since -= m.LEAD_S
        near = self._near(since, until)
        rows = [r for r in self._rows.values() if r.last >= since and r.first <= until]
        for row in rows:
            verdict = self._explain(row, near)
            if verdict.match == "tool" or row.key not in self._pending:
                if verdict != row.verdict:
                    self._settle(row, verdict, now)
        for folder in self._folders.values():
            for part in folder.slices:
                if part.verdict.match != "pending" and part.last >= since and part.first <= until:
                    verdict = self._explain_slice(part)
                    if verdict != part.verdict:
                        part.verdict = verdict
                        folder.shown = False


# <config dir>/projects/<project>/...: a Claude Code transcript, also in a
# config dir agentwatch was not told about.
_CLAUDE_LOG = compile_linear(r"/\.claude[^/]*/projects/", re.IGNORECASE)


def _who(v: m.Verdict) -> tuple[str, str | None, str | None]:
    return v.match, v.agent, v.session
