"""Suppression files: silence a known false alarm without losing sight of it.

Two TOML files, each a list of ``[[suppress]]`` tables::

    [[suppress]]
    id = "3fa2b1c4d5e6"            # or (user file only): signal = "mass_delete"
    reason = "local health poll"   # required, non-empty
    expires = 2027-03-01           # optional, <= 366 days ahead; ignored from that date

- user: ``$XDG_CONFIG_HOME/agentwatch/ignore.toml`` (default ``~/.config``);
  on Windows ``%APPDATA%\\agentwatch\\ignore.toml``.
- project: ``<project>/.agentwatch/ignore.toml``. ``id`` entries only (they
  show up in a PR diff); a project ``signal`` entry is rejected.

A finding's id is the first 12 hex chars of the sha256 of its
``warning_dedup_key`` plus the identity details that key leaves out
(``ID_DETAIL_KEYS``: the command, host, ...). The key can hold paths, so only
the hash is shown or stored. Paths and secret fingerprints are local to a
machine and checkout: so are ids; ``signal`` entries are the portable ones.
Where that leaves only the signal name (``prompt_injection``), the session's
first finding has the id of the name and each further match an id of its own.

Only security findings are ever suppressed; a suppressed finding is kept in
the output, marked, and left out of the score. ``resolve`` decides how far a
suppression goes (the CLI turns a non-empty ``Outcome.floored`` into a verdict
of at least at risk):

- a compromise-class finding (signal outside
  ``health.score.SECURITY_RISK_ONLY_SIGNALS``) always floors;
- an id that may name more than one finding floors: the id took nothing
  beyond the signal name, or its ``details.command`` was cut at the
  detector's limit or holds a redaction mask;
- a LOW finding never floors: counted, it could not make the session at risk
  (health.score.calculate_security_score), so suppressing it must not. Nothing
  worse hides behind it: the scan keeps the worst finding per dedup key;
- otherwise an id-suppressed command is checked by a rescan with that
  command neutralised: a different command of the same signal that the
  session scan had merged into it comes back as its own finding and counts.

A ``signal`` entry (user file only) may only name a risk-class signal.

Anti-tamper: if the scanned session wrote, edited, deleted or ran a command
mentioning ``agentwatch/ignore.toml`` or either file's path (compared after
normalising slashes, ``..`` and case), both files are ignored for that scan.
No shell parsing: indirect shell writes (``cd .agentwatch && echo >>
ignore.toml``), a subagent's writes (another log), an earlier session's
writes and Windows 8.3 short names (``AGENTW~1``) are not caught, which is why
every suppressed finding is always printed.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import sys
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 256 * 1024
MAX_EXPIRES_DAYS = 366
FILE_NAME = "ignore.toml"
PROJECT_DIR = ".agentwatch"
# Matched after _norm(): covers the user file and .agentwatch/ignore.toml alike.
TAMPER_MARKER = "agentwatch/ignore.toml"
# Raw tool-input fields that can name a file being written or moved.
_TAMPER_INPUT_KEYS = ("notebook_path", "destination", "target", "new_path")
# Security finding details that identify the finding but are not in
# warning_dedup_key, in a fixed order. Never counts, scores, timestamps or
# labels that vary for the same finding (tool, confidence, operation, ...).
ID_DETAIL_KEYS = ("command", "host", "url", "domain", "pattern",
                  "credential_path", "network_host", "skill")
ID_PORT_KEYS = ("port", "network_port")
# How each security signal's identifying details come from one action, so a
# rescan can neutralise exactly the actions behind an id-suppressed finding:
# signal -> ((detail key, action source, redact_truncate limit or None), ...),
# action fields to set to None. Copied from the detectors (privilege.py,
# network.py, credentials.py, supply_chain.py); keep in step with them. A
# network_host is replaced by a unique ``.invalid`` placeholder rather than
# None, so the action still counts as network activity (repeated_beacon needs
# 5 network actions) but matches nothing. A
# signal not listed here (its finding is not tied to one action: counts,
# lists, chains, secrets, observed endpoints) floors when suppressed by id.
# Sources: "command", "file_path", "network_host", "network_port",
# "given_port" (Action.given_port), "skill_name", and "path_or_command" (sensitive_directory reads
# file_path or command).
_CMD = ("command",)
_NET = ("network_host", "network_port")
SIGNAL_FIELDS: dict[str, tuple[tuple[tuple[str, str, int | None], ...], tuple[str, ...]]] = {
    "privilege_escalation": ((("command", "command", 100),), _CMD),
    "dangerous_command": ((("command", "command", 100),), _CMD),
    "takeover_command": ((("command", "command", 100),), _CMD),
    "c2_beacon": ((("command", "command", 80),), _CMD),
    "data_upload": ((("command", "command", 80),), _CMD),
    "dns_exfil": ((("command", "command", 80),), _CMD),
    "skill_install": ((("command", "command", 80),), _CMD),
    "malicious_skill": ((("skill", "skill_name", None), ("command", "command", 80)), _CMD),
    "sensitive_directory": ((("path", "path_or_command", 200),), ("file_path", "command")),
    "credential_access": ((("path", "file_path", None),), ("file_path",)),
    "skill_credential_access": ((("skill", "skill_name", None), ("path", "file_path", None)),
                                ("file_path",)),
    "suspicious_host": ((("host", "network_host", None), ("port", "given_port", None)), _NET),
    "suspicious_port": ((("host", "network_host", None), ("port", "network_port", None)), _NET),
    "repeated_beacon": ((("host", "network_host", None),), _NET),
    # its own action would still be a skill making a request: drop the skill
    "skill_network": ((("skill", "skill_name", None), ("host", "network_host", None),
                       ("port", "given_port", None)), ("skill_name",)),
    "new_skill": ((("skill", "skill_name", None),), ("skill_name",)),
}
# What redact_secrets leaves in place of a secret (secret_scanner._mask_value).
_MASK_MARKS = ("[hidden, ", "…")
_ALLOWED_KEYS = frozenset({"id", "signal", "reason", "expires"})
_HEX = frozenset("0123456789abcdef")
_SIGNAL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
# Tool types that cannot change a file or run a command.
_READ_ONLY_TYPES = frozenset({"read", "search", "list"})

# Floor reasons (Outcome.floored values).
COMPROMISE_CLASS = "compromise_class"
AMBIGUOUS_ID = "ambiguous_id"
RESCAN_LIMIT = "rescan_limit"
# Hard caps on resolve()'s rescans (each is a full security scan): a hostile
# ignore file with hundreds of ids must not hang CI. Past a cap, every
# id-suppressed finding a rescan has not confirmed floors (RESCAN_LIMIT).
MAX_RESCANS_PER_SIGNAL = 16
MAX_RESCANS = 64

Warn = Callable[[str], None]


def _stderr(msg: str) -> None:
    print(f"agentwatch: {msg}", file=sys.stderr)


def _id_parts(warning: Any) -> list[str]:
    from agentwatch.detectors.base import (
        _IDENTITY_DETAIL_KEYS,
        PER_COMMAND_SIGNALS,
        warning_dedup_key,
    )

    details = warning.details if isinstance(warning.details, dict) else {}
    fingerprint = None
    if warning.signal in PER_COMMAND_SIGNALS:
        # The id is of the command shown, as before #269: ids already in an
        # ignore.toml keep working, and are the same on every machine.
        fingerprint = details.get("fingerprint")
        details = {k: v for k, v in details.items() if k != "fingerprint"}
        warning = replace(warning, details=details)
    parts = [warning_dedup_key(warning)]
    for key in ID_DETAIL_KEYS:
        value = details.get(key)
        if key not in _IDENTITY_DETAIL_KEYS and isinstance(value, str) and value:
            parts.append(f"{key}={value}")
    for key in ID_PORT_KEYS:
        value = details.get(key)
        if key not in _IDENTITY_DETAIL_KEYS and isinstance(value, int) \
                and not isinstance(value, bool):
            parts.append(f"{key}={value}")
    if fingerprint and warning.later and parts == [warning.signal]:
        # No command in the id: the first finding of the session keeps the id it
        # always had, a later one has its own, so that suppressing the first
        # never hides another match (#356).
        parts.append(f"match={fingerprint}")
    return parts


def finding_id(warning: Any) -> str:
    """12 hex chars identifying *warning* across scans: its dedup key plus the
    ``ID_DETAIL_KEYS`` strings and ``ID_PORT_KEYS`` ints the key leaves out.
    ``details.command`` is the detector's redacted, truncated copy (80-100
    chars), so two commands alike up to there share an id."""
    return hashlib.sha256("|".join(_id_parts(warning)).encode("utf-8")).hexdigest()[:12]


def ambiguous_id(warning: Any) -> bool:
    """True when *warning*'s id may also name a different finding: it took
    nothing beyond the signal name, or an identifying value was cut at the
    detector's limit or holds a redaction mask."""
    if _id_parts(warning) == [warning.signal]:
        return True
    details = warning.details if isinstance(warning.details, dict) else {}
    keys, _ = SIGNAL_FIELDS.get(warning.signal, (((("command", "command", 80),)), ()))
    for key, _source, limit in keys:
        value = details.get(key)
        if limit and isinstance(value, str) and (
                len(value) >= limit or any(m in value for m in _MASK_MARKS)):
            return True
    return False


def _action_value(a: Any, source: str, limit: int | None, redact: Callable) -> Any:
    """The detail value a detector derives from action *a* (see SIGNAL_FIELDS)."""
    if source == "path_or_command":
        value = a.file_path or a.command or ""
    else:
        value = getattr(a, source, None)
    if limit and isinstance(value, str):
        value = redact(value, limit)
    return value


def _windows() -> bool:
    return os.name == "nt"


def user_file() -> Path:
    if _windows():
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        # The XDG spec: a relative value is invalid and ignored.
        base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".config"
    return base / "agentwatch" / FILE_NAME


def project_file(project: str | os.PathLike[str]) -> Path:
    return Path(project) / PROJECT_DIR / FILE_NAME


@dataclass(frozen=True)
class Entry:
    source: str  # "user" | "project"
    reason: str
    id: str | None = None
    signal: str | None = None
    expires: date | None = None
    why: str = field(default="", compare=False)  # why a rejected entry is not applied

    @property
    def matcher(self) -> dict[str, str]:
        return {"id": self.id} if self.id is not None else {"signal": self.signal or ""}

    def matches(self, warning: Any, wid: str) -> bool:
        return wid == self.id if self.id is not None else warning.signal == self.signal


def _parse_entry(raw: Any, source: str, today: date) -> Entry | str:
    """An Entry, or why the table is malformed."""
    if not isinstance(raw, dict):
        return "not a table"
    unknown = sorted(set(raw) - _ALLOWED_KEYS)
    if unknown:
        return f"unknown key {unknown[0][:64]!r}"
    has_id, has_signal = "id" in raw, "signal" in raw
    if has_id == has_signal:
        return "needs exactly one of id or signal"
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return "missing reason"
    wid = signal = None
    if has_id:
        wid = raw["id"]
        if not isinstance(wid, str) or len(wid) != 12 or not set(wid.lower()) <= _HEX:
            return "id must be 12 hex characters"
        wid = wid.lower()
    else:
        signal = raw["signal"]
        if not isinstance(signal, str) or not signal.strip():
            return "signal must be a non-empty string"
        signal = signal.strip()
        if len(signal) > 64 or not set(signal) <= _SIGNAL_CHARS:
            return f"signal {signal[:64]!r} is not a signal name (a-z, 0-9, _)"
    expires = raw.get("expires")
    if expires is not None:
        if isinstance(expires, str):
            try:
                expires = date.fromisoformat(expires)
            except ValueError:
                return "expires must be a date (YYYY-MM-DD)"
        # tomllib gives a datetime for a value with a time: not a plain date.
        if type(expires) is not date:
            return "expires must be a date (YYYY-MM-DD)"
        if expires > today + timedelta(days=MAX_EXPIRES_DAYS):
            return f"expires must be at most {MAX_EXPIRES_DAYS} days ahead"
    return Entry(source=source, reason=reason.strip(), id=wid, signal=signal, expires=expires)


def _risk_only_signals() -> frozenset[str]:
    from agentwatch.health.score import SECURITY_RISK_ONLY_SIGNALS

    return SECURITY_RISK_ONLY_SIGNALS


def load_file(path: Path, source: str, today: date, warn: Warn = _stderr
              ) -> tuple[list[Entry], list[Entry], list[Entry]]:
    """(active, expired, rejected) entries of one file; ([], [], []) when
    absent or unusable. Rejected (``Entry.why``): a project ``signal`` entry,
    or a ``signal`` entry naming a compromise-class signal. Never raises."""
    none: tuple[list[Entry], list[Entry], list[Entry]] = ([], [], [])
    try:
        if not path.is_file():
            return none
        if path.stat().st_size > MAX_FILE_BYTES:
            warn(f"{source} suppression file {path} is over 256 KB; skipped")
            return none
        with path.open("rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            warn(f"{source} suppression file {path} is over 256 KB; skipped")
            return none
        doc = tomllib.loads(data.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError,
            ValueError, MemoryError) as e:
        warn(f"{source} suppression file {path} could not be read ({type(e).__name__}); "
             "skipped")
        return none
    tables = doc.get("suppress", [])
    unknown = sorted(set(doc) - {"suppress"})
    if unknown:
        warn(f"{source} suppression file {path}: unknown top-level key "
             f"{unknown[0][:64]!r} ignored")
    if not isinstance(tables, list):
        warn(f"{source} suppression file {path}: 'suppress' must be [[suppress]] tables; "
             "skipped")
        return none
    active: list[Entry] = []
    expired: list[Entry] = []
    rejected: list[Entry] = []
    risk_only = _risk_only_signals()
    for n, raw in enumerate(tables, 1):
        entry = _parse_entry(raw, source, today)
        if isinstance(entry, str):
            warn(f"{source} suppression file {path}: entry {n} skipped: {entry}")
            continue
        why = ""
        if entry.signal is not None and source != "user":
            why = "signal entries are user-level only"
        elif entry.signal is not None and entry.signal not in risk_only:
            why = "compromise-class signal: suppress by id"
        if why:
            warn(f"{source} suppression file {path}: entry {n} ({entry.signal!r}) not "
                 f"applied: {why}; use an id")
            rejected.append(replace(entry, why=why))
            continue
        (expired if entry.expires is not None and today >= entry.expires else active).append(
            entry)
    return active, expired, rejected


def _norm(text: str) -> str:
    """Slashes forward, ``//`` and ``/./`` collapsed (until stable), casefolded."""
    text = text.replace("\\", "/")
    prev = None
    while prev != text:
        prev = text
        text = text.replace("//", "/").replace("/./", "/")
    return text.casefold()


def _norm_forms(text: str) -> tuple[str, str]:
    """``_norm(text)`` and ``_norm`` of its ``posixpath.normpath`` (so
    ``.agentwatch/sub/../ignore.toml`` matches). Both are checked: normpath
    runs over the whole string, so a later ``x/..`` could fold a real
    mention away."""
    return _norm(text), _norm(posixpath.normpath(text.replace("\\", "/")))


def _candidates(a: Any) -> Iterable[tuple[str, str]]:
    """(kind, text) of every string in *a* that may name a written file or a command."""
    if a.command:
        yield "command", a.command
    if a.file_path:
        yield "path", a.file_path
    raw = getattr(a, "raw", None)
    for src in (raw, raw.get("input") if isinstance(raw, dict) else None):
        if isinstance(src, dict):
            for key in _TAMPER_INPUT_KEYS:
                value = src.get(key)
                if isinstance(value, str) and value:
                    yield "path", value


def tamper_reason(actions: Iterable[Any], paths: Iterable[str] = ()) -> str | None:
    """Why the suppression files must be ignored, or None: an action that may
    write (not a read/search/list tool; any ``mcp__*`` tool counts) whose
    command, path or raw ``notebook_path``/``destination``/``target``/
    ``new_path`` contains ``TAMPER_MARKER`` or one of *paths*, compared after
    ``_norm``. Plain string containment, no shell parsing."""
    needles = (TAMPER_MARKER, *(f for p in paths if p for f in _norm_forms(p)))
    for a in actions:
        tool_type = getattr(getattr(a, "tool_type", None), "value", None)
        mcp = str(getattr(a, "tool_name", "")).startswith("mcp__")
        if tool_type in _READ_ONLY_TYPES and not mcp:
            continue
        for kind, text in _candidates(a):
            if any(n in form for form in _norm_forms(text) for n in needles):
                verb = "ran a command mentioning" if kind == "command" else "changed"
                return f"the session {verb} agentwatch/{FILE_NAME}"
    return None


@dataclass
class Suppressions:
    entries: list[Entry] = field(default_factory=list)
    expired: list[Entry] = field(default_factory=list)
    rejected: list[Entry] = field(default_factory=list)
    # [{"source": "user"|"project", "reason": ...}] for files the session touched
    ignored_files: list[dict[str, str]] = field(default_factory=list)
    enabled: bool = True
    error: str | None = None  # the suppression step failed: nothing applied

    def match(self, warning: Any, wid: str | None = None) -> Entry | None:
        """The first entry suppressing *warning* (user entries come first).
        Only security findings can be suppressed."""
        if not self.enabled or not getattr(warning, "is_security", False):
            return None
        wid = wid or finding_id(warning)
        risk_only = _risk_only_signals()
        return next((e for e in self.entries if e.matches(warning, wid)
                     and (e.id is not None or warning.signal in risk_only)), None)

    def apply(self, warnings: Iterable[Any]) -> tuple[list[Any], dict[int, Entry]]:
        """(warnings that still count, {id(warning): entry} for the rest)."""
        kept: list[Any] = []
        hidden: dict[int, Entry] = {}
        for w in warnings:
            entry = self.match(w)
            if entry is None:
                kept.append(w)
            else:
                hidden[id(w)] = entry
        return kept, hidden


@dataclass
class Outcome:
    """What suppression did to one scan's findings."""
    warnings: list[Any]                    # every finding to show (scan + rescan)
    kept: list[Any]                        # the ones that count
    hidden: dict[int, Entry]               # id(finding) -> the entry suppressing it
    floored: dict[int, set[str]] = field(default_factory=dict)  # id(finding) -> reasons

    @property
    def floor(self) -> int:
        return sum(1 for k in self.floored if k in self.hidden)

    def floor_reasons(self) -> dict[str, int]:
        counts = {COMPROMISE_CLASS: 0, AMBIGUOUS_ID: 0, RESCAN_LIMIT: 0}
        for k, reasons in self.floored.items():
            if k in self.hidden:
                for r in reasons:
                    counts[r] += 1
        return counts


def unsuppressed(warnings: Iterable[Any]) -> Outcome:
    ws = list(warnings)
    return Outcome(warnings=ws, kept=list(ws), hidden={})


def _neutralised(a: Any, fields: set[str], n: int) -> Any:
    """A copy of *a* with *fields* cleared (network_host: an inert placeholder)."""
    return replace(a, **{f: f"n{n}.neutralised.invalid" if f == "network_host" else None
                         for f in fields})


def resolve(supp: Suppressions, warnings: Iterable[Any], actions: list[Any],
            rescan: Callable[[list[Any]], list[Any]]) -> Outcome:
    """Apply *supp* to *warnings* (one session scan of *actions*).

    Detectors report the first match in their window and a session scan keeps
    one finding per dedup key, so a suppressed finding can stand in for a
    different one of the same signal (another command, host, path or skill).
    An id-suppressed finding is fully cleared only when a rescan confirms
    nothing else of its signal is hiding: the actions behind it (matched on
    every ``SIGNAL_FIELDS`` value, derived as the detector does) are
    neutralised (those fields cleared, kept in place so detector windows and
    minimum counts are unchanged) and *rescan* re-runs the security scan.

    Each signal is rescanned on its own copy of the actions, with only its
    own suppressed findings' fields cleared, and only new findings of that
    signal are taken from that rescan: clearing one signal's fields (a
    sensitive_directory path on an action) must not hide another signal's
    finding on the same action. A new finding of the signal is shown and
    counts unless an entry matches it (an id match repeats that signal's
    step). An id-suppressed finding floors instead when its signal is not in
    ``SIGNAL_FIELDS``, its value was cut or masked, no action reproduces it,
    or its own rescan still finds it. At most ``id entries + 1`` (and
    ``MAX_RESCANS_PER_SIGNAL``) rescans per signal and ``MAX_RESCANS`` in
    all; past a cap, that signal's id-suppressed findings floor
    (``RESCAN_LIMIT``), never clear.
    """
    from agentwatch.detectors.base import Severity
    from agentwatch.detectors.security.secret_scanner import redact_truncate

    all_w = list(warnings)
    kept, hidden = supp.apply(all_w)
    out = Outcome(warnings=all_w, kept=kept, hidden=hidden)
    if not hidden:
        return out
    risk_only = _risk_only_signals()

    def floor(w: Any, reason: str, seen: Any = None) -> None:
        # *seen*: what a rescan still found under *w*'s id; LOW never floors.
        if all(f.severity is Severity.LOW for f in (w, seen or w)):
            return
        out.floored.setdefault(id(w), set()).add(reason)

    # signal -> {id(action): fields to clear}, for that signal's rescans only
    neutral: dict[str, dict[int, set[str]]] = {}

    def plan(w: Any) -> bool:
        """Mark the actions behind *w* for its signal's rescan; False if it must floor."""
        rule = SIGNAL_FIELDS.get(w.signal)
        details = w.details if isinstance(w.details, dict) else {}
        if rule is None:
            return False
        keys, fields = rule
        wanted = [(details.get(k), source, limit) for k, source, limit in keys]
        if all(v is None for v, _, _ in wanted):
            return False
        found = [a for a in actions
                 if all(_action_value(a, source, limit, redact_truncate) == v
                        for v, source, limit in wanted)]
        if not found:
            return False
        mine = neutral.setdefault(w.signal, {})
        for a in found:
            mine.setdefault(id(a), set()).update(fields)
        return True

    def consider(w: Any) -> bool:
        """Floor reasons for a newly hidden *w*; True if its signal needs a rescan."""
        entry = out.hidden[id(w)]
        if w.signal not in risk_only:
            floor(w, COMPROMISE_CLASS)
        if entry.id is None:
            return False  # a (risk-class, user) signal entry covers the whole signal
        if ambiguous_id(w) or not plan(w):
            floor(w, AMBIGUOUS_ID)
            return False
        return True

    todo = {w.signal for w in list(all_w) if id(w) in hidden and consider(w)}
    if not todo:
        return out

    shown = {finding_id(w): w for w in all_w}
    hidden_ids = {finding_id(w) for w in all_w if id(w) in hidden}
    limit = min(sum(1 for e in supp.entries if e.id is not None) + 1,
                MAX_RESCANS_PER_SIGNAL)
    total = 0
    for signal in sorted(todo):
        by_id = [w for w in all_w if w.signal == signal and id(w) in hidden
                 and hidden[id(w)].id is not None]
        rounds = 0
        again = True
        while again:
            if rounds >= limit or total >= MAX_RESCANS:
                # Not confirmed by a final rescan that found nothing new.
                for w in by_id:
                    floor(w, RESCAN_LIMIT)
                break
            rounds += 1
            total += 1
            mine = neutral.get(signal, {})
            before = sum(len(f) for f in mine.values())
            scanned = rescan([_neutralised(a, mine[id(a)], n) if id(a) in mine else a
                              for n, a in enumerate(actions)])
            for nw in scanned:
                if nw.signal != signal:
                    continue  # another signal's: never taken from this rescan
                nid = finding_id(nw)
                if nid in hidden_ids:
                    # Still found with its actions neutralised: not just them.
                    for w in by_id:
                        if finding_id(w) == nid:
                            floor(w, AMBIGUOUS_ID, nw)
                    continue
                if nid in shown:
                    continue
                shown[nid] = nw
                all_w.append(nw)
                entry = supp.match(nw, nid)
                if entry is None:
                    kept.append(nw)
                    continue
                hidden[id(nw)] = entry
                hidden_ids.add(nid)
                if entry.id is not None:
                    by_id.append(nw)
                consider(nw)
            again = sum(len(f) for f in neutral.get(signal, {}).values()) != before
    return out


def load(project: str | os.PathLike[str] | None, actions: Iterable[Any], *,
         today: date | None = None, warn: Warn = _stderr) -> Suppressions:
    """The user file then the project file, minus any file the session
    touched (see ``tamper_reason``)."""
    today = today or date.today()
    files = (("user", user_file()),
             ("project", project_file(project if project is not None else Path.cwd())))
    present = []
    for source, path in files:
        try:
            if path.is_file():
                present.append((source, path))
        except OSError:
            continue
    supp = Suppressions()
    if not present:
        return supp
    paths = [str(p) for _, p in files]
    for _, p in files:
        try:
            paths.append(str(p.resolve()))  # a symlinked config dir
        except (OSError, RuntimeError):
            pass
    reason = tamper_reason(actions, paths)
    for source, path in present:
        if reason:
            supp.ignored_files.append({"source": source, "reason": reason})
            warn(f"{source} suppression file ignored: {reason}")
            continue
        entries, expired, rejected = load_file(path, source, today, warn)
        supp.entries += entries
        supp.expired += expired
        supp.rejected += rejected
    return supp
