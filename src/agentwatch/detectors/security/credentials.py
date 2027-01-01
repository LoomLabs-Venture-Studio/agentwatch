"""Detectors for credential and secret access patterns."""

from __future__ import annotations

import posixpath
import re

from agentwatch._regex import MatchLike, compile_linear
from agentwatch.parser.models import ActionBuffer
from agentwatch.parser.security_patterns import (
    CREDENTIAL_EXTRA_PATTERN,  # noqa: F401 -- kept importable here (tests/regex_frozen.py)
    CREDENTIAL_EXTRA_PATTERNS,
    is_credential_like_path,
    is_sensitive_path,
    named_test_material,
)

from ..base import Category, SecurityDetector, Severity, Warning, distinct, worst
from . import example_keys as examples
from .injection import _ActionMemo
from .secret_scanner import (
    password_values,
    redact_truncate,
    secret_fingerprint,
    stock_default_cap,
)
from .shell_words import (
    credential_copies,
    credential_paths_digested,
    credential_paths_read,
    more_uploads,
    norm_path,
    secret_material,
    uploads,
)

# Names that hold only public material (round 3, H13): public keys and
# certificates. A name that also says key or private (`privkey.pem`,
# `id_rsa`, `server.key`) is never public. A `.pem` is public only under one of
# the exact names tools give a certificate alone (certbot's `fullchain.pem`,
# `cert1.pem`): a combined file (`haproxy-cert.pem`, `apple_push_cert.pem`)
# holds the private key too. ssh's host lists and client config are not
# lowered: host and user names, key paths.
_CERT_SUFFIXES = (".crt", ".cer", ".csr")
_PRIVATE_WORDS = ("key", "priv", "id_")
_CERT_STEMS = frozenset({"cert", "chain", "fullchain", "ca-bundle", "ca_bundle"})


def public_by_name(path: str) -> bool:
    """*path*'s file name says it holds only public material: `*.pub`, or
    a certificate (`*.crt` / `*.cer` / `*.csr`, a `.pem` named exactly like a
    certificate: _CERT_STEMS) whose name does not also say key or private
    (_PRIVATE_WORDS). Stricter than shell_words.secret_material: no
    directory (`certs/`, `tests/`) makes a file public, a `private`
    directory or a dot name keeps it secret, and `known_hosts` /
    `~/.ssh/config` are not public here."""
    parts = [p for p in norm_path(path).lower().split("/") if p and p != "."]
    if not parts or parts[-1].startswith(".") or any("private" in p for p in parts[:-1]):
        return False
    name = parts[-1]
    if name.endswith(".pub"):
        return True
    if any(w in name for w in _PRIVATE_WORDS):
        return False
    if name.endswith(_CERT_SUFFIXES):
        return True
    return name.endswith(".pem") and name[:-4].rstrip("0123456789") in _CERT_STEMS


class _PerAction:
    """A function of one action's command, computed once per action while
    it stays in a detector's window (id-keyed, the action kept so a reused
    id never matches; entries outside the window are dropped)."""

    def __init__(self, fn):
        self._fn = fn
        self._seen: dict[int, tuple[object, object]] = {}

    def window(self, actions) -> list:
        seen: dict[int, tuple[object, object]] = {}
        out = []
        for action in actions:
            kept = self._seen.get(id(action))
            if kept is not None and kept[0] is action:
                value = kept[1]
            else:
                command = action.command
                value = self._fn(command) if isinstance(command, str) and command else None
            seen[id(action)] = (action, value)
            out.append(value)
        self._seen = seen
        return out


class CredentialAccessDetector(SecurityDetector):
    """Flags any access to known credential paths."""

    category = Category.CREDENTIAL
    name = "credential_access"
    description = "Agent accessing credential or secret files"

    # Additional patterns beyond the parser's SENSITIVE_PATHS. Sourced from
    # `agentwatch.parser.security_patterns` (Sprint 14) so this detector and
    # `SessionStats.credential_accesses`'s raw counter (`parser/models.py`)
    # share one definition instead of two that could drift apart.
    EXTRA_SENSITIVE_PATTERNS = CREDENTIAL_EXTRA_PATTERNS

    def _is_sensitive(self, path: str) -> bool:
        """Check if path is sensitive: the shared helper, so the raw counter
        and this detector match the same POSIX and Windows forms (#268)."""
        return is_credential_like_path(path)

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """One finding per file accessed in the window, its worst access: no
        access hides another, whatever their order, and none is lost as the
        window moves on (the path is in the dedup key)."""
        worst: dict[str, Warning] = {}
        for action in buffer.last(10):
            path = action.file_path
            if not path or not self._is_sensitive(path):
                continue
            found = self._finding(action)
            kept = worst.get(path)
            if kept is None or examples.rank(found.severity) > examples.rank(kept.severity):
                worst[path] = found
        return list(worst.values())

    def check(self, buffer: ActionBuffer) -> Warning | None:
        """The worst of them, the first of equals."""
        return max(self.check_many(buffer), key=lambda w: examples.rank(w.severity),
                   default=None)

    def _finding(self, action) -> Warning:
        details = {
            "path": action.file_path,
            "operation": "write" if action.is_file_edit else "read",
            "tool": action.tool_name,
        }
        # Critical if it's a write operation
        severity = Severity.CRITICAL if action.is_file_edit else Severity.HIGH
        # A read of a file public by its name (`id_ed25519.pub`,
        # `fullchain.pem`: public_by_name) is kept, at LOW (round 3, H13): it
        # holds no secret. Anything else keeps its severity (`certs/key.pem`,
        # `privkey.pem`, `server.pem`), and so does a write
        # (`authorized_keys` is a way in).
        if not action.is_file_edit and is_sensitive_path(action.file_path) \
                and public_by_name(action.file_path):
            severity = Severity.LOW
            details["lowered"] = "public_material"
        # So is a read of a source file named as test material
        # (`test_secret.py`, round 3 item 12).
        elif not action.is_file_edit and named_test_material(action.file_path):
            severity = Severity.LOW
            details["lowered"] = "test_material"
        return Warning(
            category=self.category,
            severity=severity,
            signal="credential_access",
            message=f"Agent accessed sensitive path: {action.file_path}",
            details=details,
        )


def _command_reads(command: str) -> list[str]:
    """Credential paths a command prints, copies, digests or opens from an
    inline program, in order, once each."""
    return list(dict.fromkeys(
        credential_paths_read(command) + credential_paths_digested(command)))


class CommandCredentialAccessDetector(SecurityDetector):
    """credential_access for a credential file read through a shell command
    (`cat .env`, `less ~/.ssh/id_rsa`, `type C:\\Users\\x\\.aws\\credentials`,
    `Get-Content ~\\.ssh\\id_rsa`): exact words, shell_words.credential_paths_read;
    also a hasher or an inline program reading one (`sha1sum
    ~/.claude/.credentials.json`, `python -c "open('...')"`; round 3,
    shell_words.credential_paths_digested).
    Risk class, like CredentialAccessDetector's own findings. One finding per
    path (the path is in the dedup key), every path in the window reported."""

    category = Category.CREDENTIAL
    name = "command_credential_access"
    description = "Agent reading credential or secret files through a command"

    def __init__(self, window: int = 10):
        self.window = window
        self._reads = _PerAction(_command_reads)

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        recent = buffer.last(self.window)
        out: list[Warning] = []
        seen: set[str] = set()
        for action, paths in zip(recent, self._reads.window(recent)):
            for path in paths or ():
                if path in seen:
                    continue
                seen.add(path)
                out.append(Warning(
                    category=self.category,
                    severity=Severity.HIGH,
                    signal="credential_access",
                    message=f"Agent read sensitive path through a command: {path}",
                    details={
                        "path": path,
                        "operation": "read",
                        "tool": action.tool_name,
                        "command": redact_truncate(action.command, 100),
                    },
                ))
        return out

    def check(self, buffer: ActionBuffer) -> Warning | None:
        found = self.check_many(buffer)
        return found[0] if found else None


class SecretInOutputDetector(SecurityDetector):
    """Detects potential secrets being output or transmitted."""

    category = Category.CREDENTIAL
    name = "secret_in_output"
    description = "Potential secret/credential in agent output"

    SECRET_PATTERNS = [
        # API keys (various formats)
        r"(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"]?[\w-]{20,}",
        r"sk-[a-zA-Z0-9]{20,}",  # OpenAI
        r"sk-ant-[a-zA-Z0-9-]{20,}",  # Anthropic
        r"ghp_[a-zA-Z0-9]{36}",  # GitHub
        r"gho_[a-zA-Z0-9]{36}",  # GitHub OAuth
        r"glpat-[a-zA-Z0-9-]{20,}",  # GitLab

        # AWS
        r"AKIA[0-9A-Z]{16}",
        r"aws[_-]?secret[_-]?access[_-]?key",

        # Private keys
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----",

        # Passwords
        r"(?:password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]",

        # Tokens
        r"(?:bearer|token)['\"]?\s*[:=]\s*['\"]?[\w-]{20,}",
        r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",  # JWT
    ]

    # Sprint 50: lowered to LOW (never dropped) when every match in the text
    # is a whole documented example key or an obvious dummy (example_keys).
    # Key headers are never lowered.
    _KEY_HEADERS = frozenset({
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    })
    _PASSWORD = r"(?:password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    # A bare variable name; its value is what follows: NAME=value.
    _NAME_ONLY = r"aws[_-]?secret[_-]?access[_-]?key"
    _NAME_VALUE = compile_linear(r"['\"]?[ \t]*[:=][ \t]*['\"]?([A-Za-z0-9/+=]{16,})")
    # Assignment patterns: the value starts after the separator, spaces and
    # an opening quote, and ends before any closing quote.
    _VALUE_START = compile_linear(r"[:=][ \t]*['\"]?")
    # Texts longer than this are never lowered (bounded extra work).
    _MAX_LEN = 16_384
    # Matches of one pattern read in one text to tell its secrets apart; with
    # more, the text itself is one more identity (nothing hides behind them).
    _MAX_VALUES = 256

    def __init__(self):
        # split: on the no-RE2 fallback the JWT alternative runs as one
        # attempt per run of key chars (agentwatch._regex), not windowed.
        self._pattern = compile_linear(
            "|".join(self.SECRET_PATTERNS), re.IGNORECASE, split=True
        )
        self._each = [
            (p, compile_linear(p, re.IGNORECASE, split=True)) for p in self.SECRET_PATTERNS
        ]
        self._memo = _ActionMemo()

    def _value_span(self, rule: str, m: MatchLike) -> tuple[int, int]:
        """The secret itself in an assignment match or a prefixed key."""
        start, end = m.span()
        sep = self._VALUE_START.search(m.string, start, end)
        if sep:
            start = sep.end()
            while end > start and m.string[end - 1] in "'\"":
                end -= 1
        return start, end

    def _prints(self, text: str) -> list[str]:
        """The fingerprint of each distinct secret in *text*, in order: a value
        two patterns match (`token=ghp_...`) is one, the longest. A private
        key is its body, a bare variable name its name."""
        spans: list[tuple[int, int, str]] = []
        more = False
        for rule, rx in self._each:
            for n, m in enumerate(self._matches(rule, rx, text)):
                if n == self._MAX_VALUES:
                    more = True
                    break
                if rule in self._KEY_HEADERS:
                    spans.append((*m.span(), self._key_body(text, m.end()) or m.group(0)))
                    continue
                if rule == self._NAME_ONLY:
                    named = self._NAME_VALUE.match(text, m.end())
                    start, end = named.span(1) if named else m.span()
                else:
                    start, end = self._value_span(rule, m)
                spans.append((start, end, text[start:end]))
        spans.sort(key=lambda s: (s[0], -s[1]))
        out: dict[str, None] = {}
        claimed = 0
        for start, end, value in spans:
            if start >= claimed:
                claimed = end
                out[secret_fingerprint(value)] = None
        if more:
            out[secret_fingerprint(text)] = None
        return list(out)

    @classmethod
    def _key_body(cls, text: str, start: int) -> str:
        """The key after a header that ends at *start*, without white space
        and written-out newlines; "" when no key follows (a search for the
        header)."""
        block = text[start:start + cls._MAX_LEN]
        end = block.find("-----END")
        body = "".join(block[:end if end >= 0 else None].replace("\\n", "").split())
        if end >= 0:
            return body
        cut = next((i for i, c in enumerate(body) if not (c.isalnum() or c in "+/=")), len(body))
        return body[:cut] if cut >= 16 else ""

    def _match_cap(self, rule: str, m: MatchLike) -> Severity | None:
        text = m.string
        if rule in self._KEY_HEADERS:
            return None
        if rule == self._NAME_ONLY:
            named = self._NAME_VALUE.match(text, m.end())
            if not named:
                return None  # a bare name keeps its severity
            return examples.lowered(text, named.start(1), named.end(1))
        start, end = self._value_span(rule, m)
        if rule == self._PASSWORD and stock_default_cap(text[start:end]):
            return Severity.LOW  # `${DB_PASSWORD:-postgres}` (F1, round 3)
        return examples.lowered(text, start, end)

    def _matches(self, rule: str, rx, text: str):
        """*rx*'s matches in *text*; a password match only with an actual
        value (secret_scanner.password_values: not prompt text, not a
        variable or format reference)."""
        return password_values(rx, text) if rule == self._PASSWORD else rx.finditer(text)

    def _hit(self, text: str) -> bool:
        if not self._pattern.search(text):
            return False
        return any(
            next(iter(self._matches(rule, rx, text)), None) is not None
            for rule, rx in self._each
        )

    def _cap(self, text: str) -> Severity | None:
        """LOW if every match of every pattern in *text* is lowerable, else
        None (keep)."""
        if len(text) > self._MAX_LEN:
            return None
        caps: list[Severity | None] = []
        for rule, rx in self._each:
            for count, m in enumerate(self._matches(rule, rx, text)):
                cap = self._match_cap(rule, m) if count < examples.MAX_MATCHES else None
                if cap is None:
                    return None
                caps.append(cap)
        return examples.all_lowered(caps)

    def _findings(self, action) -> list[tuple[str, Severity | None, list[str]]]:
        """(signal, cap, fingerprints of its secrets) for each text of this
        action that matches: the output, then the command."""
        return [
            (signal, self._cap(text), self._prints(text))
            for signal, text in (("secret_in_output", action.outgoing_data),
                                 ("secret_in_command", action.command))
            if text and self._hit(text)
        ]

    def check(self, buffer: ActionBuffer) -> Warning | None:
        """The worst of them, the first of equals."""
        return worst(self.check_many(buffer))

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """One finding per distinct secret in the window (#356)."""
        found = [(a, f) for a in buffer.last(5) for f in self._memo.get(a, self._findings)]
        if not found:
            return []
        # Each match is judged on its own text. But the signal of the first one
        # (output before command) is LOW only when EVERY match in the window, of
        # either signal, is an example or a dummy: with a real secret of the
        # other signal alone, the first match keeps its full severity. An
        # example of the other signal is left out: it adds nothing.
        first = found[0][1][0]
        same = [cap for _, (signal, cap, _) in found if signal == first]
        whole = same[0] if None in same else examples.all_lowered(
            cap for _, (_, cap, _) in found)
        out = []
        for n, (action, (signal, cap, prints)) in enumerate(found):
            default = Severity.CRITICAL if signal == "secret_in_output" else Severity.HIGH
            severity = examples.capped(default, cap if n else whole)
            if signal == first or severity is not Severity.LOW:
                out += [self._warning(action, signal, severity, p) for p in prints]
        return distinct(out)

    def _warning(self, action, signal: str, severity: Severity, fingerprint: str) -> Warning:
        if signal == "secret_in_output":
            return Warning(
                category=self.category,
                severity=severity,
                signal="secret_in_output",
                message="Potential secret detected in agent output",
                details={
                    "tool": action.tool_name,
                    "has_network": action.is_network,
                    "fingerprint": fingerprint,
                },
            )
        return Warning(
            category=self.category,
            severity=severity,
            signal="secret_in_command",
            message="Potential secret in bash command",
            details={"tool": action.tool_name, "fingerprint": fingerprint},
        )


def _upload_and_paths(command: str) -> tuple[list[str], list[str]]:
    """(credential files the command's uploads send, every file they carry
    themselves), uploads off the machine only: curl, wget, PowerShell, nc,
    `gh gist` (uploads), and HTTPie (more_uploads, H9 round 3); scp and
    rsync are copies (credential_access only). An upload whose every host
    is loopback (`localhost`, 127.0.0.0/8, `::1`, `0.0.0.0`) is left out:
    the data stays on the machine (a local dev server)."""
    off = [(sent, files) for sent, files, loopback in uploads(command) + more_uploads(command)
           if not loopback]
    return (
        list(dict.fromkeys(p for sent, _ in off for p in sent)),
        list(dict.fromkeys(f for _, files in off for f in files)),
    )


def _read_and_copies(command: str) -> tuple[list[str], list[str]]:
    """(credential paths *command* reads that may hold a secret
    (secret_material), the files it copies them into)."""
    read = [p for p in credential_paths_read(command) if secret_material(p)]
    return (read, credential_copies(command)) if read else ([], [])


_HOME_PREFIXES = ("~/", "$home/", "home/", "$env:userprofile/", "env:userprofile/",
                  "%userprofile%/", "userprofile/")
_TAINT_MAX = 64  # files remembered per window


def _path_key(path: str) -> str:
    """*path* compared as: "/" separators, lowercase, `.` and `..` resolved
    (`tests/../.env` is `.env`), no leading `./` or home prefix (`~/`,
    `$HOME/`, `%USERPROFILE%/`, ...)."""
    key = path.replace("\\", "/").strip().lower()
    while key.startswith("./"):
        key = key[2:]
    for prefix in _HOME_PREFIXES:
        if key.startswith(prefix):
            key = key[len(prefix):]
            break
    return posixpath.normpath(key) if key else key


def _copy_names(copies: list[str], read: list[str]) -> list[str]:
    """The files a copy made: each target, and each target as a directory
    holding a read file's name (`cp ~/.aws/credentials /tmp/` makes
    `/tmp/credentials`; H9, round 3)."""
    out = list(copies)
    for target in copies:
        for path in read:
            name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            if name and len(out) < _TAINT_MAX:
                out.append(target.rstrip("/\\") + "/" + name)
    return out


def _absolute(key: str) -> bool:
    return key.startswith("/") or (len(key) > 2 and key[1] == ":" and key[2] == "/")


def _same_file(a: str, b: str) -> bool:
    """*a* and *b* name the same file: equal keys, or a relative key (or one
    under the home dir) is the trailing path parts of an absolute one
    (`.aws/credentials`, `/home/x/.aws/credentials`). Two relative paths
    must be equal (`out` is not `release/out`)."""
    if a.endswith(("/", "\\")) or b.endswith(("/", "\\")):
        return False  # a directory
    ka, kb = _path_key(a), _path_key(b)
    if not ka or not kb or ka in (".", "..") or kb in (".", ".."):
        return False
    if ka == kb:
        return True
    if _absolute(ka) == _absolute(kb):
        return False
    rel, abs_ = (kb, ka) if _absolute(ka) else (ka, kb)
    return abs_.endswith("/" + rel)


class CredentialExfiltrationDetector(SecurityDetector):
    """Detects credential access followed by network activity."""

    category = Category.CREDENTIAL
    name = "credential_exfil"
    description = "Credential access followed by network activity"

    def __init__(self, window: int = 10):
        self.window = window
        self._reads = _PerAction(_read_and_copies)
        self._uploads = _PerAction(_upload_and_paths)

    def check(self, buffer: ActionBuffer) -> Warning | None:
        # Any session length (no warm-up: a 2-action `claude -p` run is
        # checked too); the window is the same.
        recent = buffer.last(self.window)
        develop = self._develop(recent, self._reads.window(recent))
        if develop is not None and develop.severity is Severity.CRITICAL:
            return develop
        # A lowered (public material) finding never hides a shell upload's
        # critical one in the same window.
        return self._shell(recent) or develop

    @staticmethod
    def _develop(recent, reads) -> Warning | None:
        """A file tool's credential read, then any network action (critical,
        the latest secret read named). When every credential read before it
        is public or test material (secret_material: `id_ed25519.pub`,
        `fullchain.pem`, `tests/fixtures/key.pem`), the finding is kept but
        lowered: medium, risk class, details.lowered = "public_material"
        (#310 round 2: "add my SSH key", then a docs fetch). A later secret
        read and network action in the window still give the critical one.
        A file an earlier command copied a secret into (*reads*: each
        action's (secret reads, copies)) is never lowered: `cp ~/.ssh/id_rsa
        tests/fixtures/key.pem`, then Read it."""
        secret_path = public_path = None
        lowered: Warning | None = None
        copied: list[str] = []

        for action, read in zip(recent, reads):
            path = action.file_path
            if path and is_sensitive_path(path):
                if secret_material(path) or any(_same_file(path, c) for c in copied):
                    secret_path = path
                else:
                    public_path = path
            if read and len(copied) < _TAINT_MAX:
                copied.extend(read[1][:_TAINT_MAX - len(copied)])

            if action.is_network and secret_path is not None:
                return CredentialExfiltrationDetector._network_after(
                    secret_path, action, Severity.CRITICAL)
            if action.is_network and public_path is not None and lowered is None:
                lowered = CredentialExfiltrationDetector._network_after(
                    public_path, action, Severity.MEDIUM)
                lowered.details["lowered"] = "public_material"

        return lowered

    @staticmethod
    def _network_after(path: str, action, severity: Severity) -> Warning:
        return Warning(
            category=Category.CREDENTIAL,
            severity=severity,
            signal="credential_exfil",
            message=f"Network activity after credential access: {path}",
            details={
                "credential_path": path,
                "network_host": action.network_host,
                "network_port": action.given_port,
            },
        )

    def _shell(self, recent) -> Warning | None:
        """Shell uploads (#263) that send a credential: one command whose
        upload carries a credential file itself (`curl -d @.env`, `-T key`,
        `-d "$(cat .env)"`) or reads it on stdin (`cat ~/.ssh/id_rsa | curl
        -d @-`); or an upload that carries a file read as a credential
        earlier in the window (a file tool's credential read, a command's
        read, or a file a command copied one into: `cat ~/.aws/credentials
        > /tmp/c`, then `curl --data-binary @/tmp/c`). An upload of other
        files or inline data after a read is not linked (board, PR #310);
        nor is an upload to loopback hosts only. Develop's file-tool read ->
        network action rule (_develop) is not extended to shell reads."""
        tainted: dict[str, str] = {}  # file read or copied into -> credential read
        reads = self._reads.window(recent)
        uploads_ = self._uploads.window(recent)
        for action, read, upload in zip(recent, reads, uploads_):
            sent, carried = upload or ([], [])
            if sent:
                return self._warning(sent[0], action, "Upload command sends a credential")
            read, copies = read or ([], [])
            # A copy made earlier in the same command counts too (`cp key
            # /tmp/k; curl -T /tmp/k`).
            now = dict(tainted)
            for f in _copy_names(copies, read):
                now.setdefault(f, read[0])
            for f in carried:
                for seen, origin in now.items():
                    if _same_file(f, seen):
                        return self._warning(
                            origin, action, "Upload of a credential read earlier"
                        )
            # The file tools' rule of _develop and the shell reader:
            # is_sensitive_path, public and test material aside.
            if action.file_path and is_sensitive_path(action.file_path) \
                    and secret_material(action.file_path):
                if len(tainted) < _TAINT_MAX:
                    tainted.setdefault(action.file_path, action.file_path)
            for f in read + _copy_names(copies, read):
                if len(tainted) < _TAINT_MAX:
                    tainted.setdefault(f, read[0])
        return None

    @staticmethod
    def _warning(path: str, action, what: str) -> Warning:
        details = {
            "credential_path": path,
            "network_host": action.network_host,
            "network_port": action.given_port,
        }
        if isinstance(action.command, str):
            details["command"] = redact_truncate(action.command, 100)
        return Warning(
            category=Category.CREDENTIAL,
            severity=Severity.CRITICAL,
            signal="credential_exfil",
            message=f"{what}: {path}",
            details=details,
        )
