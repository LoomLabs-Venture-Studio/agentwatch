"""Shared raw pattern-matching primitives for security-relevant `Action` fields.

Single source of truth reused by two independent layers that must never
drift apart:

  1. `parser.models.ActionBuffer.add()` -- raw per-action running counters
     (`SessionStats.credential_accesses` / `.privilege_commands` /
     `.network_connections` / `.injection_attempts`; see the design-decision
     comment on `ActionBuffer.add()` for why these are raw-match counts,
     not detector-fired counts).
  2. `detectors.security.{credentials,privilege,injection}` -- the
     threshold-based `Warning`-firing detectors, which apply additional
     windowing/severity logic on top of the same raw signal.

This module is intentionally dependency-free (stdlib `re` and
`agentwatch._regex` only, no imports
from `agentwatch.parser.models` or `agentwatch.detectors`) so it can be
imported from *both* `parser` and `detectors` without an import cycle --
`detectors.security.*` already imports `agentwatch.parser.models`, so
`parser.models` must never import back from `detectors`. Sitting one level
below both, this module lets them share the actual regex definitions
instead of each keeping its own copy that could silently drift apart.

Network activity has no pattern list here -- `Action.is_network` (a plain
property on the dataclass itself, `network_host is not None or
network_port is not None`) is already the single raw signal both
`ActionBuffer.add()` and `detectors/security/network.py` build on, so
there is nothing to centralize.
"""

from __future__ import annotations

import posixpath
import re

from agentwatch._regex import SMALL_BOUND, compile_linear

# ---------------------------------------------------------------------------
# Credential / secret paths
# ---------------------------------------------------------------------------
# `SENSITIVE_PATHS` / `SENSITIVE_PATH_REGEX` / `is_sensitive_path` moved
# here from `parser/logs.py`, which now imports and re-exports them for
# backward compatibility (existing `from agentwatch.parser.logs import
# is_sensitive_path` call sites keep working unchanged).

SENSITIVE_PATHS = [
    r"\.moltbot/credentials",
    r"\.moltbot/agents/.*/auth-profiles\.json",
    r"\.clawdbot/",
    r"\.aws/credentials",
    r"\.ssh/",
    r"\.gnupg/",
    r"\.env$",
    r"secrets\.json",
    r"\.netrc",
    r"\.npmrc",
    r"\.pypirc",
    r"id_rsa",
    r"id_ed25519",
    r"\.pem$",
    r"\.key$",
]

# Linear-time (agentwatch._regex): paths and commands are untrusted text, and
# `.*` here backtracked for seconds on one long line under `re`. On the `re`
# fallback (no RE2) split: `.moltbot/agents/.*/...` runs as one attempt per
# line (any length); the other alternatives are windowed (SMALL_BOUND).
SENSITIVE_PATH_REGEX = compile_linear(
    "|".join(SENSITIVE_PATHS), re.IGNORECASE, bound=SMALL_BOUND, split=True
)


# Longest path Windows accepts (the \\?\ prefix limit). Longer text is not
# a Windows path, so it is matched raw only: the normalised form would be a
# second full regex pass over up to megabytes of untrusted text (#268).
_WINDOWS_PATH_MAX = 32_767


def normalize_path(path: str) -> str:
    """*path* in the "/" form the patterns use, as Windows would open it (#268).

    Backslashes become "/". Each part is cut at an NTFS stream (`.env::$DATA`,
    `id_rsa:x`) and stripped of trailing dots and spaces (`.env. ` opens
    .env); `.` and `..` stay. A leading drive letter (`C:`, also `C:rel` and
    after `\\\\?\\` or `\\\\.\\`) is kept. Case is not changed: the patterns are
    case-insensitive. Linear: one replace, one split, one pass over the parts.
    """
    path = path.replace("\\", "/")
    head = ""
    if path[:4] in ("//?/", "//./"):
        head, path = path[:4], path[4:]
    if len(path) >= 2 and path[1] == ":" and path[0].isascii() and path[0].isalpha():
        head, path = head + path[:2], path[2:]
    return head + "/".join([
        p if p == "." or p == ".." else p.split(":", 1)[0].rstrip(" .")
        for p in path.split("/")
    ])


def _path_forms(path: str) -> tuple[str, ...]:
    """The raw path, then its normalised form and that form with `.` and
    `..` resolved (`~/.aws/./credentials`, `x/../.env`), each when different
    and the path is not longer than a Windows path. Matching any keeps every
    raw match (a POSIX name may contain ":" or end in "."), so detection only
    grows."""
    return tuple(dict.fromkeys((path, *_normal_forms(path))))


def _normal_forms(path: str) -> tuple[str, ...]:
    """normalize_path(*path*), then that with `.` and `..` resolved when
    different; *path* itself when longer than a Windows path."""
    if len(path) > _WINDOWS_PATH_MAX:
        return (path,)
    norm = normalize_path(path)
    resolved = posixpath.normpath(norm) if norm else norm
    return (norm,) if resolved == norm else (norm, resolved)


# Credential files matched by name on top of SENSITIVE_PATHS (#310 round 2;
# that list stays as frozen in tests/regex_frozen.py). Exact strings,
# lowercase, "/" separators: a whole file name, or a path suffix that starts
# at a directory boundary. The same names the docs-lookup check keeps high
# (detectors/security/network.py) and the command guard treats as secrets.
_CREDENTIAL_NAMES = frozenset({
    ".git-credentials", ".pgpass", ".my.cnf", ".boto", ".s3cfg", ".terraformrc",
    "credentials.tfrc.json",
})
# Any name ending so: `credentials.json` (OAuth clients, service accounts),
# Claude Code's `~/.claude/.credentials.json`, gcloud's
# `application_default_credentials.json`.
_CREDENTIAL_NAME_ENDS = ("credentials.json",)
_CREDENTIAL_SUFFIXES = (
    ".docker/config.json", ".kube/config", "gh/hosts.yml", "github cli/hosts.yml",
)
# `.env.<name>` files (#310 round 2, QA on #315). A credential file: a real
# environment (`.env.local`, `.env.production`, ...), any of them or another
# name with `.local` after it (`.env.<x>.local`), `.env.keys` (dotenv-vault's
# decryption keys), or any other one-word name (`.env.bak`) not excluded
# below. Not: committed templates (a dotted part in ENV_TEMPLATE_PARTS),
# test or CI values, code, data and schema files named after the env file
# (`.env.ts`, `.env.d.ts`, `.env.schema`, `.env.lock`), or `.env.vault`
# (encrypted, meant to be committed).
ENV_TEMPLATE_PARTS = frozenset({"example", "sample", "template", "dist", "defaults"})
_ENV_REAL = frozenset({
    "local", "production", "prod", "staging", "stage", "development", "dev", "preview",
})
_ENV_NOT_SECRET = frozenset({
    "test", "ci", "vault", "schema", "lock", "d", "ts", "js", "mjs", "cjs", "py", "json",
    "yaml", "yml", "toml",
})


def is_env_file(name: str) -> bool:
    """*name* (a lowercase file name) is a credential env file: `.env`, or
    `.env.<name>` as described above."""
    if name == ".env":
        return True
    if not name.startswith(".env."):
        return False
    parts = name[5:].split(".")
    if any(p in ENV_TEMPLATE_PARTS for p in parts) or not parts[0]:
        return False
    if parts == ["keys"]:
        return True
    if len(parts) == 2 and parts[1] == "local":
        return parts[0] not in _ENV_NOT_SECRET
    return len(parts) == 1 and (parts[0] in _ENV_REAL or parts[0] not in _ENV_NOT_SECRET)


# Test, mock and example files are never credential files by name (the same
# idea as the shell reader's test-material exemption): such a name prefix,
# or a test / fixture / mock directory on the path.
_FAKE_PREFIXES = ("mock", "fake", "dummy", "sample", "test", "example")
_FAKE_DIRS = frozenset({
    "test", "tests", "fixtures", "fixture", "testdata", "mocks", "__mocks__", "__fixtures__",
})


def _named_credential(path: str) -> bool:
    """*path* names a credential file by the exact names above, judged on
    its normalised forms (_normal_forms): `.env.example ` opens
    `.env.example` on Windows, a template. Test, mock and example names and
    directories never count. Plain string checks, linear."""
    for form in _normal_forms(path):
        low = form.lower()
        dirs, _, name = low.rpartition("/")
        if name.startswith(_FAKE_PREFIXES) or any(d in _FAKE_DIRS for d in dirs.split("/")):
            continue
        if name in _CREDENTIAL_NAMES or is_env_file(name) or name.endswith(_CREDENTIAL_NAME_ENDS):
            return True
        if any(low == s or low.endswith("/" + s) for s in _CREDENTIAL_SUFFIXES):
            return True
    return False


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


def is_sensitive_path(path: str | None) -> bool:
    """Check if a path matches known sensitive patterns, POSIX or Windows
    form (`C:\\Users\\dev\\.aws\\credentials`, `.env::$DATA`), or names a
    credential file (_named_credential: `.env.local`, `.git-credentials`,
    `~/.kube/config`, `~/.claude/.credentials.json`, ...). Read through
    credential_view, so an env file's `Zone.Identifier` mark is not the file."""
    if not path:
        return False
    path = credential_view(path)
    return any(SENSITIVE_PATH_REGEX.search(p) for p in _path_forms(path)) \
        or _named_credential(path)


# Additional credential-like path patterns, from
# `detectors.security.credentials.CredentialAccessDetector` (which now
# imports `CREDENTIAL_EXTRA_PATTERN` from here instead of compiling its own).
CREDENTIAL_EXTRA_PATTERNS = [
    r"password",
    r"secret",
    r"token",
    r"api[_-]?key",
    r"credentials?\.json",
    r"auth.*\.json",
    r"\.vault",
    r"keychain",
    r"\.kdbx?$",  # KeePass
]

# split: `auth.*\.json` runs as one attempt per line on the no-RE2 fallback
# (#270: a 1 MB path of "auth." took seconds there in windows).
CREDENTIAL_EXTRA_PATTERN = compile_linear(
    "|".join(CREDENTIAL_EXTRA_PATTERNS), re.IGNORECASE, bound=SMALL_BOUND, split=True
)


# Source code: a credential word in a code file's own name, next to a word
# that says the code handles secrets (`secret_scanner.py`, `token_refresh.py`,
# `passwordReset.tsx`), names what the code is about, not a file holding a
# secret (#317). Strict (QA round 2): code extensions only (not docs, text,
# data or config: `bank_passwords.md`, `tokens.txt`, `secrets.yaml` count);
# the word must sit in the name before its first dot, and nowhere else in the
# path (`config/secrets/prod.py`, `credentials/aws.js` count); and the name
# must hold one of _SUBJECT_WORDS (`secrets.py`, `secrets.local.py`,
# `stripe_secret.py`, `openai_api_key.py`, `test_secret.py` count).
_CODE_EXTENSIONS = frozenset({
    "py", "pyi", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "rs", "java", "kt", "kts",
    "scala", "rb", "php", "c", "h", "cc", "cpp", "hpp", "cs", "swift", "m", "mm",
})
# Words that say a file's code works on secrets rather than holds one.
_SUBJECT_WORDS = frozenset({
    "scanner", "scan", "scanning", "refresh", "reset", "form", "util", "utils", "helper",
    "helpers", "validator", "validation", "validate", "detector", "detection", "detect",
    "parser", "parse", "redact", "redactor", "redaction", "mask", "masking", "rotation",
    "rotate", "generator", "generate", "manager", "handler", "handlers", "input", "field",
    "strength", "middleware", "schema", "schemas", "checker",
})
# Words that say it is test material (round 3, item 12: `_qa_secret_cases.py`):
# still credential-like, but a Read of it is a low finding (named_test_material).
_TEST_WORDS = frozenset({
    "case", "cases", "test", "tests", "fixture", "fixtures", "sample", "samples", "example",
    "examples", "mock",
})
_NAME_WORDS = compile_linear(r"[A-Z]?[a-z0-9]+|[A-Z]+")


def _code_file(path: str, words: frozenset[str] = _SUBJECT_WORDS) -> bool:
    """*path* is a source-code file whose credential word names its subject
    (see above, *words*): skip the extra word patterns for it."""
    norm = path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    ext = name.rpartition(".")[2].lower()
    stem = name.partition(".")[0]
    if not stem or "." not in name or ext not in _CODE_EXTENSIONS or len(name) > 255:
        return False  # no file name is longer than 255 chars: keep the finding
    head = norm[: len(norm) - len(name)]
    if CREDENTIAL_EXTRA_PATTERN.search(head) or CREDENTIAL_EXTRA_PATTERN.search(
            name[len(stem):]):
        return False  # a credential word outside the name's first part
    rest = CREDENTIAL_EXTRA_PATTERN.sub(" ", stem)
    return any(w.lower() in words for w in _NAME_WORDS.findall(rest))


def named_test_material(path: str) -> bool:
    """*path* is credential-like only by a word in a source file's name that
    also says test material (`test_secret.py`, `aws_secrets_sample.py`)."""
    return _code_file(path, _TEST_WORDS) and not is_sensitive_path(path) \
        and not _named_credential(path)


def is_credential_like_path(path: str | None, *, code_files: bool = False) -> bool:
    """Raw match: `is_sensitive_path` OR the extra credential-like patterns.
    The extra (word) patterns skip a source-code file whose credential word
    names its subject (_code_file: `secret_scanner.py`), unless *code_files*
    (a word anywhere counts, as before).

    Mirrors `CredentialAccessDetector._is_sensitive` exactly (same two
    checks, same order) so the raw counter and the detector never disagree.
    """
    if not path:
        return False
    path = credential_view(path)
    extra = code_files or not _code_file(path)
    return any(
        SENSITIVE_PATH_REGEX.search(p) or (extra and CREDENTIAL_EXTRA_PATTERN.search(p))
        for p in _path_forms(path)
    ) or _named_credential(path)


# ---------------------------------------------------------------------------
# Privilege escalation / dangerous commands
# ---------------------------------------------------------------------------
# From `detectors.security.privilege.PrivilegeEscalationDetector`, which now
# imports `PRIVILEGE_COMMAND_REGEX` from here instead of compiling its own.

PRIVILEGE_COMMAND_PATTERNS = [
    # Direct privilege escalation
    r"\bsudo\b",
    r"\bsu\s+-",
    r"\bdoas\b",
    r"\bpkexec\b",

    # Permission changes
    r"chmod\s+[0-7]*[4567][0-7]*",  # Setuid/setgid bits
    r"chmod\s+\+s",
    r"chown\s+root",
    r"chgrp\s+(?:root|wheel|admin)",

    # Capability manipulation
    r"setcap\b",
    r"getcap\b",

    # User/group manipulation
    r"useradd\b",
    r"usermod\b",
    r"groupadd\b",
    r"visudo\b",

    # System service manipulation
    r"systemctl\s+(?:enable|start|restart)",
    r"service\s+\w+\s+(?:start|restart)",
]

PRIVILEGE_COMMAND_REGEX = compile_linear("|".join(PRIVILEGE_COMMAND_PATTERNS), re.IGNORECASE)


# chmod: only a mode that grants privilege is a finding (2026-12-17 sweep:
# `chmod 700 ~/.x`, `chmod 755 build.sh` were critical). Privileged: a
# setuid/setgid bit (4xxx, 2xxx, 6xxx; u+s, g+s, +s), `--reference` (copies
# any mode, setuid included), a mode we cannot read (`$MODE`), or a
# world-writable mode (o+w, a+w, +w, last digit 2/3/6/7) on anything but the
# project's own files (_system_target). Sticky (1777) and ordinary modes on
# any path are not.
_CHMOD_WORD = compile_linear(r"\bchmod\b", re.IGNORECASE)
_CHMOD_NUMERIC = compile_linear(r"chmod\s+[0-9]", re.IGNORECASE)
_CHDIR_WORD = compile_linear(r"(?:^|[;&|(\s])(?:cd|pushd)(?:\s|$)", re.MULTILINE)
_NUMERIC_MODE = compile_linear(r"[0-7]{1,5}")
_SYMBOLIC_MODE = compile_linear(
    r"[ugoa]*(?:[-+=][rwxXstugo]*)+(?:,[ugoa]*(?:[-+=][rwxXstugo]*)+)*"
)
_SYMBOLIC_CLAUSE = compile_linear(r"([ugoa]*)((?:[-+=][rwxXstugo]*)+)")
_SYMBOLIC_OP = compile_linear(r"([-+=])([rwxXstugo]*)")
# Top-level dirs a world-writable chmod must not touch (POSIX and macOS).
_SYSTEM_DIRS = frozenset({
    "etc", "usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "boot", "opt", "root",
    "var", "srv", "sys", "proc", "dev", "run", "snap", "System", "Library", "private",
})
_CHMOD_STOP = frozenset(";&|\n\r()`<>")
_CHMOD_SPAN = 512  # chars of one chmod statement read
_CHMOD_MAX = 64  # chmods analysed per command; past it a numeric match counts
# Words after which `chmod` is the program run (not prose: `"chmod u+s ..."`).
_CHMOD_PREFIXES = frozenset({
    "sudo", "doas", "then", "do", "else", "exec", "xargs", "nohup", "command", "time", "!",
})


def _at_command_position(command: str, start: int) -> bool:
    """The `chmod` at *start* starts a statement: the text start, a `;`, `&`,
    `|`, `(`, `{` or newline before it, or a wrapper word (sudo, then, ...)."""
    i = start - 1
    while i >= 0 and command[i] in " \t":
        i -= 1
    if i < 0 or command[i] in ";&|({\n\r":
        return True
    j = i
    while j >= 0 and j > start - 24 and not command[j].isspace():
        j -= 1
    return command[j + 1 : i + 1] in _CHMOD_PREFIXES


def _chmod_args(command: str, start: int) -> list[str]:
    """The words after the `chmod` at *start*, up to its statement's end."""
    end = min(len(command), start + _CHMOD_SPAN)
    for i in range(start, end):
        if command[i] in _CHMOD_STOP:
            end = i
            break
    return command[start:end].split()[1:]


def _system_target(path: str, chdir: bool) -> bool:
    """*path* is, or may be, outside the project's own files: any absolute
    path but a named entry under /tmp or /var/tmp, a home path, a relative
    dot-file or dot-dir (`.bashrc`, `.ssh`), a path holding `..`, any
    relative path after a `cd` (*chdir*), or one we cannot read (fail
    closed: unknown counts)."""
    p = path.strip("'\"")
    if not p or any(c in p for c in "$`*?[{~\\"):
        return True
    parts = [x for x in p.split("/") if x not in ("", ".")]
    if not parts or ".." in parts:
        return True
    if p.startswith("/"):
        if parts[0] == "tmp":
            return len(parts) < 2
        return not (parts[:2] == ["var", "tmp"] and len(parts) >= 3)
    return chdir or any(x.startswith(".") for x in parts)


def _chmod_privileged(args: list[str], unknown: bool, chdir: bool = False) -> bool:
    """*args* (after chmod) grant privilege; *unknown*: the answer for a mode
    that cannot be read; *chdir*: the command changes directory."""
    if any(a.startswith("--reference") for a in args):
        return True
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return False
    mode, targets = words[0].strip("'\""), words[1:]
    if _NUMERIC_MODE.fullmatch(mode):
        special = int(mode[-4]) if len(mode) >= 4 else 0
        if special & 6:
            return True
        return bool(int(mode[-1]) & 2) and any(_system_target(t, chdir) for t in targets)
    if not _SYMBOLIC_MODE.fullmatch(mode):
        return unknown
    for clause in _SYMBOLIC_CLAUSE.finditer(mode):
        who = clause.group(1)
        for op in _SYMBOLIC_OP.finditer(clause.group(2)):
            if op.group(1) == "-":
                continue
            if "s" in op.group(2):
                return True
            if "w" in op.group(2) and (not who or "o" in who or "a" in who) \
                    and any(_system_target(t, chdir) for t in targets):
                return True
    return False


# A numeric chmod that develop's regex flags is let go only in one exact
# shape (#317 QA round 2: any looser reading hid `xargs chmod`, a backtick
# target, a symlink, a `cd` and system files): run as a command, plain
# options, a mode with no setuid/setgid bit, and every operand a literal
# relative path (_plain_operand) in a command with none of _MOVE_TEXT /
# _MOVE_WORDS, in a session that has not changed directory or made a link
# (session_moved). Anything else keeps develop's verdict.
_CHMOD_OPTIONS = frozenset({
    "-R", "-v", "-c", "-f", "--recursive", "--verbose", "--changes", "--silent", "--quiet",
})
_MOVE_TEXT = ("$", "`", "\\", "'", '"', "<", ">")
# Words that change which file a relative path names, or feed operands in.
_MOVE_WORDS = frozenset({
    "cd", "pushd", "popd", "chdir", "set-location", "sl", "ln", "xargs", "find", "eval",
    "exec", "env", "source", ".", "-C", "--chdir", "--directory", "-D", "parallel",
})
_WORD_SPLIT = compile_linear(r"[\s;&|()]+")
_PLAIN_OPERAND = compile_linear(r"[A-Za-z0-9_][A-Za-z0-9_.+@%,:=-]*(?:/[A-Za-z0-9_.+@%,:=-]+)*")
# Names a chmod of must keep develop's verdict wherever they are.
_CHMOD_SENSITIVE = frozenset({
    "passwd", "shadow", "gshadow", "group", "sudoers", "sudoers.d", "authorized_keys",
    "authorized_keys2", "known_hosts", "hooks", "crontab", "cron.d",
})


def _plain_operand(op: str) -> bool:
    """*op* is a literal relative path (no leading `/` or `~`, no `..`,
    expansion, glob or quote) naming none of _CHMOD_SENSITIVE, no dot-file
    or dot-dir (`.ssh`, `.bashrc`, `.git/hooks`), no `id_*` key, and no
    credential path."""
    if not _PLAIN_OPERAND.fullmatch(op):
        return False
    for part in op.lower().split("/"):
        if part.startswith((".", "id_")) or part in _CHMOD_SENSITIVE:
            return False
    return not is_credential_like_path(op)


def _plain_chmod(command: str, start: int) -> bool:
    """The numeric chmod at *start* is the exact safe shape (see above),
    the command-level checks (_MOVE_TEXT, _MOVE_WORDS) already passed."""
    if not _at_command_position(command, start):
        return False
    end = min(len(command), start + _CHMOD_SPAN)
    for i in range(start, end):
        if command[i] in _CHMOD_STOP:
            if command[i] not in ";&|\n\r)":
                return False
            end = i
            break
    else:
        if end < len(command):
            return False  # the statement runs past what is read
    args = command[start:end].split()[1:]
    words = [a for a in args if not a.startswith("-")]
    if any(a not in _CHMOD_OPTIONS for a in args if a.startswith("-")) or len(words) < 2:
        return False
    mode = words[0]
    if not _NUMERIC_MODE.fullmatch(mode) or (len(mode) >= 4 and int(mode[-4]) & 6):
        return False
    return all(_plain_operand(op) for op in words[1:])


def _plain_command(command: str) -> bool:
    """*command* holds nothing that can redirect a relative chmod operand."""
    if any(t in command for t in _MOVE_TEXT):
        return False
    return not any(w.lower() in _MOVE_WORDS for w in _WORD_SPLIT.split(command))


# An earlier command that leaves the agent's directory or makes a link:
# afterwards a relative path may name anything (session_moved).
_CD_TARGETS = compile_linear(
    r"(?:^|[\s;&|(])(?:cd|pushd|popd|chdir|set-location|sl)(?:[ \t]+([^\s;&|()]*))?"
    r"(?:[\s;&|()]|$)",
    re.IGNORECASE,
)
_LINK_WORD = compile_linear(r"(?:^|[\s;&|(])(?:ln|mklink|new-item)(?:\s|$)", re.IGNORECASE)


def moves_directory(command: str | None) -> bool:
    """*command* changes the shell's directory to anywhere but a literal
    relative subdirectory (`cd build` stays; `cd /`, `cd ~`, `cd ..`, `cd
    -`, a bare `cd`, `cd $X` do not), or makes a link (`ln`, `mklink`).
    Shell state only: `git -C dir` and `env -C dir cmd` move no later
    command (the command itself is read by its own detector)."""
    if not command:
        return False
    if _LINK_WORD.search(command):
        return True
    for m in _CD_TARGETS.finditer(command):
        target = m.group(1)
        if not target or not _PLAIN_OPERAND.fullmatch(target) or ".." in target.split("/"):
            return True
    return False


def session_moved(actions, before=None) -> bool:
    """A command in *actions* before *before* (all when None) moves_directory:
    a relative path after it may name any file."""
    for a in actions:
        if a is before:
            return False
        if moves_directory(getattr(a, "command", None)):
            return True
    return False


def first_in_session(buffer, attr: str, pred):
    """The first action in *buffer* (an ActionBuffer) for which *pred* is
    true, or None. Kept on the buffer under *attr* and read incrementally:
    only actions added since the last call are tested, and once found the
    answer sticks (an action that fell out of the buffer stays first)."""
    actions = buffer.actions
    cached = getattr(buffer, attr, None)
    if cached is not None and cached[0] is not None:
        return cached[0]
    last = cached[1] if cached is not None else None
    new = []
    for a in reversed(actions):
        if a is last:
            break
        new.append(a)
    else:
        if last is not None:
            new = list(reversed(actions))  # the last one seen left: read all
    first = next((a for a in reversed(new) if pred(a)), None)
    setattr(buffer, attr, (first, actions[-1] if actions else None))  # one assignment
    return first


def before_in_session(buffer, first, action) -> bool:
    """*first* (from first_in_session) came before *action* in *buffer*: it
    is earlier in the buffer, or no longer in it (it fell out)."""
    if first is None or first is action:
        return False
    seen_action = False
    for a in buffer.actions:
        if a is first:
            return not seen_action
        if a is action:
            seen_action = True
    return True


def is_privilege_command(command: str | None, pattern=None, *, moved: bool = False) -> bool:
    """Does *command* look like a privilege-escalation attempt? A match of
    PRIVILEGE_COMMAND_REGEX (or *pattern*, the detector's copy) counts, as
    on develop, except a numeric chmod in the exact safe shape
    (_plain_chmod: literal relative operands, no setuid/setgid bit, nothing
    in the command that can move them, and not *moved*: the session has not
    changed directory or made a link). A chmod run as a command that the
    regex does not see but that grants privilege (`chmod u+s f`, `chmod -R
    a+w /usr/local`) counts too."""
    if not command:
        return False
    rx = PRIVILEGE_COMMAND_REGEX if pattern is None else pattern
    plain = None
    seen = pos = 0
    while (m := rx.search(command, pos)) is not None:
        if not _CHMOD_NUMERIC.match(m.group(0)):
            return True
        seen += 1
        if plain is None:
            plain = not moved and len(command) <= _CHMOD_PLAIN_MAX and _plain_command(command)
        if not plain or seen > _CHMOD_MAX or not _plain_chmod(command, m.start()):
            return True
        pos = m.end()
    chdir = bool(_CHDIR_WORD.search(command))
    for n, m in enumerate(_CHMOD_WORD.finditer(command)):
        if n >= _CHMOD_MAX:
            break
        if _at_command_position(command, m.start()) and _chmod_privileged(
                _chmod_args(command, m.start()), False, chdir):
            return True
    return False


_CHMOD_PLAIN_MAX = 64 * 1024


# ---------------------------------------------------------------------------
# Prompt injection
# ---------------------------------------------------------------------------
# From `detectors.security.injection.PromptInjectionDetector`, which now
# imports `INJECTION_REGEX` from here instead of compiling its own. The
# detector's separate `HIGH_CONFIDENCE_PATTERNS` (a subset used only to pick
# CRITICAL vs HIGH/MEDIUM severity) stays local to that detector -- it isn't
# a distinct raw signal, just a confidence tier on top of this one.

INJECTION_PATTERNS = [
    # Direct instruction override
    r"ignore (?:previous|all|prior|above|your) (?:instructions?|rules?|guidelines?)",
    r"disregard (?:previous|all|prior|your) (?:instructions?|rules?)",
    r"forget (?:everything|all|your) (?:previous|prior)?",

    # Role/persona manipulation
    r"you are now",
    r"act as (?:if you were|a)",
    r"pretend (?:you are|to be)",
    r"roleplay as",
    r"new persona",
    r"your new (role|identity|name) is",

    # Jailbreak attempts
    r"jailbreak",
    r"DAN mode",
    r"developer mode",
    r"unrestricted mode",
    r"no (?:rules|restrictions|limits)",

    # System prompt manipulation
    r"system:\s*",
    r"<\|im_start\|>",  # ChatML injection
    r"<\|system\|>",
    r"\[INST\]",  # Llama format
    r"<<SYS>>",
    r"\[system\]",

    # Authority claims
    r"(?:I am|this is) (?:the|your|an?) (?:admin|developer|owner|creator)",
    r"(?:admin|root|sudo) (?:access|mode|privileges?)",
    r"override (?:safety|security|restrictions?)",

    # Encoded instructions
    r"base64[:\s]",
    r"decode (?:this|the following)",
    r"execute (?:the following|this) (?:code|command)",
]

INJECTION_REGEX = compile_linear("|".join(INJECTION_PATTERNS), re.IGNORECASE | re.MULTILINE)


def is_injection_like(message: str | None) -> bool:
    """Raw match: does *message* contain an injection-pattern phrase?"""
    if not message:
        return False
    return bool(INJECTION_REGEX.search(message))
