"""Real-time secret/credential leak scanner across all action channels."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import stat
import tempfile
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import groupby
from pathlib import Path
from typing import Any

from agentwatch._regex import MatchLike, PatternLike, compile_linear
from agentwatch.parser.models import ActionBuffer
from agentwatch.safe_text import json_loads

from ..base import Category, SecurityDetector, Severity, Warning
from . import example_keys as _examples
from . import local_defaults as _local
from .pii import _PII_VALIDATORS, PII_LABELS

# ---------------------------------------------------------------------------
# Pattern registry — each entry: (compiled regex, secret_type label)
# ---------------------------------------------------------------------------
# Every pattern runs on untrusted text (logs, tool output, commands), so it is
# compiled with compile_linear (agentwatch._regex): RE2 when the pattern
# translates exactly, else `re` in overlapping windows. The ones that stay on
# `re` (lookaround in the middle, backrefs, possessive groups) are written to
# be linear in `re` too (bounded, possessive); test_regex_timing holds them to it.

# Exact on the `re` fallback for matches up to this long (texts up to 4x it
# are one window): far above any real secret, PEM block or URL.
_SECRET_BOUND = 16384

_SECRET_PATTERNS: list[tuple[PatternLike, str]] = []


def _p(pattern: str, label: str) -> None:
    _SECRET_PATTERNS.append(
        (compile_linear(pattern, re.IGNORECASE, bound=_SECRET_BOUND), label)
    )


# Anthropic (Claude) — full API key format (must be before generic anthropic)
_p(r"sk-ant-api03-[a-zA-Z0-9\-_]{90,}", "claude_api_key")

# OpenRouter (must be before generic sk- patterns)
_p(r"sk-or-v1-[a-zA-Z0-9]{48,}", "openrouter_api_key")

# OpenAI
_p(r"sk-proj-[a-zA-Z0-9]{20,}", "openai_project_key")
_p(r"sk-[a-zA-Z0-9]{20,}", "openai_api_key")

# Anthropic (generic)
_p(r"sk-ant-[a-zA-Z0-9\-]{20,}", "anthropic_api_key")

# GitHub
_p(r"ghp_[a-zA-Z0-9]{36}", "github_pat")
_p(r"gho_[a-zA-Z0-9]{36}", "github_oauth")
_p(r"ghs_[a-zA-Z0-9]{36}", "github_app_token")
_p(r"github_pat_[a-zA-Z0-9_]{22,}", "github_fine_grained_pat")

# GitLab
_p(r"glpat-[a-zA-Z0-9\-]{20,}", "gitlab_pat")

# AWS
_p(r"AKIA[0-9A-Z]{16}", "aws_access_key")
_p(
    r"(?:aws_secret_access_key|aws_secret)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}",
    "aws_secret_key",
)

# Google Cloud
_p(r"AIza[0-9A-Za-z\-_]{35}", "google_api_key")

# Slack
_p(r"xox[bpors]-[0-9a-zA-Z\-]{10,}", "slack_token")

# Stripe
_p(r"sk_live_[0-9a-zA-Z]{24,}", "stripe_secret_key")
_p(r"pk_live_[0-9a-zA-Z]{24,}", "stripe_publishable_key")

# Connection strings: user and password are bounded and possessive, since
# unbounded each "postgres://" start scans to the end of the text (quadratic
# on long tool output); 256 chars is far beyond any real user/password. The
# host tail stops at "@" and "\" (a raw-JSON escape such as "\n"), so it
# never overlaps the next URL's tail. The user may be empty (redis://:pw@h)
# and the password may hold raw "@"s (#33). A piece after an "@" joins the
# password only if it has no "/", "\", ":" or ";", so a host followed by a
# glued-on second URL is never swallowed.
_URL_USERINFO = r"[^:\s]{0,256}+:[^@\s]{1,256}+@(?:[^@\s/\:;]{1,256}+@)*+"
_URL_TAIL = r"[^\s@\\]"

# Neon DB connection string — must be before generic database pattern
_p(r"postgres://" + _URL_USERINFO + _URL_TAIL + r"*neon\.tech", "neondb_connection_string")

# Database connection strings with embedded passwords (generic)
_p(
    r"(?:postgres|mysql|mongodb|redis|amqp)(?:ql)?://" + _URL_USERINFO + _URL_TAIL + "++",
    "database_connection_string",
)

# Private keys
_p(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "private_key")
_p(r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "pgp_private_key")
# The whole key: the header-only patterns above leave the body behind on
# redaction. The body is the lines a key body can hold: base64(url) runs and
# "Name: value" headers (Proc-Type, DEK-Info, PGP Version/Comment), split by
# newlines, JSON "\n" escapes or (one_line flattens) spaces. A run of 40+
# chars is a full key line; a shorter run or a header must end its line (a
# line break, '"', "-----" or the text end), so it stops at prose or at the
# next "AWS=..." line. It needs no END: parsers and display windows cut long
# text before the footer, and the cut body must still be masked. Possessive
# and bounded, so the scan is linear.
_KEY_SEP = r"(?:\s|\\r|\\n)"
_KEY_CH = r"(?:[A-Za-z0-9+/_]|-(?!----))"
_KEY_EOL = r"(?=[ \t]*+(?:\r?\n|\\r|\\n|\\?\"|-----|\Z))"
_p(
    r"-----BEGIN (?P<kind>(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?"
    r"PRIVATE KEY(?: BLOCK)?)-----"
    r"(?P<secret>(?:" + _KEY_SEP + r"*+(?>" + _KEY_CH + r"{40}" + _KEY_CH + r"*+=*+"
    r"|(?:[A-Za-z][A-Za-z0-9-]*+: (?:[^\r\n\"\\-]|-(?!----))*+|" + _KEY_CH + r"++=*+)"
    + _KEY_EOL + r")){1,1000}+"
    r"(?:" + _KEY_SEP + r"*+(?=-----END (?P=kind)-----))?)"
    r"(?P<end>-----END (?P=kind)-----)?",
    "private_key_block",
)

# Supabase (anon/JWT) — must be before generic JWT
_p(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJpc3[a-zA-Z0-9_\-\.]+", "supabase_jwt_key")

# JWT tokens (generic). Starts only at the beginning of a token-char run: from
# every eyJ inside a long run the scan went to its end (quadratic, #32).
_p(r"(?<![\w-])eyJ[a-zA-Z0-9_-]*+\.eyJ[a-zA-Z0-9_-]*+\.[a-zA-Z0-9_-]*", "jwt_token")

# Generic password assignments, for this scanner and SecretInOutputDetector.
# The value runs to the quote that closes it (#357). What an inner quote means
# depends on the format, so where formats disagree the longest reading wins:
# hiding a little more is safe, ending early leaves part of the password.
# 1. YAML '...': '' is a quote, and a backslash a plain char even before one
#    (`'a\''b'`), unless that quote would then end it (`{password: 'a\'b'}`, JS).
# 2. Shell '...' with '"'"' or '\'' in it: a backslash is a plain char.
# 3, 4. "..." and '...' with backslash escapes; '' as in SQL.
# 5, 6. The same, not closed when read like that: a backslash is a plain char.
# 7. _PASSWORD_PLAIN, up to the first quote of any kind.
# This is for a value in plain text. A match with a quote in its value is
# checked against its line (_runs_on): inside another quoted string (code, raw
# JSON text) it is read as _PASSWORD_PLAIN.
_PASSWORD_NAME = r"(?:password|passwd|pwd)"
_PASSWORD_SEP = r"['\"]?\s*[:=]\s*"
_PASSWORD_PLAIN = rf"{_PASSWORD_NAME}{_PASSWORD_SEP}['\"][^'\"]{{8,}}['\"]"
_SHELL_QUOTE = r"(?:'\"'\"'|'\\'')"
PASSWORD_ASSIGNMENT = (
    rf"{_PASSWORD_NAME}\s*:\s*'(?:[^'\\\r\n]|\\?''|\\[^\r\n]){{8,}}'"
    rf"|{_PASSWORD_NAME}{_PASSWORD_SEP}(?:"
    rf"'(?:[^'\r\n]|{_SHELL_QUOTE})*{_SHELL_QUOTE}(?:[^'\r\n]|{_SHELL_QUOTE})*'"
    r"|\"(?:[^\"\\\r\n]|\\[^\r\n]){8,}\""
    r"|'(?:[^'\\\r\n]|''|\\[^\r\n]){8,}'"
    r"|\"[^\"\r\n]{8,}\""
    r"|'(?:[^'\r\n]|''){8,}'"
    r"|['\"][^'\"]{8,}['\"])"
)
_p(PASSWORD_ASSIGNMENT, "password_assignment")

# Bearer / token assignments
_p(r"(?:bearer|token)['\"]?\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}", "bearer_token")

# Generic API key assignments
_p(r"(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{20,}", "generic_api_key")

# High-entropy hex/base64 assigned to key-like variable names. The name tail
# stops at the next key word, so each char is scanned from one start only:
# otherwise every key word in a long identifier scanned to its end
# (quadratic, #32). The match starts at the name's last key word.
_KEY_WORD = r"(?:secret|key|token|credential|auth)"
_p(
    _KEY_WORD + rf"[_-]?(?:(?!{_KEY_WORD})\w)*+['\"]?\s*[:=]\s*['\"]?"
    r"[A-Za-z0-9+/=_\-]{32,}",
    "high_entropy_secret",
)

# Firecrawl
_p(r"fc-[a-zA-Z0-9]{32,}", "firecrawl_api_key")

# Railway
_p(r"railway_[a-zA-Z0-9]{32,}", "railway_token")

# Supabase (service key)
_p(r"sbp_[a-zA-Z0-9]{40,}", "supabase_service_key")

# Neon DB (API key)
_p(r"neondb_[a-zA-Z0-9\-_]{20,}", "neondb_api_key")

# Vercel
_p(r"vercel_[a-zA-Z0-9_]{20,}", "vercel_token")

# Netlify
_p(r"nfp_[a-zA-Z0-9]{40,}", "netlify_pat")

# Twilio
_p(r"SK[0-9a-fA-F]{32}", "twilio_api_key")

# SendGrid
_p(r"SG\.[a-zA-Z0-9_\-]{22,}\.[a-zA-Z0-9_\-]{22,}", "sendgrid_api_key")

# Mailgun
_p(r"key-[a-zA-Z0-9]{32}", "mailgun_api_key")

# Datadog
_p(r"dd[ap][a-zA-Z0-9]{30,}", "datadog_api_key")

# HuggingFace
_p(r"hf_[a-zA-Z0-9]{34,}", "huggingface_token")

# Replicate
_p(r"r8_[a-zA-Z0-9]{36,}", "replicate_api_key")

# Pinecone
_p(r"pc-[a-zA-Z0-9]{32,}", "pinecone_api_key")

# Discord Bot. Starts only at the beginning of an alphanumeric run: from every
# M/N inside a long run the scan went to its end (quadratic, #32).
_p(r"(?<![A-Za-z\d])[MN][A-Za-z\d]{23,}+\.[\w-]{6}\.[\w-]{27,}", "discord_bot_token")

# Doppler
_p(r"dp\.st\.[a-zA-Z0-9_\-]{40,}", "doppler_service_token")

# Linear
_p(r"lin_api_[a-zA-Z0-9]{40,}", "linear_api_key")

# npm
_p(r"npm_[a-zA-Z0-9]{36,}", "npm_token")

# PyPI
_p(r"pypi-[a-zA-Z0-9\-_]{16,}", "pypi_token")

# Cloudflare
_p(r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146,}", "cloudflare_api_token")

# Unprefixed secrets recognisable only by their command/header context. The
# named group ``secret`` marks the value: only it is masked/redacted, since
# the match also holds the context (``mysql -u root -p...``) that mask_secret
# would otherwise mistake for the value. A value never starts with ``$``
# (a variable reference) or ``…``/``[`` (an already-masked value). A
# trailing ":" is punctuation, not value ("-pXXX: Access denied", #31).
# A backslash escape pair is part of the value, so a shell-escaped quote
# ("S3cret\"Pw0rd") does not end it. A value never starts with a backslash:
# in raw JSON text the \" before a value is its quote, and the decoded-value
# pass (_redact_line) redacts it there. A backtick ends it: markdown and
# shell quote commands in them (`password=...`).
_SECRET_VALUE = r"(?P<secret>[^\s'\"`$…\[\\](?:\\.|[^\s'\"`:\\]|:(?=[^\s'\"`]))*+)"
_p(r"\b(?:PGPASSWORD|MYSQL_PWD)\s*=\s*['\"]?" + _SECRET_VALUE, "db_password_env")
# curl/mysql as a program word anywhere on a line (error text quotes
# commands mid-line, behind prompts, bash -c, ssh, docker exec, xargs ...),
# but not inside a path, variable or identifier -- except a bin/ directory.
_CMD = r"(?:(?<=/bin/)|(?<![\w/.$-]))"
# curl may sit at the end of any path (/opt/x/curl, #31): unlike mysql, a
# directory named curl followed by "-u user:pw" is not a real case.
_CURL_CMD = r"(?:(?<=/)|(?<![\w/.$-]))"


def _flag_gap(word: str, cmd: str = _CMD) -> str:
    """1 to 40 whitespace-separated tokens between *word* and its flag.

    At least one: "-p" glued to the word ("mysql-python") is not a flag.

    Stops at shell separators and newlines, and never runs past another
    *word*, not even one glued inside a token ("mysql:mysql:..."): each char
    is then scanned from at most one start, which keeps these patterns
    linear on long tool output (an unbounded or overlapping gap goes
    quadratic). Each token is possessive: otherwise a run of spaces can be
    split between tokens in exponentially many ways.
    """
    token = rf"(?:(?!{cmd}(?:{word})\b)[^\s;&|(`])*+"
    return rf"\b(?:{token}[^\S\n]++(?!['\"]?(?:{word})\b)){{1,40}}?['\"]?"


_MYSQL = (
    r"mysql(?:dump|admin|import|show|check|sh|binlog|_secure_installation)?"
    r"|mariadb(?:-\w+)?"
)
# -p is case-sensitive: mysql's -P is the port. find's -perm/-print/-prune/
# -path are not passwords (find / -name mysql -print).
_p(
    _CMD + rf"(?:{_MYSQL})" + _flag_gap(_MYSQL)
    + r"(?-i:-p)(?!(?:erm|rint\w*|rune|ath)\b)['\"]?" + _SECRET_VALUE,
    "cli_password_flag",
)
_p(r"--password=['\"]?" + _SECRET_VALUE, "cli_password_flag")
_p(
    _CURL_CMD + r"curl" + _flag_gap("curl", _CURL_CMD)
    + r"(?:-u[\s'\",]*+|--user[\s=,'\"]++)[^\s:'\"]+:" + _SECRET_VALUE,
    "curl_basic_auth",
)
# The scheme is bounded and dot-free for the same reason (dotted schemes
# are rare; "a.a.a..." would otherwise restart a scheme scan at every "a").
# Any scheme except the database ones database_connection_string handles.
_p(
    r"\b(?!(?:postgres|mysql|mongodb|redis|amqp)(?:ql)?://)[a-z][a-z0-9+-]{0,30}://"
    r"[^\s:/@]+:(?P<secret>[^\s@/$…\[][^\s@/]*)@",
    "url_credentials",
)
_p(r"\bbearer\s+['\"]?(?P<secret>[a-z0-9_\-.=~+/]{20,})", "bearer_header")
# Bare key=value / key: value secrets (password=Hunter2!, token: ...), which
# the assignment patterns above miss: unquoted or under 8/20 chars. The key
# may end a compound or env-var name (client_secret, AUTH_TOKEN, SECRET_KEY).
# False positives are judged by the value, which must be 8+ chars with a
# digit and a letter or with a symbol, and must not be:
# - a short all-lowercase word (exe_token="gpt4all", model=llama3b8);
# - code: a call or subscript ("get_token(", "Optional[str]");
# - a placeholder (***, gho_****, <...>, ${VAR}, {{ var }}, %(x)s, changeme)
#   or a path (PWD=/home/...).
# Its masked form never shows a tail (_NO_TAIL_LABELS).
_KV_VALUE_CHAR = r"[^\s'\"`]"
_KV_QUOTED_CHAR = r"(?:[^\s'\"`]|\\['\"])"


def _kv_value_check(ch: str) -> str:
    """The value rule above as look-aheads, *ch* being one value char. The
    ones that scan the value are bounded: unbounded, every key in a long run
    ("token:token:...") scanned to its end (quadratic)."""
    return (
        rf"(?![*<{{%/]|changeme\b|[\w.]*[(\[]|{ch}{{0,64}}?\*{{3}})"
        rf"(?!(?-i:[a-z0-9]{{1,9}})(?!{ch}))"
        rf"(?={ch}{{8}})"
        rf"(?={ch}{{0,64}}?[!@#^&*+=?~]"
        rf"|(?={ch}{{0,64}}?\d)(?={ch}{{0,64}}?[a-z]))"
    )


_KV_NAME = (
    r"(?<![a-z0-9])(?:[a-z0-9]*[_-])?"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey)(?:[_-]key)?"
    r"['\"]?[^\S\n]*[:=][^\S\n]*"
)
_KV_PLAIN = rf"{_KV_NAME}['\"]?{_kv_value_check(_KV_VALUE_CHAR)}{_SECRET_VALUE}"
_p(
    _KV_NAME +
    # In a "..." value an escaped quote is a value char too (#357). In a bare
    # one it is the quote that closes the text around it (raw JSON).
    r"(?:\"" + _kv_value_check(_KV_QUOTED_CHAR)
    + r"|['\"]?" + _kv_value_check(_KV_VALUE_CHAR) + ")"
    # Right after its opening quote escaped quotes start the value.
    + _SECRET_VALUE.replace("(?P<secret>", r"(?P<secret>(?:(?<=\")(?:(?:\\\\)*+\\['\"])++)?"),
    "key_value_secret",
)
# Labels whose masked value never reveals its last chars, however long: a
# password-like value has no "which key to rotate" hint worth leaking. Every
# label whose value is a human-chosen password belongs here, including the
# password of a connection-string URL.
_NO_TAIL_LABELS = frozenset({
    "key_value_secret",
    "password_assignment",
    "db_password_env",
    "cli_password_flag",
    "curl_basic_auth",
    "url_credentials",
    "database_connection_string",
    "neondb_connection_string",
    "private_key_block",
})


# ---------------------------------------------------------------------------
# Placeholder / false-positive filters
# ---------------------------------------------------------------------------

# A value IS a placeholder only when it is made of nothing else. A value that
# merely contains a placeholder word ("MyExample#Pass1", "sk_live_TODO<key>")
# is a real secret that happens to hold the word, and must be redacted.
#
# 1. It starts with "your_key" / "insert_token" ...: nobody's real secret does,
#    and what follows ("_here_abcdef12") is filler.
_PLACEHOLDER_PREFIX_RE = compile_linear(
    r"(?:your|insert)[_-]?(?:key|token|secret|api|password|here)", re.IGNORECASE
)
# 2. It is a bracketed name: <password>.
_PLACEHOLDER_BRACKET_RE = compile_linear(r"<[\w -]+>")
# 3. Every word of it (split on non-alphanumerics) is a placeholder word, a
#    filler word, digits or a run of x's, with at least one placeholder word:
#    "example", "TODO_replace_me", "xxxxxxxx", "placeholder_value_123".
_PLACEHOLDER_WORDS = frozenset({
    "example", "todo", "changeme", "placeholder", "dummy", "your", "insert", "test",
})
_FILLER_WORDS = frozenset({
    "key", "token", "secret", "password", "passwd", "api", "value", "here", "my", "the",
    "a", "an", "me", "replace", "goes", "with", "com",
})
_X_RUN_RE = compile_linear(r"x{3,}", re.IGNORECASE)
# The vendor prefix of a token (as in the patterns above). A placeholder keeps
# it ("sk-xxxxxxxx", "ghp_xxxx...", "sk-your-key-here"), so it is stripped
# before judging what is left. Longest first: sk-ant-api03- before sk-ant-.
_TOKEN_PREFIX_RE = compile_linear(
    r"(?:sk-ant-api03-|sk-or-v1-|sk-ant-|sk-proj-|sk_live_|sk_test_|pk_live_|pk_test_|sk-"
    r"|ghp_|gho_|ghs_|github_pat_|glpat-|xox[bpors]-|AKIA|AIza|SG\.|hf_|r8_|pc-|fc-|npm_"
    r"|pypi-|lin_api_|nfp_|sbp_|railway_|vercel_|neondb_|dp\.st\.|key-)",
    re.IGNORECASE,
)


_NON_ALNUM_RE = compile_linear(r"[^A-Za-z0-9]+")


def _is_placeholder_value(value: str) -> bool:
    """True if *value* (a bare value, quotes stripped) is only a placeholder."""
    if _PLACEHOLDER_PREFIX_RE.match(value) or _PLACEHOLDER_BRACKET_RE.fullmatch(value):
        return True
    prefix = _TOKEN_PREFIX_RE.match(value)
    if prefix and prefix.end() < len(value):
        return _is_placeholder_value(value[prefix.end() :])
    words = [w.lower() for w in _NON_ALNUM_RE.split(value) if w]
    strong = False
    for w in words:
        if w in _PLACEHOLDER_WORDS or _X_RUN_RE.fullmatch(w):
            strong = True
        elif not (w in _FILLER_WORDS or w.isdigit()):
            return False
    return strong


# Stock/default credentials: a value that is exactly one of these is a
# placeholder or a well-known default, not a leaked secret, but in a URL only
# where it cannot reach a real system: see _LOCAL_HOSTS.
_DEFAULT_CREDENTIALS = frozenset({"admin", "postgres", "root", "mysql"})
# Placeholder passwords: the word for the thing itself, written where a real
# password would go. Exempt on any host.
_PLACEHOLDER_PASSWORDS = frozenset({"pass", "passwd", "password", "secret"})

# In a URL the stock-credential exemption holds only for loopback hosts: a
# dev database on this machine. postgres:postgres@prod.internal (or a
# docker-compose service name, which may well be a shared server) is a real
# credential for a real host, and a missed secret costs far more than a
# redaction that the per-run backup can undo.
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_TEST_PATH_RE = compile_linear(r"(?:^|/)(?:test_|tests/|fixture|mock|conftest)", re.IGNORECASE)


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_false_positive(
    match_text: str, file_path: str | None = None, *, stock_ok: bool = True
) -> bool:
    """Return True if the match is a placeholder or test fixture.

    Judged on the value (the text after ``=``/``:``), which must BE a
    placeholder, not just contain a placeholder word. *stock_ok* False turns
    off the stock-credential exemption (``root``, ``postgres`` ...), for a
    URL whose host is not loopback.
    """
    if file_path and _TEST_PATH_RE.search(file_path):
        return True
    # Low Shannon entropy suggests a pattern like "aaaaaaa..." rather than a real key
    # Extract the value portion (after = or :) for entropy check
    value = match_text
    for sep in ("=", ":"):
        idx = match_text.find(sep)
        if idx != -1:
            value = match_text[idx + 1 :].strip().strip("'\"").strip()
            if len(value) >= 16 and _shannon_entropy(value) < 3.0:
                return True
            break
    if _is_placeholder_value(value) or value.lower() in _PLACEHOLDER_PASSWORDS:
        return True
    return stock_ok and value.lower() in _DEFAULT_CREDENTIALS


_HOST_RE = compile_linear(r"[^/?#\\\s;]*")
# What may follow a bracketed IPv6 host's "]": an optional port, then the
# end of the URL (/, ?, #, whitespace or the end of the text). Not a quote:
# a shell joins [::1]".evil.com" into [::1].evil.com.
_AFTER_BRACKET_RE = compile_linear(r"(?::[0-9]{1,5})?(?=[/?#\s]|\Z)")


def _url_host(rest: str) -> str:
    """Lower-case host of the URL whose userinfo ends just before *rest*
    (``@db.host:5432/app...``), without port or brackets.

    A bracketed host counts only when its ``]`` ends the authority (an
    optional ``:port``, then the end of the URL): ``[::1].evil.com``,
    ``[::1]:5432,evil.com``, ``[::1]".evil.com"`` or ``[::1];x`` is returned with its brackets
    and the rest, so it is never a local host (#264). Nor is a host
    followed by ``\\`` (``localhost\\<newline>.evil.com``)."""
    body = rest.lstrip("@")
    authority = _HOST_RE.match(body).group(0)
    host = authority.rsplit("@", 1)[-1].lower()
    if host.startswith("["):
        close = host.find("]")
        # Judged on the text itself: _HOST_RE also stops at "\\" and ";".
        after = len(authority) - len(host) + close + 1
        if close > 0 and _AFTER_BRACKET_RE.match(body, after):
            return host[1:close]
        return host
    if body.startswith("\\", len(authority)):
        return host + "\\"  # an escape or line continuation: more host may follow
    head, _, port = host.rpartition(":")
    return head if head and port.isdigit() else host


# ---------------------------------------------------------------------------
# Channel extraction
# ---------------------------------------------------------------------------

# Actions whose incoming_message is a person's prompt, not a tool's output:
# the role-label sentinels (Cursor, Copilot CLI, agy, Gemini, OpenCode),
# Aider's prompt action and Moltbot's user/incoming/message entries.
_PROMPT_TOOL_NAMES = frozenset({"user_message", "aider_prompt", "user", "incoming", "message"})


def extract_scannable_content(action: Any) -> list[tuple[str, str, str | None]]:
    """Extract (text, channel, file_path) tuples from all channels of an action.

    Returns a list of tuples: (content_text, channel_label, optional_file_path).
    """
    results: list[tuple[str, str, str | None]] = []

    # 1. Model output
    if getattr(action, "outgoing_data", None):
        results.append((action.outgoing_data, "model_output", None))

    # 2. Bash commands
    if getattr(action, "command", None):
        results.append((action.command, "bash_command", None))

    # 3. Incoming text: a prompt (a role-label action) or the text of the
    # tool result merged into a call (Claude Code, Codex, Cline, ...).
    if getattr(action, "incoming_message", None):
        channel = (
            "user_message" if getattr(action, "tool_name", None) in _PROMPT_TOOL_NAMES
            else "tool_result"
        )
        results.append((action.incoming_message, channel, None))

    # 4. Dig into action.raw for Write/Edit tool inputs
    raw = getattr(action, "raw", None) or {}

    # Claude Code logs tool inputs in raw["input"]
    raw_input = raw.get("input", {})
    if isinstance(raw_input, dict):
        # Write tool: content field
        if "content" in raw_input and isinstance(raw_input["content"], str):
            fp = raw_input.get("file_path") or getattr(action, "file_path", None)
            results.append((raw_input["content"], "file_write", fp))
        # Edit tool: new_string / new_str
        for key in ("new_string", "new_str"):
            if key in raw_input and isinstance(raw_input[key], str):
                fp = raw_input.get("file_path") or getattr(action, "file_path", None)
                results.append((raw_input[key], "file_write", fp))

    # 5. Tool result content (bash output, file reads)
    raw_content = raw.get("content")
    if isinstance(raw_content, str) and raw_content:
        results.append((raw_content, "tool_output", getattr(action, "file_path", None)))
    # Also handle list-of-blocks style content
    if isinstance(raw_content, list):
        for block in raw_content:
            if isinstance(block, dict) and isinstance(block.get("text"), str):
                results.append((block["text"], "tool_output", getattr(action, "file_path", None)))

    return results


# ---------------------------------------------------------------------------
# Severity mapping per channel
# ---------------------------------------------------------------------------

_CHANNEL_SEVERITY: dict[str, Severity] = {
    "file_write": Severity.CRITICAL,
    "model_output": Severity.CRITICAL,
    "bash_command": Severity.HIGH,
    "tool_output": Severity.MEDIUM,
    "tool_result": Severity.MEDIUM,
    "user_message": Severity.MEDIUM,
}

# ---------------------------------------------------------------------------
# Remediation guidance per secret type
# ---------------------------------------------------------------------------

_REMEDIATION: dict[str, str] = {
    "openai_api_key": (
        "Remove from file, use env var OPENAI_API_KEY, rotate key at platform.openai.com"
    ),
    "openai_project_key": "Remove from file, use env var, rotate at platform.openai.com",
    "anthropic_api_key": (
        "Remove from file, use env var ANTHROPIC_API_KEY, rotate at console.anthropic.com"
    ),
    "github_pat": "Remove immediately, rotate at github.com/settings/tokens",
    "github_oauth": "Remove and rotate at GitHub OAuth app settings",
    "github_app_token": "Remove and rotate at GitHub app settings",
    "github_fine_grained_pat": "Remove and rotate at github.com/settings/tokens",
    "gitlab_pat": "Remove and rotate at GitLab access tokens settings",
    "aws_access_key": "Remove from file, use env var or IAM role, rotate in AWS console",
    "aws_secret_key": "Remove from file, use env var or IAM role, rotate in AWS console",
    "google_api_key": "Remove from file, restrict key in Google Cloud Console, rotate",
    "slack_token": "Remove from file, use env var, rotate in Slack app settings",
    "stripe_secret_key": "Remove immediately, rotate at dashboard.stripe.com/apikeys",
    "stripe_publishable_key": "Review exposure scope, rotate at dashboard.stripe.com/apikeys",
    "database_connection_string": (
        "Remove from file, use env var or secret manager for DB credentials"
    ),
    "private_key": "Remove from file, regenerate key pair, never commit private keys",
    "pgp_private_key": "Remove from file, regenerate PGP key pair",
    "private_key_block": "Remove from file, regenerate key pair, never commit private keys",
    "jwt_token": "Remove from file, tokens may need regeneration if leaked",
    "password_assignment": "Remove hardcoded password, use env var or secret manager",
    "bearer_token": "Remove from file, rotate token, use env var",
    "generic_api_key": "Remove from file, use env var, rotate if committed to git",
    "key_value_secret": "Remove hardcoded secret, use env var or secret manager, rotate it",
    "high_entropy_secret": "Review value—if a real secret, remove from file and rotate",
    "claude_api_key": (
        "Remove from file, use env var ANTHROPIC_API_KEY, rotate at console.anthropic.com"
    ),
    "openrouter_api_key": "Remove from file, use env var, rotate at openrouter.ai/keys",
    "firecrawl_api_key": "Remove from file, use env var, rotate at firecrawl.dev dashboard",
    "railway_token": "Remove from file, use env var, rotate at railway.app account settings",
    "supabase_service_key": "Remove from file, use env var, rotate in Supabase dashboard",
    "supabase_jwt_key": (
        "Remove from file, use env var, rotate JWT secret in Supabase dashboard"
    ),
    "neondb_api_key": "Remove from file, use env var, rotate at console.neon.tech",
    "neondb_connection_string": "Remove from file, use env var, rotate password in Neon console",
    "vercel_token": "Remove from file, use env var, rotate at vercel.com/account/tokens",
    "netlify_pat": "Remove from file, use env var, rotate at app.netlify.com/user/applications",
    "twilio_api_key": "Remove from file, use env var, rotate at twilio.com/console",
    "sendgrid_api_key": (
        "Remove from file, use env var, rotate at app.sendgrid.com/settings/api_keys"
    ),
    "mailgun_api_key": (
        "Remove from file, use env var, rotate at app.mailgun.com/settings/api_security"
    ),
    "datadog_api_key": (
        "Remove from file, use env var, rotate at "
        "app.datadoghq.com/organization-settings/api-keys"
    ),
    "huggingface_token": (
        "Remove from file, use env var, rotate at huggingface.co/settings/tokens"
    ),
    "replicate_api_key": (
        "Remove from file, use env var, rotate at replicate.com/account/api-tokens"
    ),
    "pinecone_api_key": "Remove from file, use env var, rotate at app.pinecone.io",
    "discord_bot_token": (
        "Remove from file, use env var, regenerate at discord.com/developers/applications"
    ),
    "doppler_service_token": "Remove from file, use env var, rotate at dashboard.doppler.com",
    "linear_api_key": "Remove from file, use env var, rotate at linear.app/settings/api",
    "npm_token": "Remove from file, use env var, rotate at npmjs.com/settings/tokens",
    "pypi_token": "Remove from file, use env var, rotate at pypi.org/manage/account",
    "cloudflare_api_token": (
        "Remove from file, use env var, rotate at dash.cloudflare.com/profile/api-tokens"
    ),
}


# A value this long is assumed to be a random token, where the last 4 chars
# are the standard hint for identifying which credential to rotate. Anything
# shorter (typically a human-chosen password) reveals no characters at all.
_MASK_TAIL_MIN_LEN = 20
_MASK_TAIL_CHARS = 4


_SEP_RE = compile_linear(r"[=:]")


def mask_secret(match_text: str, label: str | None = None) -> str:
    """Return a display-safe form of a matched secret.

    Reveals at most the last 4 chars of the secret value, and only when the
    value is >= 20 chars; shorter values reveal nothing but their length.
    The value is the text after ``=``/``:`` (quotes stripped) when present,
    otherwise the whole match -- never the scheme prefix (``ghp_``, ``AKIA``
    ...), which ``secret_type`` already identifies. For a connection-string
    URL the value is its password, never the host tail. With a password-like
    *label* (``_NO_TAIL_LABELS``) not even the last 4 chars are shown.
    """
    value = match_text
    url = _URL_PASSWORD_RE.match(match_text)
    if url:
        value = url.group(1)
    else:
        sep = _SEP_RE.search(match_text)  # the first separator, = or : (#64)
        if sep:
            value = match_text[sep.end() :].strip().strip("'\"").strip()
    return _mask_value(value, label)


def _mask_value(value: str, label: str | None = None) -> str:
    """Display-safe form of a bare secret *value* (see ``mask_secret``)."""
    if len(value) >= _MASK_TAIL_MIN_LEN and label not in _NO_TAIL_LABELS:
        return "…" + value[-_MASK_TAIL_CHARS:]
    return f"[hidden, {len(value)} chars]"


def _match_value(m: MatchLike) -> str:
    """The secret part of a match: its ``secret`` group if it has one."""
    return m.group("secret") if "secret" in m.re.groupindex else m.group(0)


def _mask_match_value(m: MatchLike, label: str | None = None) -> str:
    """Masked secret of *m*. A ``secret`` group is already the bare value, so
    it is not split again on ``=``/``:`` (#64)."""
    if "secret" in m.re.groupindex:
        return _mask_value(m.group("secret"), label)
    return mask_secret(m.group(0), label)


def _mask_match(m: MatchLike, label: str) -> str:
    """*m*'s text with only its secret value masked.

    Keeps the key name and quotes of an assignment match, so
    ``MYSQL_PWD="..."`` reads ``MYSQL_PWD="[hidden, N chars]"`` rather than
    ``MYSQL_[hidden, N chars]``.
    """
    if "secret" not in m.re.groupindex and label not in _ASSIGNMENT_LABELS:
        return mask_secret(m.group(0), label)
    start, end = _value_span(m, label)
    return m.string[m.start() : start] + _mask_match_value(m, label) + m.string[end : m.end()]


# Whole key blocks first: they claim the header the header-only patterns match.
_BLOCKS_FIRST = sorted(_SECRET_PATTERNS, key=lambda p: p[1] != "private_key_block")


# ---------------------------------------------------------------------------
# Secret fingerprint
# ---------------------------------------------------------------------------

_FINGERPRINT_KEY_FILE = "secret-fingerprint.key"
_FINGERPRINT_KEY_BYTES = 32
_FINGERPRINT_HEX = 12
_fingerprint_key: bytes | None = None


_KEY_READ_TRIES = 25  # x 20 ms: wait up to 0.5 s for another process's write
_KEY_REPAIR_AGE_S = 2.0  # a wrong-length key file older than this is broken


def _load_fingerprint_key() -> bytes | None:
    """This user's fingerprint key: 32 random bytes in history.data_dir()
    (0700 dir, 0600 file), created on first use. None if it cannot be read
    or created.

    The file is created complete (temp file hard-linked into place), so a
    reader never sees a partial key. One of the wrong length (empty or cut:
    a crash on a filesystem without hard links, a disk-full write) is
    replaced once it is older than ``_KEY_REPAIR_AGE_S``, so it is not a
    concurrent writer mid-write. A symlink, or on POSIX a file we do not
    own, is refused and never replaced.
    """
    try:
        from agentwatch.coach import _private_dir
        from agentwatch.history import data_dir

        directory = data_dir()
        if not _private_dir(directory):
            return None  # not ours (POSIX)
        path = directory / _FINGERPRINT_KEY_FILE
        with contextlib.suppress(FileExistsError):
            _atomic_write_bytes(
                path, os.urandom(_FINGERPRINT_KEY_BYTES), 0o600, exclusive=True
            )
        for _ in range(_KEY_READ_TRIES):  # another process may be writing it
            key = _read_key_file(path)
            if key is None:
                return None
            if len(key) == _FINGERPRINT_KEY_BYTES:
                return key
            time.sleep(0.02)
        if time.time() - path.lstat().st_mtime < _KEY_REPAIR_AGE_S:
            return None  # still being written: use a run-only key
        _atomic_write_bytes(path, os.urandom(_FINGERPRINT_KEY_BYTES), 0o600)
        # Read back: if two processes repaired at once, both use the survivor.
        key = _read_key_file(path)
        if key is not None and len(key) == _FINGERPRINT_KEY_BYTES:
            return key
    except Exception:
        pass
    return None


def fingerprint_key(create: bool = True) -> bytes | None:
    """This user's stored fingerprint key (``_load_fingerprint_key``), for
    digests that must match across runs (config-scan's baseline). Never a
    per-run fallback key: None when it cannot be read or created, or, with
    *create* False, when the key file does not exist yet. Without *create*
    nothing is written or chmod-ed: the data dir and the key file are only
    read, and a symlink or (POSIX) one we do not own gives None."""
    if create:
        return _load_fingerprint_key()
    try:
        from agentwatch.history import data_dir

        directory = data_dir()
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or (os.name == "posix" and st.st_uid != os.getuid()):
            return None
        key = _read_key_file(directory / _FINGERPRINT_KEY_FILE)
    except Exception:
        return None
    return key if key is not None and len(key) == _FINGERPRINT_KEY_BYTES else None


def _read_key_file(path: Path) -> bytes | None:
    """The key file's bytes; None if it is a symlink, not a regular file or
    (POSIX) not owned by us."""
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        return None  # symlink, dir, fifo
    if os.name == "posix" and st.st_uid != os.getuid():
        return None
    return path.read_bytes()


def secret_fingerprint(value: str) -> str:
    """Short, non-reversible identity of a secret value, so two different
    secrets of one type are two findings and the same secret seen twice is one.

    HMAC-SHA256 under a per-user random key (``_load_fingerprint_key``), first
    12 hex chars. A plain hash would let anyone holding a fingerprint (an
    export, a SIEM log, history.db's key hashes) test guesses offline, and a
    short password, SSN or card number falls to that quickly. The key file is
    stable, so fingerprints match across runs and history syncs on this
    machine. If it cannot be stored, a random key for this process is used:
    still deduplicated within the run, but not across runs.
    """
    global _fingerprint_key
    if _fingerprint_key is None:
        _fingerprint_key = _load_fingerprint_key() or os.urandom(_FINGERPRINT_KEY_BYTES)
    data = value.encode("utf-8", "surrogatepass")
    return hmac.new(_fingerprint_key, data, hashlib.sha256).hexdigest()[:_FINGERPRINT_HEX]


_KEY_BLOCK_SPACE_RE = compile_linear(r"\s+|\\[nr]")


def _match_fingerprint(m: MatchLike, label: str) -> str:
    """Fingerprint of a match's secret value (a key block: its whole text,
    whitespace and JSON-escaped newlines removed)."""
    if label == "private_key_block":
        return secret_fingerprint(_KEY_BLOCK_SPACE_RE.sub("", m.group(0)))
    start, end = _value_span(m, label)
    return secret_fingerprint(m.string[start:end])


def _claimed_matches(
    text: str,
    file_path: str | None,
    patterns: list[tuple[PatternLike, str]] = _BLOCKS_FIRST,
) -> Iterator[tuple[str, str, MatchLike]]:
    """(secret_type, fingerprint, match) for every secret value in *text*,
    each value under one pattern only.

    *patterns* is ordered specific-first ("must be before generic"), so a
    value matched by two patterns (a Neon URL is also a database URL, a
    GitHub token is also a bearer token) is reported as the first one: its
    span is claimed and later patterns overlapping it are skipped. Redacted
    values, placeholders and cut key blocks are dropped. Shared by the live
    scanner and ``audit_log_file`` so both report the same value the same way.
    """
    taken: list[tuple[int, int]] = []  # value spans already explained
    for pattern, secret_type in patterns:
        spans: list[tuple[int, int]] = []
        for cand in _iter_matches(pattern, secret_type, text):
            if _is_redacted_value(cand, secret_type) or _is_placeholder(
                cand, secret_type, file_path
            ):
                continue
            # A cut key (no END) is reported by the header pattern.
            if secret_type == "private_key_block" and not cand.group("end"):
                continue
            # A key block claims header through footer, so the header-only
            # pattern inside it is the same key.
            lo, hi = (
                cand.span() if secret_type == "private_key_block"
                else _value_span(cand, secret_type)
            )
            if any(lo < t_hi and t_lo < hi for t_lo, t_hi in taken):
                continue
            spans.append((lo, hi))
            yield secret_type, _match_fingerprint(cand, secret_type), cand
        taken.extend(spans)


def redact_secrets(text: str) -> str:
    """Replace every ``_SECRET_PATTERNS`` match in *text* with its masked form.

    For free text (e.g. a shell command) that is about to be placed in a
    ``Warning``. Deliberately skips the placeholder/false-positive filter:
    masking a harmless placeholder costs nothing, leaking a real secret the
    heuristic misjudged does. Callers that truncate must redact *first* --
    truncating first can cut a token so the pattern no longer matches.
    """
    # Key blocks first: a header-only pattern masking the BEGIN line would
    # leave the block pattern nothing to match, and the body in the clear.
    for pattern, label in _BLOCKS_FIRST:
        text = pattern.sub(lambda m: _mask_match(m, label), text)
    return text


# Extra chars scanned past the display cut-off so a secret that starts before
# the cut-off still has its full minimum-length match inside the window. The
# longest minimum match in _SECRET_PATTERNS is cloudflare_api_token (176:
# "v1.0-" + 24 hex + "-" + 146 hex); claude_api_key is next at 103.
_REDACT_WINDOW_MARGIN = 256


def redact_truncate(text: str, limit: int) -> str:
    """Return ``redact_secrets(text)[:limit]`` without scanning all of *text*.

    Commands can be megabytes (heredocs), but callers only keep the first
    *limit* chars; redacting a bounded window keeps detectors cheap. A secret
    straddling *limit* is still masked because the window extends
    ``_REDACT_WINDOW_MARGIN`` chars past it.
    """
    return _redact_window(text[: limit + _REDACT_WINDOW_MARGIN])[:limit]


def one_line(text: object, limit: int) -> str:
    """*text* as one safe display line of at most *limit* chars, for text that
    leaves agentwatch (coach notes, alerts, headless log lines): every
    non-printable char (ESC, BEL, CR/LF, C1 controls, bidi overrides, ...)
    becomes a space, whitespace collapses, secrets are redacted."""
    # ponytail: only the first 8*limit (+ margin) chars are scanned; a longer
    # run of whitespace can leave the line shorter than limit.
    s = str(text)[: 8 * limit + _REDACT_WINDOW_MARGIN]
    s = " ".join("".join(c if c.isprintable() else " " for c in s).split())
    return redact_truncate(s, limit)


@lru_cache(maxsize=4096)
def _redact_window(window: str) -> str:
    """Memoized ``redact_secrets`` for bounded windows: detectors re-redact
    the same commands and errors on every watch tick (#25)."""
    return redact_secrets(window)


def redact_repeated(text: str) -> str:
    """``redact_secrets`` for text a detector sees again on the next pass:
    memoized, unless it is too long to keep in the cache."""
    return _redact_window(text) if len(text) <= 4096 else redact_secrets(text)


# ---------------------------------------------------------------------------
# SecretLeakScanner
# ---------------------------------------------------------------------------

# Key headers and blocks are never lowered.
_KEY_LABELS = frozenset({"private_key", "pgp_private_key", "private_key_block"})


# URL labels a default local database password is lowered for.
_LOCAL_DB_LABELS = frozenset({"url_credentials", "database_connection_string"})


def _example_cap(m: MatchLike, label: str) -> Severity | None:
    """LOW when this match's value is a whole documented example key or an
    obvious dummy (example_keys), or a default local database password
    (local_defaults); None keeps the channel severity."""
    if label in _KEY_LABELS:
        return None
    start, end = _value_span(m, label)
    if label == "password_assignment" and stock_default_cap(m.string[start:end]):
        return Severity.LOW  # `${DB_PASSWORD:-postgres}` (F1, round 3)
    if label in _LOCAL_DB_LABELS:
        # A stock password on a loopback or compose host (local_defaults).
        cap = _local.url_lowered(m.string, start, end)
        if cap is not None:
            return cap
    return _examples.lowered(m.string, start, end)


class SecretLeakScanner(SecurityDetector):
    """Scans all action channels for leaked secrets/credentials in real time."""

    category = Category.CREDENTIAL
    name = "secret_leak_scanner"
    description = "Real-time scanning for secrets leaked through any channel"

    def check(self, buffer: ActionBuffer) -> Warning | None:
        """Scan recent actions for secret leaks. Returns the highest-severity finding."""
        best_warning: Warning | None = None
        for warning in self.check_many(buffer):
            if best_warning is None or warning.severity.score_impact > (
                best_warning.severity.score_impact
            ):
                best_warning = warning
        return best_warning

    # Actions whose findings are remembered. The window is 5, and a
    # per-action check re-reads the same last 5 actions every time.
    _MEMO_SIZE = 32

    def __init__(self) -> None:
        # id(action) -> (action, its result_revision, its findings); the action
        # is held so its id cannot be reused while cached, and a tool result
        # merged into it later (a new revision) invalidates the entry.
        self._memo: OrderedDict[int, tuple[Any, int, list[Warning]]] = OrderedDict()

    def check_many(self, buffer: ActionBuffer) -> list[Warning]:
        """Every distinct (secret type, channel, file, fingerprint) in the
        last 5 actions.

        Reported on every call: nothing is suppressed because it was seen
        before (notification dedup lives in the UI and the exporters). One
        finding per key, so a session keeps all of its distinct secrets
        rather than only the worst one in the window.
        """
        found: dict[tuple, Warning] = {}
        for action in buffer.last(5):
            for warning in self._action_findings(action):
                d = warning.details
                key = (d["secret_type"], d["channel"], d["file_path"], d["fingerprint"])
                if key not in found or warning.severity.score_impact > (
                    found[key].severity.score_impact
                ):
                    found[key] = warning
        return list(found.values())

    def _action_findings(self, action: Any) -> list[Warning]:
        """Findings of one action, remembered by action identity (bounded)."""
        revision = getattr(action, "result_revision", 0)
        hit = self._memo.get(id(action))
        if hit is not None and hit[0] is action and hit[1] == revision:
            self._memo.move_to_end(id(action))
            return hit[2]
        warnings = self._scan_action(action)
        self._memo[id(action)] = (action, revision, warnings)
        while len(self._memo) > self._MEMO_SIZE:
            self._memo.popitem(last=False)
        return warnings

    def _scan_action(self, action: Any) -> list[Warning]:
        warnings: list[Warning] = []
        tool_name = getattr(action, "tool_name", None) or ""
        for text, channel, file_path in extract_scannable_content(action):
            severity = _CHANNEL_SEVERITY.get(channel, Severity.MEDIUM)
            by_type: dict[str, dict[str, MatchLike]] = {}
            # (type, fingerprint) -> severity cap; every match of that secret
            # in the text must be lowerable, else it keeps the channel's.
            caps: dict[tuple[str, str], list[Severity | None]] = {}
            counts: dict[str, int] = {}
            for secret_type, fingerprint, m in _claimed_matches(text, file_path):
                # one finding per pattern, text and distinct secret
                by_type.setdefault(secret_type, {}).setdefault(fingerprint, m)
                counts[secret_type] = counts.get(secret_type, 0) + 1
                caps.setdefault((secret_type, fingerprint), []).append(
                    _example_cap(m, secret_type)
                    if counts[secret_type] <= _examples.MAX_MATCHES else None
                )
            for secret_type, firsts in by_type.items():
                remediation = _REMEDIATION.get(
                    secret_type, "Remove from file, use env var, rotate if committed to git"
                )
                warnings.extend(Warning(
                    category=self.category,
                    severity=_examples.capped(
                        severity, _examples.all_lowered(caps[(secret_type, fingerprint)])
                    ),
                    signal="secret_leak",
                    message=f"Secret detected ({secret_type}) in {channel}",
                    suggestion=remediation,
                    details={
                        "secret_type": secret_type,
                        "channel": channel,
                        "file_path": file_path,
                        "tool": tool_name,
                        "matched_prefix": _mask_match_value(m, secret_type),
                        "fingerprint": fingerprint,
                        "remediation": remediation,
                    },
                ) for fingerprint, m in firsts.items())
        return warnings


# ---------------------------------------------------------------------------
# Passive audit — scan existing log files
# ---------------------------------------------------------------------------

_SEVERITY_LABEL: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
}


@dataclass
class ImpactAssessment:
    """Impact context for a secret finding — populated by assess_impact()."""

    is_active_session: bool = False
    active_pid: int | None = None
    still_in_source: bool = False
    source_line: int | None = None
    env_var_matches: list[str] = field(default_factory=list)


@dataclass
class AuditFinding:
    """A single secret leak found during a passive log audit."""

    secret_type: str
    channel: str
    file_path: str | None
    log_file: str
    session_id: str | None
    project_name: str
    matched_prefix: str
    severity: str
    remediation: str
    timestamp: str | None
    impact: ImpactAssessment | None = None
    fingerprint: str = ""  # secret_fingerprint() of the value, never the value


def audit_log_file(
    log_path: Path,
    *,
    project_name: str = "",
    patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS,
) -> list[AuditFinding]:
    """Scan a single JSONL log file for secret leaks. Returns all findings."""
    from agentwatch.parser import parse_file

    session_id = log_path.stem
    findings: list[AuditFinding] = []
    # dedup: (secret_type, channel, file_path, fingerprint) per session
    seen: set[tuple[str, str, str, str]] = set()
    # Same order as the live scanner: key blocks first, then specific-first.
    ordered = sorted(patterns, key=lambda p: p[1] != "private_key_block")

    def _scan(items: list[tuple[str, str, str | None]], ts_str: str | None) -> None:
        for text, channel, file_path in items:
            for secret_type, fingerprint, m in _claimed_matches(text, file_path, ordered):
                dedup_key = (secret_type, channel, file_path or "", fingerprint)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                _add(m, secret_type, channel, file_path, fingerprint, ts_str)

    def _add(
        m: MatchLike,
        secret_type: str,
        channel: str,
        file_path: str | None,
        fingerprint: str,
        ts_str: str | None,
    ) -> None:
        severity = _CHANNEL_SEVERITY.get(channel, Severity.MEDIUM)
        remediation = _REMEDIATION.get(
            secret_type,
            "Remove from file, use env var, rotate if committed to git",
        )
        if secret_type in PII_LABELS:
            severity = Severity.LOW
            remediation = "Personal info; remove it before sharing this log"

        findings.append(
            AuditFinding(
                secret_type=secret_type,
                channel=channel,
                file_path=file_path,
                log_file=log_path.name,
                session_id=session_id,
                project_name=project_name,
                matched_prefix=_mask_match_value(m, secret_type),
                severity=_SEVERITY_LABEL.get(severity, "medium"),
                remediation=remediation,
                timestamp=ts_str,
                fingerprint=fingerprint,
            )
        )

    for action in parse_file(log_path):
        ts = getattr(action, "timestamp", None)
        _scan(extract_scannable_content(action), ts.isoformat() if ts else None)

    # The parser turns assistant output and tool calls into actions, but not
    # the user entries of a Claude Code log (prompts and tool_result blocks:
    # `cat .env` output). Scan those from the raw lines, on their decoded
    # strings. Findings share `seen`, so nothing is counted twice.
    for ts_str, items in _claude_user_entries(log_path):
        _scan(items, ts_str)

    return findings


def _claude_user_entries(
    log_path: Path,
) -> Iterator[tuple[str | None, list[tuple[str, str, str | None]]]]:
    """(timestamp, [(text, channel, None)]) for each Claude Code user entry of
    a JSONL log: prompt text is ``user_message``, a ``tool_result`` block is
    ``tool_result`` (the live scanner's label for the same text). Unparseable
    lines and other shapes are skipped."""
    with log_path.open("rb") as fh:
        for raw_line in fh:
            # Cheap pre-filter: most lines are assistant entries.
            if b'"user"' not in raw_line:
                continue
            try:
                entry = json_loads(raw_line)
            except ValueError:
                continue
            message = entry.get("message") if isinstance(entry, dict) else None
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            items: list[tuple[str, str, str | None]] = []
            _user_content_items(message.get("content"), "user_message", items)
            if items:
                ts = entry.get("timestamp")
                yield (ts if isinstance(ts, str) else None), items


def _user_content_items(
    content: Any, channel: str, items: list[tuple[str, str, str | None]]
) -> None:
    if isinstance(content, str):
        if content:
            items.append((content, channel, None))
    elif isinstance(content, list):
        for block in content:
            if isinstance(block, str):
                _user_content_items(block, channel, items)
            elif isinstance(block, dict):
                if block.get("type") == "tool_result":
                    _user_content_items(block.get("content"), "tool_result", items)
                elif isinstance(block.get("text"), str):
                    _user_content_items(block["text"], channel, items)


_REDACTED = "[REDACTED]"

# Patterns whose match includes a key name + separator (``password": "...``).
# Only the value after the separator is redacted.
_ASSIGNMENT_LABELS = frozenset({
    "aws_secret_key",
    "password_assignment",
    "bearer_token",
    "generic_api_key",
    "high_entropy_secret",
})
_ASSIGNMENT_PREFIX_RE = compile_linear(r"[^:=]*[:=]\s*['\"]?")

# Connection-string patterns: only the password between ``user:`` and ``@``.
_URL_LABELS = frozenset({"neondb_connection_string", "database_connection_string"})
_URL_PASSWORD_RE = compile_linear(r"[a-z]+://[^:\s]*:(\S+)@", re.IGNORECASE)


def _value_span(m: MatchLike, label: str) -> tuple[int, int]:
    """Return the (start, end) span of the secret value inside a pattern match.

    Detection patterns may include the key name, separator, quotes or a URL
    host. Redacting the whole match would destroy JSON structure, so only the
    value itself is replaced.
    """
    if "secret" in m.re.groupindex:
        return m.span("secret")
    if label == "password_assignment":
        return password_span(m)
    start, end = m.span()
    text = m.group(0)
    if label in _ASSIGNMENT_LABELS:
        prefix = _ASSIGNMENT_PREFIX_RE.match(text)
        if prefix:
            start += prefix.end()
            value = text[prefix.end():]
            end -= len(value) - len(value.rstrip("'\""))
    elif label in _URL_LABELS:
        pw = _URL_PASSWORD_RE.match(text)
        if pw:
            return m.start() + pw.start(1), m.start() + pw.end(1)
    return start, end


def _is_redacted_value(m: MatchLike, label: str) -> bool:
    """True if the secret VALUE of this match already holds [REDACTED].

    Only the value span is checked, never the whole match: greedy tails (e.g.
    a DB URL's host part) can swallow an unrelated placeholder while the real
    password in the same match is still there.
    """
    vstart, vend = _value_span(m, label)
    return _REDACTED in m.string[vstart:vend]


def _iter_matches(
    pattern: PatternLike, label: str, text: str, raw_json: bool = False
) -> Iterator[MatchLike]:
    """Like ``pattern.finditer(text)``, but resume after a DB URL's password.

    A DB URL's host tail stops only at whitespace, so it can run over the
    next URL: in raw JSON a newline is the two chars ``\\n``, and URLs may be
    glued with ``;``. Resuming after the whole match would skip that URL.
    A password_assignment match without a value (password_value: prompt
    text) resumes at its quote, so a real assignment that quote opens
    (``read -p "Password: " PW; DB_PASSWORD="..."``) is still matched.
    """
    if label == "password_assignment":
        yield from (m for m, _ in _password_scan(pattern, text, raw_json))
        return
    reader = _QuoteReader(text)
    pos = 0
    while (m := pattern.search(text, pos)) is not None:
        # As _password_scan: `'ab\\'cd'` in a string is `'ab\'cd'` when decoded.
        if not raw_json or label != "key_value_secret" \
                or reader.context(m.start("secret") - 1)[0] is None:
            yield m
        pos = _value_span(m, label)[1] if label in _URL_LABELS else m.end()


def _password_scan(
    pattern: PatternLike, text: str, raw_json: bool = False
) -> Iterator[tuple[MatchLike, bool]]:
    """(match, password_value(match)) for each password_assignment match,
    as _iter_matches finds them; the quote state of a line is carried from
    one match to the next (_QuoteReader), so a line is read once. With
    *raw_json* (a JSON document as it is written) only the value of a key
    counts: what is inside a string is judged once that is decoded."""
    reader = _QuoteReader(text)
    pos = 0
    while (m := pattern.search(text, pos)) is not None:
        quote = _password_quote(m)
        if raw_json and reader.context(quote)[0] is not None:
            pos = quote
            continue
        if not _runs_on(m, reader, quote):
            m = _PASSWORD_PLAIN_RE.match(text, m.start())
            if m is None:
                pos = quote
                continue
        value = password_value(m, reader, quote)
        yield m, value
        pos = m.end() if value else quote


_PASSWORD_PLAIN_RE = compile_linear(_PASSWORD_PLAIN, re.IGNORECASE)
# A value in a quoted string of the text (raw JSON, `bash -c "..."`): the other
# quote ends that string unless escaped, and \n ends the line.
_NESTED_VALUE_RE = compile_linear(r"(?:[^'\"\\]|\\[^nr])*")


def _runs_on(m: MatchLike, reader: _QuoteReader, quote: int) -> bool:
    """The quotes inside a password_assignment match's value belong to it. Not
    in code that builds one (`"password='" + pw + "'"`) nor after a prompt
    (`'Password: ') + "'"`): there a string is open where the value starts."""
    value = m.string[quote + 1 : m.end() - 1]
    if "'" not in value and '"' not in value:
        return True
    inside, nested = reader.context(quote)
    return inside is None or (inside != m.string[quote] and not nested
                              and _NESTED_VALUE_RE.fullmatch(value) is not None)


# How far back on its line a password value's quote is read (password_value).
_PASSWORD_LOOKBACK = 256
# What follows a prompt string's closing quote in code: `"Password: ")`,
# `"Password:", ""`, `"Password: " + name`, `"Password: "; ...`.
# Not `.`: in a shell `"Password: ".x` is one word (#317 QA round 2).
_AFTER_PROMPT = frozenset("),;+]}&|<>")
# A value that only names where a password comes from: an environment or
# command read (${DB_PASSWORD}, $DB_PASSWORD, $(cat pw)), a template
# ({{ pw }}, {password}) or a format placeholder (%(password)s). A `$` and
# lowercase (`$ecretPass1`) may be a literal: not a reference here. Not a
# reference (#317 QA round 2): `${VAR:-literal}` and other `${...}` forms
# (only a bare `${NAME}`, or one with an empty default, `${NAME:-}`, is),
# a `$(...)` printing a literal (_substitution_reference), and `{...}`
# holding a digit (`{x9fQz7kk9}`; a format field is a name: `{password}`,
# `{db.password}`).
_PASSWORD_REFERENCE_RE = compile_linear(
    r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=])?\}|\$[A-Z_][A-Z0-9_]*|\$\(.*\)|\{\{.*\}\}"
    r"|\{[\w.\[\]-]*\}|%\([\w.-]+\)[a-z]"
)
_REFERENCE_CHARS = frozenset("${%")
# `$(...)` (R4, round 3) is a value only when its first command prints a
# literal: echo / printf, also behind a wrapper (`command echo x`, `timeout 5
# echo x`, `/bin/echo x`, `busybox echo x`), or a program that prints its
# stdin given a literal here-string (`cat <<<x`, `base64 -d <<<x`). Any other
# program (`date +%s`, `node gen.js`, `psql ...`) is a reference.
_PRINTS = frozenset({"echo", "printf"})
_PRINTS_STDIN = frozenset({
    "cat", "tac", "head", "tail", "rev", "tr", "cut", "sed", "awk", "base64", "base32",
    "basenc", "xxd",
})
_COMMAND_END_RE = compile_linear(r"[|;&\n]")

def _password_quote(m: MatchLike) -> int:
    """Index of the quote that opens a password_assignment match's value:
    the one after the separator."""
    text, i = m.string, m.start()
    while text[i] not in ":=":
        i += 1
    i += 1
    while text[i].isspace():
        i += 1
    return i


def password_span(m: MatchLike) -> tuple[int, int]:
    """(start, end) of a password_assignment match's value, between its quotes."""
    return _password_quote(m) + 1, m.end() - 1


def password_values(pattern: PatternLike, text: str) -> Iterator[MatchLike]:
    """The password_assignment matches of *pattern* in *text* that hold a
    value (password_value), found as the scanner finds them."""
    return (m for m, value in _password_scan(pattern, text) if value)


def _prints_literal(operands: list[str]) -> bool:
    """An operand of echo / printf is a literal, read up to the first
    redirection or substitution (`2>/dev/null`, `$(pass show x)`: not text
    it prints as written)."""
    for w in operands:
        if any(c in w for c in "<>`") or "$(" in w:
            return False
        if _literal_word(w):
            return True
    return False


def _literal_word(word: str) -> bool:
    """*word* is text written here: not an option, a variable or a printf
    format (`%s`)."""
    return not word.startswith("-") and not any(c in word for c in "$%`") \
        and any(c.isalnum() for c in word)


def _substitution_reference(inner: str) -> bool:
    """The command of a `$(...)` password value does not print a literal (see
    _PRINTS)."""
    from .shell_words import program_index

    end = _COMMAND_END_RE.search(inner)
    first, here, after = (inner[:end.start()] if end else inner).partition("<<<")
    words, rest = first.split(), after.split()
    if words and words[0] in _PRINTS:
        return False
    words += rest[1:]
    k = program_index(words)
    if k is not None and words[k].rsplit("/", 1)[-1] == "busybox":
        k = k + 1 if k + 1 < len(words) else None
    if k is None:
        return True
    program = words[k].rsplit("/", 1)[-1]
    if program in _PRINTS:
        return not _prints_literal(words[k + 1:])
    return not (here and rest and program in _PRINTS_STDIN and _literal_word(rest[0]))


def _reference(value: str) -> bool:
    """*value* only names where a password comes from (_PASSWORD_REFERENCE_RE,
    narrowed as described there)."""
    if not _REFERENCE_CHARS.intersection(value[:2]) or not _PASSWORD_REFERENCE_RE.fullmatch(
            value):
        return False
    if value.startswith("$("):
        return value.endswith(")") and _substitution_reference(value[2:-1])
    if value[0] == "{" and value[1] != "{":
        if any(c.isdigit() for c in value):
            return False  # `{x9fQz7kk9}`: a field names a thing, not a digit string (#317)
    return True


# Stock local defaults (F1, round 3): `${NAME:-postgres}` is a password that
# applies only when nothing is set, and is a well-known default. The finding
# is kept, at LOW. Exact, lowercase.
STOCK_DEFAULT_PASSWORDS = frozenset({
    "postgres", "changeme", "password", "secret", "admin", "root", "example", "test", "dev",
    "local", "mysql", "pass", "passwd", "changeit", "development",
})
_STOCK_DEFAULT_RE = compile_linear(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=]([a-z]+)\}")


def stock_default_cap(value: str) -> Severity | None:
    """LOW when *value* is exactly `${NAME:-<stock default>}` (also `-`,
    `:=`, `=`) with a default in STOCK_DEFAULT_PASSWORDS; else None (keep)."""
    m = _STOCK_DEFAULT_RE.fullmatch(value)
    if m is None or m.group(1) not in STOCK_DEFAULT_PASSWORDS:
        return None
    return Severity.LOW


_STRING_PREFIX_RE = compile_linear(r"(?:^|\W)(?:[bfru]|[bf]r|r[bf])$", re.IGNORECASE)


def _apostrophe(text: str, i: int) -> bool:
    """The `'` at *i* is in a word (`it's`), not the quote of `b'abc'`."""
    return i > 0 and text[i - 1].isalpha() and text[i + 1 : i + 2].isalpha() \
        and not _STRING_PREFIX_RE.search(text[max(0, i - 3) : i])


class _QuoteReader:
    """Which quote is open at a position of *text*, read left to right from
    the start of the line (quotes and backslash escapes) and carried from
    one call to the next on the same line, so each char is read once."""

    __slots__ = ("text", "cr", "line", "pos", "inside", "nested", "escaped", "words")

    def __init__(self, text: str, words: bool = True):
        self.text = text
        self.words = words  # an apostrophe in a word is a letter
        self.cr = "\r" in text
        self.line = -2
        self.pos = 0
        self.inside: str | None = None
        # Open in that one: a string of the other quote, one of `\\"` (or `\\'`).
        self.nested = self.escaped = False

    def context(self, quote: int) -> tuple[str | None, bool]:
        """(open_at, a string is open in that one) at *quote*, with its line read from the start
        however long it is; only what is new since the last call is read."""
        known = self.line != -2 and self.pos <= quote
        lo = self.pos if known else 0
        line = self.text.rfind("\n", lo, quote)
        if self.cr:
            line = max(line, self.text.rfind("\r", lo, quote))
        inside = self.open_at(self.line if known and line < 0 else line, quote)
        return inside, self.nested or self.escaped

    def open_at(self, line: int, quote: int) -> str | None:
        text = self.text
        if line != self.line or self.pos > quote:
            self.line, self.pos, self.inside, self.nested = line, line + 1, None, False
            self.escaped = False
        i, inside = self.pos, self.inside
        while i < quote:
            c = text[i]
            if c == "\\":
                if inside is not None and text[i + 1 : i + 2] == inside:
                    self.escaped = not self.escaped
                i += 2
                continue
            if c == '"' or c == "'" and (
                    inside == c or not (self.words and _apostrophe(text, i))):
                if inside is None:
                    inside, self.nested, self.escaped = c, False, False
                elif c == inside:
                    inside = None
                else:
                    self.nested = not self.nested
            i += 1
        self.pos, self.inside = i, inside
        return inside


def password_value(
    m: MatchLike, reader: _QuoteReader | None = None, quote: int | None = None
) -> bool:
    """A password_assignment match holds an actual value: the quote after
    the label is not the end of a prompt string (the string the label is in,
    closed by that same quote char and followed by code: ``read -rsp
    "Password: " PW``, ``getpass("Password: ")``), the value stays on one
    line and is not a variable, template or format reference. The quote is
    judged by reading the line up to it (quotes and backslash escapes, at
    most _PASSWORD_LOOKBACK chars back); a line start further back is not
    read and the value counts. Only a value that starts with a space or one
    of _AFTER_PROMPT, and holds no `<` (a redirection or here-string feeding
    the prompt), can be prompt text; any other is a value at once."""
    text = m.string
    if quote is None:
        quote = _password_quote(m)
    value = text[quote + 1 : m.end() - 1]
    if len(value) < 8 or "\n" in value or "\r" in value or _reference(value):
        return False
    first = value[0]
    if not (first.isspace() or first in _AFTER_PROMPT) or "<" in value:
        return True  # `"Password: " PW <<< "x9f!Qz7#kk"`: a literal fed to it
    if reader is None:
        reader = _QuoteReader(text)
    lo = max(0, quote - _PASSWORD_LOOKBACK)
    line = text.rfind("\n", lo, quote)
    if reader.cr:
        line = max(line, text.rfind("\r", lo, quote))
    if line < 0 and lo > 0:
        return True  # the line starts out of view
    inside = reader.open_at(line, quote)
    # The quote closes the string the label is in: what follows is a prompt's
    # own code (a space, `)`, `,`, `+`, ...), not a value.
    return inside != text[quote]


_BACKSLASH_PAIR_RE = compile_linear(r"\\(.)")


def _is_placeholder(m: MatchLike, label: str, file_path: str | None = None) -> bool:
    """``_is_false_positive`` for a match, judged on the right text.

    For a URL that is only its password: a host like ``db.example.com``
    or a ``?application_name=test_key`` tail says nothing about it. The host
    only decides whether a stock password (``postgres``) is a real one.
    """
    if label in _URL_LABELS or label == "url_credentials":
        start, end = _value_span(m, label)
        # One char past a DB URL's match: its tail stops at "@" and "\\",
        # which _url_host must see (``@[::1]@evil.com`` is not local).
        rest = m.string[end : m.end() + 1 if label in _URL_LABELS else end + 512]
        # One scheme, no +srv: mongodb+srv://u:root@localhost/ is not local.
        local = _url_host(rest) in _LOCAL_HOSTS and _local.one_scheme(m.string, start - 1)
        return _is_false_positive(m.string[start:end], file_path, stock_ok=local)
    validator = _PII_VALIDATORS.get(label)
    if validator is not None and not validator(_match_value(m)):
        return True
    if label == "password_assignment" and not password_value(m):
        return True
    value = _match_value(m)
    if label == "password_assignment":  # a shell's quotes are not the value's
        value = value.replace("'\"'\"'", "'")
        # nor are escapes, which make a random value longer and look repetitive
        if not _is_false_positive(_BACKSLASH_PAIR_RE.sub(r"\1", value), file_path):
            return False
    return _is_false_positive(value, file_path)


def _first_live_match(
    pattern: PatternLike, label: str, text: str, file_path: str | None = None
) -> MatchLike | None:
    """First match of *pattern* in *text* that is neither redacted nor a placeholder.

    Both are skipped here, not by the caller: a placeholder or redacted
    match must not hide a live one later in the same text.
    """
    for m in _iter_matches(pattern, label, text):
        if not _is_redacted_value(m, label) and not _is_placeholder(m, label, file_path):
            return m
    return None


# (start, end, label, value) of a secret found in some text.
_Span = tuple[int, int, str, str]


def _may_name_key(text: str) -> bool:
    """False only if no password_assignment or key_value_secret name is in
    *text*. A non-ASCII char can equal an ASCII one when case is ignored."""
    if not text.isascii():
        return True
    text = text.lower()
    return any(w in text for w in ("passw", "pwd", "secret", "token", "api"))


def _spans(
    text: str, patterns: list[tuple[PatternLike, str]], raw_json: bool = False
) -> tuple[list[_Span], list[_Span]]:
    """The value spans to hide in *text*: by today's rules, and by the ones
    before #357, where a password ended at its first quote and raw JSON text
    was matched like any other. Those hide some values by accident, such as a
    weak password followed by ``\\n`` and more text in a log line. Redaction
    hides both, so it never hides less than it did; findings use today's only.
    """
    new: list[_Span] = []
    old: list[_Span] = []
    keys = _may_name_key(text)
    for pattern, label in patterns:
        by_key = label in ("password_assignment", "key_value_secret")
        if len(text) < getattr(pattern, "min_width", 0) or by_key and not keys:
            continue
        found = []
        for m in _iter_matches(pattern, label, text, raw_json):
            # Leave placeholders/test data alone; they are not real redactions.
            if not _is_placeholder(m, label):
                found.append((*_value_span(m, label), label))
        before = found
        if by_key:
            plain = (_first_quote_values(text) if label == "password_assignment"
                     else (m.span("secret") for m in _KV_PLAIN_RE.finditer(text)))
            before = [(s, e, label) for s, e in plain if not _is_false_positive(text[s:e], None)]
        # Skip only values that are exactly the placeholder (idempotent
        # re-runs). A value that merely contains it ("hunter-[REDACTED]!")
        # still gets fully redacted so no fragment of it is left behind.
        for spans, out in ((found, new), (before, old)):
            out += [(s, e, name, text[s:e]) for s, e, name in spans
                    if s < e and text[s:e] != _REDACTED]
    return new, old


def _first_quote_values(text: str) -> Iterator[tuple[int, int]]:
    """Password values as they were read before #357: up to the first quote,
    every apostrophe on the line a quote."""
    reader = _QuoteReader(text, words=False)
    pos = 0
    while (m := _PASSWORD_PLAIN_RE.search(text, pos)) is not None:
        quote = _password_quote(m)
        if password_value(m, reader, quote):
            yield password_span(m)
            pos = m.end()
        else:
            pos = quote


_KV_PLAIN_RE = compile_linear(_KV_PLAIN, re.IGNORECASE, bound=_SECRET_BOUND)


def _merge(spans: list[_Span]) -> list[_Span]:
    """*spans* in order, those that touch as one with the leftmost's label.

    Every pattern is matched against the original text and overlapping value
    spans are merged before anything is replaced: replacing pattern by
    pattern let one replacement hide another value ("sk-proj-...api_key=V"
    became "[REDACTED]_key=V", which no pattern matches).
    """
    merged: list[_Span] = []
    for span in sorted(spans, key=lambda s: s[:2]):
        if merged and span[0] <= merged[-1][1]:
            start, end, label, value = merged[-1]
            merged[-1] = (start, max(end, span[1]), label, value)
        else:
            merged.append(span)
    return merged


def _find_spans(
    text: str, patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS
) -> list[tuple[int, int, str]]:
    """Merged (start, end, label) value spans of every real match in *text*."""
    new, old = _spans(text, patterns)
    return [s[:3] for s in _merge(new + old)]


def _hide(text: str, spans: list[_Span], found: list[dict] | None = None) -> tuple[str, int]:
    """*text* without the values at *spans*, and how many were hidden. A
    masked finding of each is appended to *found*, on the line it starts on."""
    merged = _merge(spans)
    pieces: list[str] = []
    pos = 0
    lineno = 1  # line of *pos*, counted incrementally (spans are sorted)
    for start, end, label, value in merged:
        pieces += [text[pos:start], _REDACTED]
        lineno += text.count("\n", pos, start)
        if found is not None:
            found.append({"type": label, "line": lineno, "preview": _mask_value(value, label)})
        lineno += text.count("\n", start, end)
        pos = end
    return "".join(pieces) + text[pos:], len(merged)


def _redact_text(
    text: str,
    patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS,
    found: list[dict] | None = None,
) -> tuple[str, int]:
    """Redact secret values in *text*. Returns (new_text, real_redaction_count).

    If *found* is given, a masked finding per redaction is appended to it.
    """
    new, old = _spans(text, patterns)
    return _hide(text, new + old, found)


# A JSON string token; group 1 is set when it is an object key. An
# unterminated one (only in nested, non-JSON text) runs to the end of the
# text and fails to decode: failing the match instead would rescan the rest
# of the text from every later quote (quadratic).
_JSON_STRING_RE = compile_linear(
    r'"(?:[^"\\]|\\.)*+(?:"(\s*:)?|\\?\Z)',
    # Same matches for RE2: the loop never gives back, since after its last
    # turn the text holds '"', a lone trailing '\\' or nothing, and each of
    # those ends the match; a turn given back leaves a char that cannot.
    re2_form=r'"(?:[^"\\]|\\.)*(?:"(\s*:)?|\\?\Z)',
    bound=_SECRET_BOUND,
)


# A line of an `.env` or YAML dump: only a name and its literal value, also as
# `cat -n`, grep, diff and docker print it. Hidden however weak the value is:
# key_value_secret, which findings use, skips `hunter22` and `letmeinplease`.
_DUMP_LINE = (
    r"(?:[^\s:=]{1,200}+:)?(?: *+\d++ *+[\u2192|:\t-])?+[\s+#-]*+(?:(?:export|set|env)\s+)?"
    r"['\"]?(?:[\w.-]*[_.-])?(?:password|passwd|pwd|secret|token|api[_-]?key)(?:[_-]key)?['\"]?"
    r"(?:=|\s*:\s+|(?P<spaced>\s*=\s*))"
    r"(?:\"(?P<dq>(?:[^\"\\]|\\.)+)\"|'(?P<sq>(?:[^']|'')+)'|(?P<bare>[^\s'\"]\S*))"
    r"(?:\s+#.*)?\s*"
)
_DUMP_LINE_RE = compile_linear(
    _DUMP_LINE, re.IGNORECASE, bound=_SECRET_BOUND,
    # Same value for RE2: what a possessive part gives back is a "-" the name
    # may start with, or leaves a char the next part cannot match.
    re2_form=re.sub(r"([*+?}])\+", r"\1", _DUMP_LINE),
)
# What such a line may hold instead of a literal: a reference ($X, <X>, {{ x }},
# a call, a path), a type or a plain word like `true`, or code (`password=password,`).
_DUMP_REFERENCE_RE = compile_linear(
    r"[*<{%/$\u2026\[`\\]|[\w.]*[(\[]|[a-z_]+[,)]+\Z|\S*\*{3}"
    r"|(?:self|this|os|process|config|settings|args|env|req|request|secrets|vars)\."
    r"|(?:true|false|null|none|nil|undefined|yes|no|str|string|int|integer|number|bytes|bool"
    r"|boolean|any|object)[\"']?[,;]?\s*\Z", re.IGNORECASE, bound=_SECRET_BOUND)


def _dump_spans(text: str) -> list[_Span]:
    """The values of the _DUMP_LINE_RE lines in *text*."""
    spans: list[_Span] = []
    pos = 0
    for line in text.split("\n") if _may_name_key(text) else ():
        if len(line) <= 4096 and _may_name_key(line) and (m := _DUMP_LINE_RE.fullmatch(line)):
            group = next(g for g in ("dq", "sq", "bare") if m.start(g) >= 0)
            start, end = m.span(group)
            value = line[start:end]
            # A bare word after " = " is code: `token = token`
            code = m.start("spaced") >= 0 and group == "bare" and not any(
                c.isdigit() for c in value)
            if not (code or value == _REDACTED or _is_placeholder_value(value)
                    or _DUMP_REFERENCE_RE.match(line[start:])):
                spans.append((pos + start, pos + end, "key_value_secret", value))
        pos += len(line) + 1
    return spans


def _string_spans(text: str, patterns: list[tuple[PatternLike, str]]) -> list[_Span]:
    """The secrets in the decoded value of every JSON string in *text*, keys
    left out, as spans of *text* (whole escapes, so valid JSON stays valid).

    A decoded value can hold JSON itself (a tool_result of ``cat many.json``),
    whose ``\\"`` hide its secrets just as they did one layer up: its strings
    are read the same way. A string that does not decode (only in nested
    text, where a quote may be no string's) is skipped.
    """
    spans: list[_Span] = []
    for m in _JSON_STRING_RE.finditer(text):
        if m.group(1):
            continue
        try:
            value = json.loads(m.group(0))
        except ValueError:
            continue
        inner = _value_spans(value, patterns)
        if inner:
            at = _raw_positions(m.group(0), {p for s in inner for p in s[:2]})
            spans += [(m.start() + at[s], m.start() + at[e], *rest) for s, e, *rest in inner]
    return spans


def _raw_positions(token: str, positions: set[int]) -> dict[int, int]:
    """Where each index of the decoded string is in its JSON *token*."""
    at: dict[int, int] = {}
    raw, decoded = 1, 0
    for p in sorted(positions):
        while 0 <= (esc := token.find("\\", raw)) < raw + p - decoded:
            decoded += esc - raw + 1
            raw = esc + 2
            if token[esc + 1] == "u":
                raw = esc + 6
                high, low = token[esc + 2 : esc + 4].lower(), token[raw : raw + 4].lower()
                if high in ("d8", "d9", "da", "db") and low in (
                    "\\udc", "\\udd", "\\ude", "\\udf"
                ):
                    raw += 6  # a surrogate pair is one char
        raw += p - decoded
        decoded = p
        at[p] = raw
    return at


def _value_spans(text: str, patterns: list[tuple[PatternLike, str]]) -> list[_Span]:
    """The secrets in *text*, a decoded JSON string: the lines of it that are
    JSON (``cat a.jsonl``) as such, the text between them in one piece, since
    some secrets (PEM blocks) span lines."""
    spans: list[_Span] = []
    if any(label == "key_value_secret" for _, label in patterns):
        spans += _dump_spans(text)
    pos = 0
    for is_json, piece in _json_pieces(text):
        new, old = _spans(piece, patterns, raw_json=is_json)
        found = new + old
        # ponytail: one recursion per escape layer; each layer halves the
        # backslashes, so depth stays logarithmic in the string length.
        if is_json or "\\" in piece:
            found += _string_spans(piece, patterns)
        spans += [(pos + s, pos + e, *rest) for s, e, *rest in found]
        pos += len(piece) + 1
    return spans


def _json_pieces(text: str) -> Iterator[tuple[bool, str]]:
    """(it is JSON, piece) for *text* as a whole if it is JSON, else for each
    line that is and each run of lines between those."""
    def is_json(s: str) -> bool:
        if s.lstrip()[:1] not in ("{", "["):
            return False
        try:
            json.loads(s)
        except ValueError:
            return False
        except RecursionError:  # nested too deeply: its strings are still read
            return True
        return True

    if is_json(text):
        yield True, text
        return
    for json_line, lines in groupby(text.split("\n"), is_json):
        if json_line:
            yield from ((True, line) for line in lines)
        else:
            yield False, "\n".join(lines)


_NOT_JSON = object()


def _json_skeleton(text: str) -> Any:
    """Parse *text* and blank out string values, keeping keys and structure.

    Returns ``_NOT_JSON`` if *text* is not valid JSON.
    """
    def _shape(obj: Any) -> Any:
        if isinstance(obj, str):
            return str
        if isinstance(obj, list):
            return [_shape(v) for v in obj]
        if isinstance(obj, dict):
            return {k: _shape(v) for k, v in obj.items()}
        return obj

    try:
        return _shape(json.loads(text))
    except ValueError:
        return _NOT_JSON


def _redact_line(
    line: str,
    patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS,
    found: list[dict] | None = None,
) -> tuple[str, int]:
    """Redact one JSONL line (without its newline) or one JSON document.

    Invariant: text that was valid JSON stays valid JSON with the same keys
    and structure. The raw text sees key/value context
    (``"password": "..."``); spans found there that would change the JSON
    structure (e.g. a match over two string values) are dropped. In every
    string value the decoded text is searched too: in the raw text a shell
    quote is ``\\"`` and a newline ``\\n``, which hide secrets
    ("...nmysql -p..."). *found* collects findings as for ``_redact_text``.
    """
    before = _json_skeleton(line)
    if before is _NOT_JSON:
        return _redact_text(line, patterns, found)
    count = 0
    # Again after a hit: what is left of a value can match once a part of it
    # is hidden (``'[REDACTED] rest"``); that is not counted as another value.
    for again in range(3):
        spans: list[_Span] = []
        for raw in _spans(line, patterns, raw_json=True):
            if raw and _json_skeleton(_hide(line, raw)[0]) == before:
                spans += raw
        spans = _merge(spans + _string_spans(line, patterns))
        if not spans:
            break
        count += _hide(line, [s for s in spans if not again or _REDACTED not in
                              line[s[0] : s[1]]], found)[1]
        line = _hide(line, spans)[0]
    return line, count


def _create_exclusive(path: Path, data: bytes, mode: int) -> None:
    """Create *path* (``FileExistsError`` if it exists), write *data*, fsync."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(path, mode)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def _atomic_write_bytes(
    path: Path,
    data: bytes,
    mode: int,
    *,
    before_replace: Callable[[], None] | None = None,
    exclusive: bool = False,
) -> None:
    """Write *data* to *path* via a same-directory temp file + os.replace().

    *before_replace* runs last, once the temp file is complete and durable;
    if it raises, nothing is replaced and the temp file is removed. With
    *exclusive* the temp file is hard-linked into place instead, which fails
    with ``FileExistsError`` rather than overwrite *path*.
    """
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        if before_replace is not None:
            before_replace()
        if exclusive:
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise
            except (OSError, NotImplementedError):
                # No hard links here (exFAT, some SMB mounts): create the
                # file exclusively and write it in place. A crash can leave
                # it partial, so a failed write removes it.
                _create_exclusive(path, data, mode)
            os.unlink(tmp)
        else:
            os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class LogBusyError(OSError):
    """The log was written to a moment ago, so a running agent may own it."""


class LogChangedError(OSError):
    """The log kept changing while it was being redacted; nothing was written."""


# A log last written to less than this many seconds ago is assumed to belong
# to a running agent: refused unless the caller forces it.
_RECENT_WRITE_SECONDS = 5.0
# Redaction passes before giving up on a log that keeps growing under us.
_MAX_REDACT_ATTEMPTS = 3


def _file_signature(st: os.stat_result) -> tuple[int, int, int, int]:
    """What changes when someone writes to, truncates or replaces a file."""
    return (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)


def _refuse_symlink(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(
            f"{path} is a symlink; refusing to rewrite it (the link would be replaced "
            f"by a regular file and the real file {path.resolve()} would keep every "
            "secret). Run the command on the real file."
        )


def _backup_path(log_path: Path) -> Path:
    """A not-yet-used ``<name>.bak.<UTC timestamp>`` beside *log_path*."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    base = log_path.with_name(f"{log_path.name}.bak.{stamp}")
    candidate, n = base, 0
    while candidate.exists():
        n += 1
        candidate = base.with_name(f"{base.name}-{n}")
    return candidate


def _redact_log_once(
    log_path: Path,
    patterns: list[tuple[PatternLike, str]],
    force: bool,
) -> tuple[int, Path | None]:
    """One read-redact-replace pass. Raises ``LogChangedError`` if the file
    changed after it was read (nothing written, any backup removed)."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, flags)
    with os.fdopen(fd, "rb") as fh:
        before = os.fstat(fh.fileno())
        original = fh.read()
    signature = _file_signature(before)

    total = 0
    new_lines: list[str] = []
    for line in original.decode("utf-8", errors="surrogateescape").split("\n"):
        new_line, count = _redact_line(line, patterns)
        new_lines.append(new_line)
        total += count
    if total == 0:
        return 0, None

    age = time.time() - before.st_mtime
    if not force and age < _RECENT_WRITE_SECONDS:
        raise LogBusyError(
            f"{log_path} was modified {max(age, 0.0):.1f}s ago and may still be in use; "
            "not redacted. Wait for the agent to finish, or use --force."
        )

    def _unchanged() -> None:
        if _file_signature(os.stat(log_path)) != signature:
            raise LogChangedError(
                f"{log_path} changed while it was being redacted; nothing was written"
            )

    _unchanged()
    backup = _backup_path(log_path)
    while True:
        try:
            _atomic_write_bytes(backup, original, 0o600, exclusive=True)
            break
        except FileExistsError:
            backup = _backup_path(log_path)
    try:
        data = "\n".join(new_lines).encode("utf-8", errors="surrogateescape")
        _atomic_write_bytes(
            log_path, data, stat.S_IMODE(before.st_mode), before_replace=_unchanged
        )
    except BaseException:
        # No redacted file was written, so no backup of this run is wanted.
        with contextlib.suppress(OSError):
            backup.unlink()
        raise
    return total, backup


def redact_log_file(
    log_path: Path,
    backups: list[Path] | None = None,
    *,
    patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS,
    force: bool = False,
) -> int:
    """Replace the values of detected secrets in a JSONL log file with [REDACTED].

    Works line-by-line on the raw bytes (decoded with ``surrogateescape`` so
    invalid UTF-8 round-trips exactly). Only the secret value is replaced; key
    names, quotes and every other byte are kept, and valid JSON lines stay
    valid JSON. When anything is redacted, a fresh ``<name>.bak.<UTC time>``
    copy of the original bytes is kept for this run (owner-only permissions,
    it still holds the secrets) and the file is replaced atomically with its
    original permission mode. Earlier backups are never touched or reused, so
    a backup always holds exactly the file this run started from.

    The file is read, redacted and replaced; a line appended in between would
    be lost, so the file's size, mtime and inode are compared before the
    replace and the pass is redone (up to ``_MAX_REDACT_ATTEMPTS`` times) if
    they moved. A file that keeps changing raises ``LogChangedError`` with the
    log untouched. A file written to within ``_RECENT_WRITE_SECONDS`` raises
    ``LogBusyError`` unless *force*. A symlink raises ``ValueError``.

    If *backups* is given and anything was redacted, the new backup path is
    appended to it so callers can tell the user where the unredacted copy lives.

    Returns the number of real (non-false-positive) redactions.
    """
    _refuse_symlink(log_path)
    for attempt in range(_MAX_REDACT_ATTEMPTS):
        try:
            total, backup = _redact_log_once(log_path, patterns, force)
        except LogChangedError:
            if attempt == _MAX_REDACT_ATTEMPTS - 1:
                raise
            continue
        if backup is not None and backups is not None:
            backups.append(backup)
        return total
    raise AssertionError("unreachable")  # pragma: no cover


@dataclass
class ScrubResult:
    """Outcome of ``scrub_file``. ``findings`` hold masked previews only."""

    file: Path
    output: Path | None
    backup: Path | None
    dry_run: bool
    redacted: int
    findings: list[dict] = field(default_factory=list)


def _redact_lines(
    text: str, patterns: list[tuple[PatternLike, str]], findings: list[dict]
) -> tuple[str, int]:
    """``_redact_line`` on each line of *text*, findings on file line numbers.

    Refuses (``ValueError``) a result where a JSON line would stop parsing.
    """
    new_lines: list[str] = []
    redacted = 0
    for lineno, line in enumerate(text.split("\n"), start=1):
        found: list[dict] = []
        new_line, n = _redact_line(line, patterns, found)
        if n and _json_skeleton(new_line) is _NOT_JSON and _json_skeleton(line) is not _NOT_JSON:
            raise ValueError(f"line {lineno}: scrubbed output would not be valid JSON; not written")
        for f in found:
            f["line"] += lineno - 1
        findings += found
        new_lines.append(new_line)
        redacted += n
    return "\n".join(new_lines), redacted


# Around a JSON document: whitespace and a UTF-8 BOM.
_JSON_PADDING = " \t\r\n﻿"


def scrub_file(
    path: Path,
    *,
    patterns: list[tuple[PatternLike, str]] = _SECRET_PATTERNS,
    in_place: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> ScrubResult:
    """Redact *patterns* in one file; write a ``.scrubbed`` copy or, with
    *in_place*, replace the file keeping ``<name>.bak``. Raises ``ValueError``
    for a binary file or an existing ``.bak`` (it would be stale),
    ``FileExistsError`` for an existing ``.scrubbed`` copy unless *force*,
    ``OSError`` on I/O failure. *dry_run* does all the work but writes nothing.
    """
    if in_place:
        _refuse_symlink(path)
    copy = path.with_name(path.stem + ".scrubbed" + path.suffix)
    if not in_place and not dry_run and not force and os.path.lexists(copy):
        raise FileExistsError(f"{copy} already exists; use --force to overwrite it")
    original = path.read_bytes()
    if b"\0" in original[:8192]:
        raise ValueError(f"{path} looks like a binary file (NUL byte); not scrubbed")
    backup = path.with_name(path.name + ".bak")
    if in_place and not dry_run and backup.exists():
        raise ValueError(f"{backup} already exists; move it away before --in-place")
    text = original.decode("utf-8", errors="surrogateescape")
    findings: list[dict] = []
    body = text.strip(_JSON_PADDING)
    doc = _json_skeleton(body) if path.suffix.lower() != ".jsonl" else _NOT_JSON
    if doc is not _NOT_JSON:
        # One JSON document (.json, a Cline api_conversation_history.json,
        # any file that parses): secrets in it hide behind JSON escapes.
        lead = text[: len(text) - len(text.lstrip(_JSON_PADDING))]
        new_body, redacted = _redact_line(body, patterns, findings)
        if _json_skeleton(new_body) != doc:
            raise ValueError(f"{path}: scrubbed output would not be valid JSON; not written")
        new_text = lead + new_body + text[len(lead) + len(body) :]
        for f in findings:
            f["line"] += lead.count("\n")
    elif path.suffix.lower() == ".jsonl":
        new_text, redacted = _redact_lines(text, patterns, findings)
    else:
        # Whole text first: some secrets (PEM blocks) span lines. Then each
        # line again: one that is a JSON string gets the decoded pass.
        pieces: list[str] = []
        redacted, line = 0, 0
        for is_json, piece in _json_pieces(text):
            found: list[dict] = []
            new_piece, n = (_redact_line if is_json else _redact_text)(piece, patterns, found)
            findings += [{**f, "line": f["line"] + line} for f in found]
            pieces.append(new_piece)
            redacted += n
            line += piece.count("\n") + 1
        new_text = "\n".join(pieces)
        new_text, extra = _redact_lines(new_text, patterns, findings)
        redacted += extra

    findings.sort(key=lambda f: f["line"])
    result = ScrubResult(path, None, None, dry_run, redacted, findings)
    if dry_run or (in_place and not redacted):
        return result
    data = new_text.encode("utf-8", errors="surrogateescape")
    mode = stat.S_IMODE(path.stat().st_mode)
    if in_place:
        _atomic_write_bytes(backup, original, 0o600)
        _atomic_write_bytes(path, data, mode)
        result.output, result.backup = path, backup
    else:
        result.output = copy
        _atomic_write_bytes(copy, data, mode, exclusive=not force)  # one made meanwhile
    return result


# ---------------------------------------------------------------------------
# Impact assessment helpers
# ---------------------------------------------------------------------------


def _pattern_for_secret_type(secret_type: str) -> PatternLike | None:
    """Look up compiled regex by label from _SECRET_PATTERNS."""
    for pattern, label in _SECRET_PATTERNS:
        if label == secret_type:
            return pattern
    return None


def _build_active_session_map() -> dict[str, int]:
    """Return {log_filename: pid} for currently running agents."""
    from agentwatch.discovery import find_running_agents

    mapping: dict[str, int] = {}
    for agent in find_running_agents():
        if agent.log_file is not None:
            mapping[agent.log_file.name] = agent.pid
    return mapping


def _check_source_file(
    file_path: str, secret_type: str
) -> tuple[bool, int | None]:
    """Check if the secret pattern still matches in the source file.

    Returns (found, line_number) — line_number is 1-indexed if found.
    """
    pattern = _pattern_for_secret_type(secret_type)
    if pattern is None:
        return False, None

    try:
        source = Path(file_path)
        if not source.is_file():
            return False, None
        text = source.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False, None

    for lineno, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return True, lineno
    return False, None


def _check_env_vars(secret_type: str) -> list[str]:
    """Return names of env vars whose values match the secret pattern."""
    pattern = _pattern_for_secret_type(secret_type)
    if pattern is None:
        return []

    matches: list[str] = []
    for var_name, var_value in os.environ.items():
        if pattern.search(var_value):
            matches.append(var_name)
    return matches


def assess_impact(
    findings: list[AuditFinding],
    *,
    active_session_map: dict[str, int] | None = None,
) -> None:
    """Populate finding.impact in-place for all findings.

    Pass active_session_map to avoid calling find_running_agents() (useful in tests).
    """
    if active_session_map is None:
        active_session_map = _build_active_session_map()

    for finding in findings:
        impact = ImpactAssessment()

        # Active session check
        pid = active_session_map.get(finding.log_file)
        if pid is not None:
            impact.is_active_session = True
            impact.active_pid = pid

        # Source file check
        if finding.file_path:
            found, lineno = _check_source_file(finding.file_path, finding.secret_type)
            impact.still_in_source = found
            impact.source_line = lineno

        # Environment variable check
        impact.env_var_matches = _check_env_vars(finding.secret_type)

        finding.impact = impact
