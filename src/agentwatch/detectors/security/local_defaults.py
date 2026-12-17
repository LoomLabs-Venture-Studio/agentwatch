"""Local development defaults (Sprint 50): a database URL with a stock
password on this machine or a docker-compose service is low severity.

A ``url_credentials`` or ``database_connection_string`` finding is lowered
to LOW only when the URL's whole authority (after its ``@``) is exactly a
loopback literal or a compose service name, with an optional port, the rest
of the URL has no ``?`` (libpq's ``?host=`` overrides the host) and no
second ``@``, the URL's token (back to whitespace or a quote) holds exactly
one ``://`` and no ``+srv``, a quote right after the authority closes the
URL, AND the password is exactly one of
DEFAULT_DB_PASSWORDS.
Never dropped: the finding, its fingerprint and its dedup key are unchanged.
Exact-string matching only, no shell parsing.
"""

from __future__ import annotations

import ipaddress

from agentwatch._regex import compile_linear

from ..base import Severity
from . import example_keys as _examples

# Stock passwords of local dev databases (docker-compose, official image
# docs, tutorials). Exact and case-sensitive: "Postgres1" is not "postgres".
DEFAULT_DB_PASSWORDS = frozenset({
    "postgres", "password", "example", "secret", "changeme",
    "root", "mysql", "test", "dev",
})

# docker-compose service names, as the whole host. "db.evil.com" is not "db".
COMPOSE_HOSTS = frozenset({"db", "postgres", "mysql", "redis", "mongo"})

# The authority (host[:port]) of a URL, as written: up to /, ?, #, \,
# whitespace or quote. A character class with no nesting: linear.
_AUTHORITY = compile_linear(r"[^/?#\\\s'\"`]*")
# How far back from the password the scheme's "://" is looked for: the
# user part is at most 256 chars in every URL pattern (secret_scanner).
SCHEME_LOOKBACK = 300
# Where a URL's token starts: after the last whitespace, quote or raw-JSON
# \n, \r or \t escape (as the decoded text would read). Searched on the
# reversed text, so the escape is written backwards.
_TOKEN_BREAK = compile_linear(r"[\s'\"`]|[nrt]\\")
# A quote right after the authority must close the URL: the end, whitespace
# or , ) ; } ]. Anything else may join more host (a shell turns
# db".evil.com" into db.evil.com, db"$SUFFIX" into db<anything>).
_QUOTE = frozenset("'\"`")
_QUOTE_CLOSES = compile_linear(r"['\"`](?:[\s,);}\]]|\Z)")

# The rest of the URL after its authority, up to whitespace or a quote.
_URL_REST = compile_linear(r"[^\s'\"`]*")
_PORT = compile_linear(r":[0-9]{1,5}")
_IPV4 = compile_linear(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")


def loopback(host: str) -> bool:
    """*host* (no port) is exactly ``localhost`` (any case), ``::1``,
    ``[::1]`` or a dotted-quad 127.0.0.0/8 address. Decimal, hex, octal or
    short IPv4 forms, ``0.0.0.0`` and any name around them are not."""
    h = host.lower()
    if h in ("localhost", "::1", "[::1]"):
        return True
    if not _IPV4.fullmatch(h):
        return False
    try:
        return ipaddress.IPv4Address(h).is_loopback  # rejects leading zeros
    except ValueError:
        return False


def split_port(token: str) -> str:
    """*token* without one trailing ``:port``. ``::1:5432`` is an IPv6
    address of its own, not ``::1`` port 5432, so it is returned whole."""
    head, sep, port = token.rpartition(":")
    if sep and head and _PORT.fullmatch(sep + port) and ":" not in head:
        return head
    if sep and head.startswith("[") and head.endswith("]") and _PORT.fullmatch(sep + port):
        return head
    return token


def local_db_host(token: str) -> bool:
    """*token* is a loopback literal or a compose service name, with an
    optional ``:port``."""
    host = split_port(token)
    return loopback(host) or host.lower() in COMPOSE_HOSTS


def one_scheme(text: str, colon: int) -> bool:
    """The token ending at *colon* (the ``:`` before the password) starts
    within SCHEME_LOOKBACK, holds exactly one ``://`` and no ``+srv`` (any
    case). Only that bounded window is read. Also used by secret_scanner's
    stock-password exemption."""
    lo = max(0, colon - SCHEME_LOOKBACK)
    head = text[lo:colon]
    brk = _TOKEN_BREAK.search(head[::-1])
    if brk is None and lo > 0:
        return False  # the token's start is out of view
    token = head if brk is None else head[len(head) - brk.start() :]
    token = token.lower()
    return token.count("://") == 1 and "+srv" not in token


def url_lowered(text: str, start: int, end: int) -> Severity | None:
    r"""LOW if text[start:end] is a URL password that is exactly a default
    one, the URL's whole authority after it is a local host, the rest of
    the URL has no ``?`` or ``@``, and no real-looking key follows on its
    line; else None (keep).

    Also kept: a ``\`` right after the authority (a shell line
    continuation or an escape may join more host after it: ``db\<newline>
    .evil.com`` is db.evil.com), a ``+srv`` anywhere in the URL's token
    (SRV discovery: the written host is not where it connects), a token
    with more than one ``://`` (``mongodb+srv://x://u:root@mongo/``, #267)
    a token whose start is out of SCHEME_LOOKBACK's reach, and a quote
    after the authority that does not close the URL (``db".evil.com"``)."""
    if start >= end or text[start:end] not in DEFAULT_DB_PASSWORDS:
        return None
    if start == 0 or text[start - 1] != ":" or end >= len(text) or text[end] != "@":
        return None
    if not one_scheme(text, start - 1):
        return None
    authority = _AUTHORITY.match(text, end + 1).group(0)
    if "@" in authority or not local_db_host(authority):
        return None
    after = end + 1 + len(authority)
    if text.startswith("\\", after):
        return None
    if text[after : after + 1] in _QUOTE and not _QUOTE_CLOSES.match(text, after):
        return None
    rest = _URL_REST.match(text, after).group(0)
    if "?" in rest or "@" in rest:
        return None
    if _examples._real_key_after(text, after):
        return None
    return Severity.LOW
