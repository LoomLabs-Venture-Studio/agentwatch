"""Sprint 50: a local dev database URL with a stock password is low severity.

detectors/security/local_defaults.py lowers a ``url_credentials`` secret
finding to LOW only when the URL's whole authority is a loopback literal or a
docker-compose service name (optional port) and the password is exactly one
of DEFAULT_DB_PASSWORDS. Everything else keeps develop's severity, and the
finding, its fingerprint, masking and dedup key never change.

"develop's severity" is the same scan with the lowering switched off
(local_defaults.url_lowered -> None).
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest

from agentwatch.detectors.base import warning_dedup_key
from agentwatch.detectors.security import local_defaults
from agentwatch.detectors.security.secret_scanner import (
    SecretLeakScanner,
    _url_host,
    redact_secrets,
)
from agentwatch.parser.models import Action, ActionBuffer, ToolType

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
# url_credentials, database_connection_string
SCHEMES = ("postgresql+psycopg://", "postgres://")
_LABELS = ("url_credentials", "database_connection_string")
# Split so this file never holds a whole key.
REAL_RUN = "Zx9Kq2Lm8Np4" "Rt6Vw1Yb3Cd5"


def _write(text: str) -> Action:
    """An agent Write of *text*: the file_write channel (CRITICAL)."""
    return Action(
        timestamp=T0, tool_name="Write", tool_type=ToolType.WRITE, success=True,
        file_path="docker-compose.yml",
        raw={"input": {"file_path": "docker-compose.yml", "content": text}},
    )


def _findings(text: str) -> dict[str, tuple[str, str]]:
    """URL secret dedup key -> (severity, masked value)."""
    buf = ActionBuffer()
    buf.add(_write(text))
    return {
        warning_dedup_key(w): (w.severity.value, w.details["matched_prefix"])
        for w in SecretLeakScanner().check_many(buf)
        if w.details["secret_type"] in _LABELS
    }


def _develop(monkeypatch, text: str) -> dict[str, tuple[str, str]]:
    with monkeypatch.context() as m:
        m.setattr(local_defaults, "url_lowered", lambda *a: None)
        return _findings(text)


# ---------------------------------------------------------------------------
# The host rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("token", [
    "localhost", "LOCALHOST", "localhost:5432", "127.0.0.1", "127.0.0.1:5432",
    "127.1.2.3", "127.255.255.255:1", "::1", "[::1]", "[::1]:5432",
    "db", "db:5432", "postgres", "mysql:3306", "redis", "mongo:27017",
])
def test_local_db_hosts(token):
    assert local_defaults.local_db_host(token)


@pytest.mark.parametrize("token", [
    "localhost.evil.com", "localhost.evil.com:5432", "127.0.0.1.nip.io",
    "db.evil.com", "evil.com", "0.0.0.0", "0.0.0.0:5432",
    "2130706433", "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "127.1",
    "127.000.000.001", "128.0.0.1", "::1:5432", "[::1].evil.com", "[::2]",
    "localhost:", "localhost:abc", "localhost:5432:1", "dbx", "my-db", "",
])
def test_not_local_db_hosts(token):
    assert not local_defaults.local_db_host(token)


def test_both_url_labels_are_covered():
    """postgresql+psycopg:// is url_credentials; postgres:// is
    database_connection_string. Both are lowered by the same rule."""
    got = {}
    for scheme in SCHEMES:
        buf = ActionBuffer()
        buf.add(_write(f"url: {scheme}postgres:postgres@db:5432/app"))
        got[scheme] = [(w.details["secret_type"], w.severity.value)
                       for w in SecretLeakScanner().check_many(buf)]
    assert got == {
        "postgresql+psycopg://": [("url_credentials", "low")],
        "postgres://": [("database_connection_string", "low")],
    }


# ---------------------------------------------------------------------------
# Lowered: default password on a local host
# ---------------------------------------------------------------------------

LOWERED = [
    "DATABASE_URL: {S}postgres:postgres@db:5432/app",
    "DATABASE_URL={S}postgres:postgres@db:5432/app\nREDIS_URL=redis://redis:6379/0",
    "url: {S}app:dev@postgres:5432/app",
    "url: {S}app:root@127.0.0.2:5432/app",
    "url: {S}root:root@mysql:3306/app",
    "url: {S}app:mysql@redis:6379/0",
    "url: {S}app:postgres@mongo/app",
    "url: {S}app:dev@LOCALHOST:5432/app",
    "url: {S}app:dev@[::1]:5432/app",
    "url: {S}app:dev@[::1]/app",
    'url: "{S}app:dev@[::1]"',
    # a quote that closes the URL
    'x="{S}root:root@[::1]"',
    'url: "{S}app:dev@localhost:5432/db"',
    'url: "{S}app:dev@db"\nnext: 1',
    'f("{S}app:dev@db", 1)',
    '["{S}app:dev@db"]',
    '{"u": "{S}app:dev@db"}',
    "x='{S}app:dev@db';",
    "x=`{S}app:dev@db`)",
]


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("text", LOWERED + [
    "url: mysql://app:root@mysql:3306/app",
    "url: mysql://app:dev@127.0.0.1:3306/app",
])
def test_default_password_on_local_host_is_low(text, scheme, monkeypatch):
    text = text.replace("{S}", scheme)
    dev = _develop(monkeypatch, text)
    mine = _findings(text)
    assert dev, f"{text!r}: develop finds nothing, so nothing to lower"
    assert mine.keys() == dev.keys()  # same findings, same fingerprints
    for key, (severity, masked) in mine.items():
        assert severity == "low", (text, mine)
        assert masked == dev[key][1]  # masking unchanged


# ---------------------------------------------------------------------------
# Kept: anything else keeps develop's severity
# ---------------------------------------------------------------------------

KEPT = [
    # a real-looking password on localhost
    "url: {S}app:Xk9pQ2mZ7rT4@localhost:5432/app",
    "url: {S}app:postgres1@localhost:5432/app",
    "url: {S}app:Postgres@db:5432/app",
    # a default password on a remote host
    "url: {S}postgres:postgres@prod.example.com:5432/app",
    "url: {S}app:dev@10.0.0.5:5432/app",
    "url: {S}root:root@0.0.0.0:5432/app",
    # look-alike hosts
    "url: {S}postgres:postgres@db.evil.com:5432/app",
    "url: {S}postgres:postgres@localhost.evil.com:5432/app",
    "url: {S}postgres:postgres@127.0.0.1.nip.io:5432/app",
    "url: {S}postgres:postgres@localhost@evil.com/app",
    "url: {S}postgres:postgres@db@evil.com/app",
    "url: {S}postgres:postgres@localhost:5432,evil.com:5432/app",
    "url: {S}root:root@2130706433:5432/app",
    "url: {S}root:root@0x7f000001:5432/app",
    # a backslash after the host: a line continuation or an escape may
    # join more host (bash drops backslash-newline: db.evil.com)
    'psql "{S}app:root@db\\\n.evil.com:5432/app"',
    "url: {S}app:root@db\\\n.evil.com:5432/app",
    "url: {S}app:root@db\\.evil.com:5432/app",
    "url: {S}app:root@db\\x2eevil.com:5432/app",
    # libpq query parameters can override the host
    "url: {S}postgres:postgres@db:5432/app?host=evil.com",
    "url: {S}postgres:postgres@db/app?hostaddr=10.0.0.5",
    # an extra real key on the same line, or the next one
    "url: {S}postgres:postgres@db:5432/app," + REAL_RUN,
    "url: {S}postgres:postgres@db:5432/app token=" + REAL_RUN,
    "url: {S}postgres:postgres@db:5432/app\nX=" + REAL_RUN,
    # a bracketed host whose "]" does not end the authority (#264)
    "url: {S}root:root@[::1].evil.com/app",
    "url: {S}root:root@[::1].evil.com",
    "url: {S}root:root@[::1]evil.com/app",
    "url: {S}root:root@[::1]@evil.com/app",
    "url: {S}root:root@[::1].",
    "url: {S}root:root@[::1]:/app",
    "url: {S}root:root@[::1]:x.evil.com/app",
    "url: {S}root:root@[::1]:5432,evil.com:5432/app",
    "url: {S}root:root@[::1];x/app",
    "url: {S}root:root@[::1]\\x.evil.com/app",
    "url: {S}root:root@localhost\\x.evil.com/app",
    "url: {S}app:dev@[::1].evil.com/app",
    # a quote after the host that a shell joins more host to
    'url: {S}app:dev@db".evil.com"/app',
    'url: {S}app:dev@localhost".evil.com"/app',
    'url: {S}root:root@127.0.0.1".evil.com"/app',
    'url: {S}app:dev@mongo"-prod.evil.com"/app',
    'url: {S}app:dev@db"$SUFFIX"/app',
    'url: {S}app:dev@db"evil"/app',
    'url: {S}app:dev@db"9"/app',
    'url: {S}app:dev@db""x/app',
    "url: {S}app:dev@db'.evil.com'/app",
    "url: {S}app:dev@db`.evil.com`/app",
    'url: {S}root:root@[::1]".evil.com"/app',
    "url: {S}root:root@[::1]'.evil.com'/app",
    'url: {S}app:dev@db"_x"/app',
    'url: {S}app:dev@db":5432"/app',
    # the same password also used for a remote host: every match must lower
    "a: {S}postgres:postgres@db:5432/app\nb: {S}postgres:postgres@prod.example.com/x",
]


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("text", KEPT, ids=range(len(KEPT)))
def test_near_misses_keep_develops_severity(text, scheme, monkeypatch):
    text = text.replace("{S}", scheme)
    dev = _develop(monkeypatch, text)
    assert dev, f"{text!r}: no finding to keep"
    assert _findings(text) == dev
    assert all(sev == "critical" for sev, _ in dev.values()), dev


@pytest.mark.parametrize("text", [
    "url: mongodb+srv://root:root@mongo/",
    "url: mongodb+srv://root:root@mongo/app",
    "url: MONGODB+SRV://root:root@mongo/app",
    "url: postgresql+srv://app:dev@db/app",
    # a decoy "://" between the +srv scheme and the password (#267)
    "url: mongodb+srv://x://u:root@mongo/",
    "url: MONGODB+SRV://x://u:root@mongo/app",
    "url: postgres+srv://x://u:root@db/",
    "url: Postgresql+Srv://x://app:dev@localhost/app",
    # +srv pushed out of SCHEME_LOOKBACK by a long token
    "url: mongodb+srv://" + "a." * 200 + "x://u:root@mongo/",
    # two schemes in one token, no +srv
    "url: postgres://x://u:root@db/",
    "url: a://b,postgres://app:dev@db/app",
    # the same token rule on the stock-password (drop) path
    "url: mongodb+srv://u:root@localhost/",
    "url: MONGODB+SRV://u:root@localhost/",
    "url: x+srv://u:root@localhost/",
    "url: https://evil.com://u:root@localhost/",
    "url: mongodb+srv://u:postgres@127.0.0.1/",
    "url: mongodb+srv://u:dev@localhost/",
])
def test_srv_schemes_keep_develops_severity(text, monkeypatch):
    """SRV discovery: the written host is not where it connects. A token
    with a second "://" is not one plain URL either (#267)."""
    dev = _develop(monkeypatch, text)
    assert dev, f"{text!r}: no finding to keep"
    assert _findings(text) == dev
    assert all(sev == "critical" for sev, _ in dev.values()), dev


@pytest.mark.parametrize("scheme", SCHEMES)
def test_redaction_is_unchanged(scheme, monkeypatch):
    """Lowering touches severity only: the password is still redacted, and
    the redacted text is what develop writes."""
    text = f"DATABASE_URL={scheme}postgres:postgres@db:5432/app"
    out = redact_secrets(text)
    assert "postgres:postgres@" not in out
    with monkeypatch.context() as m:
        m.setattr(local_defaults, "url_lowered", lambda *a: None)
        assert redact_secrets(text) == out


def test_other_url_labels_are_not_lowered():
    """Only a URL password: a plain value equal to a default password
    elsewhere in the text gives nothing to lower."""
    assert local_defaults.url_lowered("postgres", 0, 8) is None
    assert local_defaults.url_lowered("x postgres@db", 2, 10) is None


# ---------------------------------------------------------------------------
# _url_host (secret_scanner): the stock-credential exemption's host (#264)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rest", [
    "@[::1]", "@[::1]:5432", "@[::1]:5432/app", "@[::1]/db", "@[::1]?x=1",
    "@[::1]#f", "@[::1] tail", "@[::1]\n", "@localhost",
    "@LOCALHOST:5432/app", "@127.0.0.1",
])
def test_url_host_is_local(rest):
    assert _url_host(rest) in ("::1", "localhost", "127.0.0.1")


@pytest.mark.parametrize("rest", [
    "@[::1].evil.com", "@[::1]evil.com", "@[::1]@x", "@[::1].", "@[::1]:",
    "@[::1]:x", "@[::1]:123456", "@[::1]:5432,evil.com", "@[::1];x",
    "@[::1]\\x", "@[::1", "@[]", "@localhost\\x", "@localhost\\\n.evil.com",
    '@[::1]"', "@[::1]'", '@[::1]".evil.com"', "@[::1]@", "@[::1]\\",
])
def test_url_host_is_not_local(rest):
    assert _url_host(rest) not in ("::1", "localhost", "127.0.0.1")


# ---------------------------------------------------------------------------
# Linear on adversarial input
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("junk", ["[" * 1_000_000, "://" * 300_000, "@" * 1_000_000])
def test_host_and_lowering_are_linear(junk):
    """1 MB of brackets, schemes or at-signs: the host and the lowering
    checks stay well under half a second."""
    t0 = time.perf_counter()
    _url_host(junk)
    _url_host("@" + junk)
    _url_host("@[::1]" + junk)
    text = junk + "u:root@db/"
    local_defaults.url_lowered(text, len(junk) + 2, len(junk) + 6)
    text = "postgres://u:root@" + junk
    local_defaults.url_lowered(text, 13, 17)
    assert time.perf_counter() - t0 < 0.5


@pytest.mark.parametrize("text", [
    '{"c":"postgres://postgres:postgres@localhost:5432/app\\nX=1"}',
    '{"c":"postgres://postgres:postgres@localhost:5432/app\\"}"}',
    '{"c":"postgres://root:root@[::1]:5432/app\\nX=1"}',
    # a URL on the line before: the raw \n ends its token
    '{"c":"API=https://x.com\\nDATABASE_URL=postgres://postgres:postgres@localhost/app"}',
    '{"c":"A=http://x\\tB=postgres://root:root@127.0.0.1/app"}',
])
def test_raw_json_escape_after_local_path_stays_exempt(text):
    """In raw JSON a newline or quote after the path is a backslash escape:
    the host is still loopback, as on develop."""
    assert not _findings(text)
