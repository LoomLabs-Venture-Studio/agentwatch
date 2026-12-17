"""#261: glued password keys (MYSQLPASSWORD=, xpassword=), PASS keys
(DB_PASS=, DBPASS=) and ``--password VALUE`` are secrets, judged by the
same value rule as ``PASSWORD=`` (key_value_secret)."""

from __future__ import annotations

from datetime import datetime

import pytest
from regex_sizes import best_cpu

from agentwatch.detectors.security import secret_scanner as ss
from agentwatch.detectors.security.secret_scanner import (
    _check_source_file,
    _claimed_matches,
    _redact_text,
    one_line,
    redact_secrets,
    redact_truncate,
)
from agentwatch.parser.models import Action, ActionBuffer, ToolType

# The patterns #261 added: everything after develop's last one.
_ADDED = ss._SECRET_PATTERNS[-2:]
_BEFORE = [p for p in ss._BLOCKS_FIRST if p not in _ADDED]
_BEFORE_ORDER = [p for p in ss._SECRET_PATTERNS if p not in _ADDED]
VALUE = "Hunter2xyz"


def _claims(text, patterns=ss._BLOCKS_FIRST):
    return [(t, fp, m.span("secret") if "secret" in m.re.groupindex else m.span())
            for t, fp, m in _claimed_matches(text, None, patterns)]


def _surfaces(text):
    """(redact_secrets masks it, the scanner reports it, scrub redacts it)."""
    return (
        redact_secrets(text) != text,
        bool(list(_claimed_matches(text, None))),
        _redact_text(text)[1] > 0,
    )


def test_added_patterns_are_the_261_ones():
    assert [label for _, label in _ADDED] == ["key_value_secret", "cli_password_flag"]


# --- the new forms -----------------------------------------------------------

@pytest.mark.parametrize("text, label", [
    ("MYSQLPASSWORD=" + VALUE, "key_value_secret"),
    ("xpassword=" + VALUE, "key_value_secret"),
    ("export MYSQLPASSWD=" + VALUE, "key_value_secret"),
    ("DB_PASS=" + VALUE, "key_value_secret"),
    ("DB-PASS: " + VALUE, "key_value_secret"),
    ("DBPASS=" + VALUE, "key_value_secret"),
    ("SSHPASS=" + VALUE, "key_value_secret"),  # sshpass's own env var
    ("PASS=" + VALUE, "key_value_secret"),
    ("redis_pass: " + VALUE, "key_value_secret"),
    ("REDISPWD=" + VALUE, "key_value_secret"),
    ("GITHUBTOKEN=" + VALUE, "key_value_secret"),
    ("APPSECRET=" + VALUE, "key_value_secret"),
    ("MYSECRET_KEY=" + VALUE, "key_value_secret"),
    ('{"dbPass": "' + VALUE + '"}', "key_value_secret"),
    ("--password " + VALUE, "cli_password_flag"),
    ("mysql -u root --password '" + VALUE + "' app", "cli_password_flag"),
    ("psql --passwd " + VALUE, "cli_password_flag"),
    # PASS keys the test-runner rule below must keep.
    ("DB_PASS: " + VALUE, "key_value_secret"),
    ('"PASS": "' + VALUE + '"', "key_value_secret"),
    ("pass: '" + VALUE + "'", "key_value_secret"),  # nodemailer auth
    ("Pass: " + VALUE, "key_value_secret"),
    ("DBPASS: " + VALUE, "key_value_secret"),
    ("openssl enc -aes256 -passin pass:" + VALUE, "key_value_secret"),
    # real session/CSRF tokens glued to their name
    ("csrftoken=" + VALUE, "key_value_secret"),
    ("sessiontoken=" + VALUE, "key_value_secret"),
    ("resumeToken: " + VALUE, "key_value_secret"),
])
def test_new_forms_detected_and_redacted(text, label):
    _assert_detected(text, label)


# A key right after a "\\n"/"\\t" escape in a source string or repr(): the
# key starts at the escape (not glued to its letter), the value ends at the
# next one.
@pytest.mark.parametrize("text, label", [
    ('ENV = "HOST=db\\nSECRET_KEY=' + VALUE + '\\nLOG_LEVEL=info"', "key_value_secret"),
    ('x = "a\\nPASSWORD=' + VALUE + '\\n"', "key_value_secret"),
    ('x = "a\\tDB_PASS=' + VALUE + '"', "key_value_secret"),
    ('x = "MYSQLPASSWORD=' + VALUE + '\\nNEXT=1"', "key_value_secret"),
    ('x = "a\\r\\nPASS=' + VALUE + '\\r\\n"', "key_value_secret"),
    ("'--password " + VALUE + "\\n--verbose'", "cli_password_flag"),
])
def test_escaped_line_breaks_end_the_value(text, label):
    _assert_detected(text, label)


def _assert_detected(text, label):
    claims = list(_claimed_matches(text, None))
    assert [(t, m.group("secret")) for t, _, m in claims] == [(label, VALUE)]
    masked = redact_secrets(text)
    assert VALUE not in masked
    assert f"[hidden, {len(VALUE)} chars]" in masked  # no tail: password label
    assert VALUE not in redact_truncate(text, 200)
    assert VALUE not in one_line(text, 200)
    assert VALUE not in _redact_text(text)[0]


def test_key_name_kept_in_mask():
    assert redact_secrets("MYSQLPASSWORD=" + VALUE) == "MYSQLPASSWORD=[hidden, 10 chars]"
    assert redact_secrets("--password " + VALUE) == "--password [hidden, 10 chars]"


def _severities(command):
    buf = ActionBuffer()
    buf.add(Action(timestamp=datetime.now(), tool_name="Bash", tool_type=ToolType.BASH,
                   success=True, command=command))
    return [(w.details["secret_type"], w.severity)
            for w in ss.SecretLeakScanner().check_many(buf)]


def test_same_severity_as_password():
    base = _severities("PASSWORD=" + VALUE)
    assert base
    assert _severities("DB_PASS=" + VALUE) == _severities("MYSQLPASSWORD=" + VALUE) == base
    (_, severity), = base
    assert _severities("tool --password " + VALUE) == [("cli_password_flag", severity)]


def test_audit_impact_finds_new_forms(tmp_path):
    src = tmp_path / "app.env"
    src.write_text("HOST=db\nDB_PASS=" + VALUE + "\n")
    assert _check_source_file(str(src), "key_value_secret") == (True, 2)
    src.write_text("run\nmysql --password " + VALUE + "\n")
    assert _check_source_file(str(src), "cli_password_flag") == (True, 2)


# --- placeholders behave like PASSWORD= ---------------------------------------

@pytest.mark.parametrize("value", [
    "$DB_PASS", "${PW}", '"$PW"', "changeme", "example", "example123", "your_password_here",
    "xxxxxxxxxx", "<password>", "***", "hunter22", "hunter", "/run/secrets/db", "{{ pw }}",
    "%(pw)s", "get_pass()", VALUE, "S3cret!pw",
])
@pytest.mark.parametrize("key", ["DB_PASS=", "MYSQLPASSWORD=", "xpassword=", "DBPASS=",
                                 "--password "])
def test_placeholders_like_password_rule(key, value):
    assert _surfaces(key + value) == _surfaces("PASSWORD=" + value)


# --- false positives -----------------------------------------------------------

@pytest.mark.parametrize("text", [
    "PASS=1",  # a test runner's counter
    "PASS=12 FAIL=0",
    "bypass=" + VALUE,
    "BYPASS=" + VALUE,
    "compass=" + VALUE,
    "encompass=" + VALUE,
    "surpass=" + VALUE,
    "trespass=" + VALUE,
    "overpass: " + VALUE,
    "underpass=" + VALUE,
    # test runners' result lines: a bare upper-case PASS: is never a key
    "--- PASS: TestParseV2 (0.00s)",  # go test -v
    "    --- PASS: TestHandler/case_1 (0.00s)",  # go subtest
    "PASS: t0001-basic.sh",  # automake make check
    "ok PASS: Test2Parse",
    "PASS : Test2Parse",
    "PASS: " + VALUE,  # so a YAML "PASS: <secret>" is missed (#261 decision)
    " PASS  src/app2.test.js (1.2 s)",  # jest
    # audio filter names (ffmpeg -af)
    'ffmpeg -i a.wav -af "highpass=f=200,lowpass=f=3000" b.wav',
    "bandpass=f=200x1",
    "allpass=f=1000x2",
    # QA on #299: escaped line breaks in source strings and repr() output
    'TEMPLATE = "suite done\\nPASS=12\\nFAIL=0\\n"',
    'ENV = "HOST=db\\nSECRET_KEY=replace-me\\nLOG_LEVEL=info"',
    "'summary\\nPASS: 38\\nFAIL: 2\\n'",
    "'run\\nPASS: Test2Parse\\n'",  # the escape is a boundary: PASS: rule holds
    "'run\\tPASS: Test2Parse'",
    # shell-set directories, not secrets
    "OLDPWD=~/projects/x",
    "OLDPWD=~/projects/x2",
    "--password-file /run/secrets/db2",
    "docker login --password-stdin < pw2.txt",
    "passwd root",
    "sudo passwd alice2024",
    "--password --verbose2",
    "--password -x9",
    "  --password TEXT  The password to use",  # click help output
    "  --password PASSWORD",
    "use --password <pw> to log in",
    "pass the --password option",
    "PASSWORD_FILE=/run/secrets/db",
    "TOKEN_URL=https://auth.example/oauth2",
    "max_tokens=4096",
    "MAXTOKENS=4096",
    "OLDPWD=/home/me/proj2",
    "docker run -p 8080:80 img",  # -p: not a password flag (#261 decision)
    "mkdir -p build2dir",
])
def test_not_secrets(text):
    assert _surfaces(text) == (False, False, False), text


def test_bare_dash_p_not_a_password_flag():
    """-p VALUE is a port, profile or parents flag for most programs; only
    mysql/mariadb's glued -pVALUE is a password (cli_password_flag above)."""
    assert _surfaces("ssh -p 2222 host") == (False, False, False)
    assert _surfaces("tool -p " + VALUE) == (False, False, False)
    assert _surfaces("mysql -u root -p" + VALUE)[1]


# --- detection only grows ------------------------------------------------------

# Strings develop already detected (each matched before #261).
EXISTING_POSITIVES = [
    "PASSWORD=" + VALUE,
    "password: " + VALUE,
    "db_password=" + VALUE,
    "MYSQL_ROOT_PASSWORD=" + VALUE,
    "REDIS_PWD=" + VALUE,
    "APP_SECRET=" + VALUE,
    "client_secret: S3cret!pw",
    "AUTH_TOKEN=" + VALUE,
    "SECRET_KEY=" + VALUE,
    "api_key=" + VALUE,
    "password = 'hunter2hunter2'",
    "xpassword: '" + VALUE + "'",
    '"dbPassword": "' + VALUE + '"',
    "PGPASSWORD=hunter",
    "MYSQL_PWD=hunter",
    "PGPASSWORD=" + VALUE,
    "--password=" + VALUE,
    "--password=hunter",
    "mysql -u root -p" + VALUE,
    "curl -u admin:" + VALUE + " https://x.test",
    "https://user:" + VALUE + "@git.example.org/r.git",
    "postgres://app:" + VALUE + "@db.internal:5432/app",
    "Authorization: Bearer abcdefghij0123456789xyz",
    "token=abcdefghijklmnopqrstuvwxyz012345",
    "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq8Z3mN2pL0x",
    "ghp_" + "Zx9Kq2Lm8Np4Rt6Vw1Yb3Cd5Ef7Gh0Jk2Mn4Pq",
    "export PASSWORD=" + VALUE + " DB_PASSWORD=Other9pw",
]


def _redact_before(text):
    """redact_secrets with develop's patterns only."""
    for pattern, label in _BEFORE:
        text = pattern.sub(lambda m, label=label: ss._mask_match(m, label), text)
    return text


@pytest.mark.parametrize("text", EXISTING_POSITIVES)
def test_existing_detections_unchanged(text):
    before = _claims(text, _BEFORE)
    assert before, "not a develop positive"
    # Same type, fingerprint and value for every secret found before.
    assert set(before) <= set(_claims(text))
    assert redact_secrets(text) == _redact_before(text)
    found_new, found_old = [], []
    assert _redact_text(text, ss._SECRET_PATTERNS, found_new) == _redact_text(
        text, _BEFORE_ORDER, found_old
    )
    assert found_new == found_old


# --- linear time ---------------------------------------------------------------

_MB = 1_000_000


@pytest.mark.parametrize("text", [
    ("PASS" * (_MB // 4)),
    ("pass" * (_MB // 4)),
    ("_" * _MB),
    ("--password " * 100_000),
    ("xpassword" * (_MB // 9)),
    ("--password a" * (_MB // 12)),
], ids=["PASS", "pass", "underscore", "--password ", "xpassword", "--password a"])
def test_added_patterns_linear(text):
    for pattern, label in _ADDED:
        t = best_cpu(lambda p=pattern: list(p.finditer(text)), 0.5)
        assert t < 0.5, (label, round(t, 3))
