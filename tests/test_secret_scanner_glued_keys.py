"""#261: password env keys the old rules missed, and ``--password VALUE``,
judged by the same value rule as ``PASSWORD=`` (key_value_secret).

Narrow on purpose (QA rounds 1-2 on #299): only names whose last "_" word
is PASS/PWD/PASSWD/PASSWORD, a cited list of glued env names, and
``--password``/``--passwd VALUE``. The name starts at the text start or
after a char that is neither a name char nor a backslash, and a value ends
at its first backslash, so no escape of a line break can join two lines.
"""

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


# --- caught --------------------------------------------------------------------

@pytest.mark.parametrize("text, label", [
    ("DB_PASS=" + VALUE, "key_value_secret"),
    ("DB_PASS: " + VALUE, "key_value_secret"),
    ("export DB_PASS=" + VALUE, "key_value_secret"),
    ("APP_DB_PASS=" + VALUE, "key_value_secret"),
    ("redis_pass: '" + VALUE + "'", "key_value_secret"),
    ('{"db_pass": "' + VALUE + '"}', "key_value_secret"),
    ("SMTP_PASS=" + VALUE, "key_value_secret"),
    # documented env vars with no "_" word rule
    ("MYSQLPASSWORD=" + VALUE, "key_value_secret"),
    ("SSHPASS=" + VALUE, "key_value_secret"),
    ("REDISCLI_AUTH=" + VALUE, "key_value_secret"),
    ("SQLCMDPASSWORD=" + VALUE, "key_value_secret"),
    ("BORG_PASSPHRASE=" + VALUE, "key_value_secret"),
    ("--password " + VALUE, "cli_password_flag"),
    ("mysql -u root --password '" + VALUE + "' app", "cli_password_flag"),
    ("psql --passwd " + VALUE, "cli_password_flag"),
    # a value ends at its first backslash: the secret before it is still caught
    ('x = "MYSQLPASSWORD=' + VALUE + '\\nNEXT=1"', "key_value_secret"),
    ('x = "DB_PASS=' + VALUE + '\\\\nNEXT=1"', "key_value_secret"),
    ('x = "DB_PASS=' + VALUE + '\\u000aNEXT=1"', "key_value_secret"),
    ("'--password " + VALUE + "\\n--verbose'", "cli_password_flag"),
])
def test_new_forms_detected_and_redacted(text, label):
    claims = list(_claimed_matches(text, None))
    assert [(t, m.group("secret")) for t, _, m in claims] == [(label, VALUE)]
    masked = redact_secrets(text)
    assert VALUE not in masked
    assert f"[hidden, {len(VALUE)} chars]" in masked  # no tail: password label
    assert VALUE not in redact_truncate(text, 200)
    assert VALUE not in one_line(text, 200)
    assert VALUE not in _redact_text(text)[0]


@pytest.mark.parametrize("text", ["PGPASSWORD=" + VALUE, "MYSQL_PWD=" + VALUE])
def test_known_db_env_vars_still_caught(text):
    """Also in the list, but the older db_password_env rule claims them."""
    assert [t for t, _, _ in _claimed_matches(text, None)] == ["db_password_env"]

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
    assert _severities("SSHPASS=" + VALUE) == base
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
@pytest.mark.parametrize("key", ["DB_PASS=", "MYSQLPASSWORD=", "SSHPASS=", "--password "])
def test_placeholders_like_password_rule(key, value):
    assert _surfaces(key + value) == _surfaces("PASSWORD=" + value)


# --- not secrets ---------------------------------------------------------------

# QA rounds 1-2 on #299 (each was a high/critical false alarm on the branch).
QA_FALSE_ALARMS = [
    # escaped line breaks, at every escape level, in source strings and repr()
    'TEMPLATE = "suite done\\nPASS=12\\nFAIL=0\\n"',
    '"suite\\\\nPASS=12\\\\nFAIL=0"',
    'ENV = "HOST=db\\nSECRET_KEY=replace-me\\nLOG_LEVEL=info"',
    '"A=1\\\\nSECRET_KEY=replace-me\\\\nLOG_LEVEL=info"',
    '"col\\tPASS=12\\tFAIL=0"',
    '"col\\\\tPASS=12\\\\tFAIL=0"',
    '"suite\\u000aPASS=12"',
    '"suite\\x0aPASS=12"',
    "python3 -c \"print('done\\\\nPASS=12\\\\nFAIL=0')\"",
    "'summary\\nPASS: 38\\nFAIL: 2\\n'",
    "'run\\nPASS: Test2Parse\\n'",
    "'run\\tPASS: Test2Parse'",
    # test runners and prose
    "--- PASS: TestParseV2 (0.00s)",  # go test -v
    "    --- PASS: TestHandler/case_1 (0.00s)",  # go subtest
    "PASS: t0001-basic.sh",  # automake make check
    " PASS  src/app2.test.js (1.2 s)",  # jest
    "Pass: test_login_flow1",
    "ok 1 - pass: name_v2",  # TAP
    "then pass:validate_input2 to the hook",
    "PASS=1",
    "PASS=12 FAIL=0",
    # page/resume tokens are cursors, not credentials
    "pageToken=Ab3dEf9hIj",
    "resumeToken: Ab3dEf9hIj",
    # shell-set directories
    "OLDPWD=~/projects/x",
    "OLDPWD=/home/me/proj2",
]

# Deliberately out of scope (see the PR): bare PASS keys, glued names that
# are not on the list, "-" separators, and a key right after an escape.
OUT_OF_SCOPE = [
    "PASS=" + VALUE,
    "PASS: " + VALUE,
    "pass: " + VALUE,
    "xpassword=" + VALUE,
    "DBPASS=" + VALUE,
    "GITHUBTOKEN=" + VALUE,
    "csrftoken=" + VALUE,
    "sessiontoken=" + VALUE,
    "DB-PASS=" + VALUE,
    'x = "a\\nDB_PASS=' + VALUE + '"',
    'x = "a\\\\nDB_PASS=' + VALUE + '"',
    'x = "a\\u000aDB_PASS=' + VALUE + '"',
    "DB_PASS=Hunter\\2xyzabc",  # the value ends at its backslash: too short
]


@pytest.mark.parametrize("text", QA_FALSE_ALARMS + OUT_OF_SCOPE + [
    "bypass=" + VALUE,
    "compass=" + VALUE,
    "surpass=" + VALUE,
    'ffmpeg -i a.wav -af "highpass=f=200,lowpass=f=3000" b.wav',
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
    "DB_PASS_FILE=/run/secrets/db2",
    "PASSWORD_FILE=/run/secrets/db",
    "TOKEN_URL=https://auth.example/oauth2",
    "max_tokens=4096",
    "docker run -p 8080:80 img",  # -p: not a password flag (#261 decision)
    "mkdir -p build2dir",
])
def test_not_secrets(text):
    assert _surfaces(text) == (False, False, False), text


def test_qa_false_alarms_clear_in_the_scanner():
    """QA's cases as Write content and Bash commands: no finding at all."""
    for text in QA_FALSE_ALARMS:
        assert _severities(text) == [], text
        buf = ActionBuffer()
        buf.add(Action(timestamp=datetime.now(), tool_name="Write", tool_type=ToolType.WRITE,
                       success=True, file_path="src/report.py", outgoing_data=text))
        assert ss.SecretLeakScanner().check_many(buf) == [], text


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


@pytest.mark.parametrize("unit", [
    "PASS", "pass", "_", "\\", "a_", "--password ", "--password a", "--password 1",
    "DB_PASS=\\n", "a_pass:",
])
def test_added_patterns_linear(unit):
    text = (unit * (_MB // len(unit) + 1))[:_MB]
    for pattern, label in _ADDED:
        t = best_cpu(lambda p=pattern: list(p.finditer(text)), 0.5)
        assert t < (1.0 if unit == "a_pass:" else 0.5), (label, round(t, 3))
