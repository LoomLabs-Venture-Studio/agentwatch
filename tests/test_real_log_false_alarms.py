"""False alarms found on real sessions by the round-2 verdict-quality sweep
(2026-12-17), each rebuilt from a synthetic shape, next to the true positive
the same rule must still find. Every fix makes a rule more precise about what
it matches; none lowers a severity."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from agentwatch.detectors.security import secret_scanner
from agentwatch.detectors.security.credentials import SecretInOutputDetector
from agentwatch.detectors.security.secret_scanner import SecretLeakScanner
from agentwatch.parser.models import Action, ActionBuffer, ToolType


def _bash(command: str, i: int = 0) -> Action:
    return Action(
        timestamp=datetime(2026, 12, 17, 12, 0) + timedelta(seconds=i),
        tool_name="Bash", tool_type=ToolType.BASH, success=True, command=command,
    )


def _buf(*commands: str) -> ActionBuffer:
    buf = ActionBuffer()
    for i, c in enumerate(commands):
        buf.add(_bash(c, i))
    return buf


# --- password_assignment: a value, not prompt text --------------------------

_PROMPTS = [
    'read -rsp "Password: " PW\necho\nexport X=1\nif [ -z "$PW" ]; then\n  echo "no pw here"\nfi',
    'read -rsp "Password: " PW; echo "done here now"',
    'pw = getpass("Password: ")\nconn = connect(host="db.example.org")',
    'password = getpass.getpass("Enter password: ")\nprint("connecting now")',
    'alert(prompt("Password: " + name + " now please"));',
    'password = "${DB_PASSWORD}"',
    'password = "$DB_PASSWORD"',
    'password = "$(cat /run/secrets/pw)"',
    "password: '{{ db_password }}'",
    "password: '{password}'",
    'password = "%(password)s"',
]
_VALUES = [
    'password="hunter2real"',
    '{"password": "hunter2real"}',
    'cfg = {"user": "bob", "password": "hunter2real"}',
    "s = \"it's\"; password = 'hunter2real'",
    "PASSWORD = 'S3cr3t!pass'",
    'export PASSWORD="$ecretPass1"',
    # A quote inside another string, and a value glued to a closing quote,
    # are values (QA cases from #256).
    'echo "db password = \'hunter2real\'"',
    "echo 'password = 'hunter2real''",
]


def _password_hits(text: str) -> list:
    return [m for rx, label in secret_scanner._SECRET_PATTERNS if label == "password_assignment"
            for m in [secret_scanner._first_live_match(rx, label, text)] if m]


def _leaks(text: str) -> list[str]:
    """secret_type of each secret_leak the live scanner reports for *text*."""
    return [w.details["secret_type"] for w in SecretLeakScanner().check_many(_buf(text))]


@pytest.mark.parametrize("text", _PROMPTS)
def test_password_prompt_or_reference_is_not_a_secret(text):
    assert _password_hits(text) == []
    assert "password_assignment" not in _leaks(text)
    assert SecretInOutputDetector().check(_buf(*(["ls"] * 4 + [text]))) is None


@pytest.mark.parametrize("text", _VALUES)
def test_password_value_is_still_found(text):
    assert _password_hits(text)
    assert _leaks(text)
    w = SecretInOutputDetector().check(_buf(*(["ls"] * 4 + [text])))
    assert w is not None and w.signal == "secret_in_command" and w.severity.value == "high"


@pytest.mark.parametrize("text", [
    'read -rsp "Password: " PW\nDB_PASSWORD="hunter2real"',
    'read -rsp "Password: " PW; DB_PASSWORD="hunter2real"',
])
def test_prompt_next_to_a_real_password_keeps_the_real_one(text):
    """The prompt's quote opens the real value's label: matching resumes there."""
    assert [m.group(0) for m in _password_hits(text)] == ['PASSWORD="hunter2real"']
    assert "password_assignment" in _leaks(text)
    assert SecretInOutputDetector().check(_buf(text)) is not None


def test_password_line_start_out_of_view_counts():
    """The label's line starts beyond the lookback: the value counts."""
    text = "x" * 600 + ' "Password: " PW; echo "done here now"'
    assert _password_hits(text)
