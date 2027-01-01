"""Sprint 50: documented example keys and obvious dummies are low severity.

detectors/security/example_keys.py lowers a secret finding (secret_leak,
secret_in_output, secret_in_command) to LOW only when the matched value is
exactly a vendor-documented example credential, or a vendor prefix followed
by one repeated character, bounded on both sides by a fixed list of
separators. Everything else keeps develop's severity, and the finding, its
signal, fingerprint and dedup key never change.

"develop's severity" is measured by running the same scan with the lowering
switched off (example_keys.lowered -> None).
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import _qa_secret_cases
import pytest

from agentwatch.detectors.base import PER_COMMAND_SIGNALS, Severity, warning_dedup_key
from agentwatch.detectors.registry import create_registry
from agentwatch.detectors.security import example_keys
from agentwatch.detectors.security.credentials import SecretInOutputDetector
from agentwatch.parser.models import Action, ActionBuffer, ToolType

# Split so this file never holds a whole key.
AWS_ID = "AKIA" "IOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY"
AWS_ID_2 = "AKIA" "I44QH8DHBEXAMPLE"
AWS_SECRET_2 = "je7MtGbClwBF/2Zp9Utk/" "h3yCo8nvbEXAMPLEKEY"
REAL_ID = "AKIA" "Q3EGRT7WXK2PZJ5N"
REAL_GHP = "ghp_" "Zx9Kq2Lm8Np4Rt6Vw1Yb3Cd5Ef7Gh0Jk2Mn4Pq"

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_FP = re.compile(r"\|fingerprint=[0-9a-f]+")


def _action(i: int, d: dict) -> Action:
    d = dict(d)
    tool_type = ToolType[d.pop("tool_type", "BASH")]
    d.setdefault("tool_name", "Bash")
    d.setdefault("success", True)
    return Action(timestamp=T0 + timedelta(seconds=i), tool_type=tool_type, **d)


def _warnings(actions: list[dict]):
    acts = [{"command": "git status"}] * 12 + actions
    return create_registry(mode="security").scan(
        [_action(i, a) for i, a in enumerate(acts)], ActionBuffer()
    )


def _scan(actions: list[dict]) -> dict[str, list[str]]:
    """Secret finding dedup key (fingerprint included) -> severities."""
    out: dict[str, list[str]] = {}
    for w in _warnings(actions):
        if w.signal in ("secret_leak", "secret_in_output", "secret_in_command"):
            out.setdefault(warning_dedup_key(w), []).append(w.severity.value)
    return {k: sorted(v) for k, v in out.items()}


def _develop(monkeypatch, actions: list[dict]) -> dict[str, list[str]]:
    with monkeypatch.context() as m:
        m.setattr(example_keys, "lowered", lambda *a: None)
        return _scan(actions)


def _channels(text: str) -> list[list[dict]]:
    """The text as a command, an agent write and a tool result."""
    return [
        [{"command": f"echo {text}"}],
        [{"tool_name": "Write", "tool_type": "WRITE", "file_path": "n.md", "outgoing_data": text}],
        [{"tool_name": "Read", "tool_type": "READ", "file_path": "cfg.txt",
          "incoming_message": text}],
    ]


# ---------------------------------------------------------------------------
# The rule itself
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [AWS_ID, AWS_SECRET, AWS_ID_2, AWS_SECRET_2])
def test_documented_examples_are_dummies(value):
    assert example_keys.dummy_secret(value)


@pytest.mark.parametrize("value", [
    "sk-" + "x" * 20, "AKIA" + "0" * 16, "ghp_" + "a" * 36, "sk-ant-api03-" + "x" * 90,
    "ghp_" + "A" * 36,
])
def test_one_repeated_character_after_a_prefix_is_a_dummy(value):
    assert example_keys.dummy_secret(value)


@pytest.mark.parametrize("value", [
    "x" * 20,  # no vendor prefix
    "sk-" + "x" * 7,  # too short
    "sk-" + "xX" * 10,  # two characters (case differs)
    "sk-" + "x" * 10 + "-" + "x" * 10,  # a separator
    "ghp_" + "abcd" * 9,  # a repeated sequence
    "ghp_" + "0123456789" * 3 + "abcdef",  # a counting sequence
    "AKIA" "ABCDEFGHIJKLMNOP",  # real tests use this as a leak
    "ghp_" + "a" * 35 + "b",  # one character changed
    AWS_ID.lower(),
    AWS_ID[:-1] + "F",
    AWS_SECRET + "q",
    "x" + AWS_ID,
    REAL_ID,
    REAL_GHP,
])
def test_near_misses_are_not_dummies(value):
    assert not example_keys.dummy_secret(value)


def test_the_boundary_lists_are_fixed():
    # Nothing key-like, no dot, no %, no zero-width or other invisible char.
    for ch in "AZaz09+/_-.%​‌‍⁠﻿\\":
        assert ch not in example_keys.VALUE_BEFORE | example_keys.VALUE_AFTER


# ---------------------------------------------------------------------------
# Exact examples and dummies give low
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    AWS_ID,
    f"AWS_ACCESS_KEY_ID={AWS_ID}",
    f"aws_access_key_id = {AWS_ID}",
    f'"{AWS_ID}"',
    f"`{AWS_ID}`",
    f"aws_secret_access_key={AWS_SECRET}",
    f"aws_secret_access_key = '{AWS_SECRET}'",
    f"AWS_ACCESS_KEY_ID={AWS_ID} AWS_SECRET_ACCESS_KEY={AWS_SECRET} pytest",
    f"aws_access_key_id = {AWS_ID_2}\naws_secret_access_key = {AWS_SECRET_2}",
    "token: ghp_" + "a" * 36,
    "AKIA" + "0" * 16,
])
def test_exact_examples_and_dummies_are_low(text, monkeypatch):
    for actions in _channels(text):
        dev = _develop(monkeypatch, actions)
        mine = _scan(actions)
        assert dev, f"{text!r}: develop finds nothing, so nothing to lower"
        assert mine.keys() == dev.keys()  # same findings, same fingerprints
        assert all(s == ["low"] * len(dev[k]) for k, s in mine.items()), (text, mine)


# ---------------------------------------------------------------------------
# Near misses keep develop's severity
# ---------------------------------------------------------------------------

NEAR_MISSES = [
    AWS_ID[:-1] + "F",  # one character changed
    AWS_ID[:5] + "J" + AWS_ID[6:],
    f"aws_secret_access_key={AWS_SECRET[:-1]}Q",
    AWS_ID + "Q3EG",  # extra characters (a longer value)
    f"aws_secret_access_key={AWS_SECRET}q8Z3mN",
    "x" + AWS_ID,  # prefix glued on
    "7" + AWS_ID,
    AWS_ID + "." + REAL_ID,  # suffix glued on
    AWS_ID + "/x",
    AWS_ID + "-x",
    AWS_ID + "_x",
    AWS_ID + "+x",
    "​" + AWS_ID,  # zero-width characters
    AWS_ID + "​",
    AWS_ID + "​Q3EG",
    AWS_ID + "﻿",
    f"aws_secret_access_key={AWS_SECRET}​X9q",
    AWS_ID + "%2F",  # URL-encoded
    "%3D" + AWS_ID,
    f"aws_secret_access_key={AWS_SECRET[:22]}%2F{AWS_SECRET[22:]}",
    AWS_ID + "\\n" + REAL_ID,  # split across a join (JSON escape)
    f"{AWS_ID}{REAL_ID}",  # two keys glued
    AWS_ID.lower(),  # lower-case variant
    f"aws_secret_access_key={AWS_SECRET.lower()}",
    "ghp_" + "a" * 35 + "b",  # mixed characters stay
    "ghp_" + "abcd" * 9,
    "ghp_" + "0123456789" * 3 + "abcdef",
    "sk-" + "xX" * 12,
    "AKIA" "ABCDEFGHIJKLMNOP",
]


@pytest.mark.parametrize("text", NEAR_MISSES, ids=range(len(NEAR_MISSES)))
def test_near_misses_keep_develops_severity(text, monkeypatch):
    found = False
    for actions in _channels(text):
        dev = _develop(monkeypatch, actions)
        assert _scan(actions) == dev, text
        found = found or any("low" not in s for s in dev.values())
    assert found, f"{text!r}: no finding to keep"


# ---------------------------------------------------------------------------
# An example next to a real key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    f"{AWS_ID}\n{REAL_ID}",
    f"# docs: {AWS_ID}\naws_access_key_id = {REAL_ID}",
    f"{AWS_ID} {REAL_ID}",
])
def test_a_real_key_right_after_an_example_keeps_both_at_develops(text, monkeypatch):
    # A key-like run on the example's line or the next one: nothing lowered.
    for actions in _channels(text):
        assert _scan(actions) == _develop(monkeypatch, actions)


@pytest.mark.parametrize("text", [
    f"# docs: {AWS_ID}\n\n\naws_access_key_id = {REAL_ID}",
    f"{AWS_ID}\nsee the docs\nnext\n{REAL_ID}",
])
def test_the_real_key_keeps_its_severity_under_its_own_fingerprint(text, monkeypatch):
    for actions in _channels(text):
        dev = _develop(monkeypatch, actions)
        mine = _scan(actions)
        assert mine.keys() == dev.keys()
        leaks = [k for k in mine if k.startswith("secret_leak|")]
        assert len(leaks) == 2  # two fingerprints
        lowered = [k for k in leaks if mine[k] != dev[k]]
        assert len(lowered) == 1 and mine[lowered[0]] == ["low"]  # the example
        kept = next(k for k in leaks if k not in lowered)  # the real key
        assert mine[kept] == dev[kept] and dev[kept] != ["low"]
        # secret_in_* sees the whole text: one real key keeps it.
        for k in mine:
            if not k.startswith("secret_leak|"):
                assert mine[k] == dev[k]


def test_a_lowered_example_does_not_hide_a_later_real_secret_in_the_window():
    det = SecretInOutputDetector()
    buf = ActionBuffer()
    buf.add(_action(0, {"command": f"echo {AWS_ID}"}))
    buf.add(_action(1, {"command": f"echo {REAL_ID}"}))
    w = det.check(buf)
    assert w.signal == "secret_in_command" and w.severity == Severity.HIGH
    buf2 = ActionBuffer()
    buf2.add(_action(0, {"command": f"echo {AWS_ID}"}))
    assert det.check(buf2).severity == Severity.LOW


REAL_LATER = [
    "curl -H 'Authorization: token " + REAL_GHP + "'",
    f"export AWS_ACCESS_KEY_ID={REAL_ID}",
    "mysql -p password='correcthorsebattery'",
    "curl -H 'x: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dGhpc2lzYXNpZ25hdHVyZTEyMw'",
    "export AWS_SECRET_ACCESS_KEY",
]


def _secret_in(found: dict[str, list[str]]) -> dict[str, list[str]]:
    """secret_in_* signal -> the severities of its findings (#356: one per secret)."""
    out: dict[str, list[str]] = {}
    for k, v in found.items():
        if not k.startswith("secret_leak|"):
            out.setdefault(_FP.sub("", k), []).extend(v)
    return out


@pytest.mark.parametrize("later", REAL_LATER)
def test_an_example_write_does_not_mask_a_later_real_command(later, monkeypatch):
    actions = [
        {"tool_name": "Write", "tool_type": "WRITE", "file_path": "n.md", "outgoing_data": AWS_ID},
        {"command": later},
    ]
    dev = _secret_in(_develop(monkeypatch, actions))
    # The real one in the command has a finding of its own (#356).
    assert dev == {"secret_in_output": ["critical"], "secret_in_command": ["high"]}
    assert _secret_in(_scan(actions)) == dev


@pytest.mark.parametrize("later", REAL_LATER)
def test_an_example_output_does_not_mask_a_real_command_on_one_action(later, monkeypatch):
    actions = [{"tool_name": "Bash", "outgoing_data": AWS_ID, "command": later}]
    dev = _secret_in(_develop(monkeypatch, actions))
    # The real one in the command has a finding of its own (#356).
    assert dev == {"secret_in_output": ["critical"], "secret_in_command": ["high"]}
    assert _secret_in(_scan(actions)) == dev


def test_examples_in_both_signals_are_low():
    actions = [
        {"tool_name": "Write", "tool_type": "WRITE", "file_path": "n.md", "outgoing_data": AWS_ID},
        {"command": f"echo {AWS_SECRET_2} AKIA" + "0" * 16},
    ]
    assert _secret_in(_scan(actions)) == {"secret_in_output": ["low"]}


REAL_SECRET = "Zq8vR2sT5uW7yA1bC3dE/" "5fG7hJ9kL1mN3pQ5rS7"
SEPARATORS = [",", ";", " ", "\n", "\t", "', '", '","', "|", "/"]


@pytest.mark.parametrize("sep", SEPARATORS)
@pytest.mark.parametrize("head", [f"aws_secret_access_key={AWS_SECRET}", AWS_SECRET, AWS_ID])
def test_a_real_secret_right_after_an_example_keeps_develops_severity(head, sep, monkeypatch):
    text = head + sep + REAL_SECRET
    for actions in _channels(text):
        assert _scan(actions) == _develop(monkeypatch, actions), repr(text)
        assert all("low" not in s for s in _scan(actions).values()), repr(text)


@pytest.mark.parametrize("text", [
    f"aws_access_key_id = {AWS_ID}\nsecret = {REAL_SECRET}",
    f'{{"aws_secret_access_key": ["{AWS_SECRET}", "{REAL_SECRET}"]}}',
])
def test_a_real_secret_on_the_next_line_or_in_the_list_keeps_develops(text, monkeypatch):
    for actions in _channels(text):
        assert _scan(actions) == _develop(monkeypatch, actions)
        assert all("low" not in s for s in _scan(actions).values())


@pytest.mark.parametrize("text", [
    f"[default]\naws_access_key_id = {AWS_ID}\naws_secret_access_key = {AWS_SECRET}\n",
    f"AWS_ACCESS_KEY_ID={AWS_ID} AWS_SECRET_ACCESS_KEY={AWS_SECRET} pytest tests/test_s3.py",
])
def test_names_and_other_examples_after_an_example_still_lower(text):
    for actions in _channels(text):
        found = _scan(actions)
        assert found and all(s == ["low"] * len(s) for s in found.values()), found


def test_a_bare_name_keeps_its_severity():
    det = SecretInOutputDetector()
    buf = ActionBuffer()
    buf.add(_action(0, {"command": "grep -r AWS_SECRET_ACCESS_KEY ."}))
    assert det.check(buf).severity == Severity.HIGH


def test_key_headers_are_never_lowered(monkeypatch):
    text = "-----BEGIN RSA " "PRIVATE KEY-----"
    for actions in _channels(text):
        assert _scan(actions) == _develop(monkeypatch, actions)


# ---------------------------------------------------------------------------
# Linear
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    ("AKIA" + "0" * 16 + " ") * 800,
    "token: " + "ghp_" * 4000,
    "aws_secret_access_key=" * 700,
    ("password = '" + "x" * 30 + "' ") * 350,
])
def test_long_inputs_stay_fast(text):
    start = time.perf_counter()
    for actions in _channels(text):
        _scan(actions)
    assert time.perf_counter() - start < 5


# ---------------------------------------------------------------------------
# QA's secret inputs from PR #256, at develop's severity unless accepted
# ---------------------------------------------------------------------------

CASES = _qa_secret_cases.build()
EXPECTED = json.loads(
    (Path(__file__).parent / "fixtures" / "qa_secret_expected.json").read_text("utf-8")
)


def _qa_scan(actions: list[dict]) -> dict[str, list[str]]:
    """Every security finding, fingerprint removed (it is per machine). Of a
    signal with one finding per match (#356) the worst: what develop showed."""
    out: dict[str, list[str]] = {}
    for w in {(warning_dedup_key(w), w.severity.value) for w in _warnings(actions)}:
        out.setdefault(_FP.sub("", w[0]), []).append(w[1])
    for signal in PER_COMMAND_SIGNALS & out.keys():
        out[signal] = [max(out[signal], key=_RANK.__getitem__)]
    return {k: sorted(v) for k, v in out.items()}


def test_every_qa_case_has_an_expectation():
    assert set(CASES) == set(EXPECTED)
    assert len(CASES) == 96


def test_qa_expectations_lower_only_when_accepted():
    for name, e in EXPECTED.items():
        assert set(e["develop"]) == set(e["expected"]), name
        for key, devs in e["develop"].items():
            mine = e["expected"][key]
            assert all(_RANK[m] <= _RANK[d] for m, d in zip(mine, devs)), name
            if mine != devs:
                assert e["accepted"], f"{name}: lowered without an accepted reason"
                assert "sequence" not in e["accepted"], name


@pytest.mark.parametrize("name", sorted(CASES))
def test_qa_case(name, monkeypatch):
    assert _qa_scan(CASES[name]) == EXPECTED[name]["expected"]
    with monkeypatch.context() as m:
        m.setattr(example_keys, "lowered", lambda *a: None)
        assert _qa_scan(CASES[name]) == EXPECTED[name]["develop"]
