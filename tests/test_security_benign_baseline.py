"""Snapshot of today's security severities on a benign synthetic session
(Sprint 50, Wave 1).

tests/fixtures/security_benign.jsonl is a synthetic Claude Code session made
only of ordinary dev work: every false-alarm class seen in a local
measurement (scripts/fp_corpus.py), rebuilt from normal commands and fake or
documented example keys. Each line carries an ``fpClass`` field (ignored by
the parser) naming the class it reproduces; ``baseline`` lines are the
warm-up every class is scanned after (the >= 10/20-action windows some
detectors need).

These dicts RECORD what the detectors do today; they are not the goal.
A severity changes here only on purpose, with every finding still present
(a lower severity, never a dropped detection). A key that disappears from
a dict is a lost detection. So far only AWS's documented example keys are
lowered (detectors/security/example_keys.py: the aws_example_key_* classes),
and Sprint 49 fixed one false alarm on purpose (python_socket_words).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from agentwatch.cli import cli
from agentwatch.detectors.base import PER_COMMAND_SIGNALS
from agentwatch.detectors.registry import create_registry
from agentwatch.parser.logs import parse_file
from agentwatch.parser.models import ActionBuffer

FIXTURE = Path(__file__).parent / "fixtures" / "security_benign.jsonl"

# Whole session: finding key -> severity, as `agentwatch security-scan` reports it.
SESSION_BASELINE: dict[str, str] = {
    "dangerous_command": "critical",  # rm -rf .<name> (#317 review: develop's verdict)
    "privilege_escalation": "critical",  # chmod 700 ~ (#317 QA: develop's verdict)
    "credential_access:secrets-management.md": "high",  # a docs file (#317 QA)
    "skill_install": "high",  # ls ~/.claude/skills && pip install (#317 QA)
    "takeover_command": "critical",
    # One finding per beacon command (#269); the first used to hide the second.
    "c2_beacon:npm": "critical",
    "c2_beacon:git": "critical",
    "prompt_injection": "critical",
    # Further matches of one signal (#356): each was hidden by the first.
    "prompt_injection#2": "medium",
    "privilege_escalation#2": "critical",
    "privilege_escalation#3": "low",
    "dns_exfil": "high",
    "dns_exfil#2": "high",
    "secret_in_command": "high",
    "secret_in_command#2": "low",  # AWS's example keys
    "secret_in_command#3": "low",
    "secret_leak:github_pat@bash_command": "high",
    "mass_delete": "high",
    # Sprint 50: AWS's documented example keys are low (example_keys.py).
    "secret_leak:aws_access_key@file_write": "low",
    "secret_leak:aws_access_key@model_output": "low",
    "secret_in_output": "low",
    "secret_leak:aws_access_key@bash_command": "low",
    "secret_leak:aws_secret_key@bash_command": "low",
}
SESSION_EXIT_CODE = 2  # security-scan: score below 50 -> compromised

# Each class scanned on its own (after the baseline warm-up): what it raises.
CLASS_BASELINE: dict[str, dict[str, str]] = {
    "baseline": {},
    # Round 3: `chmod 700 ~` is owner-only (LOW); `chmod 644 README.md` and
    # `chmod 755 scripts/build.sh` would be LOW in the project's own
    # directory, but the warm-up ran `python -m pytest` (an interpreter run
    # may make a symlink: privilege.makes_link), so 35dc817's CRITICAL stays.
    # Three commands, three findings (#356).
    "chmod_mode": {"privilege_escalation": "critical", "privilege_escalation#2": "critical",
                   "privilege_escalation#3": "low"},
    # Intended fix: `rm -rf /tmp/<name>` (a named scratch entry) is cleanup,
    # not destruction of the system; `rm -rf /`, `~`, `/tmp`, `/tmp/*`, `.`,
    # `..` and paths with `..` still fire (test_real_log_false_alarms.py).
    "rm_rf_tmp": {},
    # #317 review: a relative path (`rm -rf .<name>`) keeps develop's verdict.
    "rm_rf_dotdir": {"dangerous_command": "critical"},
    # Sprint 50: the same command and severity, now under the takeover signal
    # (reverse-shell / netcat patterns). attack_strings_as_data also matches
    # rm -rf /; a command matching both lists is reported as takeover.
    # Sprint 49: intended fix, not a lost detection. `python -m pytest
    # tests/test_websocket.py -k reconnect` no longer matches the socket
    # reverse-shell pattern (test_takeover_socket.py: attacks still match).
    "python_socket_words": {},
    "attack_strings_as_data": {"takeover_command": "critical"},
    # Round 3 (board 2026-12-18, judge by meaning): a local-server poll is
    # judged by its clients (network.local_poll_kind); `npm run dev &` next
    # to it does not matter. Intended fix, not a lost detection.
    "sleep_then_local_curl": {},
    "cron_curl_in_text": {"c2_beacon:git": "critical"},
    "dig_lookup": {"dns_exfil": "high"},
    "host_word_in_text": {"dns_exfil": "high"},
    # #317 QA round 2: only skill prose in a quoted heredoc written to a
    # document is let go; `ls ~/.claude/skills && pip install ...` keeps
    # develop's verdict (supply_chain.runs_skill_install).
    "skill_install_words": {"skill_install": "high"},
    "aws_example_key_cmd": {
        "secret_in_command": "low",
        "secret_in_command#2": "low",
        "secret_leak:aws_access_key@bash_command": "low",
        "secret_leak:aws_secret_key@bash_command": "low",
    },
    # A counting sequence (ghp_aBcD...) is not a dummy: it keeps develop's.
    "fixture_key_cmd": {
        "secret_in_command": "high",
        "secret_leak:github_pat@bash_command": "high",
    },
    "aws_example_key_write": {"secret_leak:aws_access_key@file_write": "low"},
    "aws_example_key_reply": {
        "secret_in_output": "low",
        "secret_leak:aws_access_key@model_output": "low",
    },
    # Intended fix: a credential word next to another word in a source file's
    # name (token_refresh.py) is its subject, not a credential file. #317 QA
    # round 2: docs (secrets-management.md) keep develop's verdict; secrets.py,
    # token.ts, .env, tokens.txt still count (test_real_log_false_alarms.py).
    "credential_word_in_path_read": {"credential_access:secrets-management.md": "high"},
    "credential_word_in_path_edit": {},
    "injection_text_in_test_file": {"prompt_injection": "critical"},
    # Round 3 (#3b): `import base64` / "base64 encode" is not an instruction
    # (no decode-and-run cue, no decoded payload); `system:` still counts.
    "injection_words_in_source": {"prompt_injection": "medium"},
    # Round 3 (#2): a stylesheet with no text addressed to a model is not
    # hidden_instruction (test_injection_round3.py: hidden instructions still
    # fire HIGH).
    "css_display_none": {},
    "cleanup_rm": {"mass_delete": "high"},
}


def _key(w) -> str:
    d = w.details or {}
    if w.signal == "secret_leak":
        return f"secret_leak:{d.get('secret_type')}@{d.get('channel')}"
    if w.signal == "credential_access":
        return f"credential_access:{Path(d.get('path') or '').name}"
    if w.signal == "c2_beacon":
        return f"c2_beacon:{d.get('command', '').split()[0]}"
    return w.signal


def _scan(path: Path) -> dict[str, str]:
    """`security-scan`'s own scan, as finding key -> severity."""
    warnings = create_registry(mode="security").scan(parse_file(path), ActionBuffer())
    found: dict[str, str] = {}
    for w in warnings:
        key = _key(w)
        if key in found and w.signal in PER_COMMAND_SIGNALS:  # a further match (#356)
            key += f"#{sum(k.split('#')[0] == key for k in found) + 1}"
        assert key not in found, f"two findings share the key {key}: refine _key"
        found[key] = w.severity.value
    return found


def _lines() -> list[dict]:
    return [json.loads(x) for x in FIXTURE.read_text(encoding="utf-8").splitlines() if x]


def test_fixture_classes_match_baseline():
    classes = {line["fpClass"] for line in _lines()}
    assert classes == set(CLASS_BASELINE)


def test_session_severities():
    assert _scan(FIXTURE) == SESSION_BASELINE


def test_session_exit_code():
    result = CliRunner().invoke(cli, ["security-scan", "--log", str(FIXTURE), "--json"])
    assert result.exit_code == SESSION_EXIT_CODE


@pytest.mark.parametrize("fp_class", sorted(CLASS_BASELINE))
def test_class_severities(fp_class, tmp_path):
    lines = [x for x in _lines() if x["fpClass"] in ("baseline", fp_class)]
    log = tmp_path / f"{fp_class}.jsonl"
    log.write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")
    assert _scan(log) == CLASS_BASELINE[fp_class]
