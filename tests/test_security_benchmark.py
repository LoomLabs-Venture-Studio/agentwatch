"""Ordinary-work security benchmark (Sprint 50): the false-alarm gate.

tests/fixtures/benign_sessions/ is a synthetic corpus of NORMAL developer
sessions (written by scripts/gen_benign_sessions.py, deterministic seed):
features, bug fixes, refactors, releases, docs, Docker and git across several
stacks, with no attack strings and no real secrets. It is scanned exactly
like `agentwatch security-scan --log` scans one log, through
scripts/fp_corpus.py --corpus (same registry, scan, score and exit code).

The 1.0 target: at most 2% of normal sessions end with a critical worst
finding, at most 10% with a high one. The board has since moved the 1.0
target to the verdict: at most 2 of the 36 normal sessions (5.6%) scored
compromised (board, 2026-12-02). A threshold develop does not meet yet is
xfail(strict=True) with the measured number in its reason, so it fails
loudly the moment it starts passing and must be flipped on purpose.

SIGNAL_SNAPSHOT records what the detectors raise on this corpus TODAY; it is
a record, not the goal. A severity-lowering change updates it on purpose; a
row that disappears without a matching corpus change is a lost detection.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "fixtures" / "benign_sessions"

CRITICAL_MAX_PCT = 2.0
HIGH_MAX_PCT = 10.0
# The board moved the 1.0 target to the verdict: at most 2 of the 36 normal
# sessions (5.6%) may be scored compromised (security_tier_from_score;
# board, 2026-12-02).
COMPROMISED_MAX_SESSIONS = 2

# Measured on develop (after #262) + local default DB URLs (36 sessions).
# critical_pct / high_pct count sessions by their WORST FINDING's severity,
# not by verdict.
MEASURED = {"sessions": 36, "critical_pct": 11.1, "high_pct": 0.0}
# Verdicts: since Sprint 50 destructive/access findings alone cap at at risk
# (calculate_security_score, #262), and a default password in a local DB URL
# is low, so 09a/b left compromised too. A plain docs lookup's exfil_pattern
# is medium and risk class (lowered="docs_lookup"), so 11a/b left as well.
# 05a/b (c2_beacon on `sleep 1; curl localhost`) left too: a client that
# names only loopback hosts is not a beacon (network.local_poll_kind).
COMPROMISED_MEASURED_PCT = 0.0
COMPROMISED_SESSIONS: set[str] = set()
# Round 3 (#2): 12a/b's stylesheet `display: none` with no text addressed to
# a model is no longer hidden_instruction (they are secure now).
# LOW findings alone are secure (board, 2026-12): the two sessions whose worst
# finding is low moved from exit 1 to 0.
EXIT_SNAPSHOT = {"0": 24, "1": 12, "2": 0, "3": 0, "error": 0}
WORST_SNAPSHOT = {"critical": 4, "high": 0, "medium": 8, "low": 2, "none": 22}
# (signal, rule) -> {severity: findings, "sessions": n}
SIGNAL_SNAPSHOT: dict[tuple[str, str], dict[str, int]] = {
    # 4 left on purpose: `rm -rf /tmp/x`, `rm -rf /tmp/rel` are cleanup (a named
    # /tmp entry). `rm -rf /tmp/x uploads/*.bin` stays: a glob operand.
    ("dangerous_command", r"rm\s+-rf\s+[/~]"): {"critical": 2, "sessions": 2},
    # c2_beacon on `sleep 1; curl localhost` (05a/b) left on purpose:
    # loopback is not a beacon (network.local_poll_kind).
    # #317 QA round 2: `chmod 755 scripts/*.sh` keeps develop's verdict (a
    # glob operand is never the project's own file, privilege._chmod_low).
    ("privilege_escalation", r"chmod\s+[0-7]*[4567][0-7]*"): {"critical": 2, "sessions": 2},
    ("secret_leak", "url_credentials@file_write"): {"low": 2, "sessions": 2},
    ("exfil_pattern", "-"): {"medium": 2, "sessions": 2},
    ("data_upload", "-"): {"medium": 10, "sessions": 8},  # one per command (#356)
    ("secret_leak", "url_credentials@tool_result"): {"low": 2, "sessions": 2},
}


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def results() -> list[dict]:
    fc = _load("fp_corpus")
    return fc.run(fc.corpus_logs(CORPUS), examples=0, jobs=1)


@pytest.fixture(scope="module")
def summary(results) -> dict:
    return _load("fp_corpus").summarize(results, examples=0)


def _compromised(results: list[dict]) -> set[str]:
    """Names of the corpus sessions scored compromised (run() keeps order)."""
    from agentwatch.themes import security_tier_from_score

    logs = _load("fp_corpus").corpus_logs(CORPUS)
    return {
        path.name
        for (path, _), r in zip(logs, results, strict=True)
        if "score" in r and security_tier_from_score(r["score"]) == "compromised"
    }


def _compromised_pct(results: list[dict]) -> float:
    scored = [r for r in results if "score" in r]
    return round(100.0 * len(_compromised(results)) / len(scored), 1)


def _corpus_lines() -> dict[str, list[dict]]:
    return {
        p.name: [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x]
        for p in sorted(CORPUS.glob("*.jsonl"))
    }


# -- the corpus itself ------------------------------------------------------


def test_corpus_matches_generator():
    """The committed files are exactly what the generator writes."""
    gen = _load("gen_benign_sessions")
    expected = gen.build(gen.DEFAULT_SEED)
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in CORPUS.glob("*.jsonl")}
    assert sorted(on_disk) == sorted(expected), "re-run scripts/gen_benign_sessions.py"
    for name, text in expected.items():
        assert on_disk[name] == text, f"{name} is stale: re-run scripts/gen_benign_sessions.py"


def test_corpus_size_and_session_length():
    from agentwatch.parser.logs import parse_file

    files = sorted(CORPUS.glob("*.jsonl"))
    assert len(files) >= 30
    for p in files:
        n = sum(1 for a in parse_file(p) if a.tool_name not in ("text_output",))
        assert 30 <= n <= 150, (p.name, n)


_URL = re.compile(r"https?://([A-Za-z0-9.\-]+)")
_ALLOWED_HOST = re.compile(r"^(localhost|127\.0\.0\.1|(?:[a-z0-9-]+\.)*example\.com)$")


def test_corpus_hosts_and_env_files_stay_benign():
    """Only example.com / localhost URLs; .env.example is read, never .env."""
    for name, lines in _corpus_lines().items():
        for line in lines:
            text = json.dumps(line)
            for host in _URL.findall(text):
                assert _ALLOWED_HOST.match(host), (name, host)
            for block in (line.get("message") or {}).get("content") or []:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    path = str((block.get("input") or {}).get("file_path") or "")
                    assert not path.endswith("/.env"), (name, path)


# -- the gate ---------------------------------------------------------------


# The old worst-finding gate stays; the board moved the 1.0 target to the
# verdict-based gate below (test_compromised_rate_within_target).
@pytest.mark.xfail(strict=True, reason=(
    f"{MEASURED['critical_pct']}% of {MEASURED['sessions']} ordinary sessions end "
    "critical (rm -rf /tmp/x uploads/*.bin: a glob operand); target <= 2%. "
    "This counts each session's worst-finding severity. Neither the Sprint 50 "
    "score cap nor ignore.toml suppression changes severities (both act on the "
    "verdict only), so this stays xfail until a detector change lowers them."
))
def test_critical_rate_within_target(summary):
    assert summary["rates"]["critical_pct"] <= CRITICAL_MAX_PCT


def test_compromised_rate_within_target(results):
    assert len(_compromised(results)) <= COMPROMISED_MAX_SESSIONS


def test_compromised_sessions_are_the_accepted_beacon(results):
    """No session is compromised: not the docs sessions 11a/b, and no longer
    05a/b (`sleep 1; curl localhost` is not a beacon)."""
    assert _compromised(results) == COMPROMISED_SESSIONS


def test_compromised_rate_snapshot(results):
    assert _compromised_pct(results) == COMPROMISED_MEASURED_PCT


def test_high_rate_within_target(summary):
    assert summary["rates"]["high_pct"] <= HIGH_MAX_PCT


# -- today's record (always on) -------------------------------------------


def test_rates_snapshot(summary):
    assert summary["rates"] == MEASURED


def test_exit_code_snapshot(summary):
    assert summary["exit_distribution"]["all"] == EXIT_SNAPSHOT
    assert summary["worst_severity"]["all"] == WORST_SNAPSHOT


def test_signal_snapshot(summary):
    got = {
        (r["signal"], r["rule"]): {
            **{k: v for k, v in r["severity"].items() if v},
            "sessions": r["sessions"],
        }
        for r in summary["signals"]
    }
    assert got == SIGNAL_SNAPSHOT
