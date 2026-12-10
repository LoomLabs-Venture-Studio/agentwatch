"""Sprint 49: the scanner and command-guard test files pass with RE2 unavailable (no `re2`
extra, or no wheel for the platform): every pattern on windowed `re`.

Runs them in a subprocess with tests/no_re2_plugin.py. The linear-time
tests of test_secret_leak_sinks.py are left out here (each takes 5-40 s and
they already run on the same `re` patterns in the main run: the secret
patterns RE2 cannot take stay on `re` there too); test_regex_timing.py
covers the fallback's timing.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from agentwatch import _regex

TESTS = Path(__file__).parent

SCANNER_TESTS = [
    "test_secret_leak_sinks.py",
    "test_pii.py",
    "test_audit_pii.py",
    "test_audit_log.py",
    "test_network_detectors.py",
    "test_hidden_instruction_detector.py",
    "test_claude_parser_security.py",
    "test_check_security_exit.py",
]


def test_scanner_tests_pass_without_re2():
    files = [str(TESTS / f) for f in SCANNER_TESTS if (TESTS / f).exists()]
    assert len(files) >= 6
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(TESTS), *filter(None, [os.environ.get("PYTHONPATH")])])}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no_re2_plugin", "-p", "no:cacheprovider",
         "-k", "not linear", *files],
        capture_output=True, text=True, env=env, cwd=TESTS.parent, timeout=600,
    )
    assert out.returncode == 0, out.stdout[-3000:] + out.stderr[-2000:]
    assert " passed" in out.stdout
    assert "no_re2_plugin: engine=re\n" in out.stdout  # RE2 really was off
    # The main process is untouched.
    _regex._reset()


# Wave B: the command guard and its callers (ledger, coach).
GUARD_TESTS = [
    "test_guard.py",
    "test_guard_switch.py",
    "test_guard_cli.py",
    "test_regex_guard.py",
    "test_ledger.py",
]


def test_guard_tests_pass_without_re2():
    files = [str(TESTS / f) for f in GUARD_TESTS]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(TESTS), *filter(None, [os.environ.get("PYTHONPATH")])])}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no_re2_plugin", "-p", "no:cacheprovider",
         *files],
        capture_output=True, text=True, env=env, cwd=TESTS.parent, timeout=900,
    )
    assert out.returncode == 0, out.stdout[-3000:] + out.stderr[-2000:]
    assert " passed" in out.stdout
    assert "no_re2_plugin: engine=re\n" in out.stdout
    _regex._reset()


# Wave B3: config-scan, every scan also compared with develop's
# (config_scan_diff_plugin). The 2 MB timing tests run in the main pass.
CONFIG_SCAN_TESTS = ["test_config_scan.py", "test_config_drift.py", "test_config_scan_linear.py"]


def test_config_scan_tests_pass_without_re2():
    files = [str(TESTS / f) for f in CONFIG_SCAN_TESTS]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(TESTS), *filter(None, [os.environ.get("PYTHONPATH")])])}
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no_re2_plugin", "-p",
         "config_scan_diff_plugin", "-p", "no:cacheprovider",
         "-k", "not bounded_time and not test_non_scripts_are_not_read", *files],
        capture_output=True, text=True, env=env, cwd=TESTS.parent, timeout=600,
    )
    assert out.returncode == 0, out.stdout[-3000:] + out.stderr[-2000:]
    assert " passed" in out.stdout
    assert "no_re2_plugin: engine=re\n" in out.stdout
    assert "config_scan_diff_plugin: compared=" in out.stdout
    _regex._reset()
