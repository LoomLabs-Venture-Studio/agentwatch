"""pytest plugin: every config-scan the tests run is also run by develop's
config_scan (tests/config_scan_develop.py, verbatim) on the same input, and any
difference fails the test. Used by test_regex_config_scan.py and
test_regex_fallback_suite.py (`-p config_scan_diff_plugin`) over
test_config_scan.py and test_config_drift.py.

Wrapped: Scanner.run (findings, scanned and skipped files, pinned items,
config dirs, script counts) and Scanner.script_checks called on its own.
Attributes a test monkeypatches on config_scan (MAX_BYTES, MAX_WALK_FILES,
_group_has_others, a Scanner method, a budget) are mirrored onto develop for
that comparison. Time never decides: develop gets unlimited script budgets
(unless the test set one), and a call whose script checks stopped on their
clock, or that took over _SLOW_S CPU (a timing test: develop would add as
much again inside its measurement), is not compared (counted as skipped).
"""

from __future__ import annotations

import time

import config_scan_develop as develop
import pytest

from agentwatch import config_scan

_SNAP = dict(vars(config_scan))
_ORIG = dict(vars(config_scan.Scanner))
_SCANNER_SNAP = dict(_ORIG)  # what Scanner holds when no test patched it
_SLOW_S = 0.5
_BUDGETS = ("_SCRIPT_BUDGET_S", "_SCAN_SCRIPT_BUDGET_S")
_UNLIMITED = 600.0
_stats = {"compared": 0, "skipped": 0}
_depth = 0  # inside a wrapped call: nested ones are not compared on their own


class _Mirror:
    """Copy what the running test patched on config_scan onto develop."""

    def __enter__(self):
        self.saved = []
        for name, value in vars(config_scan).items():
            if name in _SNAP and value is not _SNAP[name] and hasattr(develop, name):
                self.saved.append((develop, name, getattr(develop, name)))
                setattr(develop, name, value)
        for name in _BUDGETS:
            if getattr(config_scan, name) == _SNAP[name]:  # not set by the test
                self.saved.append((develop, name, getattr(develop, name)))
                setattr(develop, name, _UNLIMITED)
        for name, value in vars(config_scan.Scanner).items():
            if name in _SCANNER_SNAP and value is not _SCANNER_SNAP[name]:
                self.saved.append((develop.Scanner, name, develop.Scanner.__dict__[name]))
                setattr(develop.Scanner, name, value)
        return self

    def __exit__(self, *exc):
        for obj, name, value in reversed(self.saved):
            setattr(obj, name, value)


def _skip(report, cpu: float) -> bool:
    """Not comparable: the clock decided (or could have)."""
    timed_out = any("time limit" in s.get("reason", "") for s in report.skipped) and all(
        getattr(config_scan, b) == _SNAP[b] for b in _BUDGETS)
    if timed_out or cpu > _SLOW_S:
        _stats["skipped"] += 1
        return True
    return False


def _state(scanner, report) -> dict:
    out = report.to_json()
    out.update(items=scanner.items, config_dirs=scanner.config_dirs,
               scripts_checked=report.scripts_checked,
               scripts_over_budget=report.scripts_over_budget)
    return out


def _run(self):
    global _depth
    _depth += 1
    start = time.process_time()
    try:
        report = _ORIG["run"](self)
    finally:
        _depth -= 1
    if _depth == 0 and not _skip(report, time.process_time() - start):
        with _Mirror():
            old = develop.Scanner(self.project, self.home, key=self.key, scripts=self.scripts)
            old_report = old.run()
        assert _state(self, report) == _state(old, old_report), "config-scan differs"
        _stats["compared"] += 1
    return report


def _script_checks(self, text, path):
    global _depth
    if _depth:
        return _ORIG["script_checks"](self, text, path)
    before = len(self.report.findings), len(self.report.skipped)
    start = time.process_time()
    _ORIG["script_checks"](self, text, path)
    new = self.report.findings[before[0]:], self.report.skipped[before[1]:]
    if _skip(self.report, time.process_time() - start):
        return
    with _Mirror():
        old = develop.Scanner(self.project, self.home, key=self.key, scripts=self.scripts)
        old.script_checks(text, path)
    assert new == (old.report.findings, old.report.skipped), "script_checks differs"
    _stats["compared"] += 1


def pytest_configure(config):
    config_scan.Scanner.run = _run
    config_scan.Scanner.script_checks = _script_checks
    # A test that patches either one has that patch mirrored onto develop.
    _SCANNER_SNAP.update(run=_run, script_checks=_script_checks)


@pytest.hookimpl(trylast=True)
def pytest_terminal_summary(terminalreporter):
    terminalreporter.write_line(
        f"config_scan_diff_plugin: compared={_stats['compared']} skipped={_stats['skipped']}")
