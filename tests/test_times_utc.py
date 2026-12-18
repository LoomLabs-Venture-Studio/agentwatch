"""Round-2 sweep L2: `tools` and `ledger` printed UTC times with no zone,
while the dashboards show local time. The text output now says UTC."""

from __future__ import annotations

from test_ledger import _cc_log as ledger_log
from test_ledger import _run as ledger_run
from test_tools_view import _cc_log as tools_log
from test_tools_view import _run as tools_run


def test_tools_text_labels_utc(tmp_path):
    log = tools_log(tmp_path / "s.jsonl", [("Bash", {"command": "ls"}, "ok", False)])
    out = tools_run("--log", str(log), "--calls").output
    assert "Span: 2026-01-01 00:00:00 to 00:00:01 UTC (1.0s)" in out
    assert "Calls (times UTC):" in out
    assert "00:00:00  Bash" in out  # the log's own UTC clock, not local time


def test_ledger_text_labels_utc(tmp_path):
    log = ledger_log(tmp_path / "s.jsonl", [("Bash", {"command": "ls"}, True)])
    out = ledger_run("--log", str(log)).output
    assert "Times: UTC" in out
    assert "00:00:00  command" in out
