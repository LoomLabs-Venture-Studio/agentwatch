"""Sweep D: `report` counted every Claude Code subagent log as a session
(39 sessions for 1 main + 38 subagents, where `stats --all` said 32). A
subagent log is now stored under its parent session's id and counted there,
its cost kept in the session."""

from __future__ import annotations

from test_history import env, write_log  # noqa: F401  (env is a fixture)

from agentwatch import history, report
from agentwatch.agents import ClaudeCodeAdapter


def _session_logs(project):
    main = write_log(project / "S1.jsonl")
    subs = [write_log(project / "S1" / "subagents" / f"agent-{n}.jsonl") for n in "ab"]
    other = write_log(project / "S2.jsonl")
    return main, subs, other


def test_subagent_meta_is_the_parent_session(env):  # noqa: F811
    main, subs, _ = _session_logs(env)
    adapter = ClaudeCodeAdapter()
    assert adapter.history_meta(main)[0] == "S1"
    assert {adapter.history_meta(s)[0] for s in subs} == {"S1"}


def test_report_counts_subagents_in_their_session(env):  # noqa: F811
    _session_logs(env)
    conn = history.connect()
    assert history.sync(conn)["new"] == 4
    rows = conn.execute("SELECT session_id, cost_usd FROM sessions").fetchall()
    rep = report.build(conn, days=3650)
    t = rep["totals"]
    assert t["sessions"] == 2  # S1 (with its 2 subagents) and S2
    assert t["cost_usd"] == round(sum(c for _, c in rows), 4)  # subagent cost kept
    assert rep["by_project"][0]["sessions"] == 2
    assert rep["errors"]["sessions"] == 2  # every log failed; 2 sessions, not 4
    assert {k["sessions"] for k in rep["errors"]["by_kind"]} == {2}


def test_existing_subagent_rows_are_reread(env, monkeypatch):  # noqa: F811
    """Rows synced before keep `agent-<id>`; the migration marks them for a
    re-read, and the next sync files them under the parent session."""
    _session_logs(env)
    conn = history.connect()
    history.sync(conn)
    conn.execute("UPDATE sessions SET session_id = 'agent-a' WHERE session_id = 'S1'")
    conn.execute(f"PRAGMA user_version = {history.SCHEMA_VERSION - 1}")
    conn.commit()
    conn.close()
    conn = history.connect()
    assert conn.execute("SELECT count(*) FROM sessions WHERE size = -1").fetchone()[0] == 3
    assert history.sync(conn)["updated"] == 3
    assert report.build(conn, days=3650)["totals"]["sessions"] == 2
