"""The hub's memory (live/rows.py): ids, totals, what a client missed."""

from __future__ import annotations

import json

from agentwatch.live import rows as live_rows
from agentwatch.live.events import Event, iso


def event(key: str, kind: str = "changed", match: str = "tool", **more) -> Event:
    return Event(key=key, ts=iso(1_800_000_000), kind=kind, op="edited", match=match, **more)


NO_BYTES = {"bytes_sent": None, "bytes_received": None}


def overall(r) -> dict:
    """The totals without those per session, which must add up to them."""
    totals = r.totals()
    parts = totals.pop("by_session")
    for name, n in totals.items():
        known = [p[name] for p in parts if p[name] is not None]
        assert n == (sum(known) if known else None), name
    return totals


def keys(got) -> list[str]:
    return [json.loads(data)["key"] for _, data in got]


def test_a_newer_version_replaces_the_row_and_goes_last():
    r = live_rows.Rows()
    for key in ("a", "b", "a"):
        r.add(event(key))
    last, held, totals, missed = r.snapshot()
    assert (last, missed, totals["changed"]) == (3, 0, 2)
    assert [(json.loads(x)["key"], json.loads(x)["id"]) for x in held] == [("b", 2), ("a", 3)]
    assert keys(r.after(0)[0]) == ["b", "a"]
    assert keys(r.after(2)[0]) == ["a"]
    assert r.after(3) == ([], 0)


def test_totals_follow_each_row_and_outlive_it():
    r = live_rows.Rows(limit=3)
    r.add(event("file-1", match="pending"))
    r.add(event("file-2", match="none", tone="bad"))
    r.add(event("folder-1", count=40))
    r.add(event("r", kind="read", match="log"))
    r.add(event("s", kind="sent", match="log", tone="bad"))
    r.add(event("t", kind="traffic", match="process"))
    r.add(event("g", kind="gap"))
    expect = {"changed": 42, "read": 1, "sent": 1, "unexplained": 1, "alerts": 2,
              **NO_BYTES}
    assert overall(r) == expect
    for i in range(50):  # every row above but the sent and traffic ones is dropped
        r.add(event(f"file-x{i}"))
    expect["changed"] += 50
    assert overall(r) == expect
    assert len(r.snapshot()[1]) == 3 + 3
    # A late log record explains a dropped row; a folder goes on counting.
    r.add(event("file-2", match="tool"))
    r.add(event("folder-1", count=45))
    expect.update(changed=97, unexplained=0, alerts=1)
    assert overall(r) == expect


def test_totals_per_session_outlive_the_rows(monkeypatch):
    r = live_rows.Rows(limit=2)
    one, two = ({"agent": "claude-code", "session": s} for s in ("s1", "s2"))

    def traffic(key, sent, received, **who):
        r.add(event(key, kind="traffic", match="process",
                    detail={"bytes_sent": sent, "bytes_received": received}, **who))

    def of(who) -> dict:
        return next(({k: v for k, v in t.items() if k not in who}
                     for t in r.totals()["by_session"] if who.items() <= t.items()), {})
    r.add(event("a", **one))
    r.add(event("b", **one, count=4))
    r.add(event("c", **two, tone="bad"))
    r.add(event("d", match="pending"))
    r.add(event("s", kind="sent", match="log", detail={"bytes_sent": None}, **two))
    assert of(one)["bytes_sent"] is None  # not known, so not 0
    traffic("t", 10, 0, **one)
    traffic("t", 25, 7, **one)  # the same connection, later
    traffic("u", 5, None, **one)
    traffic("v", None, None, **two)
    for i in range(20):
        r.add(event(f"x{i}", match="none"))
    assert of(one) == {"changed": 5, "read": 0, "sent": 0, "unexplained": 0, "alerts": 0,
                       "bytes_sent": 30, "bytes_received": 7}
    assert of(two) == {"changed": 1, "read": 0, "sent": 1, "unexplained": 0, "alerts": 1,
                       **NO_BYTES}
    assert of({"agent": None, "session": None})["changed"] == 21
    # Dropped rows that get, change or lose their session.
    r.add(event("d", **two))
    r.add(event("b", match="none", count=4))
    traffic("t", 40, 9, **one)
    assert (of(one)["changed"], of(two)["changed"]) == (1, 2)
    assert (of(one)["bytes_sent"], overall(r)["bytes_sent"]) == (45, 45)
    nobody = of({"agent": None, "session": None})
    assert (nobody["changed"], nobody["unexplained"]) == (24, 24)
    assert overall(r)["changed"] == 27


def test_sessions_with_totals_are_bounded(monkeypatch):
    monkeypatch.setattr(live_rows, "MAX_SESSIONS", 3)
    r = live_rows.Rows()
    for i in range(6):
        r.add(event(f"k{i}", agent="codex", session=f"s{i}"))
    r.add(event("k0", match="none"))  # a row of a session that is not held
    totals = r.totals()
    assert totals["changed"] == 6
    assert [t["session"] for t in totals["by_session"]] == ["s4", "s5", None]


def test_a_folder_row_is_remembered_past_the_other_rows(monkeypatch):
    monkeypatch.setattr(live_rows, "MAX_COUNTED", 10)
    r = live_rows.Rows(limit=5)
    r.add(event("folder-1", count=7))
    for i in range(100):
        r.add(event(f"file-{i}"))
    r.add(event("folder-1", count=9))
    assert r.totals()["changed"] == 109
    assert all(len(k) <= 10 for k in r._counted.values())


def test_a_client_is_told_what_it_can_no_longer_get():
    r = live_rows.Rows(limit=3)
    for i in range(10):
        r.add(event(f"k{i}"))
    assert r.missed == 7
    assert r.after(7) == (r.after(7)[0], 0) and len(r.after(7)[0]) == 3
    assert r.after(4) == ([], 3)  # 5, 6 and 7 are gone
    assert r.after(0) == ([], 7)
    for _ in range(5):
        r.add(event("k9"))  # versions that were replaced are not missed
    assert r.after(7)[1] == 0


def test_ids_of_another_run_are_not_resumed():
    r = live_rows.Rows(base=500)
    assert r.after(0) == ([], 0)  # a client that has nothing
    assert r.after(500) == ([], 0)
    assert r.after(499)[1] and r.after(501)[1]
    r.add(event("a"))
    assert json.loads(r.after(0)[0][0][1])["id"] == 501


def test_many_sent_and_traffic_rows_do_not_push_out_changes():
    r = live_rows.Rows(limit=4)
    r.add(event("file-1"))
    for i in range(20):
        r.add(event(f"t{i}", kind="traffic"))
    assert json.loads(r.snapshot()[1][0])["key"] == "file-1"
