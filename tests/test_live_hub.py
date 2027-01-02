"""The live hub over HTTP: every answer comes from a real server on 127.0.0.1,
real files and a made-up Claude Code log (live_world.py)."""

from __future__ import annotations

import http.client
import json
import os
import random
import re
import socket
import statistics
import sys
import threading
import time
from dataclasses import replace

import pytest
from live_world import SESSION, Browser, Log, NoTraffic, World, get, live, now, until, watching

from agentwatch import agent_status, visual
from agentwatch.live import hub as hub_module
from agentwatch.live import rows as rows_module
from agentwatch.live import stream
from agentwatch.live.events import Event, iso
from agentwatch.live.files import FileCollector
from agentwatch.live.sent import SentCollector
from agentwatch.live.traffic import TrafficTarget


@pytest.fixture
def world(tmp_path, monkeypatch) -> World:
    return World(tmp_path, monkeypatch)


def changed(rows: dict) -> list[dict]:
    return [r for r in rows.values() if r["kind"] == "changed"]


def by_path(rows: dict, kind: str = "changed") -> dict[str, dict]:
    return {r["path"]: r for r in rows.values() if r["kind"] == kind}


# --- delivery ---------------------------------------------------------------

def test_a_change_reaches_the_browser_within_200_ms(world):
    with world.serve() as server:
        watching(server)
        page = Browser(server)
        wrote = {}
        for i in range(60):
            name = f"file{i}.py"
            wrote[name] = time.time()
            (world.project / name).write_text("x = 1\n")
            time.sleep(0.03)
        assert until(lambda: len(by_path(page.rows)) == 60)
        took = [next(at for at, r in page.seen if r["path"] == name) - t
                for name, t in wrote.items()]
        page.close()
    p95 = statistics.quantiles(took, n=20)[-1]
    print(f"\nlatency ms: p50 {statistics.median(took) * 1000:.0f}, p95 {p95 * 1000:.0f}, "
          f"max {max(took) * 1000:.0f}")
    assert p95 < 0.2


def test_3000_quick_changes_are_all_shown(world):
    with world.serve() as server:
        watching(server)
        page = Browser(server)
        for i in range(3000):
            (world.project / f"f{i}.txt").write_text("x")
        until(lambda: len(by_path(page.rows)) >= 3000, 40)
        until(lambda: page.statuses and page.statuses[-1][1]["totals"]["unexplained"] >= 3000, 20)
        state = live(server)
        page.close()
    lost = 3000 - len(by_path(page.rows))
    print(f"\nburst: {len(by_path(page.rows))} rows, missed {state['coverage']['files']['missed']}")
    assert lost == 0
    assert state["totals"]["changed"] == 3000 and state["totals"]["unexplained"] == 3000
    assert len(state["events"]) == 3000 and state["missed"] == 0


def test_a_reconnecting_client_ends_with_the_same_rows(world):
    with world.serve() as server:
        start = watching(server)
        steady = Browser(server, start["last_id"])
        rng, rows, after, header = random.Random(5), {}, start["last_id"], False
        for round_ in range(6):
            page = Browser(server, after, rows, header=header)
            for i in range(25):
                (world.project / f"a{rng.randrange(60)}.py").write_text("x" * rng.randrange(1, 99))
                time.sleep(0.004)
            page.close()  # in the middle of things
            rows, after, header = page.rows, page.last, round_ % 2 == 0
            (world.project / f"gone{round_}.py").write_text("while nobody was connected")
        until(lambda: all(r["match"] != "pending" for r in steady.rows.values()))
        page = Browser(server, after, rows)
        assert until(lambda: page.last == steady.last == live(server)["last_id"])
        assert page.rows == steady.rows and len(page.rows) > 30
        assert {r["key"]: r for r in live(server)["events"]} == page.rows
        assert not page.missed and not steady.missed
        page.close()
        steady.close()


def test_a_client_that_missed_rows_is_told_and_can_start_again(world, monkeypatch):
    monkeypatch.setattr(rows_module, "MAX_ROWS", 20)
    monkeypatch.setattr(rows_module.Rows.__init__, "__defaults__", (0, 20))
    with world.serve() as server:
        watching(server)
        for i in range(50):
            (world.project / f"f{i}.txt").write_text("x")
        until(lambda: live(server)["totals"]["unexplained"] == 50)
        page = Browser(server, 1)
        assert page.ended.wait(5)
        assert page.missed and page.missed[0] >= 29 and not page.rows
        state = live(server)
        assert len([e for e in state["events"] if e["kind"] == "changed"]) == 20
        assert state["totals"]["changed"] == 50 and state["missed"] >= 30
        fresh = Browser(server, state["last_id"])
        (world.project / "later.txt").write_text("x")
        assert until(lambda: "later.txt" in by_path(fresh.rows))
        fresh.close()


# --- what the rows say ------------------------------------------------------

def test_totals_equal_what_a_script_did(world):
    """Creates, edits, deletes and renames, some logged and some not, files
    read and sent: totals, matches and sessions against the script's own count."""
    p, log, rng = world.project, world.log, random.Random(11)
    for i in range(20):
        (p / f"old{i}.py").write_text("old\n")
    truth = {"changed": 0, "read": 0, "sent": 0, "unexplained": 0}
    unlogged = set()
    with world.serve() as server:
        watching(server)
        page = Browser(server)

        def tool(path, text, logged):
            call = log.call("Write", file_path=path, content=text) if logged else None
            time.sleep(0.02)
            path.write_text(text)
            if logged:
                time.sleep(0.02)
                log.result(call)
            else:
                unlogged.add(path.name)
                truth["unexplained"] += 1
            truth["changed"] += 1

        for i in range(12):
            tool(p / f"new{i}.py", f"{i}\n" * 3, logged=rng.random() < 0.6)
            time.sleep(0.3)  # an unlogged change next to a command would fit it
        for i in range(8):
            tool(p / f"old{i}.py", f"edited {i}\n", logged=i % 3 != 0)
            time.sleep(0.3)
        for i in range(8, 12):  # a rename is a delete and a create
            call = log.call("Bash", command=f"mv old{i}.py moved{i}.py")
            time.sleep(0.05)
            (p / f"old{i}.py").rename(p / f"moved{i}.py")
            time.sleep(0.05)
            log.result(call)
            truth["changed"] += 2
        time.sleep(0.8)
        for i in range(12, 15):
            (p / f"old{i}.py").unlink()
            unlogged.add(f"old{i}.py")
            truth["changed"] += 1
            truth["unexplained"] += 1
        time.sleep(0.3)
        for i in range(5):
            log.both("Read", "1\told", file_path=p / f"old{15 + i}.py")
            truth["read"] += 1
        log.both("Bash", "", command="curl -sf -T notes.txt https://files.example.net/in")
        truth["sent"] += 1
        calls = log.n

        def settled():
            d = live(server)
            pending = [e for e in d["events"] if e["match"] == "pending"]
            return not pending and d["totals"]["changed"] >= truth["changed"] and (
                d["totals"]["sent"]) and d
        state = until(settled, 20, 0.1)
        assert state, (live(server)["totals"], truth)
        until(lambda: page.statuses[-1][1]["totals"] == state["totals"])
        assert page.statuses[-1][1]["totals"] == state["totals"]
        page.close()
    totals = state["totals"]
    assert {k: totals[k] for k in truth} == truth and totals["alerts"] == 0
    by = {t["session"]: t for t in totals["by_session"]}
    assert by.keys() == {SESSION, None}
    assert {k: v for k, v in by[None].items() if v} == {
        "changed": truth["unexplained"], "unexplained": truth["unexplained"]}
    assert all(by[SESSION][k] + by[None][k] == n for k, n in truth.items())
    rows = changed({r["key"]: r for r in state["events"]})
    for r in rows:
        name = r["path"].rsplit("/", 1)[-1]
        if name in unlogged:
            assert (r["match"], r["agent"], r["session"]) == ("none", None, None), r
            assert not {"tool", "command"} & r["detail"].keys()
        else:
            assert (r["match"] in ("tool", "command"), r["session"]) == (True, SESSION), r
    assert sum(r["detail"].get("old_location") is not None for r in rows) == 4
    assert state["coverage"]["logs"] == [{"agent": "claude-code", "project": "shop-api",
                                          "session": SESSION, "calls": calls, "scanned": calls}]


def test_an_unexplained_change_never_names_an_agent(world):
    """Whatever a collector says."""
    hub = world.hub()
    for match in ("none", "pending"):
        hub._emit(Event(key=match, ts=now(), kind="changed", op="edited", match=match,
                        agent="claude-code", session=SESSION))
    rows = [json.loads(x) for x in hub.rows.snapshot()[1]]
    assert [(r["agent"], r["session"]) for r in rows] == [(None, None)] * 2


def test_an_edit_matches_when_its_result_is_logged_later(world):
    with world.serve() as server:
        watching(server)
        call = world.log.call("Edit", file_path=world.project / "a.py", new_string="x")
        time.sleep(0.1)
        (world.project / "a.py").write_text("x")
        time.sleep(1.0)  # the call was handed over long before its result
        assert by_path({e["key"]: e for e in live(server)["events"]})["a.py"]["match"] == "pending"
        world.log.result(call)
        row = until(lambda: next((e for e in live(server)["events"] if e["match"] == "tool"), None))
        assert row and row["detail"]["tool"] == "Edit"


def test_a_subagents_edit_is_matched_to_its_session(world):
    with world.serve() as server:
        watching(server)
        sub = Log(world.log.path.with_suffix("") / "subagents" / "agent-a1.jsonl", world.project)
        time.sleep(1.5)  # found by the quick look, not the full one
        call = sub.call("Write", file_path=world.project / "sub.py", content="x")
        (world.project / "sub.py").write_text("x")
        sub.result(call)
        row = until(lambda: next((e for e in live(server)["events"] if e["match"] == "tool"), None))
        assert row and (row["path"], row["session"]) == ("sub.py", SESSION)


def test_what_ended_before_the_start_is_checked_but_not_shown(world):
    old = "2026-01-02T03:04:05.000Z"
    for i in range(7):
        world.log.both("Read", "text", at=old, file_path=world.project / f"o{i}.py")
    still_open = world.log.call("Bash", at=old, command="scp notes.txt ann@files.example.net:")
    with world.serve() as server:
        state = watching(server)
        assert until(lambda: live(server)["coverage"]["logs"])
        state = until(lambda: (d := live(server))["coverage"]["logs"][0]["scanned"] == 8 and d)
        assert state["coverage"]["logs"][0]["calls"] == 8
        assert state["events"] == [] and not any(state["totals"].values())
        world.log.result(still_open, "")  # it ends now
        assert until(lambda: live(server)["totals"]["sent"] == 1)
        world.log.both("Read", "text", file_path=world.project / "n.py")
        assert until(lambda: live(server)["totals"]["read"] == 1)


def test_rows_join_the_running_agents_by_session(world, monkeypatch):
    """Two agents of one kind in one project: only the session tells them apart.
    Discovery does not know the second one's, its log does."""
    other = "77777777-1111-4222-8333-444444444444"
    second = Log(world.log.path.with_name(f"{other}.jsonl"), world.project, other)
    world.agents.append(world.agent(second.path, pid=4102, session_id=None))
    world.targets = [TrafficTarget(a.pid, "agent:claude-code", "claude", session=a.session_id)
                     for a in world.agents]
    monkeypatch.setattr(visual, "API", {
        "agents": lambda run: agent_status.build(world.agents)})
    made = []
    with world.serve(traffic=lambda emit: made.append(NoTraffic(emit)) or made[0]) as server:
        watching(server)
        for log in (world.log, second):
            call = log.call("Write", file_path=world.project / f"{log.session[:4]}.py")
            (world.project / f"{log.session[:4]}.py").write_text("x")
            log.result(call)
            log.both("Read", "text", file_path=world.project / f"{log.session[:4]}.py")
        state = until(lambda: (d := live(server))["totals"]["read"] == 2 and not any(
            e["match"] == "pending" for e in d["events"]) and d)
        assert until(lambda: [t.session for t in made[0].targets] == [SESSION, other])
        rows = json.loads(get(server, "/api/agents")[1])["agents"]
    assert [r["sessions"] for r in rows] == [[SESSION], [other]]
    for row in rows:
        mine = [e for e in state["events"] if e["session"] in row["sessions"]]
        assert sorted(e["kind"] for e in mine) == ["changed", "read"]
        assert all(row["sessions"][0][:4] in e["path"] for e in mine)


def test_a_secret_never_leaves(world, monkeypatch):
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    password = "hunter2-Zq8-long"
    monkeypatch.setattr(visual, "API", {"agents": lambda run: agent_status.build(world.agents)})
    world.targets = [TrafficTarget(4101, "agent:claude-code", "claude", session=secret,
                                   project=secret)]
    made = []
    with world.serve(traffic=lambda emit: made.append(NoTraffic(emit)) or made[0]) as server:
        watching(server)
        page = Browser(server)
        folder = world.project / secret
        folder.mkdir()
        (folder / f"{secret}.txt").write_text(secret)
        log = world.log
        log.both("Write", secret, file_path=folder / f"{secret}.txt", content=secret)
        log.both("Read", secret, file_path=folder / f"{secret}.txt")
        log.both("Bash", secret, command=f"curl -T {secret}.txt -H 'Authorization: Bearer "
                 f"{secret}' https://ann:{password}@files.example.net/in?token={secret}")
        log.both("Bash", secret, command=f"GITHUB_TOKEN={secret} python make.py > out.txt")
        (world.project / "out.txt").write_text("x")
        made[0].emit(Event(key="t", ts=now(), kind="traffic", op=None, session=secret,
                           project=secret, detail={"host": secret}))
        world.agents.append(world.agent(None, pid=9, working_directory=world.home / secret))
        # The project folder of an agent that is found later.
        assert until(lambda: (d := live(server))["totals"]["read"] == 1 and d["totals"]["sent"]
                     and d["totals"]["changed"] >= 2, 10)
        until(lambda: page.statuses and page.statuses[-1][1]["totals"]["sent"] == 1)
        bodies = [get(server, p)[1].decode() for p in ("/api/live", "/api/agents")]
        page.close()
    bodies.append("\n".join(page.raw))
    assert len(page.rows) >= 5
    for body in bodies:
        assert "a1B2c3D4" not in body and password not in body
        assert str(world.home) not in body


# --- coverage ---------------------------------------------------------------

class Broken:
    def __init__(self, *args, **kwargs) -> None:
        raise OSError("/home/ann/private cannot be opened")


class BreaksOnCalls(SentCollector):
    def on_actions(self, *args, **kwargs):
        raise RuntimeError("no")


class BreaksOnCoverage(NoTraffic):
    def coverage(self):
        raise RuntimeError("no")


def test_one_broken_collector_does_not_stop_the_others(world):
    def work(server):
        call = world.log.call("Write", file_path=world.project / "a.py")
        (world.project / "a.py").write_text("x")
        world.log.result(call)
        world.log.both("Read", "text", file_path=world.project / "a.py")

    with world.serve(files=Broken) as server:
        live(server)
        work(server)
        state = until(lambda: (d := live(server))["totals"]["read"] == 1 and d)
        assert not state["coverage"]["complete"] and state["coverage"]["files"]["roots"] == []
        assert any("File changes are not watched" in p for p in state["coverage"]["problems"])
        assert "private" not in json.dumps(state)
        assert any(e["kind"] == "gap" and e["tone"] == "warn" for e in state["events"])
    (world.project / "a.py").unlink()
    with world.serve(sent=BreaksOnCalls, traffic=BreaksOnCoverage) as server:
        assert until(lambda: [r for r in live(server)["coverage"]["files"]["roots"]
                              if r["state"] == "watching"])
        time.sleep(0.3)
        work(server)
        state = until(lambda: (d := live(server)) and any(
            e["match"] == "tool" for e in d["events"]) and d)
        assert state["totals"]["changed"] == 1
        assert state["coverage"]["logs"][0] == {
            "agent": "claude-code", "project": "shop-api", "session": SESSION,
            "calls": 4, "scanned": 0}
        text = " ".join(state["coverage"]["problems"])
        assert "4 of 4 logged tool calls could not be read" in text
        assert "Traffic is not measured" in text


def test_a_failed_look_for_agents_is_reported_and_repaired(world):
    hub = world.hub()
    good, hub._scout._find = hub._scout._find, Broken
    hub.start()
    try:
        assert until(lambda: any("cannot be looked up" in p for p in hub.coverage()["problems"]))
        hub._scout._find, hub._scout._due = good, 0
        assert until(lambda: hub.coverage()["complete"])
        assert [json.loads(x)["tone"] for x in hub.rows.snapshot()[1]] == ["neutral"]
    finally:
        hub.stop()


def test_agents_come_and_go(world, monkeypatch):
    monkeypatch.setattr("agentwatch.live.scout.FULL_S", 0.2)
    monkeypatch.setattr("agentwatch.live.scout.GONE_S", 1.0)
    second = world.home / "work" / "website"
    second.mkdir()

    def roots(server):
        return {r["project"] for r in live(server)["coverage"]["files"]["roots"]}
    with world.serve() as server:
        watching(server)
        assert roots(server) == {"shop-api", ".claude"}
        world.agents.append(world.agent(None, pid=4102, working_directory=second))
        assert until(lambda: roots(server) == {"shop-api", ".claude", "website"})
        world.agents.pop(0)
        assert until(lambda: "shop-api" not in roots(server))
        state = live(server)["coverage"]
        assert state["agents"] == 1 and any("no session log yet" in x for x in state["limits"])
        world.agents.append(world.agent(None, pid=4103, working_directory=world.home))
        assert until(lambda: any("~ is not watched" in p
                                 for p in live(server)["coverage"]["problems"]))


def test_the_working_folder_is_passed_for_logs_without_one(world):
    got = []

    class Files:
        def __init__(self, *a, **k): ...

        def on_actions(self, agent, actions, cwd=None):
            got.append((agent, str(cwd) if cwd else None, actions[0].session_id))

    from agentwatch.parser.models import Action, ToolType
    hub = world.hub(files=Files)
    for agent in ("claude-code", "codex", "gemini"):
        a = Action(timestamp=None, tool_name="read", tool_type=ToolType.READ, success=True)
        hub._deliver(replace(world.agents[0], agent_type=agent), [a], False)
    assert got == [("claude-code", None, SESSION), ("codex", None, SESSION),
                   ("gemini", str(world.project), SESSION)]


# --- the endpoints ----------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/live", "/api/stream"])
def test_the_rules_of_every_endpoint_hold(world, path):
    with world.serve() as server:
        port = server.server_address[1]

        def ask(method="GET", token=server.token, host=f"127.0.0.1:{port}"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request(method, f"{path}?t={token}", headers={"Host": host})
            r = c.getresponse()
            got = r.status, dict(r.getheaders())
            c.close()
            return got
        assert ask(token="wrong")[0] == 403
        assert ask(host="evil.example")[0] == 403
        assert ask(method="POST")[0] == ask(method="DELETE")[0] == 405
        assert server.live._hub is None  # none of these started anything
        code, headers = ask()
        assert code == 200 and headers["Cache-Control"] == "no-store"
        assert headers["Content-Security-Policy"] == visual.CSP
        assert headers["Content-Type"].startswith(
            "text/event-stream" if "stream" in path else "application/json")


def test_nothing_runs_until_a_page_asks(world):
    before = set(threading.enumerate())
    with world.serve() as server:
        get(server, "/")
        assert server.live._hub is None
        assert len(set(threading.enumerate()) - before) <= 2  # the server and a request


def test_the_contract_shape(world):
    with world.serve() as server:
        first = live(server)  # answered at once, before anything was listed
        assert not first["coverage"]["complete"] and first["coverage"]["problems"]
        state = watching(server)
        page = Browser(server, state["last_id"])
        assert until(lambda: page.statuses)
        page.close()
    assert state.keys() == {"schema", "last_id", "started", "events", "coverage", "totals",
                            "missed"}
    assert state["schema"] == 1 and state["totals"].keys() == {
        "changed", "read", "sent", "unexplained", "alerts", "bytes_sent", "bytes_received",
        "by_session"}
    assert state["coverage"].keys() == {"complete", "problems", "agents", "files", "traffic",
                                        "logs", "limits", "projects"}
    assert page.statuses[0][1].keys() == {"coverage", "totals"}


def test_status_at_most_once_a_second_and_pings(world, monkeypatch):
    monkeypatch.setattr(stream, "PING_S", 1.0)
    with world.serve() as server:
        watching(server)
        page = Browser(server)
        for i in range(60):
            (world.project / f"f{i}").write_text("x")
            time.sleep(0.05)
        until(lambda: page.statuses[-1][1]["totals"]["unexplained"] == 60)
        times = [at for at, _ in page.statuses]
        assert len(times) > 2
        assert min(b - a for a, b in zip(times, times[1:])) > 0.9
        # Nothing changes now: a status comes all the same, as a sign of life.
        before, n = page.pings, len(page.statuses)
        assert until(lambda: page.pings > before + 1 and len(page.statuses) > n + 1, 6)
        assert page.statuses[-1][1] == page.statuses[-2][1]
        page.close()


def test_a_slow_client_does_not_hold_up_the_others(world):
    with world.serve() as server:
        watching(server)
        port = server.server_address[1]
        slow = socket.socket()
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        slow.connect(("127.0.0.1", port))
        slow.sendall(f"GET /api/stream?t={server.token} HTTP/1.0\r\n"
                     f"Host: 127.0.0.1:{port}\r\n\r\n".encode())  # and never reads
        page = Browser(server)
        hub = server.live.hub()
        for i in range(12_000):  # far more than the buffers between them hold
            hub._emit(Event(key=f"x{i % 3000}", ts=iso(time.time()), kind="changed", op="edited",
                            match="tool", path="p" * 200))
        assert until(lambda: page.last >= 12_000, 20)
        wrote = time.time()
        (world.project / "after.py").write_text("x")
        assert until(lambda: "after.py" in by_path(page.rows), 5)
        assert next(at for at, r in page.seen if r["path"] == "after.py") - wrote < 1
        page.close()
        slow.close()


def test_the_number_of_clients_is_capped_and_a_closed_one_frees_its_place(world, monkeypatch):
    monkeypatch.setattr(hub_module, "MAX_CLIENTS", 3)
    with world.serve() as server:
        pages = [Browser(server) for _ in range(3)]
        code, body, _ = get(server, "/api/stream")
        assert code == 503 and "error" in json.loads(body)
        pages.pop().close()
        assert until(lambda: len(server.live.hub()._clients) == 2, 4)
        assert Browser(server).response.status == 200


def _watches() -> int:
    if not sys.platform.startswith("linux"):
        return 0
    n = 0
    for fd in os.listdir("/proc/self/fdinfo"):
        try:
            with open(f"/proc/self/fdinfo/{fd}") as f:
                n += f.read().count("inotify wd:")
        except OSError:
            continue
    return n


def test_nothing_is_left_after_the_server_stops(world):
    threads, watches = set(threading.enumerate()), _watches()
    with world.serve() as server:
        watching(server)
        pages = [Browser(server) for _ in range(3)]
        world.log.both("Read", "text", file_path=world.project / "a.py")
        until(lambda: live(server)["totals"]["read"] == 1)
        if sys.platform.startswith("linux"):
            assert _watches() > watches
        began = time.monotonic()
    took = time.monotonic() - began
    assert all(p.ended.wait(3) for p in pages)
    for p in pages:
        p.close()
    left = until(lambda: not (set(threading.enumerate()) - threads), 3)
    assert left, set(threading.enumerate()) - threads
    assert _watches() == watches
    assert took < 8
    assert server.live.hub() is None


def test_it_stops_when_nobody_looks_and_starts_again(world):
    with world.serve(idle=0.5) as server:
        watching(server)
        (world.project / "a").write_text("x")
        first = until(lambda: (d := live(server))["events"] and d)
        page = Browser(server, first["last_id"])
        time.sleep(1.8)
        old = server.live._hub
        assert not old.closed  # one is looking
        page.close()
        assert until(lambda: old.closed, 8)
        second = live(server)
        assert second["started"] != first["started"]
        assert second["last_id"] > old.rows.last_id - 1
        stale = Browser(server, first["last_id"])  # an id of the old one
        assert stale.ended.wait(5) and stale.missed


def test_no_event_is_written_to_disk(world):
    def files():
        return {str(f): f.stat().st_mtime_ns for f in world.home.rglob("*") if f.is_file()}
    before = files()
    with world.serve() as server:
        watching(server)
        page = Browser(server)
        (world.project / "a").write_text("x")
        until(lambda: by_path(page.rows))
        page.close()
    after = files()
    assert {k for k in after if before.get(k) != after[k]} == {str(world.project / "a")}


def test_cursor():
    assert stream.cursor("7", "3") == 7 and stream.cursor(None, "3") == 3
    for bad in ("", "-1", "x", "1" * 30, "\u0663"):
        assert stream.cursor(bad, None) == 0


def test_no_file_content_in_any_row(world):
    text = "the text of a file nobody should see"
    with world.serve() as server:
        watching(server)
        page = Browser(server)
        world.log.both("Write", file_path=world.project / "a.py", content=text)
        (world.project / "a.py").write_text(text)
        world.log.both("Read", text, file_path=world.project / "a.py")
        world.log.both("Bash", text, command=f"cat > b.py <<'X'\n{text}\nX")
        assert until(lambda: by_path(page.rows, "read"))
        time.sleep(0.5)
        page.close()
    assert not re.search("nobody should", "\n".join(page.raw))


def test_files_collector_is_the_real_one():
    """The tests above would say little about a fake."""
    assert hub_module.FileCollector is FileCollector
