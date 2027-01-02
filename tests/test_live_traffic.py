"""Live traffic collector (Sprint 52): ss parsing, byte totals, targets,
the local model proxy rule, and the thread."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest

from agentwatch.discovery import AgentProcess, match_process_adapter
from agentwatch.live import traffic as tr
from agentwatch.live.traffic import (
    SsRow,
    TrafficCollector,
    TrafficTarget,
    find_traffic_targets,
    local_endpoint,
    parse_ss,
    read_ss,
)
from agentwatch.net import SocketInfo

FIXTURE = Path(__file__).parent / "fixtures" / "live" / "ss_tinpe.txt"
LOCAL = ("192.0.2.1", 40000)
REMOTE = ("8.8.8.8", 443)  # a global address: documentation ranges count as private


class FakeNamer:
    def __init__(self, names=None, providers=None):
        self.names, self.by_ip = names or {}, providers or {}

    def name_many(self, ips, wait=0):
        return {ip: self.names.get(ip, (ip, "ip")) for ip in ips}

    def providers(self, ip):
        return self.by_ip.get(ip)


class FakeProc:
    def __init__(self, pid, created=None, env=None):
        self.pid, self._created, self._env = pid, created or float(pid), env or {}

    def create_time(self):
        return self._created

    def environ(self):
        return self._env


class Rig:
    """A collector over scripted sockets and ss samples."""

    def __init__(self, *targets, env=None, names=None, providers=None):
        self.events, self.now = [], 1_000_000.0
        self.sockets: dict[int, list[SocketInfo]] = {}
        self.ss: dict | None = {}
        self.reason = None
        self.created: dict[int, float] = {}
        self.excluded: dict[int, set] = {}
        self.c = TrafficCollector(
            self.events.append, clock=lambda: self.now,
            process=lambda pid: FakeProc(pid, self.created.get(pid), env),
            sockets=self._tree, ss=lambda: (self.ss, self.reason),
            namer=FakeNamer(names, providers))
        self.c.set_targets(targets)

    def _tree(self, pid, exclude, process):
        self.excluded[pid] = set(exclude)
        return self.sockets.get(pid, [])

    def poll(self, ss="same", dt=1.0):
        if ss != "same":
            self.ss = ss
        self.now += dt
        self.events.clear()
        self.c.poll()
        return [e for e in self.events if e.kind == "traffic"]

    def rows(self):
        # An unknown count is null, or left out by an Event that drops nulls.
        unknown = {"bytes_sent": None, "bytes_received": None}
        return [{**unknown, **e.detail} for e in self.c.snapshot()]


def agent(pid=10, **kw):
    return TrafficTarget(pid, "agent:claude-code", "claude", **kw)


def sock(pid=10, laddr=LOCAL, raddr=REMOTE, kind="tcp", status="ESTABLISHED"):
    return SocketInfo(pid, laddr, raddr, status, kind)


def stat(sent, received=0, ident="sk:1", laddr=LOCAL, raddr=REMOTE):
    return {(laddr, raddr): SsRow(ident, sent, received)}


def sent(rig):
    (row,) = rig.rows()
    return row["bytes_sent"], row["bytes_received"], row["connections"], row["open"]


# --- ss parsing -------------------------------------------------------------

def test_parse_captured_output():
    rows = parse_ss(FIXTURE.read_text())
    server, c1, c2 = (("127.0.0.1", p) for p in (60481, 38550, 38562))
    counted = {k: (r.sent, r.received) for k, r in rows.items()}
    assert counted == {
        (c1, server): (12345, 0),
        (c2, server): (10, 0),  # acked says 12 (SYN + FIN)
        (server, c1): (0, 12345),  # v4-mapped; zero fields are left out by ss
        (server, c2): (0, 10),  # 11 with the peer's FIN
        (("2001:db8::1", 40264), ("2001:db8::2", 443)): (5985, 17996),
        (("2001:db8::1", 60472), ("2001:db8::2", 443)): (326989, 12376),
        (("192.0.2.1", 56452), ("192.0.2.2", 22067)): (479513 - 13838, 465697),
    }
    assert all(r.ident.startswith("sk:") for r in rows.values())


@pytest.mark.parametrize("info, expected", [
    ("cubic rto:1000", (None, None)),  # no counters at all: unknown, not 0
    ("segs_out:1", (0, 0)),
    ("bytes_acked:1 segs_out:2 segs_in:1", (0, 0)),  # only the SYN
    ("bytes_acked:501 segs_out:4 data_segs_out:2 segs_in:3", (501, 0)),  # kernel < 4.19
    ("segs_out:4 data_segs_out:2 segs_in:3 data_segs_in:1", (None, None)),
    ("", (None, None)),
])
def test_missing_fields(info, expected):
    (row,) = parse_ss(f"ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 ino:5\n\t {info}\n").values()
    assert (row.sent, row.received) == expected


def test_parse_odd_lines():
    text = (
        "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "garbage\n"
        "ESTAB 0 0 [fe80::1]%eth0:5 [fe80::2]%eth0:6\n"
        "LISTEN 0 5 *:80 *:*\n"
        'ESTAB 0 0 192.0.2.1:1 192.0.2.2:2 users:(("a ino:9 sk:9",pid=3,fd=4)) ino:0\n'
        "\t bytes_sent:7 segs_out:1\n"
        "ESTAB 0 0 192.0.2.1:3 192.0.2.2:4 users:((\"bytes_sent:99\",pid=3,fd=4)) ino:8\n"
    )
    assert parse_ss(text) == {
        (("fe80::1", 5), ("fe80::2", 6)): SsRow(None, None, None),
        (("192.0.2.1", 1), ("192.0.2.2", 2)): SsRow(None, 7, 0),
        (("192.0.2.1", 3), ("192.0.2.2", 4)): SsRow("ino:8", None, None),
    }


def test_read_ss_fixed_argv_and_failures():
    calls = []

    def run(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, FIXTURE.read_text(), "")

    def which(name, path):
        return "/usr/bin/ss"

    rows, reason = read_ss(run, which, "linux")
    assert len(rows) == 7 and reason is None
    argv, kw = calls[0]
    assert argv == ["/usr/bin/ss", "-tineH"]
    assert kw["env"]["LC_ALL"] == "C" and kw["timeout"] and not kw.get("shell")

    def raises(e):
        def run(*a, **k):
            raise e
        return run

    def fails(argv, **kw):
        return subprocess.CompletedProcess(argv, 255, "", "x")

    assert read_ss(raises(subprocess.TimeoutExpired("ss", 2)), which, "linux") == (
        None, "ss timed out")
    assert read_ss(raises(PermissionError("x")), which, "linux") == (
        None, "ss failed (PermissionError)")
    assert read_ss(fails, which, "linux") == (None, "ss failed (exit 255)")
    assert read_ss(run, lambda name, path: None, "linux") == (
        None, "ss (iproute2) is not installed")
    for other in ("darwin", "win32"):
        assert read_ss(raises(AssertionError()), which, other) == (
            None, "byte counts are only available on Linux")


# --- byte totals ------------------------------------------------------------

def test_counts_deltas_from_the_first_sample():
    rig = Rig(agent())
    rig.sockets[10] = [sock()]
    rig.poll(stat(5000, 700))
    assert sent(rig) == (0, 0, 1, 1)  # open before watching: starts at 0
    rig.poll(stat(5600, 710))
    assert sent(rig) == (600, 10, 1, 1)


def test_connection_opened_later_counts_in_full_and_keeps_its_total():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(300, 40))
    rig.poll(stat(900, 40))
    rig.sockets[10] = []
    (closed,) = rig.poll({})
    assert closed.detail["open"] == 0
    for _ in range(5):
        assert rig.poll({}) == []
    assert sent(rig) == (900, 40, 1, 0)
    assert rig.c._socks == {}


@pytest.mark.parametrize("ident, conns", [("sk:1", 1), (None, 1)])
def test_socket_missing_for_long_goes_on_where_it_was(ident, conns):
    rig = Rig(agent())
    rig.poll()
    rig.sockets[10] = [sock()]
    rig.poll(stat(700, 70, ident))
    rig.sockets[10] = []
    for _ in range(5):
        rig.poll({})
    assert sent(rig) == (700, 70, 1, 0)
    rig.sockets[10] = [sock()]
    rig.poll(stat(900, 90, ident))
    assert sent(rig) == (900, 90, conns, 1)


def test_new_connection_on_the_ports_of_an_ended_one_counts_in_full():
    rig = Rig(agent())
    rig.poll()
    rig.sockets[10] = [sock()]
    rig.poll(stat(700, 70, "sk:1"))
    rig.sockets[10] = []
    for _ in range(5):
        rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(900, 90, "sk:2"))
    assert sent(rig) == (1600, 160, 2, 1)


def test_ended_sockets_are_not_remembered_without_bound(monkeypatch):
    monkeypatch.setattr(tr, "MAX_ROWS", 3)
    rig = Rig(agent())
    rig.poll()
    for port in range(20):
        local = (LOCAL[0], 50_000 + port)
        rig.sockets[10] = [sock(laddr=local)]
        rig.poll(stat(5, laddr=local))
    rig.sockets[10] = []
    for _ in range(5):
        rig.poll({})
    assert len(rig.c._ended) <= 3


def test_closing_socket_is_followed_to_its_last_bytes():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(300))
    rig.sockets[10] = []  # fd closed, the kernel still flushes
    rig.poll(stat(950))
    rig.poll({})
    assert sent(rig)[0] == 950


@pytest.mark.parametrize("idents", [("sk:1", "sk:2"), (None, None)])
def test_reused_4_tuple_is_a_new_connection(idents):
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(1000, 50, idents[0]))
    rig.poll(stat(30, 5, idents[1]))
    assert sent(rig) == (1030, 55, 2, 1)


def test_reuse_is_seen_even_when_the_new_counter_is_higher():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(100, ident="sk:1"))
    rig.poll(stat(500, ident="sk:2"))
    assert sent(rig)[0] == 600


def test_reused_4_tuple_of_the_first_sample_counts_in_full():
    rig = Rig(agent())
    rig.poll(stat(5000, ident="sk:1"))  # someone else's connection
    rig.sockets[10] = [sock()]
    rig.poll(stat(6000, ident="sk:2"))
    assert sent(rig)[0] == 6000


def test_same_socket_dip_is_not_a_new_connection():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    for n in (100, 99, 120):
        rig.poll(stat(n))
    assert sent(rig)[:3] == (120, 0, 1)


def test_socket_shared_by_parent_and_child_counts_once():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock(10), sock(11)]
    rig.poll(stat(100))
    rig.poll(stat(250))
    assert sent(rig) == (250, 0, 1, 1)


def test_socket_shared_by_nested_targets_belongs_to_the_older_one():
    rig = Rig(agent(10), agent(20))
    rig.created.update({10: 2.0, 20: 1.0})  # pid 20 started first
    rig.c.set_targets([agent(10), agent(20)])
    rig.poll({})
    rig.sockets = {10: [sock(10)], 20: [sock(20)]}
    rig.poll(stat(100))
    (row,) = rig.rows()
    assert (row["pid"], row["bytes_sent"]) == (20, 100)
    rig.c.set_targets([agent(10)])  # its owner leaves the list
    rig.poll(stat(160))
    (row,) = rig.rows()
    assert (row["pid"], row["bytes_sent"]) == (20, 160)


def test_connection_moves_to_an_agent_discovered_later():
    app = TrafficTarget(10, "app:Claude Desktop", "x")
    rig = Rig(app)
    rig.poll({})
    rig.sockets = {10: [sock(20)]}
    rig.poll(stat(100))
    rig.c.set_targets([app, agent(20)])
    rig.sockets = {10: [], 20: [sock(20)]}  # tree_sockets(exclude=...) moves it
    rig.poll(stat(700))
    rig.poll(stat(750))
    old, new = rig.rows()
    assert (old["pid"], old["bytes_sent"], old["open"]) == (10, 100, 0)
    assert (new["pid"], new["bytes_sent"], new["open"], new["connections"]) == (20, 650, 1, 1)
    rig.c.set_targets([app])  # one missed discovery: it stays with the agent
    rig.sockets = {10: [sock(20)]}
    rig.poll(stat(760))
    assert [r["bytes_sent"] for r in rig.rows()] == [100, 660]


def test_connections_to_one_endpoint_add_up_in_one_row():
    rig = Rig(agent())
    rig.poll({})
    other = ("192.0.2.1", 40001)
    rig.sockets[10] = [sock(), sock(laddr=other)]
    rig.poll({**stat(100, 1), **stat(20, 2, "sk:2", laddr=other)})
    assert sent(rig) == (120, 3, 2, 2)


def test_one_incomplete_dump_does_not_recount():
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(500))
    rig.sockets[10] = []
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(510))
    assert sent(rig) == (510, 0, 1, 1)


@pytest.mark.parametrize("ident, total", [
    ("sk:1", 950),  # the same connection: it carried 950 in all
    ("sk:2", 550),  # another one: what it carried before this sample is unknown
])
def test_ss_outage_keeps_totals_and_never_recounts(ident, total):
    rig = Rig(agent())
    rig.poll({})
    rig.sockets[10] = [sock()]
    rig.poll(stat(500))
    rig.ss, rig.reason = None, "ss timed out"
    rig.sockets[10] = []
    for _ in range(4):  # forgotten meanwhile
        rig.poll()
    assert sent(rig)[0] == 500
    assert rig.c.coverage()["bytes"] == "bytes not available"
    rig.c._ss_due = 0
    rig.reason = None
    rig.sockets[10] = [sock()]
    rig.poll(stat(900, ident=ident))
    rig.poll(stat(950, ident=ident))
    assert sent(rig)[0] == total
    assert rig.c.coverage()["bytes"] == "available"


def test_unknown_bytes_are_null_not_zero():
    rig = Rig(agent())
    rig.ss, rig.reason = None, "ss (iproute2) is not installed"
    rig.sockets[10] = [sock(), sock(kind="udp", raddr=("8.8.4.4", 443))]
    rig.poll()
    assert [(r["bytes_sent"], r["bytes_received"]) for r in rig.rows()] == [(None, None)] * 2
    cov = rig.c.coverage()
    assert (cov["bytes"], cov["bytes_reason"]) == (
        "bytes not available", "ss (iproute2) is not installed")


def test_udp_never_takes_a_tcp_rows_bytes():
    rig = Rig(agent())
    rig.sockets[10] = [sock(kind="udp")]
    rig.poll({})
    rig.poll(stat(10))
    assert sent(rig)[:2] == (None, None)


# --- events -----------------------------------------------------------------

def test_one_key_re_emitted_on_change_only():
    rig = Rig(agent(session="s1", project="proj"),
              names={REMOTE[0]: ("api.anthropic.com", "known")},
              providers={REMOTE[0]: "anthropic"})
    rig.poll({})
    rig.sockets[10] = [sock()]
    (first,) = rig.poll(stat(100))
    assert (first.agent, first.session, first.project) == ("claude-code", "s1", "proj")
    assert (first.match, first.op, first.path, first.count) == ("process", None, None, 1)
    assert first.detail["host"] == REMOTE[0]
    assert first.detail["label"] == "new this session"
    rig.c.name_pending()
    (named,) = rig.poll()
    assert named.key == first.key
    assert named.detail["host"] == "api.anthropic.com"
    assert named.detail["label"] == "AI provider: anthropic"
    assert named.detail["first_seen"] == first.detail["first_seen"]
    assert rig.poll() == []  # nothing new to say
    (beat,) = rig.poll(dt=tr.HEARTBEAT_S)
    assert beat.detail["last_seen"] > named.detail["last_seen"]
    d = beat.to_dict()
    assert json.loads(json.dumps(d)) == d and d["ts"].endswith("+00:00")


@pytest.mark.parametrize("ip, name, label", [
    ("8.8.8.8", ("http-intake.logs.us5.datadoghq.com", "known"), "known agent host"),
    ("8.8.8.8", ("dns.example", "rdns"), "new this session"),
    ("8.8.8.8", ("8.8.8.8", "ip"), "new this session"),
    ("192.168.1.9", ("nas", "rdns"), "LAN"),
])
def test_labels(ip, name, label):
    rig = Rig(agent(), names={ip: name})
    rig.sockets[10] = [sock(raddr=(ip, 443))]
    rig.poll({})
    rig.c.name_pending()
    rig.poll()
    (row,) = rig.rows()
    assert (row["label"], row["host"]) == (label, name[0])


def test_incoming_and_loopback_are_not_outgoing_traffic():
    rig = Rig(agent())
    rig.sockets[10] = [
        sock(laddr=("0.0.0.0", 9000), raddr=(), status="LISTEN"),
        sock(laddr=("192.0.2.1", 9000), raddr=("8.8.8.8", 5555)),
        sock(laddr=("127.0.0.1", 1), raddr=("127.0.0.1", 8787)),
    ]
    assert rig.poll({}) == []


class Locked(FakeProc):
    """A process of another user: alive, but its sockets cannot be read."""

    def net_connections(self, kind):
        raise psutil.AccessDenied(self.pid)


@pytest.mark.parametrize("raises", [False, True])
def test_process_whose_sockets_cannot_be_read_is_unwatched(raises):
    rig = Rig(agent(10, project="app"), agent(11))
    locked = {10}
    plain = rig.c._process
    rig.c._process = lambda pid: Locked(pid) if pid in locked else plain(pid)
    if raises:
        def tree(pid, exclude, process):
            if pid in locked:
                raise psutil.AccessDenied(pid)
            return rig._tree(pid, exclude, process)
        rig.c._sockets = tree
    rig.sockets[11] = [sock(11)]
    assert len(rig.poll(stat(5))) == 1  # the other agent goes on
    [gap] = [e for e in rig.events if e.kind == "gap"]
    assert (gap.op, gap.tone, gap.project) == ("unwatched", "warn", "app")
    assert "another user" in gap.detail["evidence"] and gap.detail["pid"] == 10
    [left] = rig.c.coverage()["unwatched_processes"]
    assert left == {"agent": "claude-code", "app": None, "pid": 10, "project": "app",
                    "reason": left["reason"]}
    assert "another user" in left["reason"]
    assert rig.c.coverage()["unwatched"] == []  # agent types only, as before
    rig.poll()
    assert [e for e in rig.events if e.kind == "gap"] == []  # said once
    locked.clear()
    rig.poll()
    [back] = [e for e in rig.events if e.kind == "gap"]
    assert (back.key, back.tone) == (gap.key, "neutral")
    assert rig.c.coverage()["unwatched_processes"] == []


def test_unreadable_process_that_ends_is_no_longer_unwatched():
    rig = Rig(agent())
    rig.c._process = Locked
    rig.poll()
    assert rig.c.coverage()["unwatched_processes"]
    rig.c.set_targets([])
    rig.poll()
    assert [e.tone for e in rig.events] == ["neutral"]
    assert rig.c.coverage()["unwatched_processes"] == []


@pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() == 0,
                    reason="needs a process of another user")
def test_real_process_of_another_user():
    events = []
    c = TrafficCollector(events.append, namer=FakeNamer())
    c.set_targets([TrafficTarget(1, "agent:claude-code", "claude")])
    c.poll()
    assert [(e.op, e.detail["pid"]) for e in events if e.kind == "gap"] == [("unwatched", 1)]


def test_target_that_already_ended_is_noted():
    def gone(pid):
        raise psutil.NoSuchProcess(pid)

    c = TrafficCollector(lambda e: None, process=gone, namer=FakeNamer())
    c.set_targets([agent()])
    [left] = c.coverage()["unwatched_processes"]
    assert left["pid"] == 10 and "ended" in left["reason"]


def test_reused_pid_is_not_sampled():
    rig = Rig(agent())
    rig.sockets[10] = [sock()]
    rig.created[10] = 99.0
    assert rig.poll({}) == []


def test_rows_are_bounded_and_open_ones_stay(monkeypatch):
    monkeypatch.setattr(tr, "MAX_ROWS", 3)
    rig = Rig(agent())
    keep = sock(laddr=("192.0.2.1", 1), raddr=("8.8.8.8", 1))
    gaps = []
    for n in range(2, 12):
        rig.sockets[10] = [keep, sock(raddr=("8.8.8.8", n))]
        rig.poll({})
        gaps += [e for e in rig.events if e.kind == "gap"]
        rig.sockets[10] = [keep]
        rig.poll({})
    assert len(rig.rows()) == 3 and rig.rows()[0]["port"] == 1
    assert rig.c.coverage()["dropped"] == 8
    assert {g.key for g in gaps} == {"traffic:gap:overflow"} and gaps[-1].count == 8


# --- local model proxy ------------------------------------------------------

@pytest.mark.parametrize("url, expected", [
    ("http://127.0.0.1:8787", ("127.0.0.1", 8787)),
    ("http://user:pass@localhost:8787/secret?x=y#z", ("localhost", 8787)),
    ("http://[::1]/v1", ("::1", 80)),
    ("http://0.0.0.0:99", ("localhost", 99)),
    ("https://api.anthropic.com", None),
    ("http://192.168.1.2:8787", None),
    ("http://127.0.0.1:notaport", None),
    ("http://[bad", None),
    ("ftp://127.0.0.1", None),
    ("", None),
    (None, None),
])
def test_local_endpoint_keeps_host_and_port_only(url, expected):
    assert local_endpoint(url) == expected


def test_proxy_row_and_nothing_else_on_loopback():
    env = {"ANTHROPIC_BASE_URL": "http://user:hunter2@127.0.0.1:8787/secretpath?tok=1",
           "ANTHROPIC_API_KEY": "sk-other"}
    rig = Rig(agent(), env=env)
    rig.poll({})
    proxy = ("127.0.0.1", 8787)
    rig.sockets[10] = [sock(laddr=("127.0.0.1", 5), raddr=proxy),
                       sock(laddr=("127.0.0.1", 6), raddr=("127.0.0.1", 5432))]
    (event,) = rig.poll(stat(69_000, laddr=("127.0.0.1", 5), raddr=proxy))
    assert event.detail["label"] == "via local proxy, final destination not seen"
    assert (event.detail["host"], event.detail["port"]) == proxy
    assert event.detail["bytes_sent"] == 69_000
    everything = repr(vars(rig.c)) + repr(event) + repr(rig.c.coverage())
    for secret in ("hunter2", "secretpath", "tok=1", "sk-other", "user:"):
        assert secret not in everything


def test_proxy_rule_is_for_agents_only():
    rig = Rig(TrafficTarget(10, "app:Claude Desktop", "x"),
              env={"ANTHROPIC_BASE_URL": "http://localhost:8787"})
    rig.sockets[10] = [sock(raddr=("127.0.0.1", 8787))]
    assert rig.poll({}) == []


# --- targets ----------------------------------------------------------------

CLAUDE_APP = "/usr/lib/claude-desktop/claude-desktop"
CLAUDE = "/home/u/.local/share/claude/versions/2.1.0"


def proc(pid, ppid, exe, *args, name=None):
    return {"pid": pid, "ppid": ppid, "name": name or Path(exe).name, "exe": exe,
            "cmdline": [exe, *args]}


def found(pid, kind="claude-code", **kw):
    return AgentProcess(pid=pid, agent_type=kind, working_directory=Path("/w/proj"), **kw)


def test_agent_inside_the_app_is_its_own_target():
    targets, unwatched = find_traffic_targets(
        [found(30, session_id="s")],
        [proc(10, 1, CLAUDE_APP), proc(11, 10, CLAUDE_APP, "--type=renderer"),
         proc(20, 11, "/bin/bash"),
         {**proc(30, 20, CLAUDE, name="claude"), "cmdline": ["claude"]}])
    assert [(t.pid, t.agent, t.app, t.session, t.project) for t in targets] == [
        (10, None, "Claude Desktop", None, None), (30, "claude-code", None, "s", "proj")]
    assert unwatched == []
    rig = Rig(*targets)
    rig.sockets = {10: [sock(11)], 30: [sock(30, laddr=("192.0.2.1", 7))]}
    events = rig.poll({})
    assert rig.excluded == {10: {30}, 30: {10}}
    app, own = events
    assert (app.agent, app.session, app.project, app.match) == (None, None, None, "none")
    assert app.detail["app"] == "Claude Desktop"
    assert app.detail["note"] == "app traffic, not tied to a session"
    assert (own.agent, own.match) == ("claude-code", "process")


def test_claude_desktop_on_linux_is_not_claude_code():
    assert match_process_adapter([CLAUDE_APP], "claude-desktop") is None


@pytest.mark.parametrize("exe, app", [
    (r"C:\Program Files\WindowsApps\Claude_2.3_x64__abc\app\claude.exe", "Claude Desktop"),
    ("/Applications/Claude.app/Contents/MacOS/Claude", "Claude Desktop"),
    (r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1_x64__abc\app\ChatGPT.exe",
     "ChatGPT/Codex app"),
    ("/Applications/Codex.app/Contents/MacOS/Codex", "ChatGPT/Codex app"),
    (CLAUDE, None), ("/usr/bin/codex", None), ("/usr/bin/claude-desktop-helper", None),
])
def test_app_paths(exe, app):
    targets, _ = find_traffic_targets([], [proc(5, 1, exe)])
    assert [t.app for t in targets] == ([app] if app else [])


def test_codex_app_server_threads_become_the_app_once():
    server = r"C:\Users\u\AppData\Local\OpenAI\Codex\bin\ab12\codex.exe"
    app = r"C:\Program Files\WindowsApps\OpenAI.Codex_1_x64__a\app\ChatGPT.exe"
    threads = [found(900001, "codex"), found(900002, "codex")]  # synthetic pids
    targets, unwatched = find_traffic_targets(
        threads, [proc(10, 1, app, name="ChatGPT.exe"),
                  proc(11, 10, server, "app-server", name="codex.exe")])
    assert [(t.pid, t.app) for t in targets] == [(10, "ChatGPT/Codex app")]
    assert unwatched == []


def test_codex_app_server_outside_the_app_is_codex_without_a_session():
    targets, unwatched = find_traffic_targets(
        [found(900001, "codex", session_id="s")], [proc(11, 1, "/usr/bin/codex", "app-server")])
    assert [(t.pid, t.agent, t.session, t.note) for t in targets] == [
        (11, "codex", None, tr.SHARED_NOTE)]
    assert unwatched == []


def test_shared_servers_aider_subagents_and_editor_sessions():
    targets, unwatched = find_traffic_targets(
        [found(5, "opencode", session_id="a"), found(6, "aider", session_id="b"),
         found(7, session_id="sub", depth=1), found(7, session_id="main"),
         found(800001, "cursor")],
        [proc(5, 1, "/usr/bin/opencode", "serve"), proc(6, 1, "/usr/bin/aider"),
         proc(7, 1, "/usr/bin/claude")])
    assert [(t.pid, t.agent, t.session) for t in targets] == [
        (5, "opencode", None), (6, "aider", "b"), (7, "claude-code", "main")]
    assert unwatched == ["cursor"]


# --- thread -----------------------------------------------------------------

def _wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while not cond() and time.monotonic() < end:
        time.sleep(0.01)
    assert cond()


def _threads():
    return [t for t in threading.enumerate() if t.name.startswith("live-traffic")]


def test_exceptions_become_one_gap_and_the_thread_lives_on():
    events = []

    def boom():
        raise RuntimeError("secret 10.0.0.1")

    c = TrafficCollector(events.append, interval=0.005, ss=boom, namer=FakeNamer())
    c.start()
    _wait(lambda: c.coverage()["errors"] >= 9)
    assert c.coverage()["running"]
    c.stop()
    assert not _threads() and not c.coverage()["running"]
    assert {(e.key, e.kind, e.op) for e in events} == {("traffic:gap:error", "gap", "error")}
    assert [e.count for e in events][:4] == [1, 2, 4, 8]
    assert "secret" not in repr(events) and "RuntimeError" in repr(events)


def test_an_event_emit_refused_is_sent_again():
    rig = Rig(agent())
    rig.sockets[10] = [sock()]
    good = rig.c._emit

    def bad(event):
        raise ValueError

    rig.c._emit = bad
    with pytest.raises(ValueError):
        rig.poll({})
    rig.c._emit = good
    assert len(rig.poll()) == 1


def test_stop_is_prompt_and_restart_works():
    c = TrafficCollector(lambda e: None, interval=60, ss=lambda: ({}, None), namer=FakeNamer())
    for _ in range(2):
        c.start()
        c.start()  # no second pair of threads
        assert len(_threads()) == 2
        began = time.monotonic()
        c.stop()
        assert time.monotonic() - began < 1 and not _threads()
    c.stop()


def test_slow_names_do_not_delay_polls():
    release = threading.Event()

    class Slow(FakeNamer):
        def name_many(self, ips, wait=0):
            release.wait(5)
            return super().name_many(ips)

    polls = []
    c = TrafficCollector(lambda e: None, interval=0.005, process=FakeProc, namer=Slow(),
                         sockets=lambda pid, exclude, process: [sock()],
                         ss=lambda: (polls.append(1), ({}, None))[1])
    c.set_targets([agent()])
    c.start()
    _wait(lambda: len(polls) > 10)
    release.set()
    c.stop()
    assert not _threads()


def test_thread_stuck_in_dns_ends_after_a_restart(monkeypatch):
    monkeypatch.setattr(tr, "JOIN_S", 0.05)
    release, entered = threading.Event(), threading.Event()

    class Stuck(FakeNamer):
        def name_many(self, ips, wait=0):
            entered.set()
            release.wait(10)
            return super().name_many(ips)

    c = TrafficCollector(lambda e: None, interval=0.01, process=FakeProc, namer=Stuck(),
                         sockets=lambda pid, exclude, process: [sock()],
                         ss=lambda: ({}, None))
    c.set_targets([agent()])
    c.start()
    assert entered.wait(5)
    c.stop()
    assert len(_threads()) == 1  # the stuck lookup
    c.start()
    release.set()
    _wait(lambda: len(_threads()) == 2)
    monkeypatch.setattr(tr, "JOIN_S", 3.0)
    c.stop()
    assert not _threads()


# --- live (Linux) -----------------------------------------------------------

live = pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("ss"),
                          reason="needs Linux and ss")

_CLIENT = """
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
for line in sys.stdin:
    s.sendall(b"x" * int(line))
"""


@live
def test_live_exact_bytes_through_the_proxy_rule():
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    env = {**os.environ, "ANTHROPIC_BASE_URL": f"http://user:pw@localhost:{port}/p?q=1"}
    client = subprocess.Popen([sys.executable, "-c", _CLIENT, str(port)],
                              stdin=subprocess.PIPE, text=True, env=env)
    conn = None
    try:
        # The first sample sees the connection open and idle.
        conn, _ = server.accept()
        conn.settimeout(10)
        events = []
        c = TrafficCollector(events.append, namer=FakeNamer())
        c.set_targets([agent(client.pid)])
        c.poll()
        assert c.snapshot()[0].detail["bytes_sent"] == 0

        def exchange(n, back):
            client.stdin.write(f"{n}\n")
            client.stdin.flush()
            got = 0
            while got < n:
                got += len(conn.recv(65536))
            conn.sendall(b"y" * back)

        exchange(123_457, 789)
        exchange(1, 0)

        def totals():
            c.poll()
            (event,) = c.snapshot()
            return event.detail["bytes_sent"], event.detail["bytes_received"]

        assert totals() == (123_458, 789)
        assert events[-1].detail["label"] == tr.PROXY_LABEL

        rows, reason = read_ss()  # the parser itself, both ends
        assert reason is None
        peer = conn.getpeername()
        assert rows[(peer, ("127.0.0.1", port))][1:] == (123_458, 789)
        assert rows[(("127.0.0.1", port), peer)][1:] == (789, 123_458)
    finally:
        client.kill()
        client.wait()
        client.stdin.close()
        if conn:
            conn.close()
        server.close()


def test_real_process_functions_accept_a_dead_pid():
    c = TrafficCollector(lambda e: None, ss=lambda: ({}, None), namer=FakeNamer())
    dead = subprocess.Popen([sys.executable, "-c", ""])
    dead.wait()
    assert not psutil.pid_exists(dead.pid)
    c.set_targets([agent(dead.pid)])
    c.poll()
    assert c.coverage()["targets"] == 0
