"""One pass over /proc gives what psutil gives, and the kernel's counters what
`ss` prints (live/linux_sockets.py). Only loopback sockets of this test."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import psutil
import pytest

from agentwatch.live import traffic
from agentwatch.net import tree_sockets

if not sys.platform.startswith("linux"):
    pytest.skip("Linux only", allow_module_level=True)

from agentwatch.live import linux_sockets

CHILD = """
import socket, subprocess, sys, time
s = socket.create_server(("127.0.0.1", 0)); c = socket.create_connection(s.getsockname())
a, _ = s.accept(); c.sendall(b"x" * 1234); a.recv(9999)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
u.connect(("127.0.0.1", 9))
try:
    s6 = socket.create_server(("::1", 0), family=socket.AF_INET6)
    c6 = socket.create_connection(s6.getsockname()[:2])
except OSError:
    pass
if sys.argv[1] != "0":
    subprocess.Popen([sys.executable, "-c", sys.argv[2], str(int(sys.argv[1]) - 1), sys.argv[2]])
print(s.getsockname()[1], flush=True)
time.sleep(60)
"""


@pytest.fixture
def tree():
    """A process with a child and a grandchild, each with sockets of its own."""
    p = subprocess.Popen([sys.executable, "-c", CHILD, "2", CHILD], stdout=subprocess.PIPE)
    ports = [int(p.stdout.readline()) for _ in range(3)]
    yield p.pid, ports
    for kid in [*psutil.Process(p.pid).children(recursive=True), p]:
        kid.kill()
    p.wait()
    p.stdout.close()


def test_the_same_sockets_as_psutil(tree):
    root, ports = tree
    kid = psutil.Process(root).children()[0].pid
    trees = linux_sockets.Trees()
    whole = trees.sockets([root])[root]
    assert {*map(repr, whole)} == {*map(repr, tree_sockets(root))}
    assert {s.status for s in whole} >= {"LISTEN", "ESTABLISHED", "NONE"}
    assert {s.laddr[1] for s in whole if s.status == "LISTEN"} >= set(ports)
    both = trees.sockets([root, kid])
    assert {*map(repr, both[root])} == {*map(repr, tree_sockets(root, exclude={kid}))}
    assert {*map(repr, both[kid])} == {*map(repr, tree_sockets(kid))}
    assert trees.sockets([2 ** 22 + 1]) == {2 ** 22 + 1: []}


def test_a_new_process_is_seen_at_the_next_poll():
    trees = linux_sockets.Trees()
    trees.sockets([os.getpid()])
    p = subprocess.Popen([sys.executable, "-c", CHILD, "0", CHILD], stdout=subprocess.PIPE)
    try:
        port = int(p.stdout.readline())
        found = trees.sockets([os.getpid()])[os.getpid()]
        assert port in {s.laddr[1] for s in found if s.pid == p.pid}
    finally:
        p.kill()
        p.wait()
        p.stdout.close()


def test_the_same_counters_as_ss(tree):
    time.sleep(0.2)
    ss, why = traffic.read_ss()
    if ss is None:
        pytest.skip(why)
    mine = {s.laddr: s for s in linux_sockets.Trees().sockets([tree[0]])[tree[0]]
            if s.kind == "tcp" and s.status != "LISTEN"}
    got, why = traffic.read_counters()
    assert why is None
    keys = [k for k in got if k[0] in mine]
    assert len(keys) >= 6
    assert all(got[k][1:] == ss[k][1:] for k in keys)  # the ids are spelled differently
    assert 1234 in {got[k].sent for k in keys} and 1234 in {got[k].received for k in keys}


def test_ss_is_asked_when_the_kernel_does_not_answer(monkeypatch):
    def refuse():
        raise OSError("no")
    monkeypatch.setattr(traffic, "tcp_counters", refuse)
    monkeypatch.setattr(traffic, "read_ss", lambda: ({"from": "ss"}, None))
    assert traffic.read_counters() == ({"from": "ss"}, None)


def test_addresses():
    if sys.byteorder == "little":
        assert linux_sockets._address("0100007F:1F90") == ("127.0.0.1", 8080)
        assert linux_sockets._address("0000000000000000FFFF00000100007F:0050") == (
            "127.0.0.1", 80)
    assert linux_sockets._address("00000000:0000") == ()
