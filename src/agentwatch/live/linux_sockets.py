"""The sockets of several process trees, and every TCP byte counter, cheaply
(Linux, no root).

psutil reads each process's sockets by going through /proc/net/{tcp,tcp6,udp,
udp6} again, and `ss -e` starts a process that first lists every cgroup: with
one agent (28 processes) a poll took 75 ms of CPU here plus 24 ms in `ss`.
Here one poll reads those tables once for all trees and asks the kernel for the
counters over netlink, as `ss` does.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time
from collections.abc import Iterable

import psutil

from agentwatch.net import SocketInfo

PARENTS_S = 10.0  # every process's parent is read again this often, new ones at once
TIMEOUT_S = 2.0

_STATES = {1: psutil.CONN_ESTABLISHED, 2: psutil.CONN_SYN_SENT, 3: psutil.CONN_SYN_RECV,
           4: psutil.CONN_FIN_WAIT1, 5: psutil.CONN_FIN_WAIT2, 6: psutil.CONN_TIME_WAIT,
           7: psutil.CONN_CLOSE, 8: psutil.CONN_CLOSE_WAIT, 9: psutil.CONN_LAST_ACK,
           10: psutil.CONN_LISTEN, 11: psutil.CONN_CLOSING}


class Trees:
    """Not thread-safe."""

    def __init__(self) -> None:
        self._parents: dict[int, int] = {}
        self._read_at = float("-inf")

    def sockets(self, roots: Iterable[int]) -> dict[int, list[SocketInfo]]:
        """Per root, the inet sockets (LISTEN included) of it and its
        descendants. A root inside another's tree is left out of that one, with
        all below it. Processes that are gone or not ours are skipped."""
        roots = set(roots)
        kids: dict[int, list[int]] = {}
        for pid, parent in self._processes().items():
            kids.setdefault(parent, []).append(pid)
        held: dict[str, list[tuple[int, int]]] = {}  # inode -> (root, pid)
        for root in roots:
            stack, seen = [root], set()
            while stack:
                pid = stack.pop()
                if pid in seen or (pid != root and pid in roots):
                    continue
                seen.add(pid)
                stack += kids.get(pid, ())
                for inode in _inodes(pid):
                    held.setdefault(inode, []).append((root, pid))
        found: dict[int, list[SocketInfo]] = {root: [] for root in roots}
        if held:
            for name, kind in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
                for inode, local, remote, state in _table(name, held):
                    status = _STATES.get(state, psutil.CONN_NONE) if kind == "tcp" \
                        else psutil.CONN_NONE
                    for root, pid in held[inode]:
                        found[root].append(SocketInfo(pid, local, remote, status, kind))
        return found

    def _processes(self) -> dict[int, int]:
        """pid -> parent of every running process."""
        pids = {int(name) for name in os.listdir("/proc") if name.isdecimal()}
        now = time.monotonic()
        if now - self._read_at >= PARENTS_S:
            self._parents, self._read_at = {}, now
        for pid in self._parents.keys() - pids:
            del self._parents[pid]
        for pid in pids - self._parents.keys():
            try:
                with open(f"/proc/{pid}/stat", "rb") as f:
                    # The name, in brackets, can hold anything.
                    self._parents[pid] = int(f.read().rpartition(b")")[2].split()[1])
            except (OSError, ValueError, IndexError):
                continue
        return self._parents


def _inodes(pid: int) -> set[str]:
    found = set()
    folder = f"/proc/{pid}/fd"
    try:
        names = os.listdir(folder)
    except OSError:
        return found
    for name in names:
        try:
            target = os.readlink(f"{folder}/{name}")
        except OSError:
            continue
        if target.startswith("socket:["):
            found.add(target[8:-1])
    return found


def _table(name: str, wanted: dict) -> Iterable[tuple[str, tuple, tuple, int]]:
    """(inode, local, remote, state) of the *wanted* rows of /proc/net/<name>."""
    try:
        with open(f"/proc/net/{name}", encoding="ascii", errors="replace") as f:
            next(f, None)
            for line in f:
                part = line.split()
                if len(part) > 9 and part[9] in wanted:
                    yield part[9], _address(part[1]), _address(part[2]), int(part[3], 16)
    except (OSError, ValueError):  # no IPv6, or a line we cannot read
        return


def _address(text: str) -> tuple:
    """`0100007F:1F90` -> ("127.0.0.1", 8080), as psutil gives it: () without a
    port. Each group of 4 bytes is in the computer's own order."""
    ip, _, port = text.partition(":")
    if not int(port, 16):
        return ()
    raw = bytes.fromhex(ip)
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return _show(raw), int(port, 16)


def _show(raw: bytes) -> str:
    family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    return socket.inet_ntop(family, raw).removeprefix("::ffff:")


# --- counters ---------------------------------------------------------------
# linux/inet_diag.h, linux/netlink.h and linux/tcp.h: a stable kernel interface.

_SOCK_DIAG, _BY_FAMILY, _DUMP = 4, 20, 0x301
_ERROR, _DONE = 2, 3
_INFO = 2  # INET_DIAG_INFO
# What `ss` lists without -a: not LISTEN, CLOSE, TIME-WAIT or SYN-RECV.
_LISTED = sum(1 << s for s in (1, 2, 4, 5, 8, 9, 11))
_SS_NAMES = {1: "ESTAB", 2: "SYN-SENT", 4: "FIN-WAIT-1", 5: "FIN-WAIT-2", 8: "CLOSE-WAIT",
             9: "LAST-ACK", 11: "CLOSING"}
_HEADER = struct.Struct("=IHHII")
# tcp_info: offset and format of what `ss` prints under these names. An older
# kernel sends a shorter record.
_COUNTERS = {"bytes_acked": (120, "=Q"), "bytes_received": (128, "=Q"), "segs_out": (136, "=I"),
             "segs_in": (140, "=I"), "data_segs_in": (152, "=I"), "data_segs_out": (156, "=I"),
             "bytes_sent": (200, "=Q"), "bytes_retrans": (208, "=Q")}


def tcp_counters() -> list[tuple[tuple, tuple, str, str, dict[str, int]]]:
    """(local, remote, state as `ss` names it, socket id, counters) of every
    open TCP connection. OSError when the kernel does not answer."""
    out = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _SOCK_DIAG) as s:
        s.settimeout(TIMEOUT_S)
        for family in (socket.AF_INET, socket.AF_INET6):
            ask = struct.pack("=BBBBI48x", family, socket.IPPROTO_TCP, 1 << (_INFO - 1), 0, _LISTED)
            s.send(_HEADER.pack(_HEADER.size + len(ask), _BY_FAMILY, _DUMP, family, 0) + ask)
            done = False
            while not done:
                data = s.recv(1 << 18)
                at = 0
                while at + _HEADER.size <= len(data):
                    size, kind, _, seq, _ = _HEADER.unpack_from(data, at)
                    if kind == _ERROR or size < _HEADER.size:
                        raise OSError("the kernel refused the request")
                    if kind == _DONE:
                        done = True
                        break
                    if kind == _BY_FAMILY and seq == family:
                        out.append(_connection(data[at + _HEADER.size:at + size]))
                    at += (size + 3) & ~3
    return out


def _connection(body: bytes) -> tuple[tuple, tuple, str, str, dict[str, int]]:
    family, state = body[0], body[1]
    local_port, remote_port = struct.unpack_from(">HH", body, 4)
    width = 4 if family == socket.AF_INET else 16
    local, remote = _show(body[8:8 + width]), _show(body[24:24 + width])
    cookie, = struct.unpack_from("=Q", body, 44)
    counters: dict[str, int] = {}
    at = 72
    while at + 4 <= len(body):
        size, kind = struct.unpack_from("=HH", body, at)
        if size < 4:
            break
        if kind == _INFO:
            info = body[at + 4:at + size]
            for name, (offset, form) in _COUNTERS.items():
                if offset + struct.calcsize(form) <= len(info):
                    counters[name], = struct.unpack_from(form, info, offset)
        at += (size + 3) & ~3
    return ((local, local_port), (remote, remote_port), _SS_NAMES.get(state, str(state)),
            f"sk:{cookie:x}", counters)
