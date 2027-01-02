"""A made-up computer for the live hub's tests: a home folder, a project, one
Claude Code session and its log, a hub that looks at nothing else, and a
browser. No real process, log, host or name is read."""

from __future__ import annotations

import http.client
import json
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from agentwatch import visual
from agentwatch.discovery import AgentProcess
from agentwatch.live.hub import Hub
from agentwatch.live.scout import Scout
from agentwatch.live.stream import Live

SESSION = "0f0f0f0f-1111-4222-8333-444444444444"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Log:
    """A Claude Code transcript that is written line by line."""

    def __init__(self, path: Path, cwd: Path, session: str = SESSION) -> None:
        self.path, self.cwd, self.session, self.n = path, cwd, session, 0
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def _write(self, kind: str, content: list, at: str | None) -> None:
        entry = {"type": kind, "sessionId": self.session, "cwd": str(self.cwd),
                 "timestamp": at or now(), "message": {"role": kind, "content": content}}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def call(self, tool: str, at: str | None = None, **args) -> str:
        self.n += 1
        ident = f"toolu_{self.path.stem}_{self.n}"
        self._write("assistant", [{"type": "tool_use", "id": ident, "name": tool,
                                   "input": {k: str(v) for k, v in args.items()}}], at)
        return ident

    def result(self, ident: str, text: str = "ok", at: str | None = None,
               error: bool = False) -> None:
        self._write("user", [{"type": "tool_result", "tool_use_id": ident, "content": text,
                              "is_error": error}], at)

    def both(self, tool: str, text: str = "ok", at: str | None = None, **args) -> None:
        self.result(self.call(tool, at, **args), text, at)


class NoTraffic:
    """A traffic collector that only says what a test tells it to."""

    def __init__(self, emit) -> None:
        self.emit, self.targets, self.running = emit, [], False

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def set_targets(self, targets, unwatched=()) -> None:
        self.targets = list(targets)

    def coverage(self) -> dict:
        return {"running": self.running, "targets": len(self.targets), "endpoints": 0,
                "bytes": "available", "bytes_reason": None, "unwatched": [], "dropped": 0,
                "errors": 0, "limits": []}


class World:
    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        self.home = tmp_path / "home"
        self.project = self.home / "work" / "shop-api"
        self.project.mkdir(parents=True)
        for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_DATA", "CODEX_HOME"):
            monkeypatch.delenv(name, raising=False)
        for name in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(name, str(self.home))
        monkeypatch.setattr("agentwatch.live.scout.psutil.pids", lambda: [])
        folder = self.home / ".claude" / "projects" / "-work-shop-api"
        self.log = Log(folder / f"{SESSION}.jsonl", self.project)
        self.agents = [self.agent(self.log.path)]
        self.targets: list = []

    def agent(self, log: Path | None, **more) -> AgentProcess:
        known = {"pid": 4101, "agent_type": "claude-code", "working_directory": self.project,
                 "log_file": log, "session_id": SESSION, "command": "claude", **more}
        return AgentProcess(**known)

    def hub(self, base: int = 0, **more) -> Hub:
        parts = {"scout": Scout(lambda cache: list(self.agents),
                                lambda agents: (list(self.targets), [])),
                 "traffic": NoTraffic, **more}
        return Hub(base, **parts)

    @contextmanager
    def serve(self, **more):
        """A running server on a hub that is made when first asked for."""
        server = visual.make_server()
        server.live = Live(lambda base: self.hub(base, **more))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


def get(server, path: str, **headers) -> tuple[int, bytes, dict]:
    port = server.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        join = "&" if "?" in path else "?"
        c.request("GET", f"{path}{join}t={server.token}", headers=headers)
        r = c.getresponse()
        return r.status, r.read(), dict(r.getheaders())
    finally:
        c.close()


def live(server) -> dict:
    code, body, _ = get(server, "/api/live")
    assert code == 200, body
    return json.loads(body)


class Browser:
    """One /api/stream connection, read on a thread: rows by key, as the page
    keeps them, and when each arrived."""

    def __init__(self, server, after: int = 0, rows: dict | None = None,
                 header: bool = False) -> None:
        self.rows: dict[str, dict] = dict(rows or {})
        self.seen: list[tuple[float, dict]] = []
        self.statuses: list[tuple[float, dict]] = []
        self.missed: list[int] = []
        self.pings = 0
        self.raw: list[str] = []
        self.last = after
        self.ended = threading.Event()
        port = server.server_address[1]
        self._c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        query = f"/api/stream?t={server.token}" + ("" if header else f"&after={after}")
        self._c.request("GET", query, headers={"Last-Event-ID": str(after)} if header else {})
        self._sock = self._c.sock
        self.response = self._c.getresponse()
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        event: dict[str, str] = {}
        try:
            for raw in self.response:
                line = raw.decode().rstrip("\n")
                self.raw.append(line)
                if line.startswith(":"):
                    self.pings += 1
                elif line:
                    name, _, value = line.partition(": ")
                    event[name] = value
                elif event:
                    self._take(event)
                    event = {}
        except (OSError, ValueError, AttributeError):
            pass
        self.ended.set()

    def _take(self, event: dict[str, str]) -> None:
        data, at = json.loads(event["data"]), time.time()
        if event["event"] == "row":
            assert int(event["id"]) == data["id"] > self.last
            self.last = data["id"]
            self.seen.append((at, data))
            self.rows[data["key"]] = data
        elif event["event"] == "status":
            self.statuses.append((at, data))
        else:
            self.missed.append(data["count"])

    def close(self) -> None:
        import socket
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._thread.join(5)
        self._c.close()


def until(test, timeout: float = 15.0, step: float = 0.02):
    """Wait for *test* to be true and return what it gave."""
    end = time.monotonic() + timeout
    while True:
        got = test()
        if got or time.monotonic() > end:
            return got
        time.sleep(step)


def watching(server, folders: int = 2) -> dict:
    """Wait until the hub watches everything; /api/live's answer then."""
    got = until(lambda: (d := live(server))["coverage"]["complete"]
                and len(d["coverage"]["files"]["roots"]) >= folders and d, step=0.05)
    assert got, live(server)["coverage"]
    return got
