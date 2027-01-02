"""Sprint 52: the live file collector, on a real file system.

Waits are generous upper bounds; no test asserts that something is fast,
except stop().
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from agentwatch.live import files as lf
from agentwatch.live import match as m
from agentwatch.live.events import PATH_LIMIT, Event, show_location, show_path
from agentwatch.live.files import FileCollector, classify
from agentwatch.parser.models import Action, ToolType
from agentwatch.path_encoding import encode_path_for_claude

WAIT = 15.0
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="inotify")


class Live:
    """A running collector and everything it emitted."""

    def __init__(self, *roots, start=True):
        self.events: list[Event] = []
        self.lock = threading.Lock()
        self.collector = FileCollector(roots, self.add)
        if start:
            self.collector.start()
            self.until(lambda: self.collector.coverage()["roots"] and all(
                r["state"] == "watching" for r in self.collector.coverage()["roots"]))

    def add(self, event):
        with self.lock:
            self.events.append(event)

    def all(self, kind="changed"):
        with self.lock:
            return [e for e in self.events if e.kind == kind]

    def rows(self, kind="changed"):
        """The latest event per row."""
        return list({e.key: e for e in self.all(kind)}.values())

    def row(self, path):
        found = [e for e in self.rows() if e.path == path]
        return found[-1] if found else None

    def until(self, check, what=""):
        end = time.monotonic() + WAIT
        while time.monotonic() < end:
            got = check()
            if got:
                return got
            time.sleep(0.02)
        raise AssertionError(f"timed out {what}; rows: {[e.to_dict() for e in self.rows()][:20]}"
                             f" gaps: {[e.to_dict() for e in self.rows('gap')]}")

    def settled(self, path):
        return self.until(
            lambda: (r := self.row(path)) and r.match != "pending" and r, f"settling {path}")


@pytest.fixture
def root(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    folder = tmp_path / "proj"
    folder.mkdir()
    return folder


@pytest.fixture
def live():
    made = []

    def make(*roots, **kw):
        made.append(Live(*roots, **kw))
        return made[-1]

    yield make
    for one in made:
        one.collector.stop()


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(lf, "GRACE_S", 0.6)


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)  # as the parsers give it


def call(tool="Write", kind=ToolType.WRITE, *, path=None, command=None, cwd=None, session="s1",
         at=None, done=None, ok=True, call_id="c1", **kw):
    return Action(timestamp=at or now(), tool_name=tool, tool_type=kind, success=ok,
                  file_path=str(path) if path else None, command=command,
                  cwd=str(cwd) if cwd else None, session_id=session, completed_at=done,
                  raw={"id": call_id}, **kw)


def bash(command="make", **kw):
    return call("Bash", ToolType.BASH, command=command, **kw)


def ops(live):
    return sorted((e.path, e.op) for e in live.rows())


# --- what happened -----------------------------------------------------------

def test_create_edit_delete(root, live):
    (root / "old.txt").write_text("12345")
    (root / "gone.txt").write_text("123")
    w = live(root)
    (root / "new.txt").write_text("hello")
    (root / "old.txt").write_text("1234567")
    (root / "gone.txt").unlink()
    w.until(lambda: len(w.rows()) == 3)
    new, old, gone = w.row("new.txt"), w.row("old.txt"), w.row("gone.txt")
    assert (new.op, old.op, gone.op) == ("created", "edited", "deleted")
    assert "size_before" not in new.detail
    assert old.detail["size_before"] == 5 and gone.detail["size_before"] == 3
    w.until(lambda: w.row("old.txt").detail["size_after"] == 7)
    assert "size_after" not in gone.detail
    assert w.all()[0].match == "pending" and w.all()[0].agent is None
    assert new.project == "proj" and new.ts.endswith("Z")


def test_overwrite_through_a_temp_file_is_one_edit(root, live):
    (root / "one.txt").write_text("before")
    w = live(root)
    for pause in (0, 0.12):  # rename in the same batch, and in a later one
        tmp = root / "one.txt.tmp.6456.825c0681ff0a"
        tmp.write_text("after, longer")
        time.sleep(pause)
        os.replace(tmp, root / "one.txt")
        time.sleep(0.8)
    assert {(e.path, e.op) for e in w.all()} == {("one.txt", "edited")}
    assert len(w.rows()) == 2


def test_new_file_through_a_temp_file_is_one_create(root, live):
    w = live(root)
    (root / "x.txt.tmp").write_text("a")
    os.replace(root / "x.txt.tmp", root / "x.txt")
    w.until(lambda: w.row("x.txt"))
    time.sleep(0.6)
    assert {(e.path, e.op) for e in w.all()} == {("x.txt", "created")}


def test_temp_names_that_stay_or_vanish_are_still_shown(root, live):
    w = live(root)
    (root / "kept.tmp").write_text("a")
    (root / "brief.tmp").write_text("a")
    time.sleep(0.1)
    (root / "brief.tmp").unlink()
    w.until(lambda: len(w.rows()) == 2)
    assert ops(w) == [("brief.tmp", "deleted"), ("kept.tmp", "created")]
    assert w.row("brief.tmp").detail["note"] == "existed only briefly"


def test_rename_is_a_delete_and_a_create(root, live):
    (root / "a.txt").write_text("x")
    w = live(root)
    (root / "a.txt").rename(root / "b.txt")
    w.until(lambda: len(w.rows()) == 2)
    assert ops(w) == [("a.txt", "deleted"), ("b.txt", "created")]


def test_folder_rename_move_out_and_in(root, live, tmp_path):
    (root / "d" / "e").mkdir(parents=True)
    (root / "d" / "e" / "f").write_text("x")
    w = live(root)
    (root / "d").rename(root / "d2")
    w.until(lambda: len(w.rows()) == 2)
    assert ops(w) == [("d/e/f", "deleted"), ("d2/e/f", "created")]
    time.sleep(0.5)
    (root / "d2").rename(tmp_path / "out")
    w.until(lambda: w.row("d2/e/f").op == "deleted")
    (tmp_path / "out").rename(root / "back")
    w.until(lambda: w.row("back/e/f"))


@pytest.mark.parametrize("pause", [0, 1.0])
def test_file_replaced_by_a_folder(root, live, pause):
    (root / "conf").write_text("x")
    w = live(root)
    (root / "conf").unlink()
    time.sleep(pause)
    (root / "conf").mkdir()
    (root / "conf" / "a").write_text("x")
    w.until(lambda: len(w.rows()) == 2)
    assert ops(w) == [("conf", "deleted"), ("conf/a", "created")]
    w.until(lambda: w.collector.coverage()["files"] == 1)


def test_file_replaced_by_a_folder_without_an_event(root, live, quick, monkeypatch):
    (root / "conf").write_text("x")
    monkeypatch.setattr(lf, "RELIST_S", 0.3)
    w = live(root)
    monkeypatch.setattr(lf._Tree, "_batch", lambda *a: None)
    (root / "conf").unlink()
    (root / "conf").mkdir()
    assert w.until(lambda: w.row("conf")).op == "deleted"
    w.until(lambda: w.collector.coverage()["missed"] == 1)


@pytest.mark.parametrize("pause", [0, 1.0])
def test_folder_replaced_by_a_file(root, live, pause):
    (root / "conf").mkdir()
    (root / "conf" / "a").write_text("x")
    w = live(root)
    shutil.rmtree(root / "conf")
    time.sleep(pause)
    (root / "conf").write_text("y")
    w.until(lambda: len(w.rows()) == 2)
    assert ops(w) == [("conf", "created"), ("conf/a", "deleted")]


@posix_only
@pytest.mark.parametrize("target", ["k", "folder"])
def test_file_replaced_by_a_link(root, live, target):
    (root / "folder").mkdir()
    (root / "k").write_text("x")
    (root / "conf").write_text("x")
    w = live(root)
    (root / "conf").unlink()
    (root / "conf").symlink_to(target)
    w.until(lambda: w.row("conf"))
    time.sleep(0.5)
    # One save, or a delete and a create when the two are seen apart.
    assert {e.path for e in w.rows()} == {"conf"} and w.row("conf").op in ("edited", "created")


@posix_only
def test_moved_root_makes_no_row_for_files_written_in_its_new_place(root, live, tmp_path):
    (root / "a").write_text("x")
    w = live(root)
    root.rename(tmp_path / "moved")
    (tmp_path / "moved" / "z").write_text("x")
    (tmp_path / "moved" / "a").write_text("xy")
    w.until(lambda: w.rows("gap"))
    time.sleep(0.5)
    assert ops(w) == []


@posix_only
def test_chmod_is_shown_as_such(root, live):
    (root / "run.sh").write_text("x")
    w = live(root)
    (root / "run.sh").chmod(0o755)
    row = w.until(lambda: w.row("run.sh"))
    assert row.op == "edited" and "only permissions" in row.detail["note"]


def test_reading_makes_no_row(root, live):
    (root / "a.txt").write_text("x")
    w = live(root)
    (root / "a.txt").read_text()
    os.listdir(root)
    time.sleep(0.4)
    assert w.rows() == []


def test_write_by_another_program(root, live):
    w = live(root)
    subprocess.run([sys.executable, "-c", "open('made.txt','w').write('x')"], cwd=root, check=True)
    assert w.until(lambda: w.row("made.txt")).op == "created"


def test_new_nested_folders_with_immediate_writes(root, live):
    w = live(root)
    for i in range(200):
        folder = root / f"a{i}" / "b" / "c"
        folder.mkdir(parents=True)
        (folder / "f.txt").write_text("x")
    w.until(lambda: len(w.rows()) >= 200)
    time.sleep(0.5)
    assert ops(w) == sorted((f"a{i}/b/c/f.txt", "created") for i in range(200))


def test_burst_of_3000_files(root, live):
    w = live(root)
    for i in range(3000):
        (root / f"f{i}").write_text("x")
    w.until(lambda: len(w.rows()) >= 3000)
    assert len(w.rows()) == 3000 and {e.op for e in w.rows()} == {"created"}
    assert w.collector.coverage()["files"] == 3000


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_git_checkout_between_branches(root, live):
    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c",
             "commit.gpgsign=false", "-c", "core.hooksPath=/nonexistent", *args],
            cwd=root, check=True, capture_output=True)

    git("init", "-b", "one")
    for i in range(50):
        (root / f"same{i}").write_text("x")
    (root / "both").write_text("one")
    (root / "only_one").write_text("1")
    git("add", ".")
    git("commit", "-m", "1")
    git("checkout", "-b", "two")
    (root / "both").write_text("two!")
    (root / "only_one").unlink()
    (root / "only_two").write_text("2")
    git("add", "-A")
    git("commit", "-m", "2")
    w = live(root)
    git("checkout", "one")
    w.until(lambda: len([e for e in w.rows() if not e.path.startswith(".git")]) == 3)
    time.sleep(0.5)
    assert [o for o in ops(w) if not o[0].startswith(".git")] == [
        ("both", "edited"), ("only_one", "created"), ("only_two", "deleted")]
    assert all(e.path.endswith("/") for e in w.rows() if e.path.startswith(".git"))


# --- noise and sensitive files -----------------------------------------------

def test_noise_folds_into_one_counted_row(root, live, quick):
    (root / "node_modules" / "a").mkdir(parents=True)
    w = live(root)
    for i in range(40):
        (root / "node_modules" / "a" / f"{i}.js").write_text("x")
    w.until(lambda: (r := w.row("node_modules/")) and r.count == 40)
    (root / "node_modules" / "late").mkdir()
    (root / "node_modules" / "late" / "x.js").write_text("x")
    row = w.until(lambda: (r := w.row("node_modules/")) and r.count == 41 and r)
    assert len({e.key for e in w.all()}) == 1
    row = w.settled("node_modules/")
    assert row.match == "none" and row.agent is None and row.tone == "neutral"


def test_moved_in_noise_folder_still_counts_later_changes(root, live, tmp_path):
    (tmp_path / "pkg" / "lib").mkdir(parents=True)
    for i in range(5):
        (tmp_path / "pkg" / "lib" / str(i)).write_text("x")
    (root / "node_modules").mkdir()
    w = live(root)
    (tmp_path / "pkg").rename(root / "node_modules" / "pkg")
    w.until(lambda: (r := w.row("node_modules/")) and r.count == 5)
    time.sleep(1.5)
    (root / "node_modules" / "pkg" / "lib" / "0").write_text("changed")
    w.until(lambda: w.row("node_modules/").count == 6)


def test_big_noise_folder_is_counted_in_full(root, live):
    w = live(root)
    subprocess.run([sys.executable, "-c", (
        "import os\nfor i in range(300):\n"
        " d=f'node_modules/p{i}/lib/x'; os.makedirs(d)\n"
        " for j in range(10): open(f'{d}/{j}','w').close()")], cwd=root, check=True)
    w.until(lambda: (r := w.row("node_modules/")) and r.count >= 3000)
    time.sleep(0.8)
    assert w.row("node_modules/").count == 3000


def test_noise_row_names_an_agent_only_if_every_change_matches(root, live, quick):
    (root / "node_modules").mkdir()
    w = live(root)
    w.collector.on_actions("claude-code", [bash("npm i", cwd=root, at=now())])
    (root / "node_modules" / "a.js").write_text("x")
    row = w.settled("node_modules/")
    assert (row.match, row.agent) == ("command", "claude-code")
    w.collector.on_actions("claude-code", [bash(
        "npm i", cwd=root, at=now() - timedelta(seconds=9), done=now(), call_id="x")])
    started = [c for c in w.collector._calls.values() if c.end is None][0]
    done = datetime.fromtimestamp(started.start, timezone.utc).replace(tzinfo=None)
    w.collector.on_actions("claude-code", [bash(
        "npm i", cwd=root, at=done, done=now(), call_id="c1")])
    time.sleep(1.2)  # past the end of the command
    (root / "node_modules" / "b.js").write_text("x")
    row = w.until(lambda: (r := w.row("node_modules/")).count == 2 and r.match == "none" and r)
    assert row.agent is None and row.session is None
    assert row.detail["evidence"].startswith("1 of 2")


def test_git_hooks_and_agent_config_get_their_own_row(root, live, quick):
    for d in (".git/hooks", ".git/objects/ab", ".claude", "node_modules/p"):
        (root / d).mkdir(parents=True)
    (root / ".git" / "config").write_text("[core]")
    w = live(root)
    (root / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh")
    (root / ".git" / "config").write_text("[core]\nfsmonitor = x")
    (root / ".git" / "objects" / "ab" / "cd").write_text("x")
    (root / ".claude" / "settings.local.json").write_text("{}")
    (root / "node_modules" / "p" / "CLAUDE.md").write_text("x")
    (root / "CLAUDE.md").write_text("x")
    (root / ".mcp.json").write_text("{}")
    w.until(lambda: len(w.rows()) == 7)
    assert ops(w) == [
        (".claude/settings.local.json", "created"), (".git/config", "edited"),
        (".git/hooks/pre-commit", "created"), (".git/objects/", "edited"),
        (".mcp.json", "created"), ("CLAUDE.md", "created"), ("node_modules/p/CLAUDE.md", "created")]
    assert w.settled(".git/hooks/pre-commit").tone == "bad"
    time.sleep(0.5)
    (root / "node_modules" / "p" / "CLAUDE.md").unlink()
    w.until(lambda: w.row("node_modules/p/CLAUDE.md").op == "deleted")


@pytest.mark.parametrize("path, bucket, sensitive", [
    ("src/a.py", None, False),
    (".git/index", ".git", False),
    (".git/refs/heads/hooks/x", ".git/refs", False),
    (".git/modules/logs/hooks/pre-push", None, True),
    (".git/modules/x/config", None, True),
    (".git/hooks/pre-push", None, True),
    ("a/node_modules/b/node_modules/c", "a/node_modules", False),
    ("a/__pycache__/x.pyc", "a/__pycache__", False),
    (".claude/settings.json", None, True),
    (".cursor/mcp.json", None, True),
    (".claude/todos/1.json", ".claude/todos", False),
    (".claude/.claude.json", ".claude/.claude.json", False),
])
def test_classify(tmp_path, path, bucket, sensitive):
    root = str(tmp_path)
    got = classify(os.path.join(root, *path.split("/")), root)
    assert got == (os.path.join(root, *bucket.split("/")) if bucket else None, sensitive)


def test_agent_logs_and_own_state_make_no_row(root, live, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(root / "state"))
    monkeypatch.setenv("LOCALAPPDATA", str(root / "state"))
    monkeypatch.setenv("CODEX_HOME", str(root / "codex"))
    log = root / ".claude-other" / "projects" / "p"
    log.mkdir(parents=True)
    (root / "codex" / "sessions").mkdir(parents=True)
    (root / "state" / "agentwatch" / "coach").mkdir(parents=True)
    w = live(root)
    (log / "s.jsonl").write_text("{}")
    (root / ".aider.chat.history.md").write_text("x")
    (root / "codex" / "sessions" / "rollout-1.jsonl").write_text("{}")
    (root / "state" / "agentwatch" / "coach" / "x.json").write_text("{}")
    for name in ("subagents", "tool-results"):
        (log / "s" / name).mkdir(parents=True)
        (log / "s" / name / "x.txt").write_text("x")
    (log / "memory.md").write_text("x")
    w.until(lambda: w.row(".claude-other/projects/p/memory.md"))
    time.sleep(0.4)
    assert len(w.rows()) == 1
    assert w.collector.coverage()["ignored"] >= 4


def test_big_burst_in_a_noise_folder_says_its_count_is_a_minimum(root, live, monkeypatch):
    monkeypatch.setattr(lf, "MAX_WALK", 700)
    monkeypatch.setattr(lf, "BURST", 20)
    (root / "node_modules").mkdir()
    w = live(root)
    subprocess.run([sys.executable, "-c", (
        "for i in range(5000): open(f'node_modules/{i}','w').close()")], cwd=root, check=True)
    notes = w.until(lambda: [e.detail["evidence"] for e in w.rows("gap")])
    assert "minimum" in notes[0] or "approximate" in notes[0]


# --- matching ------------------------------------------------------------------

def test_unmatched_change_names_no_agent(root, live, quick):
    w = live(root)
    w.collector.on_actions("claude-code", [
        call(path=root / "other.txt", cwd=root), call("Read", ToolType.READ, path=root / "a.txt")])
    (root / "a.txt").write_text("x")
    row = w.settled("a.txt")
    assert (row.match, row.agent, row.session, row.tone) == ("none", None, None, "warn")
    for e in w.all():
        shown = {k: v for k, v in e.to_dict().items() if k != "location"}  # pytest's own path
        assert e.agent is None and "claude" not in json.dumps(shown)


def test_tool_match_when_the_log_comes_after_the_change(root, live):
    w = live(root)
    started = now()
    (root / "a.txt").write_text("x")
    w.until(lambda: w.row("a.txt"))
    assert w.row("a.txt").match == "pending"
    w.collector.on_actions("claude-code", [
        call(path="a.txt", cwd=root, at=started, done=now())])
    row = w.settled("a.txt")
    assert (row.match, row.agent, row.session, row.tone) == ("tool", "claude-code", "s1", "ok")
    assert row.detail["tool"] == "Write"
    assert len(w.rows()) == 1


def test_late_match_upgrades_an_unexplained_row(root, live, quick):
    w = live(root)
    started = now()
    (root / "a.txt").write_text("x")
    assert w.settled("a.txt").match == "none"
    w.collector.on_actions("codex", [call("apply_patch", ToolType.EDIT, path=root / "a.txt",
                                          at=started, duration_ms=200)])
    row = w.until(lambda: (r := w.row("a.txt")).match == "tool" and r)
    assert row.agent == "codex" and len(w.rows()) == 1


def test_failed_edit_takes_its_match_back(root, live):
    w = live(root)
    action = call("Edit", ToolType.EDIT, path=root / "a.txt", cwd=root)
    (root / "a.txt").write_text("x")
    action.completed_at = now()
    w.collector.on_actions("claude-code", [action])
    assert w.settled("a.txt").match == "tool"
    action.success = False
    w.collector.on_actions("claude-code", [action])
    row = w.until(lambda: (r := w.row("a.txt")).match == "none" and r)
    assert row.agent is None and "tool" not in row.detail


def test_change_during_a_command(root, live, quick):
    w = live(root)
    action = bash("make all <<EOF\nsecret file contents\nEOF", cwd=root)
    w.collector.on_actions("claude-code", [action])
    (root / "a.txt").write_text("x")
    row = w.settled("a.txt")
    assert (row.match, row.agent) == ("command", "claude-code")
    assert row.detail["command"] == "make all <<EOF …"
    # The command turns out to have ended before: no longer explained.
    action.completed_at = action.timestamp - timedelta(seconds=5)
    w.collector.on_actions("claude-code", [action])
    assert w.until(lambda: (r := w.row("a.txt")).match == "none" and r).agent is None


REFUSED = ("The user doesn't want to proceed with this tool use. The tool use was rejected "
           "(eg. if it was a file edit, the new_string was NOT written to the file).")


def finish(w, action, ok=True, text="", agent="claude-code"):
    action.completed_at, action.success, action.incoming_message = now(), ok, text
    action.error_message = None if ok else text[:500]
    w.collector.on_actions(agent, [action])


@pytest.mark.parametrize("where", ["a.txt", "node_modules/a.js"])
def test_refused_command_loses_its_credit(root, live, quick, where):
    (root / "node_modules").mkdir()
    w = live(root)
    action = bash(cwd=root)
    w.collector.on_actions("claude-code", [action])
    (root / where).write_text("somebody else")
    shown = where if where == "a.txt" else "node_modules/"
    row = w.settled(shown)
    # While it waits for approval the log looks the same as while it runs.
    assert (row.match, row.agent, row.tone) == ("command", "claude-code", "neutral")
    assert "waiting for approval" in row.detail["evidence"]
    assert row.detail["status"] == "open"
    finish(w, action, False, REFUSED)
    row = w.until(lambda: (r := w.row(shown)).match == "none" and r)
    assert (row.agent, row.session) == (None, None)
    assert "command" not in row.detail and "status" not in row.detail
    assert len(w.rows()) == 1


@pytest.mark.parametrize("ok", [True, False])
def test_long_command_in_a_noise_folder_is_settled_by_its_result(root, live, quick, ok,
                                                                 monkeypatch):
    monkeypatch.setattr(lf, "MAX_SLICES", 2)
    (root / "node_modules").mkdir()
    w = live(root)
    action = bash("npm i", cwd=root)
    w.collector.on_actions("claude-code", [action])
    for i in range(7):  # more slices than are kept
        (root / "node_modules" / f"{i}").write_text("x")
        time.sleep(0.6)
    row = w.settled("node_modules/")
    assert (row.agent, row.detail["status"]) == ("claude-code", "open")
    finish(w, action, ok, "done" if ok else REFUSED)
    row = w.until(lambda: (r := w.row("node_modules/")).detail.get("status") is None
                  and r.match != "pending" and r)
    assert (row.match, row.agent, row.count) == (
        ("command", "claude-code", 7) if ok else ("none", None, 7))
    assert ok or "7 of 7" in row.detail["evidence"]


@pytest.mark.parametrize("ok, text", [(True, "done"), (False, "Exit code 1\nboom")])
def test_finished_command_is_a_sure_match(root, live, quick, ok, text):
    w = live(root)
    action = bash(cwd=root)
    w.collector.on_actions("claude-code", [action])
    (root / "a.txt").write_text("x")
    w.settled("a.txt")
    finish(w, action, ok, text)
    row = w.until(lambda: (r := w.row("a.txt")).tone == "ok" and r)
    assert row.agent == "claude-code" and "status" not in row.detail


@pytest.mark.parametrize("agent, text, ran", [
    ("claude-code", "Exit code 1\nThe user doesn't want to proceed", True),
    ("claude-code", "[Request interrupted by user for tool use]", True),
    ("claude-code", "", True),
    ("claude-code", "Permission for this action was denied by the classifier.", False),
    ("claude-code", "<tool_use_error>Blocked: sleep 30</tool_use_error>", False),
    ("claude-code", "the reason a hook gave, in its own words", False),
    ("codex", "exit 1: rejected by user", True),
    ("codex", "exec_command failed: Rejected(\"rejected by user\")", False),
    ("cline", "The user denied this operation.", False),
    ("gemini", "cancelled", True),  # also a command stopped halfway
])
def test_which_failures_show_that_a_command_never_ran(agent, text, ran):
    action = bash(ok=False, done=now())
    action.error_message, action.incoming_message = text[:500] or "Tool error", text or None
    [got] = _calls(agent, [action])
    assert got.ran is ran


def test_unfinished_edit_and_a_command_of_another_session(root, live, quick):
    w = live(root)
    edit = call(path=root / "a.txt", cwd=root, session="A")
    w.collector.on_actions("claude-code", [edit, bash(cwd=root, session="B", call_id="c2")])
    (root / "a.txt").write_text("x")
    (root / "b.txt").write_text("x")
    row = w.settled("a.txt")
    assert (row.match, row.agent, row.session) == ("command", None, None)
    assert (row.tone, row.detail["status"]) == ("neutral", "open")  # neither has a result
    assert "2 agent sessions" in row.detail["evidence"] and "command" not in row.detail
    assert w.settled("b.txt").session == "B"  # A's edit has nothing to do with it
    edit.completed_at = datetime.fromtimestamp(
        w.collector._rows[row.key].last + 0.05, timezone.utc)
    w.collector.on_actions("claude-code", [edit])
    row = w.until(lambda: (r := w.row("a.txt")).match == "tool" and r)
    assert (row.session, row.tone) == ("A", "ok")


def test_unfinished_edit_and_command_of_one_session(tmp_path):
    calls = _calls("claude-code", [
        bash(cwd=tmp_path), call(path=tmp_path / "a", cwd=tmp_path, call_id="c2")])
    path, t = m.norm(os.path.realpath(tmp_path / "a")), time.time()
    got = m.explain([path], False, t, t, calls, lambda p: os.path.realpath(tmp_path))
    assert (got.match, got.agent, got.tool, got.command) == ("command", "claude-code", None, None)


def test_several_open_commands_name_none_of_them(root, live, quick):
    w = live(root)
    w.collector.on_actions("claude-code", [
        bash("one", cwd=root), bash("two", cwd=root, call_id="c2")])
    (root / "a.txt").write_text("x")
    row = w.settled("a.txt")
    assert (row.match, row.agent) == ("command", "claude-code")
    assert "command" not in row.detail and "2 commands" in row.detail["evidence"]


def test_command_of_an_agent_elsewhere_does_not_match(root, live, quick, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    w = live(root, other)
    w.collector.on_actions("claude-code", [bash(cwd=other), bash(session="s2", call_id="c2")])
    (root / "a.txt").write_text("x")
    assert w.settled("a.txt").match == "none"


@pytest.mark.parametrize("second", [("claude-code", "s2"), ("codex", "s1")])
def test_two_agents_that_could_both_have_done_it(root, live, quick, second):
    w = live(root)
    w.collector.on_actions("claude-code", [bash("one", cwd=root)])
    (root / "a.txt").write_text("x")
    assert w.settled("a.txt").agent == "claude-code"
    w.collector.on_actions(second[0], [
        bash("two", cwd=root, session=second[1], call_id="c2",
             at=now() - timedelta(seconds=20), done=now())])
    row = w.until(lambda: (r := w.row("a.txt")).agent is None and r)
    assert row.match == "command" and row.session is None
    assert "2 agent sessions" in row.detail["evidence"]
    assert "command" not in row.detail


def test_same_path_long_after_the_call_is_unexplained(root, live, quick):
    w = live(root)
    w.collector.on_actions("claude-code", [call(
        path=root / "a.txt", cwd=root, at=now() - timedelta(seconds=3),
        done=now() - timedelta(seconds=2))])
    (root / "a.txt").write_text("x")
    assert w.settled("a.txt").match == "none"


def test_second_edit_is_not_covered_by_the_first_ones_match(root, live, quick):
    w = live(root)
    started = now()
    (root / "a.txt").write_text("x")
    w.collector.on_actions("claude-code", [
        call(path=root / "a.txt", cwd=root, at=started, done=now())])
    w.settled("a.txt")
    time.sleep(1.5)
    (root / "a.txt").write_text("changed by someone else")
    w.until(lambda: sorted(e.match for e in w.rows()) == ["none", "tool"])


def test_write_by_someone_else_while_a_call_waits_for_permission(root, live, quick):
    w = live(root)
    action = call(path=root / "a.txt", cwd=root, at=now())
    w.collector.on_actions("claude-code", [action])
    (root / "a.txt").write_text("not the agent")
    assert w.settled("a.txt").match == "none"  # no result yet: no evidence
    action.completed_at = now() + timedelta(seconds=30)
    w.collector.on_actions("claude-code", [action])
    time.sleep(0.5)
    assert w.row("a.txt").agent is None
    action.completed_at = now()  # the result was right after the change
    w.collector.on_actions("claude-code", [action])
    w.until(lambda: w.row("a.txt").match == "tool")


@pytest.mark.parametrize("agent", ["codex", "gemini", "opencode"])
def test_write_by_someone_else_before_an_approved_edit(root, live, quick, agent):
    w = live(root)
    w.collector._started_at -= 100  # the call was made while we were watching
    (root / "a.txt").write_text("not the agent")
    assert w.settled("a.txt").match == "none"
    changed = w.collector._rows[w.row("a.txt").key].last
    edit = call("apply_patch", ToolType.EDIT, path=root / "a.txt", cwd=root,
                at=now() - timedelta(seconds=30),
                duration_ms=60_000 if agent == "opencode" else 0)
    # Approved and applied 30 s after that write.
    w.collector.clock = lambda: changed + 30
    w.collector.on_actions(agent, [edit])
    time.sleep(0.5)
    assert w.row("a.txt").agent is None


def test_delivering_an_edit_again_keeps_its_match(root, live, quick):
    w = live(root)
    edit = call("apply_patch", ToolType.EDIT, path=root / "a.txt", cwd=root)
    (root / "a.txt").write_text("x")
    w.collector.on_actions("codex", [edit])
    assert w.settled("a.txt").match == "tool"
    w.collector.clock = lambda: time.time() + 60
    w.collector.on_actions("codex", [edit])
    time.sleep(0.5)
    assert w.row("a.txt").match == "tool"


def test_delivering_a_finished_call_again_does_not_stretch_it(root, live, quick):
    w = live(root)
    action = bash(cwd=root)
    w.collector.on_actions("codex", [action])
    time.sleep(1.2)
    (root / "a.txt").write_text("x")
    w.until(lambda: w.row("a.txt"))
    for _ in range(4):
        w.collector.on_actions("codex", [action])
        time.sleep(0.3)
    assert w.settled("a.txt").agent is None


def test_two_tools_on_one_path_name_neither(tmp_path):
    done = now() + timedelta(seconds=1)
    calls = _calls("claude-code", [
        call(path=tmp_path / "a", done=done),
        call("Edit", ToolType.EDIT, path=tmp_path / "a", done=done, call_id="c2")])
    path = m.norm(os.path.realpath(tmp_path / "a"))
    got = m.explain([path], False, time.time(), time.time(), calls, lambda p: None)
    assert (got.match, got.agent, got.tool) == ("tool", "claude-code", None)


def _calls(agent, actions, since=0.0, at=None):
    return m.to_calls(agent, actions, at or time.time(), since, {})


@posix_only
def test_naive_times_are_utc(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setenv("TZ", "Asia/Tokyo")
        time.tzset()
        [c] = _calls("claude-code", [call(path="/x/a")])
    time.tzset()
    assert abs(c.start - time.time()) < 60


def test_call_windows_per_agent():
    t = now() - timedelta(seconds=30)
    start = t.replace(tzinfo=timezone.utc).timestamp()
    assert _calls("claude-code", [bash(at=t)])[0].end is None
    assert _calls("opencode", [bash(at=t, duration_ms=2000)])[0].end == pytest.approx(start + 2)
    # Codex: handed over when finished, no end recorded.
    assert _calls("codex", [bash(at=t)], at=start + 9)[0].end == pytest.approx(start + 9)
    later = bash(at=t + timedelta(seconds=4), call_id="c2")
    assert _calls("codex", [bash(at=t), later])[0].end == pytest.approx(start + 4)
    assert _calls("codex", [bash(at=t)], since=start + 1) == []  # replayed history
    assert _calls("aider", [call(path="/x/a")]) == []
    assert _calls("copilot-vscode", [bash(at=t)])[0].command is None


def test_paths_a_call_writes(tmp_path):
    base = os.path.realpath(tmp_path)

    def paths(action):
        return sorted(os.path.relpath(p, m.norm(base)) for p in _calls("codex", [action])[0].paths)

    patch = ("*** Begin Patch\n*** Update File: a.py\n*** Move to: b.py\n@@\n-x\n"
             "*** Delete File: c.py\n*** End Patch")
    got = call("apply_patch", ToolType.EDIT, path="a.py", command=patch, cwd=tmp_path)
    assert paths(got) == ["a.py", "b.py", "c.py"]
    assert _calls("codex", [got])[0].command is None  # a patch is file contents
    book = call("NotebookEdit", ToolType.EDIT, cwd=tmp_path)
    book.raw = {"input": {"notebook_path": "n.ipynb"}}
    assert paths(book) == ["n.ipynb"]
    assert paths(call(path="rel.txt")) == []  # no working directory: never guessed
    [gone] = _calls("gemini", [call("delete_file", ToolType.UNKNOWN, path="x", cwd=tmp_path)])
    assert gone.deletes and not gone.paths


def test_working_directory_given_by_the_caller(root, live):
    w = live(root)
    started = now()
    (root / "a.txt").write_text("x")
    w.collector.on_actions("claude-code", [call(path="a.txt", at=started, done=now())], cwd=root)
    assert w.settled("a.txt").match == "tool"


def test_nearest_root_decides_who_works_there(root, live, quick):
    sub = root / "sub"
    sub.mkdir()
    w = live(root, sub)
    w.collector.on_actions("claude-code", [bash(cwd=sub)])
    (root / "top.txt").write_text("x")
    (sub / "in.txt").write_text("x")
    assert w.settled("top.txt").match == "none"
    row = w.settled("in.txt")
    assert row.match == "command" and row.project == "sub"
    assert len(w.rows()) == 2


# --- gaps and coverage ---------------------------------------------------------

def gap(w, op):
    return w.until(lambda: next((e for e in w.rows("gap") if e.op == op), None), f"gap {op}")


def test_home_and_disk_are_not_watched(root, live, tmp_path):
    home = tmp_path / "home"
    w = live(home, tmp_path, os.path.abspath(os.sep), root)
    cover = w.collector.coverage()
    assert len(cover["roots"]) == 1 and len(cover["unwatched"]) == 3
    w.until(lambda: len(w.rows("gap")) == 3)
    (home / "a.txt").write_text("x")
    (root / "b.txt").write_text("x")
    w.until(lambda: w.row("b.txt"))
    assert len(w.rows()) == 1


def test_watch_limit_is_reported(root, live, monkeypatch):
    # The text watchfiles 1.3.0 raises at a real limit (unshare + sysctl).
    def full(*args, **kw):
        raise OSError('OS file watch limit reached. about ["/x/20"] (Error { kind: '
                      'MaxFilesWatch, paths: ["/x/20"] })')
        yield

    monkeypatch.setattr(lf, "watch", full)
    w = live(root, start=False)
    w.collector.start()
    row = gap(w, "limit")
    assert row.match == "none" and "limit" in row.detail["evidence"]
    [why] = w.collector.coverage()["unwatched"]
    assert "limit" in why["reason"] and w.collector.coverage()["roots"] == []


@linux_only
def test_folders_without_a_watch_are_reported_and_still_listed(root, live, monkeypatch):
    (root / "sub").mkdir()
    monkeypatch.setattr(lf, "RELIST_S", 0.3)
    real = lf._watched_inodes
    hidden = (root / "sub").stat().st_ino
    monkeypatch.setattr(lf, "_watched_inodes", lambda: real() - {hidden})
    w = live(root)
    assert "1 folder(s) are not watched live" in gap(w, "limit").detail["evidence"]


def test_missed_events_are_found_and_counted(root, live, quick, monkeypatch):
    monkeypatch.setattr(lf, "RELIST_S", 0.3)
    real = lf.watch
    (root / "edited").write_text("a")
    (root / "gone").write_text("a")

    def lossy(*args, **kw):
        for batch in real(*args, **kw):
            yield set()

    monkeypatch.setattr(lf, "watch", lossy)
    w = live(root)
    w.collector.on_actions("claude-code", [bash(cwd=root, done=now() + timedelta(seconds=0.1))])
    time.sleep(1.0)
    (root / "lost").write_text("x")
    (root / "edited").write_text("abc")
    (root / "gone").unlink()
    w.until(lambda: len(w.rows()) == 3)
    assert ops(w) == [("edited", "edited"), ("gone", "deleted"), ("lost", "created")]
    w.until(lambda: w.collector.coverage()["missed"] == 3)
    assert gap(w, "overflow").count >= 1
    assert w.settled("gone").agent is None


def test_root_that_vanishes_and_returns(root, live, tmp_path):
    (root / "a").write_text("x")
    w = live(root)
    root.rename(tmp_path / "moved")
    gap(w, "unwatched")
    w.until(lambda: w.collector.coverage()["unwatched"])
    (tmp_path / "moved").rename(root)
    (root / "b").write_text("x")
    w.until(lambda: w.collector.coverage()["roots"])
    w.until(lambda: w.row("b"))
    assert ops(w) == [("b", "created")]


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads all")
def test_unreadable_folder_is_reported(root, live):
    (root / "no").mkdir()
    (root / "no").chmod(0)
    try:
        w = live(root)
        assert "no permission" in gap(w, "error").detail["evidence"]
        assert w.collector.coverage()["roots"][0]["unreadable"] == 1
        (root / "a").write_text("x")
        w.until(lambda: w.row("a"))
    finally:
        (root / "no").chmod(0o700)


@posix_only
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads all")
def test_folder_that_becomes_unreadable_is_not_deleted(root, live, monkeypatch):
    monkeypatch.setattr(lf, "RELIST_S", 0.3)
    (root / "no" / "sub").mkdir(parents=True)
    (root / "no" / "sub" / "f").write_text("x")
    w = live(root)
    (root / "no").chmod(0)
    try:
        gap(w, "error")
        time.sleep(1.5)
        assert w.rows() == []
    finally:
        (root / "no").chmod(0o700)


def odd(*parts):
    """A path with a name that is not valid UTF-8."""
    return os.fsdecode(os.path.join(os.fsencode(parts[0]), *parts[1:], b"b\xff\xfed"))


@linux_only
@pytest.mark.parametrize("where", [(), (b"sub",), (b"node_modules", b"p")])
@pytest.mark.parametrize("early", [True, False])
def test_folder_with_a_name_that_is_not_utf8(root, live, where, early):
    bad = odd(root, *where)
    for folder in ("sub", "src/deep", "node_modules/p"):
        (root / folder).mkdir(parents=True)
    (root / "src" / "old").write_text("x")
    if early:
        os.mkdir(bad)
    w = live(root)
    if not early:
        os.mkdir(bad)
    [gap] = w.until(lambda: w.rows("gap"))
    assert gap.op == "unwatched" and "UTF-8" in gap.detail["evidence"]
    w.until(lambda: w.collector.coverage()["roots"][0]["state"] == "watching")
    open(os.path.join(bad, "lost"), "w").close()
    # Everything else goes on, next to the folder and elsewhere.
    for path in ("a", "sub/a", "src/deep/a", "src/old"):
        (root / path).write_text("new")
    (root / "fresh" / "er").mkdir(parents=True)
    (root / "fresh" / "er" / "a").write_text("x")
    w.until(lambda: len(ops(w)) >= 5)
    (root / "sub" / "a").unlink()
    (root / "fresh" / "er" / "b").write_text("x")
    (root / "src" / "deep" / "b").write_text("x")
    w.until(lambda: len(w.rows()) >= 7 and w.row("sub/a").op == "deleted")
    time.sleep(0.5)
    rows = {x for x in ops(w) if not x[0].startswith("node_modules")}
    assert rows - {("sub/a", "created")} == {
        ("a", "created"), ("fresh/er/a", "created"), ("fresh/er/b", "created"),
        ("src/deep/a", "created"), ("src/deep/b", "created"), ("src/old", "edited"),
        ("sub/a", "deleted")}
    if b"node_modules" in where:  # only the folder itself is lost there too
        before = w.row("node_modules/").count if w.row("node_modules/") else 0
        (root / "node_modules" / "x").write_text("x")
        (root / "node_modules" / "p" / "x").write_text("x")
        w.until(lambda: w.row("node_modules/") and w.row("node_modules/").count == before + 2)
        time.sleep(1.1)  # a file is counted once a second at most
        (root / "node_modules" / "p" / "x").unlink()
        w.until(lambda: w.row("node_modules/").count == before + 3)
    [left] = w.collector.coverage()["unwatched"]
    assert left["path"].endswith("d") and "UTF-8" in left["reason"]
    json.dumps(w.collector.coverage()).encode()
    # Once it is gone all is watched again.
    shutil.rmtree(os.fsencode(bad))
    w.until(lambda: w.collector.coverage()["unwatched"] == [])
    w.until(lambda: [e.tone for e in w.rows("gap")] == ["neutral"])
    (root / "last").write_text("x")
    w.until(lambda: w.row("last"))


@linux_only
def test_file_with_a_name_that_is_not_utf8(root, live):
    w = live(root)
    open(odd(root), "w").close()
    w.until(lambda: len(w.rows()) == 1)
    (root / "a").write_text("x")
    assert w.until(lambda: w.row("a")).op == "created"
    with open(odd(root), "w") as f:
        f.write("more")
    w.until(lambda: {e.op for e in w.rows()} >= {"created"} and len(w.all()) >= 3)
    assert w.rows("gap") == [] and w.collector.coverage()["unwatched"] == []


def test_listing_too_large_is_a_gap_not_a_crash(root, live, monkeypatch):
    monkeypatch.setattr(lf, "MAX_BASELINE", 20)
    for d in ("a", "b", "c"):
        (root / d).mkdir()
        for i in range(10):
            (root / d / str(i)).write_text("x")
    w = live(root)
    assert "starting list stopped" in gap(w, "limit").detail["evidence"]
    cover = w.collector.coverage()
    assert cover["files"] == 20 and cover["roots"][0]["complete"] is False
    for d in ("a", "b", "c"):
        (root / d / "0").write_text("longer")
    w.until(lambda: len({e.path for e in w.rows()}) == 3)
    assert {e.op for e in w.rows()} == {"edited"}
    assert any(e.detail["size_before"] is None for e in w.rows())  # existed, size unknown


def test_too_many_open_rows_is_a_gap(root, live, monkeypatch):
    monkeypatch.setattr(lf, "MAX_ROWS", 10)
    w = live(root)
    for i in range(30):
        (root / str(i)).write_text("x")
    w.until(lambda: len(w.rows()) == 30)
    assert "matched early" in gap(w, "overflow").detail["evidence"]
    assert len(w.collector._rows) <= 10


@posix_only
def test_links_out_of_the_root_are_not_followed(root, live, tmp_path):
    out = tmp_path / "outside"
    out.mkdir()
    (root / "src").mkdir()
    (root / "out").symlink_to(out)
    (root / "alias").symlink_to(root / "src")
    w = live(root)
    assert w.collector.coverage()["roots"][0]["links_out"] == 1
    (out / "x").write_text("x")
    (root / "src" / "a").write_text("x")
    w.until(lambda: w.rows())
    time.sleep(0.4)
    assert ops(w) == [("src/a", "created")]


@linux_only
def test_link_to_home_is_refused(root, live, tmp_path):
    (root / "h").symlink_to(tmp_path / "home")
    w = live(root, start=False)
    w.collector.start()
    assert "holds a link to" in gap(w, "unwatched").detail["evidence"]


# --- privacy and life cycle ------------------------------------------------------

_opened: list[str] = []
_recording = False


def _audit(name, args):
    if _recording and name == "open" and isinstance(args[0], (str, bytes)):
        _opened.append(os.fsdecode(args[0]))


def test_no_file_is_opened(root, live):
    global _recording
    (root / "old").write_text("x")
    sys.addaudithook(_audit)
    _recording = True
    try:
        w = live(root)
        subprocess.run([sys.executable, "-c", (
            "import os; open('new','w').write('x'); open('old','w').write('yy');"
            "open('t.tmp','w').write('x'); os.replace('t.tmp','t')")], cwd=root, check=True)
        w.until(lambda: len(w.rows()) == 3)
    finally:
        _recording = False
    real = os.path.realpath(root)
    assert [p for p in _opened if os.path.realpath(p).startswith(real + os.sep)] == []


def test_secrets_are_redacted_everywhere(root, live):
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    w = live(root)
    w.collector.on_actions("claude-code", [bash(
        f"curl -H 'Authorization: token {secret}' "
        "'https://b.s3.amazonaws.com/x?X-Amz-Signature=deadbeefdeadbeef'", cwd=root)])
    (root / f"{secret}.txt").write_text("x")
    w.until(lambda: any(e.match == "command" for e in w.rows()))
    text = json.dumps([e.to_dict() for e in w.all()])
    assert secret not in text and secret[4:30] not in text and "deadbeef" not in text


def test_coverage_is_redacted(root, live):
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (root / token).mkdir()
    w = live(root / token)
    assert token not in json.dumps(w.collector.coverage())
    w.collector._trees[os.path.realpath(root / token)]._unwatched("error", f"cannot {token}")
    got = w.collector.coverage()
    assert got["unwatched"] and token not in json.dumps(got)


def test_event_shape():
    e = Event("k", "t", "changed", "created", path="a\x1b[31m\nb",
              detail={"n": 3, "unknown": None, "long": "x" * 999})
    data = e.to_dict()
    assert list(data) == ["id", "key", "ts", "kind", "op", "path", "project", "agent", "session",
                          "match", "tone", "count", "detail", "location"]
    assert data["location"] is None
    assert "\x1b" not in data["path"] and "\n" not in data["path"]
    assert data["detail"]["n"] == 3
    assert data["detail"]["unknown"] is None  # kept: unknown is not "does not apply"
    assert len(data["detail"]["long"]) <= 200
    json.dumps(data)


def test_show_path(root, tmp_path):
    home = tmp_path / "home"
    assert show_path(str(root / "a" / "b"), str(root)) == "a/b"
    assert show_path(str(home / "x")) == "~/x"
    assert show_path(str(home) + "stead") == (str(home) + "stead").replace(os.sep, "/")


def test_location_is_the_full_path_on_every_row(live, root, tmp_path):
    shop = tmp_path / "home" / "work" / "shop-api"
    (shop / "src" / "api").mkdir(parents=True)
    (shop / "node_modules").mkdir()
    (shop / "gone.py").write_text("x")
    w = live(shop, tmp_path / "home")
    (shop / "src" / "api" / "users.py").write_text("x")
    (shop / "node_modules" / "a.js").write_text("x")
    (shop / "gone.py").unlink()
    w.until(lambda: len(w.rows()) == 3 and w.rows("gap"))
    assert {(e.path, e.location, e.project) for e in w.rows()} == {
        ("src/api/users.py", "~/work/shop-api/src/api/users.py", "shop-api"),
        ("node_modules/", "~/work/shop-api/node_modules/", "shop-api"),
        ("gone.py", "~/work/shop-api/gone.py", "shop-api")}
    assert [e.location for e in w.rows("gap")] == ["~"]
    assert str(tmp_path) not in json.dumps([e.to_dict() for e in w.events])


@pytest.mark.parametrize("old, new", [("d/a.txt", "d/b.txt"), ("d", "longer"), ("longer", "d")])
def test_rename_gives_the_old_location(live, root, tmp_path, old, new):
    shop = tmp_path / "home" / "shop"
    (shop / old).parent.mkdir(parents=True)
    old_file, new_file = (shop / old, shop / new) if old.endswith(".txt") else (
        shop / old / "f", shop / new / "f")
    old_file.parent.mkdir(exist_ok=True)
    old_file.write_text("x")
    w = live(shop)
    (shop / old).rename(shop / new)
    created = w.until(lambda: next(
        (e for e in w.rows() if e.op == "created" and "old_location" in e.detail), None))
    w.until(lambda: len(w.rows()) == 2)
    assert created.location == "~/shop/" + new_file.relative_to(shop).as_posix()
    assert created.detail["old_location"] == "~/shop/" + old_file.relative_to(shop).as_posix()
    gone = next(e for e in w.rows() if e.op == "deleted")
    assert gone.location == created.detail["old_location"]
    assert "old_location" not in gone.detail


def test_delete_and_a_new_file_is_not_a_rename(root, live):
    (root / "a.txt").write_text("one")
    w = live(root)
    (root / "a.txt").unlink()
    (root / "b.txt").write_text("two, longer")  # often gets the same inode
    w.until(lambda: len(w.rows()) == 2)
    time.sleep(0.5)
    assert not any("old_location" in e.detail for e in w.all())


def test_long_location_keeps_the_file_name(tmp_path, root):
    name = "n" * 200 + ".py"
    path = os.path.join(str(tmp_path / "home"), *["folder"] * 60, name)
    shown = show_location(path)
    assert len(shown) == PATH_LIMIT
    assert shown.startswith("~/folder/") and "…" in shown and shown.endswith("/" + name)
    event = Event("k", "t", "changed", "created", location=path, detail={"old_location": path})
    assert event.location.endswith("/" + name) and len(event.location) == PATH_LIMIT
    assert event.detail["old_location"].endswith("/" + name)


def test_location_hides_home_user_and_secrets(tmp_path, monkeypatch):
    real = tmp_path / "data" / "annexample"
    real.mkdir(parents=True)
    link = tmp_path / "home-link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        link = real  # Windows without the right to make links
    for home in (link, real):
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        assert show_location(str(real / "a.py")) == "~/a.py"
    other = os.path.join(os.path.abspath(os.sep), "media", "annexample", "disk", "x.py")
    assert show_location(other).endswith("/media/<user>/disk/x.py")
    coded = lf.Path(encode_path_for_claude(real) + "-app")
    assert show_location(str(real / ".claude" / "projects" / coded / "memory" / "m.md")) == (
        "~/.claude/projects/~-app/memory/m.md")
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    assert secret not in show_location(str(real / secret / "a.py"))
    deep = os.path.join(str(real), *["d" * 20] * 20, secret, "b" * 140 + ".py")
    assert secret[4:20] not in show_location(deep) and secret[-12:] not in show_location(deep)


def test_set_roots(root, live, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    w = live(root)
    w.collector.set_roots([other])
    w.until(lambda: [r["project"] for r in w.collector.coverage()["roots"]
                     if r["state"] == "watching"] == ["other"])
    (root / "a").write_text("x")
    (other / "b").write_text("x")
    w.until(lambda: w.row("b"))
    time.sleep(0.3)
    assert ops(w) == [("b", "created")]


def test_receiver_errors_do_not_stop_the_watch(root, live):
    w = live(root)
    add, fail = w.add, [True]

    def emit(event):
        if fail.pop() if fail else False:
            raise RuntimeError("receiver bug")
        add(event)

    w.collector._emit_fn = emit
    (root / "a").write_text("x")
    time.sleep(0.4)
    (root / "b").write_text("x")
    w.until(lambda: w.row("b"))


def test_stop_is_prompt_and_leaves_no_thread(root, live):
    w = live(root)
    (root / "a").write_text("x")
    w.until(lambda: w.rows())
    started = time.monotonic()
    w.collector.stop()
    assert time.monotonic() - started < 4
    assert not [t for t in threading.enumerate() if t.name.startswith("agentwatch-files")]
    w.collector.stop()  # again is fine
    w.collector.on_actions("claude-code", [bash(cwd=root)])
