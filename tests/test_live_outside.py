"""Changes outside an agent's project folder: which they are, and those that
only its log shows (live/logged.py, files.on_logged, hub.py)."""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone

import pytest
from live_world import SESSION, Log, World, live, until, watching

from agentwatch.live import files as files_module
from agentwatch.live.sent import read_line

OTHER = "77777777-1111-4222-8333-444444444444"
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX shell commands and links")


@pytest.fixture
def world(tmp_path, monkeypatch) -> World:
    w = World(tmp_path, monkeypatch)
    (w.home / "work" / "shared").mkdir()
    (w.home / ".bashrc").write_text("alias ll='ls -l'\n")
    # The world itself may be in a real temporary folder.
    monkeypatch.setattr(files_module, "temp_dirs", lambda: (str(w.home / "temp"),))
    return w


def rows(server) -> dict[str, dict]:
    """The newest row per shown location."""
    return {e["location"]: e for e in live(server)["events"] if e["kind"] == "changed"}


def write(world, path, text="x", log=None, tool="Write", result="ok", **more):
    log = log or world.log
    call = log.call(tool, file_path=path, content=text)
    time.sleep(0.02)
    path.write_text(text)
    time.sleep(0.02)
    log.result(call, result, **more)


def run(world, command, error=False, log=None):
    """A command that really runs in the project, as its log tells it."""
    log = log or world.log
    call = log.call("Bash", command=command)
    done = subprocess.run(["bash", "-c", command], cwd=world.project, capture_output=True,
                          text=True, env={**os.environ, "HOME": str(world.home)}, check=False)
    assert bool(done.returncode) == error, done.stderr
    text = f"Exit code {done.returncode}\n{done.stderr}" if error else done.stdout
    log.result(call, text, error=error)


# --- what a command names ---------------------------------------------------

@pytest.mark.parametrize("command, expect", [
    ("echo x > ~/a", {("~/a", "edited")}),
    ("echo x >> /etc/hosts 2>/dev/null", {("/etc/hosts", "edited")}),
    ("make &> out.txt", {("out.txt", "edited")}),
    ("make 2> err.txt >&2", {("err.txt", "edited")}),
    ("cat < in > out", {("out", "edited")}),
    ("(cd /x; make) > log", {("log", "edited")}),
    ("cat > f <<'E'\nrm -rf ~/b > c\nE", {("f", "edited")}),
    ("echo x | tee -a a b", {("a", "edited"), ("b", "edited")}),
    ("cp -r a b ~/d", {("~/d", "edited")}),
    ("cp -t ~/d a", {("~/d", "edited")}),
    ("install -m 644 a /usr/b", {("/usr/b", "edited")}),
    ("mv a ~/b", {("~/b", "edited"), ("a", "deleted")}),
    ("ln -s a ~/l", {("~/l", "edited")}),
    ("rm -rf ~/a b", {("~/a", "deleted"), ("b", "deleted")}),
    ("git rm x", {("x", "deleted")}),
    ("sed -i 's/a/b/' f g", {("f", "edited"), ("g", "edited")}),
    ("sed -i.bak -E 's/a/b/' f", {("f", "edited")}),
    ("sed -Ei 's/a/b/' f", {("f", "edited")}),
    ("sed -i -e 's/a/b/' f", {("f", "edited")}),
    ("sed -n 's/i/b/p' f", set()),
    ("sed 's/a/b/' -e i f", set()),
    ("perl -pi -e 's/a/b/' f", {("f", "edited")}),
    ("perl -e 'print 1' f", set()),
    ("dd if=/dev/zero of=/x bs=1", {("/x", "edited")}),
    ("truncate -s 0 f", {("f", "edited")}),
    ("touch -d yesterday f", {("f", "edited")}),
    ("chmod 600 f", {("f", "edited")}),
    ("curl -so ~/f https://x.example", {("~/f", "edited")}),
    ("curl https://x.example", set()),
    ("wget -qO- https://x.example", set()),
    ("wget -O f https://x.example", {("f", "edited")}),
    ("scp h.example:a/b.txt ~/d/", {("~/d/", "edited")}),
    ("scp a h.example:b", set()),
    ("rsync -n a/ b/", set()),
    ("bash -c 'echo x > ~/n'", {("~/n", "edited")}),
    ("sudo tee /etc/x < y", {("/etc/x", "edited")}),
    ("echo x > $FILE; cp a $DIR/b; rm *.py", set()),
    ("echo 'x > y'", set()),
    ("ls > /dev/null", set()),
    ("echo \"$(cat a > b)\"", {("b", "edited")}),
])
def test_the_files_a_command_changes(command, expect):
    assert {(c.target.word, c.target.op) for c in read_line(command).changed} == expect


def test_where_a_command_was_when_it_wrote():
    def bases(command):
        return [(c.target.word, c.base, c.own_exit) for c in read_line(command).changed]
    assert bases("cd /x && echo a > f") == [("f", "/x", True)]
    assert bases("cd \"$D\" && echo a > f") == [("f", None, True)]
    assert bases("(cd /x; make) > f")[0][:2] == ("f", None)
    assert bases("cp a /b; true") == [("/b", ".", False)]


# --- inside or outside ------------------------------------------------------

def test_outside_the_project_in_a_watched_folder(world):
    """~/.claude is watched, and is not the project."""
    notes = world.home / ".claude" / "notes.md"
    with world.serve() as server:
        watching(server)
        write(world, world.project / "a.py")
        write(world, notes)
        got = until(lambda: (r := rows(server)) and len(r) == 2
                    and all(e["match"] == "tool" for e in r.values()) and r)
        assert got, rows(server)
    inside, out = got["~/work/shop-api/a.py"], got["~/.claude/notes.md"]
    assert (inside["outside_project"], inside["tone"]) == (False, "ok")
    assert (out["outside_project"], out["tone"]) == (True, "warn")


def test_a_folder_whose_name_starts_like_the_project(world):
    near = world.home / "work" / "shop-api2"
    near.mkdir()
    with world.serve() as server:
        watching(server)
        write(world, near / "a.py")
        e = until(lambda: rows(server).get("~/work/shop-api2/a.py"))
    assert (e["outside_project"], e["match"], e["tone"]) == (True, "log", "warn")


@posix
def test_links_and_dots_do_not_hide_an_outside_change(world):
    shared = world.home / "work" / "shared"
    (world.project / "link").symlink_to(shared)
    (shared / "b.txt").write_text("b")
    (world.project / "file").symlink_to(shared / "b.txt")
    with world.serve() as server:
        watching(server)
        write(world, world.project / "link" / "a.txt")
        write(world, world.project / "file")
        write(world, world.project / ".." / "shared" / "c.txt")
        got = until(lambda: (r := rows(server)).keys() >= {
            f"~/work/shared/{n}.txt" for n in "abc"} and r)
        assert got, rows(server)
    for n in "abc":
        assert got[f"~/work/shared/{n}.txt"]["outside_project"] is True
    assert not any("link" in k or ".." in k for k in got)


@posix
def test_a_project_opened_through_a_link(world):
    door = world.home / "door"
    door.symlink_to(world.project)
    world.log.cwd = door
    world.agents = [world.agent(world.log.path, working_directory=door)]
    with world.serve() as server:
        watching(server)
        write(world, door / "a.py")
        e = until(lambda: (e := rows(server).get("~/work/shop-api/a.py"))
                  and e["match"] == "tool" and e)
        folders = live(server)["coverage"]["projects"]
    assert e and e["outside_project"] is False
    assert folders == [{"agent": "claude-code", "session": SESSION,
                        "folder": "~/work/shop-api"}]


def test_two_sessions_in_different_projects(world):
    site = world.home / "work" / "website"
    site.mkdir()
    second = Log(world.log.path.with_name(f"{OTHER}.jsonl"), site, OTHER)
    world.agents.append(world.agent(second.path, pid=4102, session_id=OTHER,
                                    working_directory=site))
    with world.serve() as server:
        watching(server, 3)
        write(world, site / "one.py")  # the first session, in the second's project
        write(world, site / "two.py", log=second)
        (site / "nobody.py").write_text("x")
        got = until(lambda: (r := rows(server)) and len(r) == 3 and not any(
            e["match"] == "pending" for e in r.values()) and r)
        folders = {p["session"]: p["folder"] for p in live(server)["coverage"]["projects"]}
    assert folders == {SESSION: "~/work/shop-api", OTHER: "~/work/website"}
    one, two, nobody = (got[f"~/work/website/{n}.py"] for n in ("one", "two", "nobody"))
    assert (one["session"], one["outside_project"], one["tone"]) == (SESSION, True, "warn")
    assert (two["session"], two["outside_project"], two["tone"]) == (OTHER, False, "ok")
    assert (nobody["agent"], nobody["outside_project"]) == (None, False)


def test_the_logs_folder_counts_before_the_processs(world):
    world.agents = [world.agent(world.log.path, working_directory=world.home / "work" / "shared")]
    world.log.both("Read", "x", file_path=world.project / "a")
    with world.serve() as server:
        watching(server)
        write(world, world.home / "work" / "shared" / "a.py")
        e = until(lambda: (e := rows(server).get("~/work/shared/a.py")) and e["match"] == "tool"
                  and e)
        assert [p["folder"] for p in live(server)["coverage"]["projects"]] == ["~/work/shop-api"]
    assert (e["outside_project"], e["tone"]) == (True, "warn")


def test_a_change_of_nobody_outside_every_project(world):
    with world.serve() as server:
        watching(server)
        (world.home / ".claude" / "x.md").write_text("x")
        e = until(lambda: (e := rows(server).get("~/.claude/x.md")) and e["match"] == "none" and e)
        assert (e["agent"], e["outside_project"], e["tone"]) == (None, True, "warn")


def test_unknown_folders_are_null():
    c = files_module.FileCollector([], lambda e: None)
    v, none = files_module.m.Verdict("tool", "codex", "s"), files_module.m.NONE
    assert c._outside_project("/a/b", v) is None  # nobody said
    c.set_projects({("codex", "s"): None, ("codex", "t"): "/a"}, [None, "/a"])
    assert c._outside_project("/a/b", v) is None
    assert c._outside_project("/a/b", none) is False
    assert c._outside_project("/c/b", none) is None  # it may be in the unknown one
    c.set_projects({("codex", "s"): "/a"}, ["/a"])
    assert c._outside_project("/c/b", none) is True and c._outside_project("/c/b", v) is True


# --- known from the log only ------------------------------------------------

@posix
def test_outside_changes_from_the_log(world):
    shared, home = world.home / "work" / "shared", world.home
    for name in ("old.txt", "gone.txt"):
        (shared / name).write_text("x\n")
    (world.project / "x.txt").write_text("x")
    (world.project / "m.txt").write_text("m")
    with world.serve() as server:
        watching(server)
        write(world, home / ".profile", result="File created successfully at: .profile")
        run(world, "echo 'export A=1' >> ~/.bashrc")
        run(world, f"cp x.txt {shared}/")
        run(world, f"mv m.txt {shared}/moved.txt")
        run(world, f"sed -i 's/x/y/' {shared}/old.txt && rm {shared}/gone.txt")
        want = {"~/.profile": "created", "~/.bashrc": "edited", "~/work/shared/x.txt": "edited",
                "~/work/shared/moved.txt": "edited", "~/work/shared/old.txt": "edited",
                "~/work/shared/gone.txt": "deleted"}
        got = until(lambda: (r := rows(server)).keys() >= want.keys() and r)
        assert got, rows(server).keys()
        time.sleep(2.5)  # the files are looked at now: that adds no second row
        state = live(server)
    events = [e for e in state["events"] if e["kind"] == "changed"]
    for place, op in want.items():
        mine = [e for e in events if e["location"] == place]
        assert [(e["op"], e["match"], e["agent"], e["session"], e["outside_project"], e["tone"],
                 e["project"]) for e in mine] == [
            (op, "log", "claude-code", SESSION, True, "warn", "shop-api")], place
        assert "did not see this change on disk" in mine[0]["detail"]["evidence"]
        assert not {"size_before", "size_after"} & mine[0]["detail"].keys()
    assert got["~/work/shared/moved.txt"]["detail"]["old_location"] == "~/work/shop-api/m.txt"
    assert state["totals"]["unexplained"] == 0
    assert state["totals"]["changed"] == len(events) == len(want) + 1  # and m.txt's delete


@posix
def test_a_new_link_is_the_change_not_what_it_points_to(world):
    """The links lead into the project, or to a folder that holds its own name."""
    shared, home = world.home / "work" / "shared", world.home
    (world.project / "x.txt").write_text("x")
    (world.project / world.project.name).mkdir()
    (world.project / "inner").symlink_to(world.project / "x.txt")
    with world.serve() as server:
        watching(server)
        run(world, "ln -s ~/work/shop-api/x.txt ~/l")
        run(world, "ln -s ~/work/shop-api ~/d")
        run(world, "ln -s ~/work/shop-api/x.txt ~/work/shared/")
        run(world, f"mv inner {shared}/inner")
        want = {"~/l", "~/d", "~/work/shared/x.txt", "~/work/shared/inner"}
        got = until(lambda: (r := rows(server)).keys() >= want and r)
        assert got, rows(server).keys()
    assert (home / "l").is_symlink() and (shared / "inner").is_symlink()
    assert got.keys() == want | {"~/work/shop-api/inner"}
    for place in want:
        assert (got[place]["match"], got[place]["outside_project"]) == ("log", True)
    assert got["~/work/shared/inner"]["detail"]["old_location"] == "~/work/shop-api/inner"


def test_the_time_is_the_logs(world):
    at = (datetime.now(timezone.utc) + timedelta(seconds=40)).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")
    with world.serve() as server:
        watching(server)
        world.log.both("Write", at=at, file_path=world.home / ".bashrc", content="x")
        e = until(lambda: rows(server).get("~/.bashrc"))
    assert e["ts"] == at


def test_a_call_that_failed_or_runs_is_no_change(world):
    shared = world.home / "work" / "shared"
    with world.serve() as server:
        watching(server)
        call = world.log.call("Write", file_path=shared / "failed.txt")
        world.log.result(call, "Permission denied", error=True)
        call = world.log.call("Bash", command=f"cp nothing {shared}/none.txt")
        world.log.result(call, "Exit code 1\ncp: cannot stat", error=True)
        running = world.log.call("Write", file_path=shared / "running.txt")
        world.log.call("Bash", command=f"echo x > {shared}/open.txt")
        # It succeeded as a whole, but this part of it did not.
        world.log.both("Bash", "done", command=f"cp nothing {shared}/unsure.txt; echo done")
        world.log.both("Bash", "", command=f"true || rm {world.home}/.bashrc")
        world.log.both("Bash", "rm: cannot remove 'never.txt': No such file or directory\ndone",
                       command=f"cd {shared}; rm never.txt; rm {shared}/never.txt; echo done")
        world.log.both("Read", "x", file_path=shared / "end")  # the last one: all were read
        assert until(lambda: live(server)["totals"]["read"] == 1)
        time.sleep(0.3)
        assert rows(server) == {}
        world.log.result(running)
        assert until(lambda: list(rows(server)) == ["~/work/shared/running.txt"])


@posix
def test_a_part_the_log_does_not_prove_is_checked_on_disk(world):
    with world.serve() as server:
        watching(server)
        run(world, "echo x >> ~/.bashrc; echo done")
        e = until(lambda: rows(server).get("~/.bashrc"))
    assert e["match"] == "log" and "not whether this part" in e["detail"]["evidence"]


def test_disk_and_log_give_one_row(world):
    """After the first change the file is looked at, so the second is seen on
    disk too, before or after its log record; the third is nobody's."""
    target = world.home / ".bashrc"
    with world.serve() as server:
        watching(server)
        write(world, target, "one")
        assert until(lambda: rows(server).get("~/.bashrc"))
        assert live(server)["coverage"]["files"]["outside"] == 1

        def mine():
            return sorted((e for e in live(server)["events"] if e["location"] == "~/.bashrc"),
                          key=lambda e: int(e["key"].removeprefix("file-")))
        time.sleep(1.5)  # past the slack of the first call
        target.write_text("two and more")
        at = datetime.now(timezone.utc).isoformat()
        assert until(lambda: len(mine()) == 2)
        assert mine()[1]["match"] == "pending"
        world.log.both("Write", at=at, file_path=target)  # the log is late
        assert until(lambda: mine()[1]["match"] == "tool")
        write(world, target, "three")  # the log is first, or at the same time
        assert until(lambda: len(mine()) == 3)
        time.sleep(2.2)
        got = mine()
        assert [e["match"] for e in got[:2]] == ["log", "tool"] and len(got) == 3
        assert got[1]["detail"]["size_after"] == 12 and got[1]["tone"] == "warn"
        target.write_text("by something else")
        assert until(lambda: len(mine()) == 4 and mine()[3]["match"] == "none")
        last = mine()[3]
        assert (last["agent"], last["outside_project"], last["project"]) == (None, True, None)


@posix
def test_a_command_explains_an_outside_change_seen_on_disk(world):
    target = world.home / ".bashrc"
    with world.serve() as server:
        watching(server)
        write(world, target, "one")
        assert until(lambda: rows(server).get("~/.bashrc"))
        time.sleep(1.5)  # past the slack of the first call
        call = world.log.call("Bash", command="sed -i s/one/two/ ~/.bashrc && sleep 9")
        target.write_text("two")
        assert until(lambda: len([e for e in live(server)["events"]
                                  if e["location"] == "~/.bashrc"]) == 2)
        world.log.result(call, "")
        e = until(lambda: (e := rows(server)["~/.bashrc"])["match"] in ("tool", "command") and e)
        assert e and e["detail"]["command"].startswith("sed -i")
        assert live(server)["totals"]["unexplained"] == 0


def test_temporary_folders_are_outside_but_no_warning(world):
    temp = world.home / "temp"
    temp.mkdir()
    with world.serve() as server:
        watching(server)
        write(world, temp / "a.txt")
        e = until(lambda: rows(server).get("~/temp/a.txt"))
        assert (e["outside_project"], e["tone"]) == (True, "ok")
        assert live(server)["coverage"]["files"]["outside"] == 0  # not looked at either


def test_real_temporary_folders(monkeypatch, tmp_path):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    assert os.path.realpath(tmp_path) in files_module.temp_dirs()
    monkeypatch.setenv("TMPDIR", os.path.expanduser("~"))
    assert os.path.realpath(os.path.expanduser("~")) not in files_module.temp_dirs()


def test_what_is_looked_at_outside_is_bounded(world, monkeypatch):
    monkeypatch.setattr(files_module, "MAX_OUTSIDE", 5)
    shared = world.home / "work" / "shared"
    with world.serve() as server:
        watching(server)
        for i in range(12):
            write(world, shared / f"{i}.txt")
        assert until(lambda: len(rows(server)) == 12)
        assert live(server)["coverage"]["files"]["outside"] == 5


def test_an_outside_change_before_the_start_gives_no_row(world):
    world.log.both("Write", at="2026-01-02T03:04:05.000Z", file_path=world.home / ".bashrc")
    with world.serve() as server:
        watching(server)
        until(lambda: live(server)["coverage"]["logs"])
        time.sleep(0.5)
        assert rows(server) == {}


def test_no_secret_in_an_outside_row(world):
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    with world.serve() as server:
        watching(server)
        write(world, world.home / "work" / "shared" / f"{secret}.txt")
        assert until(lambda: rows(server))
        assert "a1B2c3D4" not in json.dumps(live(server))
