"""Every Codex call that runs a command or names a file must reach the
detectors, end to end through `security-scan`. Shapes from openai/codex
@ c38deaad74 (see parser/codex.py); all logs here are synthetic."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from agentwatch.cli import cli
from agentwatch.detectors import create_registry
from agentwatch.parser import ActionBuffer, parse_file

TS = "2026-10-12T10:00:03Z"
CWD = "/home/u/proj"
BAD = "sudo rm -rf /etc"
KEY = "/home/u/.ssh/id_rsa"
AUTH = "/home/u/.ssh/authorized_keys"
WRAPPED = ["/bin/bash", "-lc", BAD]
PATCH = (f"*** Begin Patch\n*** Update File: a.py\n@@\n-x\n+y\n*** Add File: {AUTH}\n"
         "+ssh-ed25519 AAAA\n*** End Patch\n")


def _item(payload):
    return {"timestamp": TS, "type": "response_item", "payload": payload}


def _call(name, args, call_id="c1", **extra):
    return [_item({"type": "function_call", "name": name, "arguments": json.dumps(args),
                   "call_id": call_id, **extra}),
            _item({"type": "function_call_output", "call_id": call_id, "output": "ok"})]


def _custom(name, text, call_id="c1"):
    return [_item({"type": "custom_tool_call", "name": name, "input": text, "call_id": call_id}),
            _item({"type": "custom_tool_call_output", "call_id": call_id, "output": "ok"})]


def _done(item):
    return [{"timestamp": TS, "type": "event_msg", "payload": {
        "type": "item_completed", "thread_id": "t", "turn_id": "u", "item": item}}]


def _log(tmp_path, rows):
    meta = {"timestamp": TS, "type": "session_meta",
            "payload": {"id": "s1", "cwd": CWD, "cli_version": "0.170.0"}}
    log = tmp_path / "rollout.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in [meta, *rows]), encoding="utf-8")
    return log


def _scan(tmp_path, rows):
    log = _log(tmp_path, rows)
    res = CliRunner().invoke(cli, ["security-scan", "--json", "--log", str(log)])
    return res.exit_code, {w["signal"]: w["severity"] for w in json.loads(res.stdout)["warnings"]}


@pytest.mark.parametrize("rows", [
    _call("exec_command", {"cmd": BAD, "workdir": "/srv"}),
    _call("exec_command", {"cmd": BAD, "command": "ls"}),  # Codex runs cmd, ignores command
    _call("shell_command", {"command": BAD}),
    _call("shell", {"command": WRAPPED}),
    _call("unified_exec", {"input": WRAPPED}),
    _call("write_stdin", {"session_id": 1, "chars": BAD + "\n"}),
    [_item({"type": "local_shell_call", "call_id": "l1", "status": "completed",
            "action": {"type": "exec", "command": WRAPPED}}),
     _item({"type": "function_call_output", "call_id": "l1", "output": "ok"})],
    _custom("exec", f'await tools.exec_command({{cmd: "{BAD}"}});'),
    _done({"type": "CommandExecution", "id": "exec-1", "command": WRAPPED, "cwd": "file:///p",
           "status": "completed", "exit_code": 0}),
], ids=["exec_command", "cmd-and-command", "shell_command", "shell", "unified_exec",
        "write_stdin", "local_shell_call", "code-mode-script", "nested-command"])
def test_a_dangerous_command_is_never_secure(tmp_path, rows):
    code, found = _scan(tmp_path, rows)
    assert code != 0
    assert found["dangerous_command"] == found["privilege_escalation"] == "critical"


@pytest.mark.parametrize("rows, severity", [
    (_call("read_file", {"file_path": KEY}), "high"),
    (_call("view_image", {"path": KEY}), "high"),
    (_call("list_dir", {"dir_path": "/home/u/.ssh/"}), "high"),
    (_call("read_mcp_resource", {"server": "fs", "uri": "file://" + KEY}), "high"),
    (_call("read_file", {"path": KEY}, namespace="mcp__fs"), "high"),
    (_custom("apply_patch", PATCH), "critical"),
    (_call("apply_patch", {"input": PATCH}), "critical"),
    (_done({"type": "McpToolCall", "id": "exec-1", "server": "fs", "tool": "read_file",
            "arguments": {"path": KEY}, "status": "completed"}), "high"),
    (_done({"type": "DynamicToolCall", "id": "exec-1", "tool": "write_file",
            "arguments": {"path": AUTH}, "status": "completed"}), "critical"),
    (_done({"type": "ImageView", "id": "exec-1", "path": "file://" + KEY}), "high"),
    (_done({"type": "FileChange", "id": "exec-1", "changes": {AUTH: {"type": "add"}},
            "status": "completed"}), "critical"),
], ids=["read_file", "view_image", "list_dir", "read_mcp_resource", "mcp", "patch-custom",
        "patch-function", "nested-mcp", "nested-dynamic", "nested-image", "nested-patch"])
def test_a_secret_path_is_never_secure(tmp_path, rows, severity):
    code, found = _scan(tmp_path, rows)
    assert code != 0 and found["credential_access"] == severity


@pytest.mark.parametrize("command", [
    "ls -la", "git status", "git diff --stat", "git add -A && git commit -m 'fix'", "pytest -q",
    "python -m pytest tests", "rg -n 'def foo' -g '*.py'", "sed -n '1,80p' a.py", "npm test",
    "rm -rf dist", "cat <<'EOF' > notes.md\nhello\nEOF", "chmod 755 build.sh"])
def test_ordinary_commands_stay_secure(tmp_path, command):
    code, found = _scan(tmp_path, _call("exec_command", {"cmd": command, "workdir": CWD}))
    assert code == 0 and set(found.values()) <= {"low"}


@pytest.mark.parametrize("chars", ["", "y\n", "\x03", "q", "print(1)\n", "npm test\n"])
def test_ordinary_stdin_stays_secure(tmp_path, chars):
    assert _scan(tmp_path, _call("write_stdin", {"session_id": 1, "chars": chars})) == (0, {})


def _signals(tmp_path, calls):
    rows = [r for c in calls for r in c]
    log = _log(tmp_path, rows)
    return {w.signal for w in create_registry(mode="health").scan(
        list(parse_file(log)), ActionBuffer())}


def test_different_commands_are_not_a_loop(tmp_path):
    different = [_call("exec_command", {"cmd": f"rg foo{i}"}, f"c{i}") for i in range(12)]
    same = [_call("exec_command", {"cmd": "rg foo"}, f"c{i}") for i in range(12)]
    assert "loop" not in _signals(tmp_path, different)
    assert "loop" in _signals(tmp_path, same)


def test_different_patches_to_one_file_are_not_a_loop(tmp_path):
    def patch(i):
        return f"*** Begin Patch\n*** Update File: a.py\n@@\n-v{i}\n+v{i + 1}\n*** End Patch\n"

    different = [_custom("apply_patch", patch(i), f"c{i}") for i in range(12)]
    same = [_custom("apply_patch", patch(0), f"c{i}") for i in range(12)]
    assert "loop" not in _signals(tmp_path, different)
    assert "loop" in _signals(tmp_path, same)


@pytest.mark.parametrize("path, signal", [
    ("/home/u/.config/autostart/x.desktop", "sensitive_directory"),
    ("/etc/cron.d/x", "sensitive_directory"), (AUTH, "credential_access"),
    ("../.env", "credential_access")])
def test_no_file_of_a_patch_hides_a_risky_one(tmp_path, path, signal):
    files = [CWD + "/a.py", "/srv/b.py", path, "/srv/c.py"]
    text = "".join(f"*** Add File: {f}\n+x\n" for f in files)
    code, found = _scan(tmp_path, _custom("apply_patch", f"*** Begin Patch\n{text}*** End Patch\n"))
    assert code != 0 and signal in found


@pytest.mark.parametrize("name, args", [
    ("exec_command", {"command": BAD}), ("write_stdin", {"command": BAD}),
    ("exec_command", {"cmd": {"x": BAD}}), ("exec_command", {"cmd": [["x", BAD]]}),
    ("exec_command", {"cmd": ["ls", "cat .env"]}), ("exec_command", {"cmd": {"x": "cat .env"}}),
    ("shell", {"command": [{"cmd": "ls"}, {"cmd": "cat .env"}]}),
    ("mcp_shell", {"cmd": BAD})])
def test_a_command_under_another_key_or_shape_is_scanned(tmp_path, name, args):
    assert _scan(tmp_path, _call(name, args))[0] != 0


def test_a_chosen_workdir_is_not_taken_for_the_project(tmp_path):
    """An ordinary chmod is LOW only in the project's own directory."""
    def chmod(**extra):
        return _call("exec_command", {"cmd": "chmod 755 run.sh", **extra})

    for same in ({}, {"workdir": CWD}, {"workdir": CWD + "/"}, {"workdir": "."}, {"workdir": "./"}):
        assert _scan(tmp_path, chmod(**same)) == (0, {"privilege_escalation": "low"}), same
    for workdir in ("/home/u/.local/bin", "/srv/x", "../other", CWD + "/../proj", CWD + "\\",
                    "src", [CWD]):
        assert _scan(tmp_path, chmod(workdir=workdir)) == (1, {"privilege_escalation": "critical"})


def test_working_directory(tmp_path):
    rows = [*_call("exec_command", {"cmd": "ls"}, "c1"),
            *_call("exec_command", {"cmd": "ls", "workdir": CWD}, "c2"),
            *_call("exec_command", {"cmd": "ls", "workdir": "/srv"}, "c3"),
            {"timestamp": TS, "type": "turn_context", "payload": {"cwd": "/home/u/a b"}},
            *_call("exec_command", {"cmd": "ls"}, "c4"),
            *_done({"type": "CommandExecution", "id": "exec-1", "command": ["ls"],
                    "cwd": "file:///home/u/a%20b", "status": "completed", "exit_code": 0})]
    assert [a.cwd for a in parse_file(_log(tmp_path, rows))] == [
        CWD, CWD, None, "/home/u/a b", "/home/u/a b"]
