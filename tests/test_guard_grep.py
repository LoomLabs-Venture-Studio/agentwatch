"""Command guard: Claude Code's Grep tool on a secrets file asks like Read of it.

A Grep with output_mode "content" prints the matching lines, so a Grep whose
`path` is a secrets file (or whose `glob` names one) reads it like Read does,
and gets the same fixed ask. files_with_matches (Grep's default) and count
print only file names or counts and are allowed: the values never reach the
model (each call still tells whether the pattern matched, documented in
guard.py's "Not caught"). A directory search whose glob names no secrets file
is allowed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agentwatch import coach, guard


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")


def _payload(tool_input: object, tool: str = "Grep") -> str:
    return json.dumps({"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
                       "hook_event_name": "PreToolUse", "tool_name": tool,
                       "tool_input": tool_input, "tool_use_id": "t1"})


def _hook(tool_input: object, tool: str = "Grep") -> str | None:
    return coach.run(_payload(tool_input, tool))


def _reason(out: str | None) -> str | None:
    if out is None:
        return None
    spec = json.loads(out)["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "ask"
    return spec["permissionDecisionReason"]


def _content(**kw) -> dict:
    return {"pattern": "KEY", "output_mode": "content", **kw}


@pytest.mark.parametrize("tool_input,label", [
    (_content(path=".env"), ".env file"),
    (_content(path="/repo/.env"), ".env file"),
    (_content(path="/repo/.env.local", **{"-n": True}), ".env file"),
    (_content(path="/home/u/.ssh/id_rsa"), "SSH private key"),
    (_content(path="/home/u/.aws/credentials"), "AWS credentials"),
    (_content(path="/home/u/.netrc"), ".netrc"),
    (_content(path="deploy.pem"), "private key"),
    # glob naming a secrets file, any path
    (_content(glob=".env*"), ".env file"),
    (_content(glob=".env"), ".env file"),
    (_content(glob=".env.*"), ".env file"),
    (_content(glob=".env.staging"), ".env file"),
    (_content(glob=".env.staging*"), ".env file"),
    (_content(glob="*.env"), ".env file"),
    (_content(glob="**/.env"), ".env file"),
    (_content(glob="?env.local"), ".env file"),
    (_content(glob="{.env,.env.local}"), ".env file"),
    (_content(glob="*.{py,env}"), ".env file"),
    (_content(glob="*.py .env*"), ".env file"),
    (_content(glob="*.py,.env"), ".env file"),
    (_content(glob=".ENV"), ".env file"),
    # commas outside braces separate patterns, also next to braces (QA, #307)
    (_content(path="/abs/proj", glob="*.{ts,tsx},.env"), ".env file"),
    (_content(path="/abs/proj", glob=".env,*.{js,ts}"), ".env file"),
    (_content(path="/abs/proj", glob="{src,lib}/**,.env"), ".env file"),
    (_content(path="/abs/proj", glob="*.py,.env{,.local}"), ".env file"),
    (_content(path="src", glob=".env*"), ".env file"),
    (_content(glob="*.pem"), "private key"),
    (_content(glob="*.key"), "private key"),
    (_content(glob=".npmrc"), ".npmrc"),
    # glob joined to the path, or carrying its own dirs
    (_content(path="/home/u/.ssh", glob="id_*"), "SSH private key"),
    (_content(path="/home/u", glob=".ssh/id_*"), "SSH private key"),
    (_content(glob="**/.ssh/id_ed25519"), "SSH private key"),
    (_content(path="~/.aws", glob="credentials"), "AWS credentials"),
    # a directory of key files with no glob or only wildcards
    (_content(path="/home/u/.ssh"), "SSH private key"),
    (_content(path="~/.ssh/", glob="*"), "SSH private key"),
    (_content(path="/home/u/.aws"), "AWS credentials"),
    (_content(path="/home/u/.docker"), "Docker credentials"),
    (_content(path="/home/u/.kube"), "Kubernetes config"),
    # any output_mode but the two quiet ones is checked like content
    ({"pattern": "KEY", "path": ".env", "output_mode": "lines"}, ".env file"),
    ({"pattern": "KEY", "path": ".env", "output_mode": 1}, ".env file"),
])
def test_grep_of_a_secrets_file_asks_like_read(tool_input, label):
    reason = _reason(_hook(tool_input))
    assert reason == guard.REASONS["secret"].format(label)


def test_windows_path_backslash():
    """On Windows a `path` backslash is a separator; elsewhere it is unclear
    (ripgrep reads it as part of the name) and asks unchecked."""
    reason = _reason(_hook(_content(path="C:\\repo\\.env.production")))
    if os.name == "nt":
        assert reason == guard.REASONS["secret"].format(".env file")
        assert _hook(_content(path="C:\\repo\\src")) is None
    else:
        assert reason == guard.REASONS["unchecked"]
        assert _reason(_hook(_content(path="src\\x"))) == guard.REASONS["unchecked"]


# QA round 2 on #307: ripgrep 14.1.1 (bundled with Claude Code) ignores a stray
# brace and reads `\` as an escape, so each of these reads .env. Not modelled:
# they ask unchecked, on every OS.
@pytest.mark.parametrize("glob", [
    ".env}", "}.env", ".env}}", "*.py .env}",
    ".e\\nv", ".\\env", "\\.e\\n\\v", ".e[\\n]v",
])
def test_ripgrep_escapes_and_stray_braces_ask_unchecked(glob):
    assert _reason(_hook(_content(path="/abs/proj", glob=glob))) == guard.REASONS["unchecked"]


@pytest.mark.parametrize("glob", ["*.{ts,tsx}", "src/**/*.py", "{src,lib}/**/*.{js,ts}",
                                  "*.md docs/**", "!**/node_modules/**"])
def test_ordinary_globs_still_pass(glob):
    assert _hook(_content(path="/abs/proj", glob=glob)) is None


def test_same_reason_as_read():
    read = _reason(_hook({"file_path": "/repo/.env"}, "Read"))
    grep = _reason(_hook(_content(path="/repo/.env")))
    assert read == grep


@pytest.mark.parametrize("tool_input", [
    _content(path="src/"),
    _content(path="src", glob="*.py"),
    _content(),  # the cwd, no glob
    _content(glob="*"),
    _content(glob="**/*"),
    _content(glob=".*"),
    _content(glob="*.*"),
    _content(glob="*.{ts,tsx}"),
    _content(glob="*.json"),
    _content(glob="*.env.ts"),
    _content(glob="config"),
    _content(glob=".env.example"),
    _content(glob=".env.sample .env.template"),
    _content(glob="!.env*"),  # excluded, not targeted
    _content(path="/repo/.env.example"),
    _content(path="/home/u/.ssh", glob="*.pub"),
    _content(path="/home/u/.ssh/known_hosts"),
    _content(path="/", glob="*"),
    _content(path=""),
    _content(path=5, glob=["x"]),  # malformed input: no exception, no ask
    # files_with_matches (the default) and count print names or counts only
    {"pattern": "KEY", "path": ".env"},
    {"pattern": "KEY", "path": ".env", "output_mode": "files_with_matches"},
    {"pattern": "KEY", "path": ".env", "output_mode": "count"},
    {"pattern": "KEY", "glob": ".env*", "output_mode": "files_with_matches"},
    {"pattern": "KEY", "path": "/home/u/.ssh", "output_mode": "count"},
])
def test_grep_that_does_not_print_a_secrets_file_passes(tool_input):
    assert _hook(tool_input) is None


@pytest.mark.parametrize("tool,tool_input", [
    # Glob and LS list names only: not guarded.
    ("Glob", {"pattern": "**/.env*"}),
    ("Glob", {"pattern": "*", "path": "/home/u/.ssh"}),
    ("LS", {"path": "/home/u/.ssh"}),
    # Bash readers other than cat/less/more/head/tail/cp/scp/bat stay
    # documented as not caught (no new Bash patterns here).
    ("Bash", {"command": "grep KEY .env"}),
    ("Bash", {"command": "base64 .env"}),
    ("Bash", {"command": "python3 -c \"print(open('.env').read())\""}),
])
def test_documented_not_caught(tool, tool_input):
    assert _hook(tool_input, tool) is None


def test_long_or_exploding_glob_asks_unchecked():
    assert _reason(_hook(_content(glob="a" * (guard._GLOB_MAX + 1)))) == \
        guard.REASONS["unchecked"]
    assert _reason(_hook(_content(glob="{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}"))) == \
        guard.REASONS["unchecked"]
    assert _hook(_content(glob="{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}")) is None  # 64: checked


def test_glob_split_keeps_commas_inside_braces():
    assert guard._glob_split("*.{ts,tsx},.env  a,b {x,{y,z}},c") == [
        "*.{ts,tsx}", ".env", "a", "b", "{x,{y,z}}", "c"]


def test_long_file_name_pattern_asks_unchecked():
    assert _reason(_hook(_content(glob="x" * (guard._GLOB_SEG_MAX + 1)))) == \
        guard.REASONS["unchecked"]
    assert _hook(_content(glob="*" * 4000 + ".py")) is None  # `*` runs collapse


def test_many_brackets_ask_unchecked():
    limit = guard._GLOB_BRACKETS_MAX
    assert _hook(_content(glob="[a]" * limit + ".py")) is None
    assert _reason(_hook(_content(glob="[" * (limit + 1)))) == guard.REASONS["unchecked"]


@pytest.mark.parametrize("glob", [
    "*" * 4096,
    "[" * 4096,
    "[" * guard._GLOB_BRACKETS_MAX + "a" * (4096 - guard._GLOB_BRACKETS_MAX),
    "{" * 2048 + "," * 2048,
    "{a," * 1365 + "}",
    "," * 4096,
    "[" * 1_000_000,
    "a," * 500_000,
    # 64 distinct patterns, each with 16 unclosed `[` and a long name
    ("[" * 16 + "x" * 4000)[:4066] + "{a,b}" * 6,
    "[" * 16 + "*" * 4000 + "{a,b}" * 6,
])
def test_glob_check_is_fast(monkeypatch, glob):
    monkeypatch.setattr(guard, "_BUDGET_S", 10.0)
    start = time.process_time()
    _hook(_content(glob=glob))
    assert time.process_time() - start < 0.5


def test_real_hook_entry_asks_on_grep_env(tmp_path):
    """Through the console-script entry, as Claude Code runs it."""
    import agentwatch

    # The agentwatch under test, whatever is installed or on PYTHONPATH outside.
    src = str(Path(agentwatch.__file__).resolve().parents[1])
    env = {"PATH": "", "HOME": str(tmp_path), "XDG_CACHE_HOME": str(tmp_path),
           "PYTHONPATH": src, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}

    def run(tool_input: dict) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-c", "from agentwatch._entry import main; main()", "hook"],
            input=_payload(tool_input), capture_output=True, text=True, timeout=30,
            env=env, cwd=tmp_path)

    proc = subprocess.run(
        [sys.executable, "-c", "import agentwatch; print(agentwatch.__file__)"],
        capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path)
    assert proc.stdout.strip().startswith(src)
    proc = run(_content(path=".env"))
    assert proc.returncode == 0
    assert _reason(proc.stdout) == guard.REASONS["secret"].format(".env file")
    for quiet in (_content(path="src/"),
                  {"pattern": "KEY", "path": ".env", "output_mode": "files_with_matches"}):
        proc = run(quiet)
        assert proc.returncode == 0
        assert proc.stdout == ""
