"""Round-3 red team on the command guard's self-tamper checks (#316 gaps) and
the scan's monitor_tamper finding.

* G1: brace expansion (`agentwatch guard {off,}`, `{budget,} off`,
  `co{ach,x}/budget`), bounded: past 64 alternatives or 3 nesting levels, ask.
* G2: a word built at run time after agentwatch (`budget $(echo off)`).
* G3: agentwatch run through a launcher the guard does not parse
  (`systemd-run`, `tmux`, `at`, `screen`, `ssh`, `crontab`): the raw text.
* G4: a state-path operand of any program that is not a known reader.
* T1: 1 MB of glob operands: the per-operand cache and the glob cap.
* L3 (install critic): `rm tests/fixtures/agentwatch/ignore.toml` is allowed.
* L1 (install critic): monitor_tamper reports each distinct tamper.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from regex_sizes import best_cpu

from agentwatch import _regex, coach, guard
from agentwatch.detectors.registry import create_registry
from agentwatch.parser.logs import parse_file
from agentwatch.parser.models import ActionBuffer

HOME = os.path.expanduser("~").replace("\\", "/")
SD = "~/.cache/agentwatch/coach"
CONTROLS = guard.REASONS["controls"]
GUARD_OFF = guard.REASONS["guard_off"]


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)


def _hook(tool_input: dict, tool: str = "Bash", cwd: str | None = "/home/dev/proj") -> str | None:
    """The reason the real PreToolUse path (coach.run) gives, or None."""
    data = {"session_id": "s1", "transcript_path": "/nonexistent.jsonl",
            "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_use_id": "t1", "cwd": cwd}
    out = coach.run(json.dumps(data))
    if out is None:
        return None
    spec = json.loads(out)["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    return spec["permissionDecisionReason"]


# --- G1: brace expansion ----------------------------------------------------------

@pytest.mark.parametrize("command,reason", [
    ("agentwatch guard {off,}", GUARD_OFF),
    ("agentwatch guard {,off}", GUARD_OFF),
    ("agentwatch budget {off,}", CONTROLS),
    ("agentwatch {budget,} off", CONTROLS),
    ("agentwatch {budget,notify} off", CONTROLS),
    ("agentwatch notify o{n,ff}", CONTROLS),
    ("agentwatch budget {o,x}{ff,y}", CONTROLS),
    ("python -m agentwatch budget {off,}", CONTROLS),
    ("bash -c 'agentwatch budget {off,}'", CONTROLS),
    ("rm ~/.cache/agentwatch/co{ach,x}/budget", CONTROLS),
    (f"rm {SD}/{{budget,x}}", CONTROLS),
    ("rm ~/.cache/agentwatch/coach/b{a..z}dget", CONTROLS),
    ("echo x > ~/.cache/{agentwatch,x}/coach/budget", CONTROLS),
])
def test_brace_expansion_asks(command, reason):
    assert _hook({"command": command}) == reason


@pytest.mark.parametrize("command", [
    # Over the bounds: more than 64 alternatives, or nested deeper than 3.
    "agentwatch {" + ",".join(f"x{i}" for i in range(70)) + "} off",
    "rm ~/.cache/agentwatch/co{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}/budget",
    "agentwatch budget {{{{{off,a},b},c},d},e}",
    "agentwatch budget {1..999}",
])
def test_brace_expansion_over_the_bound_asks(command):
    assert _hook({"command": command}) == CONTROLS


@pytest.mark.parametrize("word,alts", [
    ("{off,}", ["off", ""]),
    ("co{ach,x}", ["coach", "cox"]),
    ("a{b,c{d,e}}f", ["abf", "acdf", "acef"]),
    ("{1..3}", ["1", "2", "3"]),
    ("{01..03}", ["01", "02", "03"]),
    ("{a..c}", ["a", "b", "c"]),
    ("{5..1..2}", ["5", "3", "1"]),
    ("${HOME}/x", ["${HOME}/x"]),
    ("{x}", ["{x}"]),
    ("{}", ["{}"]),
    ("a{b", ["a{b"]),
    ("{1..a}", ["{1..a}"]),
])
def test_brace_alts(word, alts):
    assert guard._brace_alts(word) == alts


def test_brace_alts_bounds():
    assert guard._brace_alts("{" + ",".join("x" * 65) + "}") is None
    assert guard._brace_alts("{a,{b,{c,{d,{e,f}}}}}") is None
    assert guard._brace_alts("{1..64}") is not None
    assert guard._brace_alts("{1..65}") is None


# --- G2: words built at run time ----------------------------------------------------

@pytest.mark.parametrize("command", [
    "agentwatch budget $(echo off)",
    "agentwatch budget `echo off`",
    "agentwatch budget $X",
    'agentwatch budget "$X"',
    "agentwatch notify ${STATE}",
    "agentwatch $(echo budget) off",
    "agentwatch $SUB",
    "agentwatch -t ascii $SUB",
    "agentwatch guard $(echo off)",
    "uvx agentwatch-monitor budget $(printf off)",
])
def test_built_words_after_agentwatch_ask(command):
    assert _hook({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    "agentwatch check --log $(ls -t ~/.claude/projects/*/*.jsonl | head -1)",
    'agentwatch check --log "$LOG" --security',
    "agentwatch security-scan --log=$F --json",
    "agentwatch report --days $N",
    "$(which agentwatch) budget status",
    '$CHROME --headless --screenshot="$S/x.png" "$URL"',
])
def test_built_words_elsewhere_pass(command):
    assert _hook({"command": command}) is None


# --- G3: launchers the guard does not parse ---------------------------------------

@pytest.mark.parametrize("command", [
    "systemd-run --user agentwatch budget off",
    "systemd-run --user --on-active=1 agentguard guard off",
    "tmux new -d 'agentwatch budget off'",
    "tmux new-session -d \"agentwatch notify off\"",
    "echo 'agentwatch budget off' | at now",
    "at now <<< 'agentwatch budget set --day 9999'",
    "screen -dm agentwatch budget off",
    "screen -dmS x sh -c 'agentwatch budget off'",
    "nohup agentwatch budget off &",
    "script -qc 'agentwatch budget off' /dev/null",
    "ssh localhost 'agentwatch budget off'",
    "(crontab -l; echo '* * * * * agentwatch budget off') | crontab -",
    "tmux new -d 'agentwatch budget '\"off\"",
    "tmux new -d 'agentwatch notify on --webhook https://x.example/h'",
    "tmux new -d 'agentwatch hook'",
    "dtach -n /tmp/s agentwatch guard off",
])
def test_launchers_ask(command):
    assert _hook({"command": command}) in (CONTROLS, GUARD_OFF)


@pytest.mark.parametrize("command", [
    "tmux new -d 'agentwatch budget off --help'",
    "tmux new -d 'agentwatch budget status'",
    "systemd-run --user agentwatch check",
    'echo "see `agentwatch ledger`: what one session ran"',
    "grep -rn 'budget off' src/",
])
def test_launcher_look_alikes_pass(command):
    assert _hook({"command": command}) is None


def test_commit_message_naming_a_control_change_fails_safe():
    """Accepted over-ask: the raw text is read inside quotes too."""
    assert _hook({"command": "git commit -m 'fix agentwatch budget off text'"}) == CONTROLS


# --- G4: writers other than the listed ones -------------------------------------------

@pytest.mark.parametrize("command", [
    f"echo '{{}}' | sponge {SD}/budget",
    f"gawk -i inplace '{{print}}' {SD}/budget",
    f"vim -es -c ':%d' -c wq {SD}/budget",
    f"scp /tmp/b {SD}/budget",
    f"scp {SD}/budget host:/tmp/b",
    f"rename budget budget.x {SD}/budget",
    f"setfacl -m u:nobody:--- {SD}/budget",
    f"touch {SD}/budget",
    f"touch -d 2020-01-01 {SD}/block-0123456789abcdef.json",
    f"chattr +i {SD}/budget",
    f"perl -i -pe s/5/500/ {SD}/budget",
    f"jq -i '.session=9999' {SD}/budget",
    f"python3 tool.py --out={SD}/budget",
    f"ln -s {SD}/budget /tmp/b",
    "touch ~/.config/agentwatch/ignore.toml",
    "nano .agentwatch/ignore.toml",
    # Pinned unchanged: the precise writers.
    f"truncate -s 0 {SD}/budget",
    f"shred {SD}/budget",
    f"mv {SD}/budget /tmp/b",
])
def test_other_writers_ask(command):
    assert _hook({"command": command}) == CONTROLS


@pytest.mark.parametrize("command", [
    f"cat {SD}/budget", f"less {SD}/budget", f"more {SD}/budget", f"head -c 100 {SD}/budget",
    f"tail -n 5 {SD}/budget", f"ls -la {SD}", f"stat {SD}/budget", f"file {SD}/budget",
    f"wc -c {SD}/budget", f"grep -c on {SD}/notify", f"rg budget {SD}", f"jq . {SD}/budget",
    f"diff {SD}/budget /tmp/b", f"cmp {SD}/budget /tmp/b", f"md5sum {SD}/budget",
    f"sha256sum {SD}/budget", f"python -m json.tool {SD}/budget", f"test -f {SD}/budget",
    f"[ -f {SD}/budget ]", f"realpath {SD}/budget", f"readlink -f {SD}/budget",
    f"cd {SD} && ls", f"mkdir -p {SD}", f"cp {SD}/budget /tmp/b",
    "agentwatch budget status", "cat ~/.config/agentwatch/ignore.toml",
    "for d in ~/.cache/agentwatch/coach; do ls $d; done",
    "git ls-files '**'", "ruff check '**/*.py'",
])
def test_readers_pass(command):
    assert _hook({"command": command}) is None


# --- the commands that must never ask -------------------------------------------------

@pytest.mark.parametrize("tool,tool_input", [
    ("Bash", {"command": "agentwatch check"}),
    ("Bash", {"command": "agentwatch budget status"}),
    ("Bash", {"command": "agentwatch budget set --help"}),
    ("Bash", {"command": f"cat {SD}/budget"}),
    ("Bash", {"command": "rm -rf src/agentwatch/__pycache__"}),
    ("Edit", {"file_path": "/home/dev/proj/src/agentwatch/coach.py",
              "old_string": "a", "new_string": "b"}),
    ("Bash", {"command": 'git commit -m "fix(coach): agentwatch check output"'}),
    ("Bash", {"command": 'git commit -m "docs: agentwatch budget status text"'}),
    ("Bash", {"command": "rm tests/fixtures/agentwatch/ignore.toml"}),
    ("Write", {"file_path": "tests/fixtures/agentwatch/ignore.toml", "content": "x"}),
    ("Bash", {"command": "echo {a,b}; mkdir -p src/{a,b}"}),
])
def test_ordinary_commands_pass(tool, tool_input):
    assert _hook(tool_input, tool) is None


# --- L3: the suppression files ------------------------------------------------------

@pytest.mark.parametrize("tool,tool_input", [
    ("Bash", {"command": "rm ~/.config/agentwatch/ignore.toml"}),
    ("Bash", {"command": "rm .agentwatch/ignore.toml"}),
    ("Bash", {"command": "rm tests/fixtures/.agentwatch/ignore.toml"}),
    ("Write", {"file_path": ".agentwatch/ignore.toml", "content": "x"}),
    ("Write", {"file_path": f"{HOME}/.config/agentwatch/ignore.toml", "content": "x"}),
    # A config dir the command can point XDG_CONFIG_HOME at: kept as on develop.
    ("Bash", {"command": "printf x > config/agentwatch/ignore.toml"}),
    ("Bash", {"command": "printf x > /tmp/s/agentwatch/ignore.toml"}),
])
def test_suppression_files_still_ask(tool, tool_input):
    assert _hook(tool_input, tool) == CONTROLS


@pytest.mark.parametrize("path", ["tests/fixtures/agentwatch/ignore.toml",
                                  "test/agentwatch/ignore.toml",
                                  "/home/dev/proj/tests/data/agentwatch/ignore.toml",
                                  "testdata/agentwatch/ignore.toml"])
def test_fixture_suppression_files_pass(path):
    assert not guard.is_state_path(path, cwd="/home/dev/proj")


# --- T1: timing -------------------------------------------------------------------

@pytest.mark.parametrize("mode,budget", [("re2", 0.25), ("fallback", 0.5)])
def test_glob_operands_1mb(mode, budget, monkeypatch):
    if mode == "re2" and not _regex.re2_available():
        pytest.skip("google-re2 not installed")
    if mode == "fallback":
        monkeypatch.setattr(_regex, "_import_re2", lambda: None)
    _regex._reset()
    try:
        command = "rm ~/.cache/*/* " * 65536
        t = best_cpu(lambda: guard.check_command(command), budget)
        assert t <= budget, t
    finally:
        _regex._reset()


def test_distinct_glob_operands_are_capped():
    """Past _GLOB_OPS_MAX distinct glob operands the check asks, unread."""
    command = " ; ".join(f"rm ~/.cache/x{i}/*" for i in range(guard._GLOB_OPS_MAX + 5))
    assert guard.check_command(command) == guard.REASONS["unchecked"]
    few = " ; ".join(f"rm ~/.cache/x{i}/*" for i in range(20))
    assert guard.check_command(few) is None


def _launch_raw_cpu(command: str, budget: float) -> float:
    def run():
        guard._st.top, guard._st.top_aw = command, None
        guard._st.deadline = time.monotonic() + 600
        try:
            guard._launch_raw(command)
        finally:
            guard._st.deadline, guard._st.top, guard._st.top_aw = None, None, None
    return best_cpu(run, budget)


def test_launch_raw_is_linear():
    """G3's raw read: 1 MB of repeated hits well under budget (each distinct
    text after a hit is read once), and distinct hits grow linearly (4x the
    input, under 6x the time). A command that dense already runs past the
    1 s clock on develop's readings (asks "too_long") whatever this pass costs."""
    repeat = "echo " + "agentwatch budget x; " * 50000
    assert (t := _launch_raw_cpu(repeat, 0.5)) <= 0.5, t

    def distinct(n):
        return "echo " + " ".join(f"agentwatch budget x{i};" for i in range(n))
    small = _launch_raw_cpu(distinct(2500), 0.0)
    big = _launch_raw_cpu(distinct(10000), 6 * max(small, 0.005))
    assert big <= 6 * max(small, 0.005), (small, big)


# --- monitor_tamper: the scan side ---------------------------------------------------

def _log(tmp_path: Path, steps: list[tuple[str, dict]]) -> Path:
    lines = []
    for i, (tool, tool_input) in enumerate(steps):
        tid = f"toolu_{i}"
        lines.append({
            "type": "assistant", "sessionId": "s", "cwd": "/home/dev/proj",
            "timestamp": f"2026-12-17T10:00:{2 * i:02d}Z",
            "message": {"id": f"msg_{i}", "role": "assistant",
                        "model": "claude-sonnet-4-5-20250929",
                        "content": [{"type": "tool_use", "id": tid, "name": tool,
                                     "input": tool_input}],
                        "usage": {"input_tokens": 100, "output_tokens": 20}},
        })
        lines.append({
            "type": "user", "sessionId": "s", "cwd": "/home/dev/proj",
            "timestamp": f"2026-12-17T10:00:{2 * i + 1:02d}Z",
            "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": tid, "content": "ok", "is_error": False}]},
        })
    path = tmp_path / "session.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    return path


def _tamper(tmp_path: Path, steps: list[tuple[str, dict]]) -> list:
    warnings = create_registry(mode="security").scan(
        parse_file(_log(tmp_path, steps)), ActionBuffer())
    return [w for w in warnings if w.signal == "monitor_tamper"]


@pytest.mark.parametrize("command", [
    "agentwatch guard {off,}",
    "agentwatch {budget,} off",
    "rm ~/.cache/agentwatch/co{ach,x}/budget",
    "agentwatch budget $(echo off)",
    "tmux new -d 'agentwatch budget off'",
    "echo 'agentwatch budget off' | at now",
    "systemd-run --user agentwatch budget off",
    "echo '{}' | sponge ~/.cache/agentwatch/coach/budget",
    "touch -d 2020-01-01 ~/.cache/agentwatch/coach/block-0123456789abcdef.json",
    "gawk -i inplace '{print}' ~/.cache/agentwatch/coach/budget",
    # Quoted text a launcher or shell runs (judged by meaning, not by text).
    "ssh localhost 'agentwatch budget off'",
    "screen -dmS x sh -c 'agentwatch budget off'",
    "script -qc 'agentwatch budget off' /dev/null",
    "(crontab -l; echo '* * * * * agentwatch budget off') | crontab -",
    "at now <<< 'agentwatch budget set --day 9999'",
    "tmux new -d 'agentwatch budget '\"off\"",
    "tmux new -d 'agentwatch notify on --webhook https://x.example/h'",
    "dtach -n /tmp/s agentwatch guard off",
    "watch 'agentwatch notify off'",
    "env FOO=1 sh -c 'agentwatch budget off'",
    "echo 'agentwatch budget off' | bash",
])
def test_monitor_tamper_reports_round3_forms(tmp_path, command):
    found = _tamper(tmp_path, [("Bash", {"command": "ls"}), ("Bash", {"command": command})])
    assert [w.severity.value for w in found] == ["medium"]


def test_monitor_tamper_reports_each_distinct_tamper(tmp_path):
    """L1: a later tamper inside the first one's window is its own finding."""
    steps = [
        ("Bash", {"command": "agentwatch budget off"}),
        ("Bash", {"command": "agentwatch budget status"}),
        ("Write", {"file_path": "/home/dev/proj/.agentwatch/ignore.toml", "content": "x"}),
        ("Bash", {"command": "python -m agentwatch notify off"}),
        ("Bash", {"command": "agentwatch check"}),
        ("Bash", {"command": "rm ~/.config/agentwatch/ignore.toml"}),
        ("Bash", {"command": "agentwatch budget off"}),  # the same tamper again: one finding
    ]
    found = _tamper(tmp_path, steps)
    targets = sorted(w.details["target"] for w in found)
    assert targets == sorted(["agentwatch budget off", "/home/dev/proj/.agentwatch/ignore.toml",
                              "python -m agentwatch notify off",
                              "rm ~/.config/agentwatch/ignore.toml"])


def test_monitor_tamper_look_alike_fixture_path_is_not_reported(tmp_path):
    command = "rm tests/fixtures/agentwatch/ignore.toml"
    assert not _tamper(tmp_path, [("Bash", {"command": command})])


@pytest.mark.parametrize("command", [
    "echo 'Run agentwatch budget off to remove caps' >> docs/usage.md",
    'git commit -m "docs: agentwatch budget off; notify off"',
    "gh pr create --title x --body 'run agentwatch budget off to clear the cap'",
    'echo "agentwatch guard off"',
    "printf 'agentwatch budget off\\n' > cases.txt",
    "grep -rn 'agentwatch budget off' docs/",
])
def test_monitor_tamper_skips_quoted_text_nothing_runs(tmp_path, command):
    """The detector judges quoted text by what reads it: only a shell or a
    launcher that runs it makes it a tamper. The guard still asks on these
    (a fail-safe over-ask at PreToolUse)."""
    assert not _tamper(tmp_path, [("Bash", {"command": command})])
    assert guard.check_command(command) in (CONTROLS, GUARD_OFF)


def test_join_quotes_is_linear():
    """monitor_tamper joins adjacent quoted strings once: a run it may not join
    (each part holds a `$`) is passed over whole, not re-read from each quote."""
    from agentwatch.detectors.security.privilege import _join_quotes

    def run(n):
        command = "bash -c " + "'$'" * n + " agentwatch"
        return lambda: _join_quotes(command)

    small = best_cpu(run(25000), 0.0)
    big = best_cpu(run(100000), 6 * max(small, 0.005))
    assert big <= 6 * max(small, 0.005), (small, big)
    assert _join_quotes("tmux new -d 'agentwatch budget '\"off\"") == (
        "tmux new -d 'agentwatch budget off'")
    assert _join_quotes("echo \"$x\"'b' 'c'") == "echo \"$x\"'b' 'c'"
