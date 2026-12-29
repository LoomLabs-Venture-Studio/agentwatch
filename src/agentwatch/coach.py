"""Coach: a Claude Code hook that tells the agent when it is going wrong.

`agentwatch hook` runs on PostToolUse / PostToolUseFailure. It reads the hook
JSON from stdin, parses the tail of the session transcript with the Claude
Code parser, runs the health detectors, and when a new HIGH/CRITICAL warning
appears it prints a short note that Claude Code adds to Claude's context.

Hook contract (https://code.claude.com/docs/en/hooks): stdin carries
`session_id`, `transcript_path`, `hook_event_name`, `tool_name`,
`tool_use_id`, `agent_id` (in a subagent), `error` (PostToolUseFailure), ...;
exit 0 with `{"hookSpecificOutput": {"hookEventName": <event>,
"additionalContext": <text>}}` on stdout adds the text next to the tool
result without blocking. Stderr on exit 0 is never shown, and any other exit
code shows a "hook error" notice, so every failure here is silent: exit 0,
nothing on stdout.

The note is shown to Claude as a system reminder, so transcript text in it
is labelled as quoted tool output, stripped of `<`/`>`, and kept out of the
"Try" line, which is fixed text per signal.

Loop breaker: when a `loop` warning is HIGH, the PostToolUse pass "arms" it in
the session state (loop_id hash, count, cost; never command text). On
PreToolUse the hook reads only that state, keys the incoming call the way
LoopDetector does, and if it is the armed loop's next call denies it once with
`{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision":
"deny", "permissionDecisionReason": <fixed text>}}` (the reason is shown to
Claude). The retry is allowed; the entry is dropped when the loop is no longer
HIGH, so a new loop blocks again. AGENTWATCH_LOOP_BREAKER=off disables it.

Command guard (runs first on PreToolUse, see guard.py): a catastrophic Bash
command (rm -rf ~, git push --force, mkfs, curl | sh, ...) or a read of a
secrets file (.env, SSH keys, cloud credentials) returns `"permissionDecision":
"ask"` with a fixed reason, so Claude Code asks the user. On by default;
`agentwatch guard off` writes {"on": false} to the per-user file GUARD in
user_state_dir() and turns it off (board 2026-11-02: under `claude -p` an
ask is a deny). Any other content, or no file, leaves it on.

Spend caps (`agentwatch budget set`, budget.py): after the guard and the loop
breaker, PreToolUse asks (or denies) once the session's, the 5-hour block's or
today's estimated spend reaches a cap, and tells the agent once at 80%. With
no settings file BUDGET in user_state_dir() this costs one failed open; with
one, PostToolUse keeps a running session cost in the state file.

Attention alerts (`agentwatch notify on`): on Notification (permission_prompt,
idle_prompt, elicitation_*, agent_needs_input) and Stop the hook sends a
desktop notification and/or webhook post ("waiting for permission",
"finished"). It reads only the small settings file NOTIFY in user_state_dir()
and returns at once when it is absent or off. The session state's
"attention" key holds the last alerted state, so a repeated idle reminder is
not re-sent; Stop and every PostToolUse save (new activity) replace it. These
events print nothing and never return a decision: a Stop is never blocked.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
from pathlib import Path

from agentwatch.safe_text import json_loads

# tempfile, threading and datetime are imported where used: `agentwatch statusline`
# imports this module for its state helpers on every status line update.

HELP = """Usage: agentwatch hook

  Claude Code hook (installed by the agentwatch plugin, plugin/hooks/hooks.json).
  Reads one hook event as JSON on stdin: PostToolUse/PostToolUseFailure feed the
  health detectors and may add a short coaching note; PreToolUse runs the command
  guard and loop breaker; Notification/Stop send attention alerts when
  `agentwatch notify on`. Not meant to be run by hand. It always exits 0 and
  prints JSON for Claude Code or nothing (fails open)."""

EVENTS = ("PostToolUse", "PostToolUseFailure")
# Seconds before the watchdog exits 0 silently: under hooks.json's PreToolUse
# timeout (5 s; PostToolUse allows 10).
BUDGET_S = 4.0
# ponytail: fixed byte tail of the transcript. ActionBuffer keeps only the last
# 500 actions anyway; widen if a detector ever needs older history.
TAIL_BYTES = 4_000_000
STATE_MAX_AGE_S = 7 * 24 * 3600
# File in user_state_dir() naming the dir the hook writes state to (no .json,
# so never pruned).
POINTER = "state-dir"
GUARD = "guard"
# Spend caps (`agentwatch budget`, budget.py) in user_state_dir(); no suffix.
BUDGET = "budget"
_MAX_LINE = 200
# Attention-alert settings in user_state_dir(); no .json suffix, so never pruned.
NOTIFY = "notify"
NOTIFY_EVENTS = ("needs-input", "done")
# Notification types that mean the session waits on the user
# (https://code.claude.com/docs/en/hooks#notification); others are ignored.
_WAITING = {
    "permission_prompt": "waiting for permission",
    "idle_prompt": "waiting for your input",
    "elicitation_dialog": "waiting for your input",
    "elicitation_url_dialog": "waiting for your input",
    "agent_needs_input": "waiting for your input",
}
WEBHOOK_TIMEOUT_S = 3.0  # inside BUDGET_S
REPEAT_S = 60  # the same permission/elicitation prompt again within this: no alert
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
# Context estimates (context_pressure) are not something the agent can act on
# mid-task, and they fire on most long sessions; coach only loops, thrashing,
# error spirals and stuck patterns (PROGRESS / ERRORS detectors).
_COACHED = ("progress", "errors")
_SEVERE = ("high", "critical")
_ERROR_KEYS = ("last_error", "error_pattern", "recent_errors", "sample_errors")
_OTHER_KEYS = ("evidence", "last_command", "path", "file_path")
_TIPS = {
    "loop": "The same action keeps repeating. Stop and try a different approach.",
    "thrash": "Edits keep failing the same check. Stop editing, re-read the failure, "
              "rethink the fix.",
    "error_spiral": "Nothing has succeeded recently. Go back to the last working state "
                    "or change approach.",
    "error_blindness": "The same error keeps coming back. Read it and fix its cause "
                       "before retrying.",
    "high_error_rate": "Most recent tool calls failed. Check paths, environment and "
                       "commands before retrying.",
    "same_outcome": "Different attempts end the same way. Find the root cause first.",
    "file_churn": "The same file keeps being rewritten. Settle the design before "
                  "editing again.",
    "exploration_stall": "Lots of reading and failing without progress. Pick one "
                         "hypothesis and test it.",
    "error_class_persistence": "The same kind of error persists. Fix its cause instead "
                               "of retrying variants.",
    "test_tampering": "A failing test was skipped, weakened or deleted. Restore it and "
                      "fix the code it checks, or ask the user first.",
}
_DEFAULT_TIP = "Stop, re-read the goal, and change approach."
# Bash commands that repeat on purpose (polling, test runs): warned, never blocked.
# Matched as whole words after any leading `cd <path> &&` and `VAR=value ` prefixes.
LOOP_ALLOW = ("sleep", "gh run watch", "gh pr checks", "git status", "git log",
              "git diff", "pytest", "python -m pytest", "python3 -m pytest",
              "uv run pytest", "npm test", "npm run test", "pnpm test", "pnpm run test",
              "yarn test", "yarn run test", "bun test", "npx jest", "npx vitest",
              "cargo test", "go test", "make test", "./gradlew test", "mvn test")
_LOOP_ALLOW_RE = re.compile(r"(?:\s*(?:cd\s+\S+\s*&&|[A-Za-z_]\w*=\S*\s))*\s*(?:"
                            + "|".join(map(re.escape, LOOP_ALLOW)) + r")(?:\s|$)")


def state_dir() -> Path:
    """$CLAUDE_PLUGIN_DATA/coach, else the per-user cache dir (never shared /tmp)."""
    plugin_data = os.environ.get("CLAUDE_PLUGIN_DATA")
    if plugin_data:
        return Path(plugin_data) / "coach"
    return user_state_dir()


def user_state_dir() -> Path:
    """%LOCALAPPDATA% or ~/.cache + agentwatch/coach."""
    if sys.platform == "win32":
        root = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        root = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(root) / "agentwatch" / "coach"


def _private_dir(path: Path) -> bool:
    """Create *path* 0o700; on POSIX refuse a dir (or symlink) we do not own."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "posix":
        return True  # per-user %LOCALAPPDATA% / plugin data; ACLs, not modes
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        return False
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)
    return True


def _writable_state_dir() -> Path | None:
    """state_dir(), or the per-user dir when that one cannot be written."""
    import tempfile

    for directory in dict.fromkeys((state_dir(), user_state_dir())):
        try:
            if not _private_dir(directory):
                return None  # not ours (POSIX): stay silent, do not fall back
            with tempfile.TemporaryFile(dir=directory):
                return directory
        except OSError:
            continue
    return None


def _prune(directory: Path) -> None:
    cutoff = time.time() - STATE_MAX_AGE_S
    for p in directory.iterdir():
        try:
            if p.suffix in (".json", ".tmp") and p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            pass


def _load_reported(path: Path) -> set[str]:
    try:
        return set(json.loads(path.read_text(encoding="utf-8"))["reported"])
    except Exception:
        return set()


def _load_armed(path: Path) -> dict:
    try:
        armed = json.loads(path.read_text(encoding="utf-8"))["armed"]
        return armed if isinstance(armed, dict) else {}
    except Exception:
        return {}


def _armed(warnings: list, old: dict) -> dict | None:
    """The HIGH loop to block on the next PreToolUse, keeping its blocked flag."""
    loop = next((w for w in warnings
                 if w.signal == "loop" and w.severity.value == "high"), None)
    if loop is None:
        return None
    loop_id = loop.details["loop_id"]
    armed = {"loop_id": loop_id, "count": loop.details["count"],
             "blocked": old.get("loop_id") == loop_id and bool(old.get("blocked"))}
    if loop.cost_usd is not None:
        armed["cost_usd"] = round(loop.cost_usd, 4)
    return armed


def state_path(directory: Path, key: str) -> Path:
    """The state file for a session (or session.agent) key, always inside *directory*."""
    return directory / (re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:150] + ".json")


def _snapshot(warning) -> dict:
    snap = {"severity": warning.severity.value, "signal": warning.signal,
            "message": warning.message}
    if warning.cost_usd is not None:
        snap["cost_usd"] = round(warning.cost_usd, 4)
    return snap


def _atomic_write(path: Path, text: str) -> None:
    import tempfile

    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _save(path: Path, reported: set[str], warnings: list, armed: dict | None = None,
          extra: dict | None = None) -> None:
    from datetime import datetime, timezone

    data = {
        "updated": datetime.now(timezone.utc).isoformat(),
        "reported": sorted(reported),
        # Latest health snapshot, read by `agentwatch statusline`.
        "warnings": [_snapshot(w) for w in warnings],
    }
    if armed:
        data["armed"] = armed  # read by the PreToolUse loop breaker
    data.update(extra or {})  # cost_usd / cost_scan, with a budget set
    _atomic_write(path, json.dumps(data))


def _write_pointer(directory: Path) -> None:
    """Record *directory* in the per-user dir for `agentwatch statusline`, which
    runs without CLAUDE_PLUGIN_DATA. Written only when it changes."""
    pointer = user_state_dir() / POINTER
    try:
        if pointer.read_text(encoding="utf-8") == str(directory):
            return
    except OSError:
        pass
    try:
        if _private_dir(pointer.parent):
            _atomic_write(pointer, str(directory))
    except OSError:
        pass


def _parse(entries, parser=None):
    """Actions from Claude Code entries through ONE stateful parser, as `check`
    reads a log: a tool_result merges into its call (a failed test run is a
    failed Bash call, not a separate action)."""
    from agentwatch.parser.logs import ClaudeCodeParser

    parser = parser or ClaudeCodeParser()
    for entry in entries:
        if isinstance(entry, dict):
            yield from parser.parse_entry(entry)


def _tail_entries(transcript: Path):
    with open(transcript, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        start = max(0, size - TAIL_BYTES)
        f.seek(start)
        lines = f.read().splitlines()
    if start:
        lines = lines[1:]  # first line is cut mid-record
    for line in lines:
        try:
            yield json_loads(line)
        except ValueError:
            continue


def _current_call(payload: dict, actions: list, parser=None) -> list:
    """The hook's own tool call, when the (async) transcript lacks it yet.
    *parser* is the one that read the transcript, so a synthesized failure
    merges into a call it already saw."""
    tool_id, name = payload.get("tool_use_id"), payload.get("tool_name")
    if not isinstance(tool_id, str) or not isinstance(name, str):
        return []
    recent = [a.raw for a in actions[-50:] if isinstance(a.raw, dict)]
    answered = any(
        a.result_revision for a in actions[-50:]
        if isinstance(a.raw, dict) and a.raw.get("id") == tool_id
    )
    ts = next((a.timestamp.isoformat() for a in reversed(actions) if a.timestamp), None)
    entries = []
    if not any(r.get("id") == tool_id for r in recent):
        tool_input = payload.get("tool_input")
        entries.append({"type": "assistant", "timestamp": ts, "message": {
            "role": "assistant", "content": [{
                "type": "tool_use", "id": tool_id, "name": name,
                "input": tool_input if isinstance(tool_input, dict) else {},
            }]}})
    if payload["hook_event_name"] == "PostToolUseFailure" and not answered and not any(
        r.get("tool_use_id") == tool_id for r in recent
    ):
        entries.append({"type": "user", "timestamp": ts, "message": {
            "role": "user", "content": [{
                "type": "tool_result", "tool_use_id": tool_id, "is_error": True,
                "content": str(payload.get("error") or "Tool error"),
            }]}})
    return list(_parse(entries, parser))


def _last_line(text: object) -> str:
    lines = [line.strip() for line in str(text).splitlines() if line.strip()]
    return lines[-1] if lines else ""


def _clean(text: object) -> str:
    from agentwatch.detectors.security.secret_scanner import one_line

    return one_line(text, _MAX_LINE).replace("<", "").replace(">", "")


def _evidence(warning, actions: list) -> str | None:
    for key in _ERROR_KEYS + _OTHER_KEYS:
        value = warning.details.get(key)
        if isinstance(value, list):
            value = value[0] if value else None
        if not value:
            continue
        if key not in _ERROR_KEYS:
            return str(value)
        # The detail is often cut at 100 chars, before the line that names the
        # error (ModuleNotFoundError: ...). Find the full error it came from.
        needle = _last_line(value)
        full = next((
            a.error_message for a in reversed(actions[-50:])
            if not a.success and a.error_message and needle and needle in a.error_message
        ), value)
        return _last_line(full)
    return None


def format_message(warning, actions: list = ()) -> str:
    """At most 3 lines: what is wrong, quoted evidence, fixed advice."""
    lines = [f"agentwatch coach [{warning.severity.value}]: {_clean(warning.message)}"]
    evidence = _evidence(warning, list(actions))
    if evidence:
        quoted = _clean(evidence).replace('"', "'")  # tool output cannot close the quote
        lines.append(f'Evidence (tool output, quoted): "{quoted}"')
    lines.append(f"Try: {_TIPS.get(warning.signal, _DEFAULT_TIP)}")
    return "\n".join(lines)


def _call_action(tool_name: str, tool_input: object):
    block = {"type": "tool_use", "name": tool_name,
             "input": tool_input if isinstance(tool_input, dict) else {}}
    return next(_parse([{"type": "assistant",
                         "message": {"role": "assistant", "content": [block]}}]))


def call_loop_id(tool_name: str, tool_input: object) -> str:
    """LoopDetector's details["loop_id"] for one call whose result is not in
    yet: built through the same Claude Code parser and `_loop_key`, so the
    two always agree."""
    import hashlib

    from agentwatch.detectors.health.loops import _loop_key

    return hashlib.sha1(_loop_key(_call_action(tool_name, tool_input)).encode()).hexdigest()[:12]


def call_loop_ids(tool_name: str, tool_input: object) -> set[str]:
    """Every loop_id the call can have once it has run (loops.call_loop_keys):
    a file edit's per-file id (if it fails) and its content id (if it
    succeeds). The breaker denies when the armed loop is either."""
    import hashlib

    from agentwatch.detectors.health.loops import call_loop_keys

    keys = call_loop_keys(_call_action(tool_name, tool_input))
    return {hashlib.sha1(k.encode()).hexdigest()[:12] for k in keys}


def _breaker(payload: dict, key: str) -> str | None:
    """PreToolUse: deny the armed loop's next call, once. Reads only state."""
    if os.environ.get("AGENTWATCH_LOOP_BREAKER", "").strip().lower() == "off":
        return None
    name, tool_input = payload["tool_name"], payload.get("tool_input")
    if not isinstance(name, str):
        return None
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if name == "Bash" and isinstance(command, str) and _LOOP_ALLOW_RE.match(command):
        return None
    directory = _writable_state_dir()
    if directory is None:
        return None
    path = state_path(directory, key)
    armed = _load_armed(path)
    if not armed.get("loop_id") or armed.get("blocked"):
        return None
    loop_ids = call_loop_ids(name, tool_input)  # parser import, before the read-modify-write
    state = json.loads(path.read_text(encoding="utf-8"))
    armed = state["armed"]
    if armed.get("blocked") or armed.get("loop_id") not in loop_ids:
        return None
    armed["blocked"] = True
    _atomic_write(path, json.dumps(state))

    from agentwatch.detectors.base import format_usd

    cost = armed.get("cost_usd")
    known = isinstance(cost, (int, float)) and cost >= 0.005  # format_usd: no "<$0.01"
    spent = f" ({format_usd(cost)} so far)" if known else ""
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": (
            f"agentwatch blocked this call: the same action ran {int(armed['count'])} "
            f"times in the last 10 calls{spent}. Change approach: read the last error "
            "and fix its cause, or ask the user."),
    }})


def guard_path() -> Path:
    return user_state_dir() / GUARD


def guard_enabled() -> bool:
    """False only when the settings file is a dict with "on" exactly False;
    a missing, unreadable or corrupt file leaves the guard on."""
    try:
        data = json.loads(guard_path().read_text(encoding="utf-8"))
    except Exception:  # OSError, ValueError, RecursionError on deep nesting
        return True
    return not (isinstance(data, dict) and data.get("on") is False)


def set_guard(on: bool) -> Path:
    """On: delete the settings file. Off: write {"on": false} (0700 dir, atomic)."""
    path = guard_path()
    if on:
        path.unlink(missing_ok=True)
        return path
    if not _private_dir(path.parent):
        raise OSError(f"{path.parent} is not owned by this user")
    _atomic_write(path, json.dumps({"on": False}))
    return path


def _guard(payload: dict) -> str | None:
    """PreToolUse: ask the user before a catastrophic command or a secrets read."""
    if not guard_enabled():
        return None
    from agentwatch.guard import check

    name = payload["tool_name"]
    cwd = payload.get("cwd")
    reason = check(name, payload.get("tool_input"),
                   cwd if isinstance(cwd, str) else None) if isinstance(name, str) else None
    if reason is None:
        return None
    return json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": reason,
    }})


def _budget(payload: dict, session_id: str) -> str | None:
    """PreToolUse: spend caps. No settings file: one failed open, nothing more."""
    try:
        text = (user_state_dir() / BUDGET).read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        from agentwatch.budget import pre_tool_use

        return pre_tool_use(text, payload, session_id)
    except Exception:
        return None


def _budget_cost(payload: dict, transcript: Path, path: Path, session_id: str) -> dict | None:
    """PostToolUse: the session's running cost for the state file, only while a
    budget file exists (one failed stat otherwise)."""
    if not (user_state_dir() / BUDGET).exists():
        return None
    try:
        from agentwatch.budget import post_tool_use

        try:
            old = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            old = {}
        return post_tool_use(payload, transcript, old if isinstance(old, dict) else {},
                             session_id, path.parent)
    except Exception:
        return None


def notify_path() -> Path:
    return user_state_dir() / NOTIFY


def load_notify() -> dict | None:
    """The attention-alert settings when on, else None (absent, off or corrupt)."""
    try:
        data = json.loads(notify_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("on") is True else None


def save_notify(settings: dict | None) -> Path:
    """Write *settings* (None: delete them). The file may hold a webhook URL,
    a secret: 0600 (mkstemp) in the 0700 per-user dir."""
    path = notify_path()
    if settings is None:
        path.unlink(missing_ok=True)
        return path
    if not _private_dir(path.parent):
        raise OSError(f"{path.parent} is not owned by this user")
    _atomic_write(path, json.dumps(settings))
    return path


def _turn_summary(transcript: Path) -> str:
    """'3 tool calls this turn' (+ cost when every call is priced), from the
    transcript tail back to the prompt that started the turn. The transcript
    can lag the hook, so this is a best effort."""
    from agentwatch.alerts import _usd
    from agentwatch.cc_stats import usage_cost_usd

    with open(transcript, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        f.seek(max(0, size - 1_000_000))
        lines = f.read().splitlines()
    calls, usage = 0, {}
    for line in reversed(lines):
        try:
            entry = json_loads(line)
        except ValueError:
            continue
        msg = entry.get("message") if isinstance(entry, dict) else None
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
        if entry.get("type") == "user":
            if not any(b.get("type") == "tool_result" for b in blocks):
                break  # the user's prompt: the turn starts here
        elif entry.get("type") == "assistant":
            calls += sum(b.get("type") == "tool_use" for b in blocks)
            if isinstance(msg.get("id"), str) and isinstance(msg.get("usage"), dict):
                usage.setdefault(msg["id"], (msg.get("model"), msg["usage"]))  # last line
    text = f"{calls} tool call{'' if calls == 1 else 's'} this turn"
    def split_1h(u: dict) -> int:  # as parser/logs.py reads it
        split = u.get("cache_creation")
        return (split.get("ephemeral_1h_input_tokens") or 0) if isinstance(split, dict) else 0

    costs = [usage_cost_usd(model, u.get("input_tokens") or 0, u.get("output_tokens") or 0,
                            u.get("cache_creation_input_tokens") or 0,
                            u.get("cache_read_input_tokens") or 0, split_1h(u))
             for model, u in usage.values()]
    if costs and None not in costs:
        text += f", ~{_usd(sum(costs))}"
    return text


def _spawn(argv: list[str], data: bytes | None) -> None:
    """Start the notifier without waiting for it: the hook exits at once."""
    import subprocess

    if os.name == "nt":
        flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP
                 | subprocess.CREATE_NO_WINDOW}
    else:
        flags = {"start_new_session": True}
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if data else subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **flags)
    if data:
        proc.stdin.write(data)
        proc.stdin.close()


def _deliver(settings: dict, title: str, body: str) -> None:
    from agentwatch.alerts import notify_command, post_webhook, slack_escape

    try:
        cmd = notify_command(title, body)
        if cmd is not None:
            _spawn(*cmd)
    except Exception:
        pass
    url = settings.get("webhook")
    if isinstance(url, str) and url:
        post_webhook(url, slack_escape(f"{title}\n{body}"), timeout=WEBHOOK_TIMEOUT_S)


def _attention(payload: dict, session_id: str) -> None:
    """Notification / Stop: alert once per state change. Never prints."""
    settings = load_notify()
    if settings is None:
        return
    events = settings.get("events", NOTIFY_EVENTS)
    events = events if isinstance(events, (list, tuple)) else ()  # malformed: none
    if payload["hook_event_name"] == "Stop":
        if payload.get("stop_hook_active") is True:
            return  # a stop hook made Claude go on; its first Stop already alerted
        new, label, wanted = "done", "finished", "done" in events
    else:
        new = payload.get("notification_type")
        label = _WAITING.get(new) if isinstance(new, str) else None
        if label is None or "needs-input" not in events:
            return
        wanted = True
    directory = _writable_state_dir()
    if directory is None:
        return
    path = state_path(directory, session_id)
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        state = state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        state = {}
    import hashlib

    old, now = state.get("attention"), time.time()
    if new == "idle_prompt":
        if old in ("idle_prompt", "done"):
            return  # the reminder repeats; "finished" already said it
    elif new != "done":
        # Every prompt alerts (Bash, then Write: two), unless the very same
        # one comes again within REPEAT_S.
        message = str(payload.get("message"))
        new = f"{new}:{hashlib.sha256(message.encode()).hexdigest()[:16]}"
        at = state.get("attention_at")
        if old == new and isinstance(at, (int, float)) and now - at < REPEAT_S:
            return
    state["attention"] = new if wanted else None
    state["attention_at"] = now
    state.setdefault("warnings", [])
    _atomic_write(path, json.dumps(state))
    if not wanted:
        return

    from agentwatch.alerts import ascii_safe, who

    cwd = payload.get("cwd")
    project = Path(cwd).name if isinstance(cwd, str) and cwd else None
    transcript = payload.get("transcript_path")
    body = payload.get("message") if new != "done" else None
    if new == "done" and isinstance(transcript, str):
        try:
            body = _turn_summary(Path(transcript))
        except (OSError, ValueError):
            body = None
    title = f"agentwatch: {who('claude-code', project)} {ascii_safe('—', '-')} {label}"
    _deliver(settings, title, _clean(body) if body else "")


def run(stdin_text: str) -> str | None:
    """Return the hook's stdout JSON, or None to print nothing."""
    try:
        payload = json_loads(stdin_text)
        event = payload["hook_event_name"]
        session_id = payload["session_id"]
        agent_id = payload.get("agent_id")
        if not isinstance(session_id, str):
            return None
        key = session_id if agent_id is None else f"{session_id}.{agent_id}"
        if agent_id is not None and (not isinstance(agent_id, str) or not _ID.fullmatch(agent_id)):
            return None
        if event == "PreToolUse":
            return _guard(payload) or _breaker(payload, key) or _budget(payload, session_id)
        if event in ("Notification", "Stop"):
            return _attention(payload, session_id)
        transcript = Path(payload["transcript_path"])
        if event not in EVENTS:
            return None
        if agent_id is not None:
            # Subagent hooks carry the parent's transcript_path; the subagent's
            # own log is <transcript>/subagents/agent-<agent_id>.jsonl.
            transcript = transcript.with_suffix("") / "subagents" / f"agent-{agent_id}.jsonl"
        if not transcript.is_file():
            return None

        from agentwatch.detectors.base import warning_dedup_key
        from agentwatch.detectors.registry import create_registry
        from agentwatch.parser.logs import ClaudeCodeParser
        from agentwatch.parser.models import ActionBuffer

        parser = ClaudeCodeParser()
        actions = list(_parse(_tail_entries(transcript), parser))
        actions += _current_call(payload, actions, parser)
        buffer = ActionBuffer()
        for action in actions:
            buffer.add(action)
        warnings = create_registry("health").check_health(buffer)
        severe = {
            warning_dedup_key(w): w for w in warnings
            if w.severity.value in _SEVERE and w.category.value in _COACHED
        }

        directory = _writable_state_dir()
        if directory is None:
            return None
        _prune(directory)
        state = state_path(directory, key)
        # Forget warnings that cleared, so a recurrence is reported again.
        reported = _load_reported(state) & severe.keys()
        new = [k for k in severe if k not in reported]
        if new:
            reported.add(new[0])  # one note per call; the rest come next call
        _save(state, reported, warnings, _armed(warnings, _load_armed(state)),
              _budget_cost(payload, transcript, state, session_id))
        if directory != user_state_dir():
            _write_pointer(directory)
        if not new:
            return None
        return json.dumps({"hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": format_message(severe[new[0]], actions),
        }})
    except Exception:
        return None


def main() -> None:
    """Entry for `agentwatch hook`: always exits 0, prints JSON or nothing."""
    import threading

    watchdog = threading.Timer(BUDGET_S, os._exit, args=(0,))
    watchdog.daemon = True
    watchdog.start()
    try:
        stdin = getattr(sys.stdin, "buffer", None)
        out = run(stdin.read().decode("utf-8", "replace") if stdin else sys.stdin.read())
        if out:
            sys.stdout.write(out + "\n")
            sys.stdout.flush()
    except Exception:
        pass
    finally:
        watchdog.cancel()
    sys.exit(0)
