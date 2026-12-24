"""Detectors for loops, thrashing, and repetitive behavior."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from itertools import islice

from agentwatch.parser.models import ActionBuffer, is_tool_call

from ..base import Category, Detector, Severity, Warning
from ..security.secret_scanner import redact_repeated, redact_truncate
from .fake_green import _args as _tool_args

# Cap for details["last_command"]. Every display slices to <= 100 chars; 200
# keeps extra context for SIEM consumers and the live dedup key.
_LAST_COMMAND_MAX_CHARS = 200


# An edit's before/after text, in each parser's spelling (fake_green's _args
# finds the input). Only an edit made of these pairs gets a content key.
_EDIT_PAIRS = (
    ("old_string", "new_string"), ("old_str", "new_str"), ("oldString", "newString"),
    ("old_text", "new_text"),
)
# Fields that also say what is written: an edit holding any of them keeps the
# per-file key (Write, NotebookEdit, patches, Codex `input`).
_OTHER_CONTENT = ("content", "file_text", "new_source", "diff", "patch", "input")


def _squeeze(value: object) -> str | None:
    """*value* without any whitespace (`a b`, `ab` and `ab ` are one edit),
    or None when it is not text."""
    return "".join(value.split()) if isinstance(value, str) else None


def _pair(args: dict) -> tuple[str, str] | None:
    """The edit's (before, after) text, squeezed, in the direction written,
    or None unless *args* holds exactly one such pair."""
    pairs = [(args.get(o), args.get(n)) for o, n in _EDIT_PAIRS
             if args.get(o) is not None or args.get(n) is not None]
    if len(pairs) != 1:
        return None
    old, new = (_squeeze(v) for v in pairs[0])
    if old is None or new is None:
        return None
    return old, new


def _edit_pairs(a) -> list[tuple[str, str]] | None:
    """A file edit's squeezed (before, after) pairs in the order written, or
    None unless the input is only old/new pairs: an Edit, or a MultiEdit's
    `edits` list."""
    if not (a.file_path and a.is_file_edit):
        return None
    args = _tool_args(a)
    if any(args.get(k) is not None for k in _OTHER_CONTENT):
        return None
    edits = args.get("edits")
    if edits is not None:
        if not isinstance(edits, list) or not edits or any(
                k in args for pair in _EDIT_PAIRS for k in pair):
            return None
        pairs = [_pair(e) if isinstance(e, dict) else None for e in edits]
    else:
        pairs = [_pair(args)]
    return None if any(p is None for p in pairs) else pairs


def _content_key(a, pairs: list[tuple[str, str]]) -> str:
    # Each pair unordered (A->B and B->A are one pair), then the pairs sorted.
    dump = json.dumps(sorted((o, n) if o <= n else (n, o) for o, n in pairs))
    return f"{a.tool_name}:{a.file_path}#{hashlib.sha1(dump.encode()).hexdigest()[:8]}"


def edit_content_key(a) -> str | None:
    """The key of what a file edit changes: tool + path + a hash of its
    before/after text pair(s), whitespace removed and each pair unordered,
    so the same edit, an edit and its undo (A->B, B->A) and whitespace-only
    changes share one key. None (the per-file key applies) unless the input
    is only old/new pairs: an Edit, or a MultiEdit's `edits` list."""
    pairs = _edit_pairs(a)
    return None if pairs is None else _content_key(a, pairs)


def _succeeded(a) -> bool:
    """The call is known to have succeeded: success, and for a parser that
    logs the call before its result (Claude Code, Cline: raw tool_use) the
    result has been merged into it."""
    if not a.success or a.error_message:
        return False
    raw = a.raw if isinstance(a.raw, dict) else {}
    return raw.get("type") != "tool_use" or a.result_revision > 0


def _file_key(a) -> str:
    """Tool + file path, else command; with neither (MCP tools, WebSearch,
    ...), a short hash of the tool input: 31 javascript_tool calls with 19
    different scripts are not a loop."""
    target = a.file_path or a.command
    if a.command and "*** Begin Patch" in a.command:
        target = a.command  # a patch (Codex): different patches to one file are work
    if not target and a.raw.get("input") is not None:
        # ponytail: only parsers whose raw holds the input dict (Claude Code,
        # Cline) get the hash; others still key on the tool name alone.
        dump = json.dumps(a.raw["input"], sort_keys=True, default=str)
        target = hashlib.sha1(dump.encode()).hexdigest()[:8]
    return f"{a.tool_name}:{target or ''}"


def loop_keys(actions) -> list[str]:
    """One loop key per action of a detector's window, in order.

    Every action gets develop's key (_file_key), except the edits to a file
    whose edits in *actions* are all successful Edits/MultiEdits that move
    the file forward: each of those gets its content key (edit_content_key),
    so different edits to one file are work, not a loop. One failed edit,
    one whose result is not in yet, a Write, NotebookEdit or patch, or a
    return to an earlier state (an edit whose new text, whitespace removed,
    is its own old text or the old or new text of an earlier edit to the
    file here: a whitespace-only change, a repeat, an undo, a cycle
    A->B->C->A of any length) puts every edit to that file back on the
    per-file key, so the verdict is develop's. Two edits thus never share a content key: only
    per-file keys can make a loop. Linear in the input's size.
    """
    pairs: list[list[tuple[str, str]] | None] = []
    per_file: set[str] = set()  # files whose edits keep the per-file key
    states: dict[str, set[str]] = {}  # each file's texts seen so far
    for a in actions:
        edit = bool(a.file_path and a.is_file_edit)
        p = _edit_pairs(a) if edit and _succeeded(a) else None
        pairs.append(p)
        if not edit or a.file_path in per_file:
            continue
        if p is None:
            per_file.add(a.file_path)
            continue
        seen = states.setdefault(a.file_path, set())
        for old, new in p:
            if new == old or new in seen:
                per_file.add(a.file_path)
                break
            seen.update((old, new))
    return [
        _file_key(a) if p is None or a.file_path in per_file else _content_key(a, p)
        for a, p in zip(actions, pairs)
    ]


def _loop_key(a) -> str:
    """The loop key of *a* on its own (loop_keys): a successful Edit or
    MultiEdit is keyed on what it changes, anything else per file. Use
    loop_keys for a window: a key there depends on the file's other edits."""
    return loop_keys([a])[0]


def call_loop_keys(a) -> tuple[str, ...]:
    """Every key a call not yet run may get: the per-file key, and the
    content key when it succeeds (the coach hook's PreToolUse has no
    result yet)."""
    key = edit_content_key(a)
    return (_file_key(a),) if key is None else (_file_key(a), key)


class LoopDetector(Detector):
    """Detects when agent is stuck in a loop."""

    category = Category.PROGRESS
    name = "loop"
    description = "Agent performing same action repeatedly"

    def __init__(self, threshold: int = 4, window: int = 10):
        self.threshold = threshold
        self.window = window

    def check(self, buffer: ActionBuffer) -> Warning | None:
        # history_len: a failed call is one Action here, two before results were merged.
        if buffer.activity_history_len < self.window:
            return None

        # The last `window` tool calls. Parsers' role-label sentinels (Cursor's
        # "user_message"/"assistant_message", Claude Code's "text_output",
        # "tool_result", ... -- see NON_TOOL_ROLE_LABELS) and Codex's
        # token_count usage records (is_tool_call) mark conversation
        # turns and call outcomes, not tool invocations: they are neither
        # counted nor allowed to take window slots, or a real loop with a
        # failed result after every call only ever fills half the window.
        recent = list(islice(
            (a for a in reversed(buffer.actions) if is_tool_call(a)),
            self.window,
        ))[::-1]
        if not recent:
            return None
        keys = loop_keys(recent)
        most_common, count = Counter(keys).most_common(1)[0]

        if count >= self.threshold:
            # Gather the actual commands/errors for context
            matching = [a for a, k in zip(recent, keys) if k == most_common]
            tool, path = matching[0].tool_name, matching[0].file_path or ""
            last_cmd = next((a.command for a in reversed(matching) if a.command), None)
            if last_cmd:
                # Exported to SIEM via details/suggestion: mask secrets, and cap
                # the length so a huge heredoc isn't regex-scanned every tick.
                last_cmd = redact_truncate(last_cmd, _LAST_COMMAND_MAX_CHARS)
            # Claude Code reports a failure as a separate tool_result action,
            # linked to its call by tool_use_id. Looked up only when the last
            # repeat has no error of its own.
            last_err = matching[-1].error_message
            if not last_err:
                failures = {
                    a.raw.get("tool_use_id"): a.error_message
                    for a in buffer.actions
                    if a.tool_name == "tool_result" and a.error_message and a.raw.get("tool_use_id")
                }
                errors = (
                    a.error_message or failures.get(a.raw.get("id")) for a in reversed(matching)
                )
                last_err = next((e for e in errors if e), None)
            if last_err:
                last_err = redact_repeated(last_err)

            detail_line = ""
            if last_cmd:
                detail_line = f"Command: {last_cmd[:100]}"
            if last_err:
                detail_line += f" → {last_err[:100]}" if detail_line else f"Error: {last_err[:100]}"

            return Warning(
                category=self.category,
                severity=Severity.MEDIUM if count < 6 else Severity.HIGH,
                signal="loop",
                message=(
                    f"Repeated action: {tool}"
                    + (f" on {path}" if path else "")
                    + f" ({count}x)"
                ),
                suggestion="The exact same action is being repeated. "
                + (
                    f"The command \"{last_cmd[:80]}\" keeps failing — "
                    "try a fundamentally different approach."
                    if last_cmd and last_err
                    else "Consider whether a different strategy is needed."
                ),
                details={
                    "tool": tool,
                    "path": path or None,
                    "count": count,
                    "last_command": last_cmd,
                    "last_error": last_err,
                    # Exported, so a hash: the key can hold a raw command.
                    "loop_id": hashlib.sha1(most_common.encode()).hexdigest()[:12],
                },
            ).with_cost(matching, buffer)

        return None


class RereadDetector(Detector):
    """Detects when agent keeps re-reading the same file."""

    category = Category.PROGRESS
    name = "reread"
    description = "Agent re-reading same file multiple times"

    def __init__(self, threshold: int = 3, window: int = 15):
        self.threshold = threshold
        self.window = window

    def check(self, buffer: ActionBuffer) -> Warning | None:
        if buffer.activity_history_len < self.window:
            return None

        recent = buffer.last(self.window, activity=True)

        # Count reads per file
        read_counts: dict[str, int] = {}
        for action in recent:
            if action.is_file_read and action.file_path:
                read_counts[action.file_path] = read_counts.get(action.file_path, 0) + 1

        # Find worst offender
        for path, count in read_counts.items():
            if count >= self.threshold:
                return Warning(
                    category=self.category,
                    severity=Severity.LOW if count < 5 else Severity.MEDIUM,
                    signal="reread",
                    message=f"Re-reading file: {path} ({count}x)",
                    suggestion=(
                        f"Reading the same file {count} times suggests the agent isn't "
                        "retaining what it reads. The file content may be too long, or "
                        "the agent is losing context."
                    ),
                    details={"path": path, "count": count},
                ).with_cost(
                    [a for a in recent if a.is_file_read and a.file_path == path], buffer
                )

        return None


class ThrashDetector(Detector):
    """Detects edit→test→fail cycles on the same file."""

    category = Category.PROGRESS
    name = "thrash"
    description = "Repeated edit→test→fail cycle"

    def __init__(self, threshold: int = 3, window: int = 20):
        self.threshold = threshold
        self.window = window

    def check(self, buffer: ActionBuffer) -> Warning | None:
        if buffer.activity_history_len < self.window:
            return None

        recent = buffer.last(self.window, activity=True)

        # Track edit→bash→fail patterns per file
        file_thrash_counts: dict[str, int] = {}
        cycle_actions: dict[str, list] = {}  # path -> its edits and failed runs

        i = 0
        while i < len(recent) - 2:
            action = recent[i]

            # Look for: edit file → bash command → failure
            if action.is_file_edit and action.file_path:
                # Check next few actions for bash + failure
                for j in range(i + 1, min(i + 4, len(recent))):
                    if recent[j].is_bash and not recent[j].success:
                        path = action.file_path
                        file_thrash_counts[path] = file_thrash_counts.get(path, 0) + 1
                        cycle_actions.setdefault(path, []).extend((action, recent[j]))
                        break

            i += 1

        # Check for threshold
        for path, count in file_thrash_counts.items():
            if count >= self.threshold:
                # Get the last error from a bash failure near this file
                last_err = None
                for a in reversed(recent):
                    if a.is_bash and not a.success and a.error_message:
                        last_err = redact_truncate(a.error_message, 120)
                        break

                return Warning(
                    category=self.category,
                    severity=Severity.HIGH,
                    signal="thrash",
                    message=f"Edit→test→fail cycle on {path} ({count}x)",
                    suggestion=f"Edits to {path} keep failing tests. "
                    + (f"Last error: \"{last_err}\". " if last_err else "")
                    + "Stop editing and re-examine the approach.",
                    details={"path": path, "count": count, "last_error": last_err},
                ).with_cost(cycle_actions[path], buffer)

        return None


class StallDetector(Detector):
    """Detects when agent has stopped making progress."""

    category = Category.PROGRESS
    name = "stall"
    description = "No meaningful progress detected"

    def __init__(self, window: int = 15, min_edits: int = 1):
        self.window = window
        self.min_edits = min_edits

    def check(self, buffer: ActionBuffer) -> Warning | None:
        if buffer.activity_history_len < self.window:
            return None

        recent = buffer.last(self.window, activity=True)

        # Count productive actions
        edits = sum(1 for a in recent if a.is_file_edit)
        reads = sum(1 for a in recent if a.is_file_read)
        successful_bash = sum(1 for a in recent if a.is_bash and a.success)

        # If lots of reads but no edits, might be stuck
        if reads > 8 and edits < self.min_edits and successful_bash < 2:
            stalled_files = sorted(
                {a.file_path for a in recent if a.is_file_read and a.file_path}
            )[:5]
            return Warning(
                category=self.category,
                severity=Severity.MEDIUM,
                signal="stall",
                message=f"Lots of reading ({reads}), minimal writing ({edits})",
                suggestion=(
                    f"The agent is reading but not acting. "
                    f"Files being read: {', '.join(stalled_files)}. "
                    "It may be stuck deciding what to do."
                ),
                details={
                    "reads": reads,
                    "edits": edits,
                    "successful_bash": successful_bash,
                    "files_being_read": stalled_files,
                },
            ).with_cost(recent, buffer)

        return None
