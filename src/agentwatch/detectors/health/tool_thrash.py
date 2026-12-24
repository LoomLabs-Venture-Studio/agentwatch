"""Module C: Tool thrash & stall metrics (deterministic).

Wraps signals from existing detectors (LoopDetector, ErrorBlindnessDetector,
ThrashDetector, StallDetector) into the 0..1 MetricResult format and adds a
turn-level ``turns_since_progress`` sub-metric.
"""

from __future__ import annotations

import hashlib
from itertools import islice
from typing import TYPE_CHECKING

from agentwatch.detectors.base import normalize_error
from agentwatch.detectors.health._window import (
    scaled_action_window,
    session_maturity_factor,
)
from agentwatch.detectors.health.loops import loop_keys
from agentwatch.detectors.security.secret_scanner import redact_truncate
from agentwatch.parser.models import MetricResult, Turn, is_tool_call, turns_from_buffer

if TYPE_CHECKING:
    from agentwatch.parser.models import ActionBuffer

def _tool_call_hashes(actions) -> list[str]:
    """A short hash per call of LoopDetector's keys for this window
    (loops.loop_keys), so a tool with neither path nor command (SendMessage,
    MCP tools) is keyed on its input, not its name alone."""
    return [hashlib.md5(k.encode(), usedforsecurity=False).hexdigest()[:12]
            for k in loop_keys(actions)]


# ---------------------------------------------------------------------------
# Sub-metrics
# ---------------------------------------------------------------------------

def _repeated_tool_calls(buffer: "ActionBuffer", window: int = 20) -> tuple[float, list[str]]:
    """Score for repeated identical tool calls among the last *window* tool calls.

    Only real tool calls count (``is_tool_call``, as in ``LoopDetector``):
    Claude Code's "queue-operation", "system" and "text_output" entries and
    other role labels are neither tallied nor allowed to take window slots,
    or a session with queued subagent notifications reads as a loop.

    Returns (score 0..1, evidence list).
    """
    recent = list(islice(
        (a for a in reversed(buffer.actions) if is_tool_call(a)), window,
    ))[::-1]
    if len(recent) < 4:
        return 0.0, []

    call_hashes = _tool_call_hashes(recent)
    hashes: dict[str, int] = {}
    for h in call_hashes:
        hashes[h] = hashes.get(h, 0) + 1

    max_count = max(hashes.values()) if hashes else 0
    # 4 repeats = 0.5, 8+ repeats = 1.0
    score = min(max(max_count - 3, 0) / 5.0, 1.0)

    evidence: list[str] = []
    if score > 0:
        worst = max(hashes, key=hashes.get)  # type: ignore[arg-type]
        # Find a representative action for the hash
        for a, h in zip(reversed(recent), reversed(call_hashes)):
            if h == worst:
                desc = a.tool_name
                if a.file_path:
                    desc += f" on {a.file_path}"
                elif a.command:
                    # Shown in rot "Top signals": redact before cutting.
                    desc += f": {redact_truncate(a.command, 60)}"
                evidence.append(f"'{desc}' repeated {max_count}x in last {window} tool calls")
                break

    return score, evidence


def _repeated_errors(buffer: "ActionBuffer", window: int = 20) -> tuple[float, list[str]]:
    """Score for repeated normalized error signatures."""
    recent = buffer.last(window, activity=True)
    raw = [a.error_message for a in recent if a.error_message]
    errors = [normalize_error(m) for m in raw]
    if not errors:
        return 0.0, []

    counts: dict[str, int] = {}
    for e in errors:
        counts[e] = counts.get(e, 0) + 1

    max_count = max(counts.values())
    # 3 same errors = 0.4, 6+ = 1.0
    score = min(max(max_count - 2, 0) / 4.0, 1.0)

    evidence: list[str] = []
    if score > 0:
        worst = max(counts, key=counts.get)  # type: ignore[arg-type]
        # Display text, so redact the raw message (normalizing lowercases a
        # key, which the scanner may then miss); grouping stays on the raw.
        sample = next(m for m, e in zip(raw, errors) if e == worst)
        shown = normalize_error(redact_truncate(sample, 400))[:80]
        evidence.append(f"error repeated {max_count}x: '{shown}'")

    return score, evidence


def _turns_since_progress(
    buffer: "ActionBuffer", turns: list[Turn] | None = None
) -> tuple[float, list[str]]:
    """Count turns since the last turn that had a file edit + successful bash.

    Returns (score 0..1, evidence).
    Score mapping: 3 turns = 0.3, 6 turns = 0.6, 10+ = 1.0
    """
    turns = turns_from_buffer(buffer) if turns is None else turns
    if not turns:
        return 0.0, []

    stale_count = 0
    for turn in reversed(turns):
        if turn.has_edit and turn.has_successful_bash:
            break
        stale_count += 1

    if stale_count <= 1:
        return 0.0, []

    score = min(stale_count / 10.0, 1.0)
    evidence: list[str] = []
    if score > 0.1:
        evidence.append(f"{stale_count} turns since last productive change")

    return score, evidence


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def compute_tool_thrash(
    buffer: "ActionBuffer", *, turns: list[Turn] | None = None
) -> MetricResult:
    """Compute the tool-thrash & stall metric."""

    window = scaled_action_window(buffer)
    tool_score, tool_ev = _repeated_tool_calls(buffer, window=window)
    err_score, err_ev = _repeated_errors(buffer, window=window)
    stall_score, stall_ev = _turns_since_progress(buffer, turns=turns)

    # Scale stall penalty by session maturity to avoid penalizing early conversation.
    # Tool/error repeats are real problems and stay at full strength.
    turns = turns_from_buffer(buffer) if turns is None else turns
    maturity = session_maturity_factor(turns)
    stall_score = stall_score * maturity

    tool_result = MetricResult(
        name="repeated_tool_calls", value=round(tool_score, 4), evidence=tool_ev
    )
    err_result = MetricResult(name="repeated_errors", value=round(err_score, 4), evidence=err_ev)
    stall_result = MetricResult(
        name="turns_since_progress", value=round(stall_score, 4), evidence=stall_ev
    )

    # Weighted combination
    combined = 0.35 * tool_score + 0.35 * err_score + 0.30 * stall_score

    evidence = tool_ev + err_ev + stall_ev

    return MetricResult(
        name="thrash",
        value=round(min(combined, 1.0), 4),
        evidence=evidence,
        contributors=[tool_result, err_result, stall_result],
    )
