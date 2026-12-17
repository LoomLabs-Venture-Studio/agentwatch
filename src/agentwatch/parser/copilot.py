"""GitHub Copilot CLI session (JSONL) log parsing.

Copilot CLI writes one ``events.jsonl`` per session under
``$COPILOT_HOME/session-state/<session-id>/`` (``COPILOT_HOME`` defaults to
``~/.copilot``, per ``copilot help environment``). Each line is
``{"type": ..., "data": {...}, "id": ..., "parentId": ..., "timestamp": ...}``.

Verified against a live capture from Copilot CLI 1.0.90 (2026-10-01). A tool
call is split across two events correlated by ``data.toolCallId``:

- ``tool.execution_start``: ``toolName``, ``arguments`` (a dict, e.g.
  ``{"path": ...}`` for ``view``/``edit``, ``{"command": ...}`` for ``bash``)
- ``tool.execution_complete``: ``success`` (bool), ``error.message`` on
  failure, ``result.content`` on success

So, like ``CodexParser``, calls are buffered by id until their completion
arrives.

Token usage: 1.0.90 writes only session totals (``session.shutdown``,
``session.usage_checkpoint``), which are not read. 1.0.103 (seen as
``1.0.103-unstable`` builds, 2026-12) also writes one ``session.usage_record``
per model call: ``data.usage`` with ``model``, ``inputTokens``,
``outputTokens``, ``cacheReadTokens``, ``cacheWriteTokens``,
``maxPromptTokens`` and ``accounting.usageId``. Each becomes a usage record
action (``USAGE_RECORD``, like Codex ``token_count``). Only these are read,
so a log with both kinds counts each call once. ``usage.cost`` is a
premium-request multiplier, not dollars, and Copilot bills by subscription,
so every action is ``unpriced``: cost shows as unknown, never $0.00.
"""

from __future__ import annotations

from .logs import _parse_timestamp, classify_tool, error_text, url_hostname
from .models import TURN_END, USAGE_RECORD, Action, ToolType


class CopilotParser:
    """Stateful parser for one Copilot CLI ``events.jsonl`` stream."""

    def __init__(self, session_id: str | None = None):
        self.session_id = session_id
        self._pending: dict[str, Action] = {}
        self._replied = False  # this model turn's assistant.message asked for no tools

    def parse_line(self, entry: dict) -> list[Action]:
        actions = self._parse(entry)
        for action in actions:
            action.unpriced = True  # see the module docstring
        return actions

    def _parse(self, entry: dict) -> list[Action]:
        event_type = entry.get("type")
        data = entry.get("data")
        if not isinstance(data, dict):
            return []

        if event_type == "session.start":
            self.session_id = data.get("sessionId") or self.session_id
            return []

        if event_type == "user.message":
            content = data.get("content")
            if not isinstance(content, str) or not content:
                return []
            return [Action(
                timestamp=_parse_timestamp(entry),
                tool_name="user_message",  # a NON_TOOL_ROLE_LABELS sentinel, like Cursor
                tool_type=ToolType.UNKNOWN,
                success=True,
                incoming_message=content,
                session_id=self.session_id,
                raw=entry,
            )]

        # Each model call is an assistant.turn_start .. assistant.turn_end pair;
        # the reply ends with one whose assistant.message has empty
        # toolRequests (live 1.0.90 capture). Permission prompts are not logged.
        if event_type == "assistant.message":
            self._replied = data.get("toolRequests") == []
            return []
        if event_type == "assistant.turn_end":
            replied, self._replied = self._replied, False
            return [Action(
                timestamp=_parse_timestamp(entry),
                tool_name=TURN_END,
                tool_type=ToolType.UNKNOWN,
                success=True,
                session_id=self.session_id,
                turn_end=True,
            )] if replied else []

        if event_type == "session.usage_record":
            usage = _usage_record(entry, data, self.session_id)
            return [usage] if usage is not None else []

        call_id = data.get("toolCallId")
        if event_type == "tool.execution_start" and call_id:
            name = data.get("toolName") or "unknown"
            args = data.get("arguments")
            args = args if isinstance(args, dict) else {}
            action = Action(
                timestamp=_parse_timestamp(entry),
                tool_name=name,
                tool_type=classify_tool(name),
                success=True,  # provisional; set by tool.execution_complete
                file_path=args.get("path"),
                command=args.get("command"),
                network_host=url_hostname(args.get("url")),  # web_fetch
                session_id=self.session_id,
                raw=entry,
            )
            # Written text (edit: new_str, create: file_text) goes where the secret
            # scanner reads Claude Code's Write/Edit input: raw["input"]["content"].
            written = [args[k] for k in ("new_str", "file_text") if isinstance(args.get(k), str)]
            if written:
                action.raw["input"] = {"content": "\n".join(written)}
            self._pending[call_id] = action
            return []

        if event_type == "tool.execution_complete" and call_id in self._pending:
            action = self._pending.pop(call_id)
            action.success = data.get("success") is not False
            error = data.get("error")
            if isinstance(error, dict):
                action.error_message = error_text(error)
            result = data.get("result")
            if isinstance(result, dict) and isinstance(result.get("content"), str):
                # Tool output goes where Claude Code's tool_result keeps it
                # (raw["content"]): the secret scanner's tool_output channel and
                # the indirect/hidden-injection detectors read it there.
                action.raw["content"] = result["content"]
            done = _parse_timestamp(entry)
            if done is not None and action.timestamp is not None:
                elapsed = done - action.timestamp
                action.duration_ms = max(int(elapsed.total_seconds() * 1000), 0)
            return [action]

        return []

    def flush(self) -> list[Action]:
        """Emit calls that never completed. Batch reads only, like CodexParser.flush()."""
        remaining = list(self._pending.values())
        self._pending.clear()
        for action in remaining:
            action.unpriced = True
        return remaining


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _usage_record(entry: dict, data: dict, session_id: str | None) -> Action | None:
    """One model call's usage from a ``session.usage_record`` event."""
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return None
    cache_read = _count(usage.get("cacheReadTokens"))
    cache_write = _count(usage.get("cacheWriteTokens"))
    # inputTokens includes both cache parts: a real 1.0.103 shutdown's
    # modelMetrics had inputTokens 2458223 = cache read 2273356 + cache write
    # 184780 + tokenDetails.input 87. Keep fresh input only, as codex.py and
    # cline.py do. outputTokens already includes reasoningTokens
    # (tokenDetails.output == outputTokens).
    tokens_in = max(_count(usage.get("inputTokens")) - cache_read - cache_write, 0)
    model = usage.get("model")
    accounting = usage.get("accounting")
    usage_id = accounting.get("usageId") if isinstance(accounting, dict) else None
    message_id = usage_id if isinstance(usage_id, str) and usage_id else entry.get("id")
    return Action(
        timestamp=_parse_timestamp(entry),
        tool_name=USAGE_RECORD,
        tool_type=ToolType.UNKNOWN,
        success=True,
        tokens_in=tokens_in,
        tokens_out=_count(usage.get("outputTokens")),
        cache_read_tokens=cache_read,
        cache_creation_tokens=cache_write,
        context_window=_count(usage.get("maxPromptTokens")),
        model=model if isinstance(model, str) and model else None,
        message_id=message_id if isinstance(message_id, str) and message_id else None,
        session_id=session_id,
        raw=entry,
    )
