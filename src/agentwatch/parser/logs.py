"""JSONL log parsing for various AI agents."""

from __future__ import annotations

import json
import logging
import re
from collections import OrderedDict
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

from .models import CONTEXT_WINDOW_1M, USAGE_RECORD, Action, ToolType, host_text

# Sensitive path patterns for security detection -- moved to
# `security_patterns.py` (Sprint 14) so `parser.models.ActionBuffer.add()`'s
# raw credential-access counter and `detectors/security/credentials.py` can
# share the same definitions without an import cycle. Re-exported here for
# backward compatibility with existing `from agentwatch.parser.logs import
# is_sensitive_path` call sites.
from .security_patterns import (
    SENSITIVE_PATH_REGEX,  # noqa: F401 -- re-exported, see comment above
    SENSITIVE_PATHS,  # noqa: F401 -- re-exported, see comment above
    is_sensitive_path,  # noqa: F401 -- re-exported, see comment above
)
from .shapes import strings, tool_command

logger = logging.getLogger(__name__)

# One item per line parse_file could not read, in the list a scan set here.
UNREADABLE: ContextVar[list | None] = ContextVar("unreadable_lines", default=None)


def note_unreadable(line: str = "\n", exc: Exception | None = None) -> None:
    """Count a skipped line, unless it is an unfinished last one."""
    unfinished = isinstance(exc, json.JSONDecodeError) and not line.endswith("\n")
    if (lines := UNREADABLE.get()) is not None and not unfinished:
        lines.append(1)


def __getattr__(name: str):
    # DEFAULT_SEARCH_PATHS (common agent log locations) is lazy: Path.home()
    # raises without a home dir, and that must not break importing the parser.
    # Claude Code: projects/ and logs/ under each config dir ($CLAUDE_CONFIG_DIR,
    # ~/.claude; claude_config.config_dirs()).
    if name == "DEFAULT_SEARCH_PATHS":
        from agentwatch.claude_config import config_dirs

        return [
            *(d / sub for d in config_dirs() for sub in ("projects", "logs")),
            Path.home() / ".moltbot" / "agents",
            Path.home() / ".clawdbot" / "agents",
            Path.cwd() / ".logs",
            Path.cwd() / "logs",
        ]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def classify_tool(tool_name: str) -> ToolType:
    """Classify a tool name into a ToolType."""
    name_lower = tool_name.lower()

    if any(x in name_lower for x in ["read", "view", "cat", "get_file"]):
        return ToolType.READ
    if any(x in name_lower for x in ["write", "create", "save"]):
        return ToolType.WRITE
    if any(x in name_lower for x in ["edit", "patch", "replace", "str_replace"]):
        return ToolType.EDIT
    if any(x in name_lower for x in ["bash", "shell", "exec", "run", "command"]):
        return ToolType.BASH
    if any(x in name_lower for x in ["search", "grep", "find", "glob"]):
        return ToolType.SEARCH
    if any(x in name_lower for x in ["list", "ls", "dir"]):
        return ToolType.LIST
    if any(x in name_lower for x in ["browser", "web", "navigate", "click"]):
        return ToolType.BROWSER
    if "mcp" in name_lower:
        return ToolType.MCP

    return ToolType.UNKNOWN


# Claude models with a 1M-token window (per the Anthropic model table,
# 2026-10). "[1m]" is Claude Code's 1M-context alias suffix.
# ponytail: a new 1M family needs a row here; until then its window is
# unknown, inferred from the first call over 200K, and no % is claimed.
_CLAUDE_1M_MODELS = re.compile(
    r"\[1m\]|claude-(fable|mythos|opus-5|opus-4-[678]|sonnet-5|sonnet-4-6|haiku-5)"
)


def claude_context_window(model: Any) -> int:
    """Context window of a Claude model id, 0 = unknown."""
    if isinstance(model, str) and _CLAUDE_1M_MODELS.search(model):
        return CONTEXT_WINDOW_1M
    return 0


# Result text kept on a call's Action (incoming_message, as Codex and Cline do),
# truncated.
_RESULT_TEXT_LIMIT = 2000
_MAX_PENDING_CALLS = 1024


class ClaudeCodeParser:
    """Stateful parser for one Claude Code log file.

    Two facts span JSONL lines, so the parser remembers them:

    * a ``tool_result`` answers a ``tool_use`` from an earlier line. The call's
      Action is emitted at once (security detectors must not wait); when its
      result arrives, that same Action is updated in place (``success``,
      ``error_message``, ``incoming_message``) and no separate Action is made.
    * Claude Code writes one line per content block of an API message, each
      repeating the message's ``usage``. Lines keep the full usage (the
      buffer counts each ``message.id`` once, at its maximum); within one
      line only the first Action carries it.

    A third fact is held back: a ``call-started`` record is written when a call
    starts to run, before or after its ``tool_use``. One with no ``tool_use``
    (Claude Code died in between) is an orphan, and ``flush`` returns it as the
    call it is (#302). Only the caller knows when no ``tool_use`` can come any
    more: ``parse_file`` at the end of the file, ``LogWatcher`` at the next user
    prompt.

    Use one instance per file: ``parse_file`` and ``LogWatcher`` each make one.
    """

    def __init__(self) -> None:
        self._calls: OrderedDict[str, Action] = OrderedDict()  # tool_use id -> Action
        self._started: dict[str, dict] = {}  # call-started records with no tool_use yet
        self._used: set[str] = set()  # tool_use ids seen
        self._flushed: set[str] = set()  # ids emitted as orphans

    def parse_entry(self, entry: dict) -> list[Action]:
        if entry.get("type") == "call-started":
            tool_use_id = entry.get("toolUseId")
            if isinstance(tool_use_id, str) and tool_use_id not in self._used:
                self._started[tool_use_id] = entry
                if len(self._started) > _MAX_PENDING_CALLS:
                    # Over the cap the oldest is emitted, never dropped: its
                    # command must still be checked. A tool_use that comes
                    # later only adds its tokens, as after flush().
                    oldest = next(iter(self._started))
                    return self._orphan(oldest, self._started.pop(oldest))
            return []
        result = _parse_claude_code(entry, self)
        if result is None:
            return []
        return result if isinstance(result, list) else [result]

    def flush(self) -> list[Action]:
        """The orphaned calls, once each, parsed like any ``tool_use``."""
        started, self._started = self._started, {}
        return [a for tool_use_id, record in started.items()
                for a in self._orphan(tool_use_id, record)]

    def _orphan(self, tool_use_id: str, record: dict) -> list[Action]:
        actions = self.parse_entry({
            "type": "assistant",
            "timestamp": record.get("timestamp"),
            "sessionId": record.get("sessionId"),
            "message": {"role": "assistant", "content": [{
                "type": "tool_use", "id": tool_use_id,
                "name": record.get("name") or "unknown",
                "input": record.get("input"),
            }]}})
        self._flushed.add(tool_use_id)
        return actions

    def _remember_call(self, tool_use_id: Any, action: Action) -> None:
        if isinstance(tool_use_id, str):
            self._used.add(tool_use_id)
            self._started.pop(tool_use_id, None)
            if tool_use_id in self._flushed:
                # Its tool_use came after all: the call is already out, so this
                # line only adds its tokens.
                action.tool_name, action.tool_type = USAGE_RECORD, ToolType.UNKNOWN
                action.file_path = action.command = None
                action.network_host = action.network_port = None
                action.raw = {}
                return
            self._calls[tool_use_id] = action
            if len(self._calls) > _MAX_PENDING_CALLS:
                self._calls.popitem(last=False)


def is_user_prompt(entry: dict) -> bool:
    """A Claude Code line that starts a new turn: a user line that is not a tool
    result, a note Claude Code added (isMeta) or a compaction summary."""
    message = entry.get("message")
    if entry.get("type") != "user" or not isinstance(message, dict):
        return False
    if entry.get("isMeta") or entry.get("isCompactSummary"):
        return False
    content = message.get("content")
    blocks = content if isinstance(content, list) else []
    return bool(content) and not any(
        isinstance(b, dict) and b.get("type") == "tool_result" for b in blocks)


def parse_claude_code_entry(entry: dict) -> Action | list[Action] | None:
    """Stateless wrapper over :class:`ClaudeCodeParser` for a single entry.

    Results cannot be matched to calls from earlier lines here; use
    ``ClaudeCodeParser`` (one per file) to follow a whole log.
    """
    return _parse_claude_code(entry, ClaudeCodeParser())


def _parse_claude_code(
    entry: dict, state: ClaudeCodeParser
) -> Action | list[Action] | None:
    """Parse a Claude Code JSONL log entry.

    Claude Code logs store one JSON object per line with structure:
        {type: "assistant"|"user", message: {role, content: [...]}, ...}

    Assistant messages contain tool_use blocks (the action).
    User messages contain tool_result blocks (the outcome), merged into the
    call's Action through *state*.
    """
    if entry.get("type") in _NON_ACTION_TYPES:
        return None
    try:
        msg = entry.get("message")
        if not isinstance(msg, dict):
            return _parse_claude_code_flat(entry)

        content = msg.get("content")
        if not isinstance(content, list):
            return _parse_claude_code_flat(entry)

        entry_type = entry.get("type") or msg.get("role")

        # Parse timestamp
        timestamp = _parse_timestamp(entry)

        # Token counts — check top-level keys first (older format), then
        # fall back to message.usage (current Claude Code format).
        usage = {}
        if isinstance(msg, dict):
            usage = msg.get("usage") or {}
        tokens_in = (
            entry.get("inputTokens")
            or entry.get("input_tokens")
            or usage.get("input_tokens")
            or 0
        )
        tokens_out = (
            entry.get("outputTokens")
            or entry.get("output_tokens")
            or usage.get("output_tokens")
            or 0
        )
        cost_usd = entry.get("costUSD") or 0.0
        cache_creation_tokens = (
            entry.get("cacheCreationInputTokens")
            or usage.get("cache_creation_input_tokens")
            or 0
        )
        cache_read_tokens = (
            entry.get("cacheReadInputTokens")
            or usage.get("cache_read_input_tokens")
            or 0
        )
        split = usage.get("cache_creation")
        cache_1h = (split.get("ephemeral_1h_input_tokens") or 0) if isinstance(split, dict) else 0
        # Identify the API call: every line of one message repeats its usage.
        call = {
            "model": msg.get("model") if isinstance(msg.get("model"), str) else None,
            "message_id": msg.get("id") if isinstance(msg.get("id"), str) else None,
        } if entry_type == "assistant" else {}
        # Within one entry only the first Action carries the usage.
        billing = {
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost_usd": cost_usd,
            "cache_creation_tokens": cache_creation_tokens,
            "cache_read_tokens": cache_read_tokens,
            "cache_creation_1h_tokens": cache_1h,
        }

        session_id = entry.get("sessionId")
        entry_cwd = entry.get("cwd") if isinstance(entry.get("cwd"), str) else None
        context_window = claude_context_window(msg.get("model"))

        actions: list[Action] = []

        # Collect assistant text blocks as outgoing_data for turn detection
        # and behavioral/repetition metrics.
        assistant_text_parts: list[str] = []
        if entry_type == "assistant":
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    text = block.get("text", "")
                    if text:
                        assistant_text_parts.append(text)
                elif isinstance(block, str):
                    assistant_text_parts.append(block)
        outgoing_data = "\n".join(assistant_text_parts) if assistant_text_parts else None

        for block in content:
            if not isinstance(block, dict):
                continue

            block_type = block.get("type")

            if block_type == "tool_use" and entry_type == "assistant":
                tool_name = block.get("name", "unknown")
                tool_input = block.get("input") or {}

                file_path = None
                command = None
                network_host = network_port = None

                if isinstance(tool_input, dict):
                    file_path = (
                        tool_input.get("file_path")
                        or tool_input.get("path")
                        or tool_input.get("file")
                    )
                    command = tool_command(tool_input)
                    network_host = url_hostname(tool_input.get("url"))  # WebFetch
                    network_port = url_port(tool_input.get("url"))

                actions.append(Action(
                    timestamp=timestamp,
                    tool_name=tool_name,
                    tool_type=classify_tool(tool_name),
                    success=True,  # Default; updated when tool_result arrives
                    file_path=file_path,
                    command=command,
                    network_host=network_host,
                    network_port=network_port,
                    context_window=context_window,
                    outgoing_data=outgoing_data,
                    session_id=session_id,
                    cwd=entry_cwd or None,
                    raw=block,
                    **billing,
                    **call,
                ))
                state._remember_call(block.get("id"), actions[-1])
                # Only the first tool_use in this entry gets the text and usage
                outgoing_data = None
                billing = dict.fromkeys(billing, 0)
                billing["cost_usd"] = 0.0

            elif block_type == "tool_result" and entry_type == "user":
                is_error = block.get("is_error", False)
                result_content = block.get("content", "")
                if isinstance(result_content, list):
                    result_content = " ".join(
                        b.get("text", "") for b in result_content if isinstance(b, dict)
                    )

                error_msg = (
                    _redact_truncate(str(result_content), 500)
                    if result_content else "Tool error"
                )
                tool_use_id = block.get("tool_use_id")
                call_action = (
                    state._calls.pop(tool_use_id, None)
                    if isinstance(tool_use_id, str) else None
                )
                if call_action is not None:
                    # The call's Action is already out; record its outcome on it.
                    if result_content:
                        # Unredacted, like Codex and Cline: the secret scanner
                        # reads it, and masks what it reports. A failed result
                        # is kept whole, as develop kept it in raw, so no
                        # finding past the cut is lost; a successful one is
                        # capped, which bounds a 2,000-action buffer of big
                        # Reads (scanning successes is new anyway).
                        text = str(result_content)
                        call_action.incoming_message = (
                            text if is_error else text[:_RESULT_TEXT_LIMIT]
                        )
                    call_action.result_revision += 1
                    call_action.completed_at = timestamp
                    if is_error:
                        call_action.success = False
                        call_action.error_message = error_msg
                        call_action.error_merged = True
                elif is_error:
                    # No call to merge into (log starts mid-session): keep the
                    # failure as an action of its own.
                    actions.append(Action(
                        timestamp=timestamp,
                        tool_name="tool_result",
                        tool_type=ToolType.BASH,  # Best guess; refined below
                        success=False,
                        error_message=error_msg,
                        cost_usd=cost_usd,
                        cache_creation_tokens=cache_creation_tokens,
                        cache_read_tokens=cache_read_tokens,
                        session_id=session_id,
                        raw=block,
                    ))

        # If assistant entry had text but no tool_use blocks, emit a
        # synthetic action so the text is visible to turn/metric logic.
        if assistant_text_parts and not actions and entry_type == "assistant":
            joined = "\n".join(assistant_text_parts)
            actions.append(Action(
                timestamp=timestamp,
                tool_name="text_output",
                tool_type=ToolType.UNKNOWN,
                success=True,
                outgoing_data=joined,
                context_window=context_window,
                session_id=session_id,
                raw={"type": "text", "text": joined[:500]},
                # A text-only reply that ends the turn (each line of the
                # message repeats its stop_reason). A subagent's reply
                # (isSidechain, also every line under subagents/) is not.
                turn_end=(msg.get("stop_reason") == "end_turn"
                          and not entry.get("isSidechain")),
                **billing,
                **call,
            ))

        if len(actions) == 1:
            return actions[0]
        if actions:
            return actions
        return None

    except Exception:
        note_unreadable()
        return None


def _redact_truncate(text: str, limit: int) -> str:
    """Mask secrets, then cut to *limit* (cutting first leaves part of a
    token straddling the cut unmasked). Imported lazily: the detectors
    package imports the parser package, so a module-level import cycles.
    """
    from agentwatch.detectors.security.secret_scanner import redact_truncate

    return redact_truncate(text, limit)


def error_text(value: Any) -> str | None:
    """A log's ``error`` field as text. Claude Code's ``system/api_error``
    logs a dict there; detectors expect a string. Falsy values (``False``,
    ``0``, ``{}``, ``[]``) mean no error."""
    if not value:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("message"), str):
        return value["message"]
    try:
        return json.dumps(value, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return str(value)


def url_hostname(url: Any) -> str | None:
    """The hostname of *url*, for ``Action.network_host``.

    Never the full URL: query strings carry tokens, and network_host is
    displayed and exported verbatim (issue #24).
    """
    if isinstance(url, (list, dict)):  # not text: still never lose a host
        return host_text([h for u in strings(url) if (h := url_hostname(u))])
    if not isinstance(url, str):
        return None
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def url_port(url: Any) -> int | None:
    """The port written in *url*, for ``Action.network_port``; None when it has
    none, an invalid one (``:99999``, ``:abc``) or no host. Of several URLs, the
    port that goes with the host url_hostname picked."""
    if isinstance(url, (list, dict)):
        host = url_hostname(url)
        return next((p for u in strings(url)
                     if url_hostname(u) == host and (p := url_port(u)) is not None), None)
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        return parts.port if parts.hostname else None
    except ValueError:
        return None


def _parse_timestamp(entry: dict) -> datetime | None:
    """Extract timestamp from a log entry.

    Returns a naive datetime (tzinfo stripped) so all parsed timestamps
    compare cleanly, or None when it is missing or unparseable. Never
    ``datetime.now()``: a stray "now" distorts session duration (#44).
    """
    timestamp_str = entry.get("timestamp") or entry.get("ts") or entry.get("time")
    if timestamp_str:
        try:
            parsed = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=None)
        except (ValueError, AttributeError):
            pass
    return None


# Claude Code 2.1.300+ also logs every model request: "api-request" (params,
# hashes) and "api-request-shape" (system prompt + tool list), both timed.
# "api-request-blob" (request message copies) is untimed and its type is
# neither user nor assistant, so it never yields an action; listed so that
# stays true. Claude Code 2.1.351+ writes "call-started" (toolUseId, name,
# input) when a tool call starts to run; the call itself still arrives as an
# assistant tool_use, so as a flat entry it was a phantom second call
# (ClaudeCodeParser keeps the ones whose tool_use never comes).
# tests/test_non_action_entries.py lists every known type: add new ones there.
_NON_ACTION_TYPES = frozenset(
    {
        "attachment", "pr-link", "file-history-delta", "continued-in",
        "api-request", "api-request-shape", "api-request-blob", "call-started",
    }
)


def _parse_claude_code_flat(entry: dict) -> Action | None:
    """Fallback parser for flat Claude Code entries (older format)."""
    # Current Claude Code logs interleave untimed metadata lines (last-prompt,
    # mode, ai-title, ...). They are not actions, and stamping them
    # datetime.now() wrecks session duration (#38).
    if not (entry.get("timestamp") or entry.get("ts") or entry.get("time")):
        return None
    # Plain user prompts are not agent actions either, and no detector reads
    # them (#46); timestamped bookkeeping (_NON_ACTION_TYPES) is dropped by
    # parse_claude_code_entry before it gets here.
    if entry.get("type") == "user" and isinstance(entry.get("message"), dict):
        return None
    try:
        timestamp = _parse_timestamp(entry)

        tool_name = (
            entry.get("tool")
            or entry.get("tool_name")
            or entry.get("type")
            or "unknown"
        )

        file_path = None
        for key in ["file", "path", "file_path", "filename"]:
            if entry.get(key):
                file_path = entry.get(key)
                break
        if not file_path and isinstance(entry.get("input"), dict):
            for key in ["path", "file", "file_path"]:
                if entry["input"].get(key):
                    file_path = entry["input"].get(key)
                    break

        command = (tool_command(entry, "command", "cmd", "shell_command")
                   or tool_command(entry.get("input")))

        success = entry.get("success", True)
        if "error" in entry or "err" in entry:
            success = False

        error_message = error_text(
            entry.get("error") or entry.get("err") or entry.get("error_message")
        )

        tokens_in = entry.get("tokens_in") or entry.get("input_tokens") or 0
        tokens_out = entry.get("tokens_out") or entry.get("output_tokens") or 0
        cost_usd = entry.get("costUSD") or 0.0
        cache_creation_tokens = entry.get("cacheCreationInputTokens") or 0
        cache_read_tokens = entry.get("cacheReadInputTokens") or 0

        session_id = entry.get("sessionId")

        return Action(
            timestamp=timestamp,
            tool_name=tool_name,
            tool_type=classify_tool(tool_name),
            success=success,
            file_path=file_path,
            command=command,
            error_message=error_message,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost_usd,
            cache_creation_tokens=cache_creation_tokens,
            cache_read_tokens=cache_read_tokens,
            session_id=session_id,
            raw=entry,
        )
    except Exception:
        note_unreadable()
        return None


def parse_moltbot_entry(entry: dict) -> Action | None:
    """Parse a Moltbot/Clawdbot JSONL session log entry."""
    try:
        # Moltbot stores sessions in ~/.moltbot/agents/<id>/sessions/*.jsonl
        timestamp = _parse_timestamp(entry)

        # Message type detection
        msg_type = entry.get("type") or entry.get("role")

        # Skill information - at top level in Moltbot
        skill_name = entry.get("skill")

        # Tool calls in Moltbot - can be dict or nested
        tool_call = entry.get("tool_call") or {}
        if isinstance(tool_call, dict):
            tool_name = tool_call.get("name") or entry.get("tool_name") or msg_type or "message"
            tool_input = tool_call.get("input") or {}
        else:
            tool_name = msg_type or "message"
            tool_input = {}

        # Extract file paths from tool inputs
        file_path = None
        if isinstance(tool_input, dict):
            file_path = tool_input.get("path") or tool_input.get("file")

        # Command extraction
        command = tool_command(tool_input)

        # Network information for security
        network_host = None
        network_port = None
        if isinstance(tool_input, dict):
            host = tool_input.get("host")
            if not (isinstance(host, str) and host.strip()):  # non-text/blank: use the URL
                # first; a host inside a list or dict still counts if suspicious
                host = host_text([*strings(url_hostname(tool_input.get("url"))),
                                  *(h for h in strings(host) if h.strip())])
            network_host = host
            port = tool_input.get("port")
            if isinstance(port, int) and not isinstance(port, bool):
                network_port = port
            elif network_host == url_hostname(tool_input.get("url")):
                network_port = url_port(tool_input.get("url"))

        # Incoming messages (for prompt injection detection)
        incoming_message = None
        if msg_type in ("user", "incoming", "message"):
            incoming_message = entry.get("content") or entry.get("text") or entry.get("message")

        # Outgoing data (for exfiltration detection)
        outgoing_data = None
        if msg_type in ("assistant", "outgoing", "response"):
            outgoing_data = entry.get("content") or entry.get("text")

        # Success/error
        success = entry.get("success", True)
        error_message = error_text(entry.get("error"))
        if error_message:
            success = False

        session_id = entry.get("session_id") or entry.get("sessionId")

        return Action(
            timestamp=timestamp,
            tool_name=tool_name,
            tool_type=classify_tool(tool_name),
            success=success,
            file_path=file_path,
            command=command,
            error_message=error_message,
            incoming_message=incoming_message,
            outgoing_data=outgoing_data,
            network_host=network_host,
            network_port=network_port,
            skill_name=skill_name,
            session_id=session_id,
            raw=entry,
        )
    except Exception:
        note_unreadable()
        return None


#  Known Codex rollout-line event-type strings (RolloutLine envelope's
#  top-level "type" field). Used by detect_log_format to sniff Codex logs
#  without a distinctive top-level key the way Claude Code (sessionId/cwd)
#  or Moltbot (skill/tool_call) have.
#
#  PLAYBOOK Sprint 8 (2026-07-14): the original 4 values were confirmed by
#  research against issue trackers/community tools, not the primary source.
#  Fetched the real, current codex-rs/protocol/src/protocol.rs from
#  github.com/openai/codex @ main directly: `RolloutItem`
#  (`#[serde(tag = "type", content = "payload")]`, flattened into
#  `RolloutLine`) has 8 real variants, not 4 -- the original set is missing
#  "compacted", "world_state", "inter_agent_communication", and
#  "inter_agent_communication_metadata" (the latter two are a multi-agent
#  feature not previously documented anywhere in this investigation).
#  Practical impact is low (detect_log_format only needs the FIRST entry,
#  and "session_meta" is always first in a real rollout file), but this is
#  now complete against the real enum rather than a partial guess.
_CODEX_EVENT_TYPES = frozenset(
    {
        "session_meta",
        "response_item",
        "event_msg",
        "turn_context",
        "compacted",
        "world_state",
        "inter_agent_communication",
        "inter_agent_communication_metadata",
    }
)


class UnsupportedLogFormatError(ValueError):
    """A log file that is not a recognised agent log (binary, or unknown JSONL)."""

    def __init__(self, path: Path, reason: str):
        self.path = path
        self.reason = reason
        super().__init__(f"unsupported log format: {path} ({reason})")


class LogUnreadableError(Exception):
    """A recognised log that cannot be read right now (e.g. a locked SQLite db)."""

    def __init__(self, path: Path, reason: str):
        self.path = path
        self.reason = reason
        super().__init__(f"cannot read log: {path} ({reason})")


# How many decoded dict entries may be unrecognised ("unknown") before a log
# counts as an unsupported format. "skip" entries, undecodable lines and
# non-dict JSON don't count. Shared by sniff_jsonl_format, _parse_jsonl and
# LogWatcher via FormatSniffer, so claims() and the parsers always agree.
FORMAT_SNIFF_LINES = 50


# Claude Code bookkeeping lines with no session id of their own.
_CLAUDE_METADATA_TYPES = frozenset(
    {"file-history-snapshot", "file-history-delta", "summary", "config"}
)


def is_binary_file(path: Path) -> bool:
    """True if the file's head has a NUL byte. JSONL and Markdown never do."""
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(8192)
    except OSError:
        return False


def is_json_array_file(path: Path) -> bool:
    """True if the file's first non-whitespace character is ``[``: a whole-file
    JSON array (e.g. a Roo/Kilo ``api_conversation_history.json``), never JSONL."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    return head.decode("utf-8-sig", errors="ignore").lstrip().startswith("[")


def ensure_supported_log(path: Path) -> None:
    """Raise UnsupportedLogFormatError if no adapter claims *path* and its content
    is binary or unrecognised JSONL. Empty/undecidable files pass (they may
    still be filling up)."""
    from agentwatch.agents import adapter_for
    from agentwatch.agents.base import sniff_jsonl_format

    if adapter_for(path) is not None:
        return
    if is_binary_file(path):
        raise UnsupportedLogFormatError(path, "binary file, not a JSONL agent log")
    if is_json_array_file(path):
        raise UnsupportedLogFormatError(path, "a JSON array no adapter claims, not a JSONL log")
    if sniff_jsonl_format(path) == "unknown":
        raise UnsupportedLogFormatError(path, "no recognised agent log records")


def detect_log_format(first_entry: dict) -> str:
    """Detect which agent wrote a log from one decoded JSONL entry.

    Returns "skip" for metadata-only entries that should not lock the format
    decision, and "unknown" when nothing matches (including non-dict JSON).
    """
    if not isinstance(first_entry, dict):
        return "unknown"
    entry_type = first_entry.get("type", "")
    if not isinstance(entry_type, str):
        entry_type = ""

    # Claude Code message: {type: user|assistant, message: {role/content, ...}}
    if entry_type in ("user", "assistant") and "message" in first_entry:
        msg = first_entry.get("message", {})
        if isinstance(msg, dict) and ("role" in msg or "content" in msg):
            return "claude_code"

    # Gemini CLI session header (always line 1 of chats/session-*.jsonl).
    # Before the Claude Code checks: it also has a sessionId (#39, #65).
    if "projectHash" in first_entry and "sessionId" in first_entry:
        return "gemini"

    # Older flat Claude Code entries: Claude-specific field names, or a
    # sessionId alongside a tool name. A bare sessionId is not enough --
    # other agents (e.g. Gemini CLI) use that key too (#39).
    if "costUSD" in first_entry or "cacheCreationInputTokens" in first_entry:
        return "claude_code"
    if "sessionId" in first_entry and ("tool" in first_entry or "tool_name" in first_entry):
        return "claude_code"

    # Claude Code metadata lines (mode, last-prompt, attachment, system, ...)
    # -- don't lock the format, wait for a real message.
    if entry_type in _CLAUDE_METADATA_TYPES or (entry_type and "sessionId" in first_entry):
        return "skip"

    # Moltbot indicators
    if "skill" in first_entry:
        return "moltbot"
    if "tool_call" in first_entry and isinstance(first_entry.get("tool_call"), dict):
        return "moltbot"
    # Not Cursor's agent transcripts ({role, message: {content: [...]}}), a
    # format we don't parse. Any other role line is read, whatever its content.
    if "role" in first_entry and not isinstance(first_entry.get("message"), dict):
        return "moltbot"

    # Codex indicators — a "type" value from the known RolloutLine event
    # set, with none of Claude Code's/Moltbot's distinguishing keys above
    # (already ruled out by this point).
    if entry_type in _CODEX_EVENT_TYPES:
        return "codex"

    # Copilot CLI events.jsonl: dotted "type" with the body under "data".
    # Only the first entry is sniffed, and that is always session.start. A
    # live 1.0.90 capture also has model.* events, which this list leaves out.
    if isinstance(first_entry.get("data"), dict) and entry_type.startswith(
        ("session.", "user.", "system.", "assistant.", "tool.")
    ):
        return "copilot"

    # agy (Antigravity CLI) transcript.jsonl: numbered steps.
    if "step_index" in first_entry and "source" in first_entry:
        return "agy"

    # Copilot in VS Code chatSessions/*.jsonl: a mutation log whose first
    # line is the kind 0 session snapshot (parser/copilot_vscode.py).
    snapshot = first_entry.get("v")
    if (
        first_entry.get("kind") == 0
        and isinstance(snapshot, dict)
        and "sessionId" in snapshot
        and "requests" in snapshot
    ):
        return "copilot_vscode"

    return "unknown"


class FormatSniffer:
    """Incremental log-format decision over a stream of decoded entries.

    The first recognised entry locks the format. "skip" entries are ignored,
    and so are up to FORMAT_SNIFF_LINES "unknown" ones -- a stray first line
    must not make a real agent log unreadable (#39). Only once that many
    unknown entries arrive with nothing recognised does the format lock to
    "unknown". Feed it entries one at a time; state persists across calls, so
    a live tail can feed it across reads.
    """

    def __init__(self) -> None:
        self.format: str | None = None
        self.unknown_seen = 0
        # "skip" entries are Claude Code metadata. Some carry content the
        # detectors scan (system, queue-operation), so callers replay them
        # once the format locks to claude_code instead of dropping them.
        self.skipped: list[dict] = []

    def feed(self, entry: object) -> str | None:
        """Return the locked format ("unknown" included), or None if undecided."""
        if self.format is not None:
            return self.format
        fmt = detect_log_format(entry)
        if fmt == "skip":
            self.skipped.append(entry)
            return None
        if fmt == "unknown":
            self.unknown_seen += 1
            if self.unknown_seen >= FORMAT_SNIFF_LINES:
                self.format = "unknown"
            return self.format
        self.format = fmt
        return fmt

    def finish(self) -> str | None:
        """Decision at end of input: undecided input that held any unknown
        entry (and nothing recognised) is "unknown"; skip-only stays None."""
        if self.format is None and self.unknown_seen:
            return "unknown"
        return self.format

    def take_skipped(self) -> list[dict]:
        """Hand back the skipped Claude Code metadata entries, once."""
        skipped, self.skipped = self.skipped, []
        return skipped

    def take_metadata_only(self) -> list[dict]:
        """End-of-input rule shared by parse_file and LogWatcher: undecided
        input holding only Claude Code metadata (no unknown entry) is parsed
        as Claude Code. Returns those entries once, else []."""
        return self.take_skipped() if self.finish() is None else []


def _parse_jsonl(path: Path, session_id: str | None = None) -> Iterator[Action]:
    """JSONL body of parse_file (Claude Code / Moltbot / Codex / Copilot / agy / Gemini)."""
    # Imported lazily (not at module level) to avoid a logs.py <-> codex.py
    # circular import — codex.py imports classify_tool from this module at
    # its own module level.
    from .agy import AgyParser
    from .codex import CodexParser
    from .copilot import CopilotParser
    from .gemini import GeminiParser

    if is_binary_file(path):
        raise UnsupportedLogFormatError(path, "binary file, not a JSONL agent log")
    if is_json_array_file(path):
        raise UnsupportedLogFormatError(path, "a JSON array no adapter claims, not a JSONL log")

    sniffer = FormatSniffer()
    log_format = None
    codex_parser: CodexParser | CopilotParser | AgyParser | GeminiParser | None = None
    claude_parser = ClaudeCodeParser()

    def parse(entry: dict) -> list[Action]:
        try:
            if log_format == "moltbot":
                result = parse_moltbot_entry(entry)
            elif log_format in ("codex", "copilot", "agy", "gemini"):
                result = codex_parser.parse_line(entry)
            else:
                result = claude_parser.parse_entry(entry)
        except Exception as exc:
            # As LogWatcher: a malformed line is skipped, the rest is still
            # read. Only the type is logged (lines can hold secrets).
            logger.debug("Skipping unparseable line in %s (%s)", path, type(exc).__name__)
            note_unreadable()
            return []
        if not isinstance(result, list):
            result = [result] if result else []
        return [a for a in result if session_id is None or a.session_id == session_id]

    # Text but not JSONL (a .txt, or every line garbage): an unsupported
    # format, not an empty log (#242). One-shot read only; LogWatcher's live
    # tail never raises on a line that may still be half written.
    has_text = has_json = False
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            has_text = True

            try:
                entry = json.loads(line)
            except (ValueError, RecursionError) as exc:  # also: too deep, or a huge number
                note_unreadable(raw_line, exc)
                continue
            has_json = True
            if not isinstance(entry, dict):
                continue

            # Detect format on the first recognised entry; metadata-only and
            # (within the sniff window) unrecognised entries are skipped.
            if log_format is None:
                log_format = sniffer.feed(entry)
                if log_format is None:
                    continue
                if log_format == "unknown":
                    raise UnsupportedLogFormatError(path, "no recognised agent log records")
                if log_format == "codex":
                    codex_parser = CodexParser()
                elif log_format == "copilot":
                    codex_parser = CopilotParser()
                elif log_format == "agy":
                    # agy transcripts carry no session id; tag with the requested one.
                    codex_parser = AgyParser(session_id)
                elif log_format == "gemini":
                    codex_parser = GeminiParser()
                elif log_format == "claude_code":
                    for skipped in sniffer.take_skipped():
                        yield from parse(skipped)

            yield from parse(entry)

        if has_text and not has_json:
            raise UnsupportedLogFormatError(path, "no JSON lines, not a JSONL agent log")
        if log_format is None:
            # File ended inside the sniff window with only unrecognised entries.
            if sniffer.finish() == "unknown":
                raise UnsupportedLogFormatError(path, "no recognised agent log records")
            # Only Claude Code metadata (no message yet): parse it as Claude
            # Code, as before #39.
            log_format = "claude_code"
            for skipped in sniffer.take_metadata_only():
                yield from parse(skipped)

        # One-shot batch read: end-of-file legitimately means "this is
        # everything", so flush any function_call left waiting for output
        # (Claude Code: call-started left waiting for its tool_use) that will
        # now never arrive in this file. (LogWatcher's live-tail
        # equivalent deliberately does NOT do this — see watcher.py.)
        for action in (codex_parser or claude_parser).flush():
            if session_id is None or action.session_id == session_id:
                yield action


def parse_file(
    path: Path, session_id: str | None = None, analytics_log: Path | None = None
) -> Iterator[Action]:
    """Parse an agent log file, auto-detecting format.

    Args:
        path: Path to the log file. JSONL (Claude Code / Moltbot / Codex) is
            auto-detected by content; a ``.md`` extension is dispatched to
            the Aider Markdown chat-history parser, and a ``.vscdb``
            extension to Cursor's ``state.vscdb`` SQLite store, instead.
        session_id: Optional session ID to filter by. When provided, only actions
            from this exact session are yielded (prevents log bleeding between
            sessions). For a ``.vscdb`` path this is the Cursor composer_id to
            parse; when omitted the most-recently-active agent-mode composer
            is auto-picked (see ``cursor_source.select_latest_agent_composer``).
        analytics_log: Optional path to an Aider ``--analytics-log`` JSONL
            sidecar. Only used when ``path`` is a ``.md`` Aider transcript;
            ignored for JSONL logs.
    """
    from agentwatch.agents import adapter_for

    adapter = adapter_for(path)
    if adapter is None:
        yield from _parse_jsonl(path, session_id)
        return
    yield from adapter.parse_file(path, session_id, analytics_log=analytics_log)


def find_log_files(base_path: Path | None = None) -> list[Path]:
    """Find all relevant log files for known agents."""
    log_files = []

    if base_path:
        search_paths = [base_path]
    else:  # a monkeypatched value, else the lazy default
        search_paths = globals().get("DEFAULT_SEARCH_PATHS") or __getattr__("DEFAULT_SEARCH_PATHS")

    for search_path in search_paths:
        if search_path.exists():
            log_files.extend(search_path.rglob("*.jsonl"))

    # Sort by modification time, newest first
    log_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

    return log_files


def find_latest_session(base_path: Path | None = None) -> Path | None:
    """Find the most recently modified main session log.

    Claude Code writes subagent transcripts under ``<session>/subagents/``;
    those are skipped unless nothing else exists (#63).
    """
    log_files = find_log_files(base_path)
    main = [p for p in log_files if "subagents" not in p.parts]
    return (main or log_files or [None])[0]
