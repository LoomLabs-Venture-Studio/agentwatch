"""Log timestamps must refer to the same instant across parsers (#325)."""

from datetime import datetime

import pytest

from agentwatch.parser.codex import CodexParser
from agentwatch.parser.cursor_source import bubble_to_action
from agentwatch.parser.logs import parse_claude_code_entry


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        ("2026-12-23T02:00:00+02:00", datetime(2026, 12, 23)),
        ("2026-12-22T20:30:00.123-03:30", datetime(2026, 12, 23, 0, 0, 0, 123000)),
        ("2026-12-23T00:00:00Z", datetime(2026, 12, 23)),
        ("2026-12-23T01:00:00", datetime(2026, 12, 23, 1)),
        ("invalid", None),
        ("0001-01-01T00:00:00+01:00", None),  # UTC would fall outside datetime's range
    ],
)
def test_action_timestamps_are_naive_utc(timestamp, expected):
    claude = parse_claude_code_entry({"tool": "Read", "timestamp": timestamp})
    (codex,) = CodexParser().parse_line(
        {
            "type": "response_item",
            "timestamp": timestamp,
            "payload": {"type": "function_call", "name": "shell", "arguments": "{}"},
        }
    )
    cursor = bubble_to_action({"type": 1, "createdAt": timestamp}, "composer")

    for action in (claude, codex, cursor):
        assert action.timestamp == expected
