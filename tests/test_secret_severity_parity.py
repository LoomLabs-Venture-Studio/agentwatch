"""GitHub tokens are rated like every other live credential (QA sweep D 5.4).

A GitHub PAT in a Bash tool result was a MEDIUM `secret_leak`, so it never
reached `--notify-min high`. Severity is set by the channel the secret was
seen in (``_CHANNEL_SEVERITY``), not by the secret's type: an AWS, Anthropic
or OpenAI key in the same tool result is MEDIUM too, and a GitHub token in a
command (HIGH) or a written file (CRITICAL) is rated like them. These tests
pin that parity, so a GitHub token is never rated below another live key.
"""

from __future__ import annotations

from datetime import datetime

import pytest

from agentwatch.detectors.security.secret_scanner import SecretLeakScanner
from agentwatch.parser.models import Action, ActionBuffer, ToolType

# Random-looking (never a documented example or a dummy run), built at run
# time so no secret-shaped literal sits in the repo.
SECRETS = {
    "github_pat": "ghp_" + "Zq7Lm2Xw9Rt4Kp8Vn3Bc6Hd1Fs5Gj0Ty2Ue8",
    "github_oauth": "gho_" + "Wn4Pq8Lr2Xz6Km9Tc3Vb7Hj1Fd5Gs0Yu2Ae6",
    "github_fine_grained_pat": "github_pat_" + "11ABCDEFG0Zq7Lm2Xw9Rt4_Kp8Vn3Bc6Hd1Fs5Gj0",
    "aws_access_key": "AKIA" + "Q7ZLM2XW9RT4KP8V",
    "anthropic_api_key": "sk-ant-" + "api03-Zq7Lm2Xw9Rt4Kp8Vn3Bc6Hd1Fs5Gj",
}


def _action(channel: str, secret: str) -> Action:
    if channel == "bash_command":
        kw = {"tool_type": ToolType.BASH, "command": f"deploy --token {secret}"}
    elif channel == "tool_result":
        kw = {"tool_type": ToolType.BASH, "command": "env",
              "incoming_message": f"TOKEN={secret}\n"}
    else:  # file_write
        kw = {"tool_type": ToolType.WRITE, "file_path": "/p/config.txt",
              "raw": {"input": {"file_path": "/p/config.txt", "content": f"token {secret}\n"}}}
    tool_type = kw.pop("tool_type")
    return Action(timestamp=datetime(2026, 3, 1, 12, 0), tool_name=tool_type.value,
                  tool_type=tool_type, success=True, **kw)


def _severity(channel: str, secret_type: str) -> str:
    buffer = ActionBuffer()
    buffer.add(_action(channel, SECRETS[secret_type]))
    found = {w.details["secret_type"]: w.severity.value
             for w in SecretLeakScanner().check_many(buffer)}
    assert secret_type in found, found
    return found[secret_type]


@pytest.mark.parametrize("channel, expected", [
    ("tool_result", "medium"), ("bash_command", "high"), ("file_write", "critical"),
])
def test_github_tokens_rated_like_other_live_credentials(channel, expected):
    ratings = {t: _severity(channel, t) for t in SECRETS}
    assert set(ratings.values()) == {expected}, ratings
