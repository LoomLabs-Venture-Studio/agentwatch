"""The command guard normalises a path before a secrets match (round-2 red
team): `~/.ssh/./id_rsa`, `.ssh//id_rsa`, `.ssh/x/../id_rsa` and a Grep over
`~/.ssh/.` ask like the plain path, and normalising never turns develop's ask
into an allow (the path is matched as written and normalised).
"""

from __future__ import annotations

import json

import guard_develop_295 as develop
import pytest

from agentwatch import coach, guard


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    monkeypatch.setattr(coach, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(coach, "user_state_dir", lambda: tmp_path / "user-state")


def _payload(tool_input: dict, tool: str = "Bash", cwd: str | None = None) -> str:
    data = {"session_id": "sess-1", "transcript_path": "/nonexistent.jsonl",
            "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input, "tool_use_id": "t1"}
    if cwd is not None:
        data["cwd"] = cwd
    return json.dumps(data)


def _reason(tool_input: dict, tool: str = "Bash", cwd: str | None = None) -> str | None:
    out = coach.run(_payload(tool_input, tool, cwd))
    if out is None:
        return None
    spec = json.loads(out)["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    return spec["permissionDecisionReason"]


# --- path normalisation ----------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/home/dev/.ssh/./id_rsa",
    "/home/dev/.ssh//id_rsa",
    "/home/dev/.ssh/x/../id_rsa",
    "~/.ssh/./id_ed25519",
    "/home/dev/.aws/./credentials",
    "/home/dev/.aws//credentials",
    "/home/dev/.docker/./config.json",
    "/home/dev/.kube//config",
    r"C:\Users\x\.ssh\.\id_rsa",
    "/repo/./.env",
])
def test_read_of_a_secret_through_dots_asks(path):
    reason = _reason({"file_path": path}, "Read")
    assert reason is not None and reason.startswith("agentwatch: this reads a file")
    assert _reason({"command": f'cat "{path}"'}) == reason


@pytest.mark.parametrize("path", ["/home/dev/.ssh/.", "/home/dev/.ssh/./",
                                  "/home/dev/.ssh/x/..", "/home/dev/.aws/."])
def test_grep_of_a_key_dir_through_dots_asks(path):
    reason = _reason({"pattern": ".", "path": path, "output_mode": "content"}, "Grep")
    assert reason is not None and reason.startswith("agentwatch: this reads a file")


_PARTS = ["", ".", "..", "x", ".ssh", ".aws", ".docker", ".kube", "id_rsa", "id_rsa.pub",
          "credentials", "config", "config.json", ".env", ".env.example", ".env.local",
          "key.pem", ".netrc", "~", "/"]


def test_normalising_never_turns_an_ask_into_an_allow():
    """Every path develop's secret_label named still gets the same label."""
    import itertools

    seen = 0
    for parts in itertools.product(_PARTS, repeat=3):
        for sep in ("/", "\\", "//"):
            path = sep.join(parts)
            old = develop.secret_label(path)
            if old is not None:
                seen += 1
                assert guard.secret_label(path) == old, path
    assert seen > 500
