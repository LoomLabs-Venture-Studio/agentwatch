"""Agent display names, stdlib only.

Kept out of `agentwatch.agents` (re-exported there): importing anything under
that package loads every adapter (psutil, sqlite3), and alerts.who() runs in
the Claude Code hook.
"""

# Names as shown to people (table, alerts). Unknown ids are shown as they are.
DISPLAY_NAMES = {
    "claude-code": "Claude Code", "claude-desktop": "Claude Desktop", "codex": "Codex",
    "cursor": "Cursor", "copilot": "Copilot", "copilot-vscode": "Copilot VS Code",
    "gemini": "Gemini", "aider": "Aider", "cline": "Cline", "kilo-code": "Kilo Code",
    "opencode": "OpenCode", "moltbot": "Moltbot", "agy": "Antigravity",
}


def display_name(agent: str) -> str:
    """'claude-code' -> 'Claude Code'."""
    return DISPLAY_NAMES.get(agent, agent)
