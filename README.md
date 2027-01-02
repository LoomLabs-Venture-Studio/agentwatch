<p align="center">
  <img src="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/develop/docs/assets/images/banner-animated.svg" alt="AgentWatch: know when your AI coding assistant needs you" width="100%">
</p>

<p align="center">
  <a href="https://pypi.org/project/agentwatch-monitor/"><img src="https://img.shields.io/pypi/v/agentwatch-monitor.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
  <a href="https://github.com/LoomLabs-Venture-Studio/agentwatch/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://agentwatch.info/get-started/">Get started</a> ·
  <a href="https://agentwatch.info/commands/">Commands</a> ·
  <a href="https://agentwatch.info/what-it-checks/">What it checks</a> ·
  <a href="https://agentwatch.info/faq/">FAQ</a>
</p>

AgentWatch tells you when your coding agent is going in circles, burning money
or doing something risky with your keys and data. Soon it will also show each file
your agents change, read or send, and where it went.

<table>
  <tr>
    <th width="50%">In your terminal</th>
    <th width="50%">In your browser (coming next)</th>
  </tr>
  <tr>
    <td><a href="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/develop/docs/assets/images/dashboard.svg"><img src="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/develop/docs/assets/images/dashboard.svg" alt="The AgentWatch terminal dashboard with four sessions" width="100%"></a></td>
    <td><a href="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/develop/docs/assets/images/live-page-preview.png"><img src="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/develop/docs/assets/images/live-page-preview.png" alt="Design preview of the live page: a timeline of files changed, read and sent" width="100%"></a></td>
  </tr>
</table>

<p align="center"><sub>Sample data. The browser page is a design preview and still being built. Click a picture to enlarge it.</sub></p>

## Install

```bash
pipx install "agentwatch-monitor[re2]"
```

If `re2` won't build on your system, leave out `[re2]`. Scans still work, only slower.

## Use

```bash
agentwatch watch-all
```

That opens a live dashboard of every agent running on your computer.

| Command | What you get |
| --- | --- |
| `agentwatch check` | A health score for your latest session |
| `agentwatch security-scan` | Leaked keys, prompt injection and risky commands |
| `agentwatch ps` | Running agents, and which ones skip approvals or the sandbox |
| `agentwatch ledger` | What a session ran, changed, deleted and contacted |
| `agentwatch config-scan` | Risky settings, MCP servers, hooks and skills |
| `agentwatch report` | This week's spend, and how much of it was wasted |
| `agentwatch visual` | The reports in your browser |

Exit codes work in CI. See [all commands](https://agentwatch.info/commands/).

## Claude Code plugin

```text
/plugin marketplace add LoomLabs-Venture-Studio/agentwatch
/plugin install agentwatch@agentwatch
```

Install AgentWatch first. The plugin nudges Claude when it gets stuck, blocks a
looping step once, and asks you before a catastrophic command or a read of your
secrets files. It can also [cap spending](https://agentwatch.info/commands/#budget)
and [alert you](https://agentwatch.info/commands/#notify) when Claude is waiting.

It won't contain an agent that is trying to get around it. Use a sandbox for that.

## Works with

Claude Code, Cursor, Aider, Codex, GitHub Copilot (CLI and VS Code), Antigravity,
Gemini CLI, OpenCode, Kilo Code, Cline and Claude Desktop.

Some have only been tested with sample logs.
[See which](https://agentwatch.info/supported-agents/).

## Privacy

AgentWatch reads the logs already on your computer. It has no server, account or
telemetry, and your code and conversations are never uploaded. The checks are
plain rules, not AI. [What it uses the network for](https://agentwatch.info/faq/).

## Contributing

Pull requests target `develop`.

```bash
pip install -e ".[dev,siem,llm]"
python -m pytest tests/
ruff check .
```

MIT licensed. Built by [LoomLabs](https://loomlabs.io).
