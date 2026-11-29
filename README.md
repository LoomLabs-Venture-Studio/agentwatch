<p align="center">
  <img src="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/main/docs/assets/images/banner.svg" alt="AgentWatch: know when your AI coding assistant needs you" width="100%">
</p>

<p align="center">
  <a href="https://pypi.org/project/agentwatch-monitor/"><img src="https://img.shields.io/pypi/v/agentwatch-monitor.svg" alt="PyPI"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
  <a href="https://github.com/LoomLabs-Venture-Studio/agentwatch/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT license"></a>
  <br>
  <a href="https://agentwatch.info"><b>agentwatch.info</b></a>
</p>

AgentWatch watches Claude Code, Cursor, Codex and other AI coding assistants
while they work. It tells you when one is going in circles, keeps failing,
burns money, or does something risky with your keys or data. It runs on
your own computer and reads the logs your assistant already writes.

![The AgentWatch dashboard with four sessions](https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/main/docs/assets/images/dashboard.svg)

## Install

```bash
pipx install agentwatch-monitor
```

## Quick start

```bash
agentwatch check           # check your latest session
agentwatch watch-all       # live dashboard of every running assistant
agentwatch security-scan   # leaked keys, prompt injection, risky commands
agentwatch visual          # all the reports in your browser
agentwatch tools           # every tool a session used, and what failed
agentwatch subagents       # health of each subagent (cto, engineer, qa...)
agentwatch ps              # running agents, with approvals and sandbox posture
agentwatch ledger          # what a session ran, changed, deleted and contacted
agentwatch config-scan     # risky agent configs, MCP servers, hooks and skill scripts
```

`agentwatch ps` has a POSTURE column: `yolo · no sandbox` (red) means an agent
runs with approvals skipped and outside any sandbox; `approvals · sandboxed`
(green) is the safe end; `auto-review` means a model, not you, approves
actions. It reads the agent's own flags and config (Claude Code, Codex, Gemini
CLI, Copilot CLI) and its parent processes (srt, bwrap, firejail, sandbox-exec,
containers). `ps --json` has it as a `posture` object. `ps` also shows each
session's git BRANCH and CTX, how full its context window is (yellow from 80%,
red from 95%); `watch-all` and `visual` show both too.

`agentwatch config-scan --baseline` records the skills, plugins and MCP
servers installed now (as keyed hashes only, never contents or secrets).
Later `config-scan` runs report anything changed (medium), added or removed
since, so a skill or MCP server that changes after an update stands out.
Scripts inside skill folders are checked on every run for piping a download
into a shell, decoding and running a payload, and reading credential files.

`agentwatch ledger` lists one session's commands, file writes and edits,
deleted paths and network hosts, and marks the destructive ones (`rm`,
`git reset --hard`, `git push --force`, `find -delete`, ...) and those outside
the project. Output is text, `--format jsonl` or `--format csv`, filtered with
`--kind`. Commands are redacted (secrets, URL queries, webhook paths); tool
results and file contents are never shown, and nothing is stored. `check`
prints a one-line "Blast radius" summary when there is something to report.

Run `agentwatch --help` for all commands, or see
[agentwatch.info/commands](https://agentwatch.info/commands/).

## Works with

Claude Code · Cursor · Aider · Codex · GitHub Copilot (CLI and VS Code) ·
Antigravity · Gemini CLI · OpenCode · Kilo Code · Cline · Claude Desktop

Some are tested against sample logs only. See
[supported agents](https://agentwatch.info/supported-agents/).

## Claude Code plugin

Coaches Claude when it gets stuck, blocks a looping step, and asks you
before a catastrophic command or a read of your secrets files
(`agentwatch guard off` turns that off):

```text
/plugin marketplace add LoomLabs-Venture-Studio/agentwatch
/plugin install agentwatch@agentwatch
```

### Spend caps

Claude Code's `--max-budget-usd` works only with `claude -p`. With the
plugin installed, `agentwatch budget` caps interactive sessions too:

```text
agentwatch budget set --session 5 --block 20 --day 50   # USD; 0 removes one
agentwatch budget set --action deny                     # block instead of asking
agentwatch budget status
agentwatch budget off
```

Before each tool call the hook checks the caps. Over one, Claude Code asks
you ("this session has spent about $5.10 (cap $5.00). Continue?"); after you
approve, it asks again only at each further 25% over the cap. At 80% the
agent is told once. With `--action deny` every call over a cap is blocked
until you raise or remove it. Under `claude -p` an ask is a deny.

- `--session`: this session and its subagents.
- `--block`: the current 5-hour usage block, all sessions.
- `--day`: today (local time), all sessions.

Costs are estimates at API list price. On a Pro or Max subscription you
pay no list price, so `--block` (which tracks your 5-hour usage window) is
the most useful. `--block` and `--day` use the numbers that `agentwatch
statusline --cost` refreshes (at most every 60 s); without that status line
they are not checked. A cap set partway through a long session catches up
over a few tool calls: the first scan of its transcript reads 16 MB per
call. No caps by default.

## What the scores mean

Every session gets a **health score** from 0 to 100:

| Score | | Meaning |
| --- | --- | --- |
| 80-100 | productive | Working normally |
| 60-79 | struggling | Something is slowing it down |
| 40-59 | spinning | Wasting effort, time to step in |
| 0-39 | stuck | Not getting anywhere |

The score blends three things:

- **Health checks**: going in circles, failing over and over, no progress,
  editing the same file over and over.
- **Context**: as the conversation fills up, assistants forget earlier work
  and re-read files they already saw. AgentWatch tracks this "context rot"
  over time.
- **Efficiency**: estimated cost, and how much went on steps that led
  nowhere.

With `--security`, you also get a verdict (secure, at risk or compromised)
from checks for leaked keys, prompt injection, dangerous commands and data
sent somewhere unexpected. Only a high or critical finding can make a session
compromised; low and medium findings alone stop at at risk. Destructive or
access findings (`rm -rf`, `sudo`, `chmod`, credential file reads) alone also
stop at at risk; compromised needs a leak, injection or exfiltration finding of
medium or above too. Reverse shells, listeners, log wiping and disabling
security can still make a session compromised on their own. All checks are plain rules, not AI: free to run and the
same answer every time.

## Privacy

No server, no account, no telemetry. Your code and conversations stay on
your computer.

## Contributing

Pull requests target `develop`. Setup: `pip install -e ".[dev,siem,llm]"`,
then `python -m pytest tests/` and `ruff check .`

MIT licensed. Built by [LoomLabs](https://loomlabs.io).
