<p align="center">
  <img src="https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/main/docs/assets/images/banner.svg" alt="AgentWatch: know when your AI coding assistant needs you" width="100%">
</p>

<p align="center">
  <a href="https://pypi.org/project/agentwatch-monitor/"><img src="https://img.shields.io/pypi/v/agentwatch-monitor.svg" alt="PyPI"></a>
  <a href="https://pypi.org/project/agentwatch-monitor/"><img src="https://img.shields.io/pypi/pyversions/agentwatch-monitor.svg" alt="Python versions"></a>
  <a href="https://github.com/LoomLabs-Venture-Studio/agentwatch/actions/workflows/verify-deploy.yml"><img src="https://github.com/LoomLabs-Venture-Studio/agentwatch/actions/workflows/verify-deploy.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/LoomLabs-Venture-Studio/agentwatch/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://agentwatch.info"><b>agentwatch.info</b></a> ·
  <a href="https://agentwatch.info/get-started/">Get started</a> ·
  <a href="https://agentwatch.info/commands/">Commands</a> ·
  <a href="https://agentwatch.info/what-it-checks/">What it checks</a> ·
  <a href="https://agentwatch.info/supported-agents/">Supported agents</a>
</p>

AgentWatch watches Claude Code, Cursor, Codex and other AI coding assistants
while they work. It tells you when one is going in circles, keeps failing,
burns money, or does something risky with your keys or data. It runs on
your own computer and reads the logs your assistant already writes.

![The AgentWatch dashboard with four sessions](https://raw.githubusercontent.com/LoomLabs-Venture-Studio/agentwatch/main/docs/assets/images/dashboard.svg)

- **Health:** going in circles, failing over and over, no progress, tests
  skipped or weakened instead of fixed, a context window filling up.
- **Security:** leaked keys, prompt injection, data sent somewhere
  unexpected, dangerous commands, a downloaded script run unread.
- **Cost:** estimated spend per session, and how much went on steps that
  led nowhere.
- **Plain rules, not AI:** 40 checks (16 health, 24 security), free to run
  and the same answer every time.
- **Local:** no server, no account, no telemetry.

## Install

```bash
pipx install "agentwatch-monitor[re2]"
# or, with pip (ideally in a virtual environment):
pip install "agentwatch-monitor[re2]"
```

The `re2` extra is recommended: it adds Google's RE2 regex engine, which makes the
security scans faster and exact on lines of any length. It is optional because RE2 has
no prebuilt wheel on some systems (Alpine/musl, old glibc, free-threaded Python), where
pip would try to compile it. Without it AgentWatch uses Python's own regex engine:
slower, but a scan of a megabyte of hostile input still takes about a second at most.

Step-by-step instructions for Mac, Windows and Linux are in
[Get started](https://agentwatch.info/get-started/).

## Quick start

```bash
agentwatch check           # check your latest session
agentwatch watch-all       # live dashboard of every running assistant
agentwatch security-scan   # leaked keys, prompt injection, risky commands
agentwatch visual          # all the reports in your browser
```

`check` on a sample log from the test suite, one with six failed steps in a row:

```text
══════════════════════════════════════════════════
  HEALTH REPORT
══════════════════════════════════════════════════

  Health (detectors):  🚀 PRODUCTIVE (86%)

  Errors       🔄 55%

  Efficiency: 100% (productive), 0% ctx, 0% cache hit

  🔄 2 warning(s):

     🔴 [error_spiral] Error spiral: 6 consecutive failures
        💡 Nothing has succeeded recently. Consider reverting recent changes or trying a completely different approach.

     ⚠️ [high_error_rate] High error rate: 60% of actions failing (6/10)
        💡 6 out of 10 recent actions failed. The agent may be in an unrecoverable state for this approach.
```

More commands:

```bash
agentwatch tools           # every tool a session used, and what failed
agentwatch subagents       # health of each subagent (cto, engineer, qa...)
agentwatch ps              # running agents, with approvals and sandbox posture
agentwatch ledger          # what a session ran, changed, deleted and contacted
agentwatch config-scan     # risky agent configs, MCP servers, hooks and skill scripts
agentwatch report          # what your assistants cost over the last 7 days
agentwatch detect          # every program on this computer using AI right now
```

Run `agentwatch --help` for all commands, or see
[agentwatch.info/commands](https://agentwatch.info/commands/) for every
option. That page also explains the `ps` POSTURE column (`yolo · no sandbox`
means approvals skipped and no sandbox), `config-scan --baseline`, the
`ledger` and the exit codes for CI.

## What the scores mean

Every session gets a **health score** from 0 to 100:

| Score | | Meaning |
| --- | --- | --- |
| 80-100 | productive | Working normally |
| 60-79 | struggling | Something is slowing it down |
| 40-59 | spinning | Wasting effort, time to step in |
| 0-39 | stuck | Not getting anywhere |

`agentwatch check` scores the health checks alone (`Health (detectors)`) and
its exit code uses that score. The live dashboards (`watch`, `watch-all`)
blend the health checks with efficiency and context rot (`Overall`), so the
same session can score differently in each.

With `--security`, you also get a verdict: secure, at risk or compromised.
Only a high or critical finding can make a session compromised.

[What it checks](https://agentwatch.info/what-it-checks/) explains each check,
what to do about it, how the scores are calculated and how to silence a
false alarm with an `ignore.toml` file.

## Supported agents

| Agent | Tested |
| --- | --- |
| Claude Code | Live |
| Aider | Live |
| Cursor (agent-mode chats) | Live |
| GitHub Copilot CLI | Live (1.0.90) |
| GitHub Copilot in VS Code (agent-mode chats) | Live on Windows (VS Code 1.140) |
| Antigravity CLI (`agy`) | Live (1.2.14) |
| ChatGPT desktop app, Codex view | Live on Windows, one thread |
| Codex CLI | Sample logs only |
| Gemini CLI | Sample logs only |
| OpenCode | Sample logs only |
| Kilo Code 7.x (CLI and VS Code extension) | Sample logs only |
| Cline (VS Code extension and CLI) | Sample logs only |
| Claude Desktop (Cowork) | Limited: only sessions that run directly on your computer |
| Moltbot | Limited: `agentwatch check --log <file>` only |

"Sample logs only" means built from the assistant's published source code or
recorded sessions, not yet checked against a running copy. Windsurf, Roo Code
and Kilo Code 5.x aren't supported. AgentWatch runs on macOS, Windows and
Linux with Python 3.11 or newer. Per-agent notes (token counts, costs, which
system each was tested on) are in
[Supported agents](https://agentwatch.info/supported-agents/).

## Claude Code plugin

```text
/plugin marketplace add LoomLabs-Venture-Studio/agentwatch
/plugin install agentwatch@agentwatch
```

The plugin runs the `agentwatch` command, so install AgentWatch first (see
[Install](#install)). Without it on your PATH the plugin can't do anything,
and says so in Claude Code once a day (where `sh` is available: macOS, Linux,
Git Bash on Windows). `agentwatch guard status` shows whether the plugin looks
installed. With it, AgentWatch works inside Claude Code:

- **Coach:** tells Claude when it gets stuck in a loop, keeps failing, or
  weakens tests instead of fixing the code.
- **Loop breaker:** blocks a looping step once, so Claude changes approach.
- **Command guard:** asks you before a catastrophic command (`rm -rf ~`,
  `git push --force`, `curl ... | sh`, ...), a read of your secrets files, or
  a change to agentwatch's own controls. `agentwatch guard off` turns it off.
  It is a seatbelt, not a sandbox.
- **Alerts:** `agentwatch notify on` sends a desktop alert (plus a Slack-style
  webhook with `--webhook URL`) when a session needs your permission or input,
  or has finished; `agentwatch notify off` turns it off.
- **Spend caps:** `agentwatch budget` caps interactive sessions, which
  Claude Code's own `--max-budget-usd` (only for `claude -p`) can't:

  ```text
  agentwatch budget set --session 5 --block 20 --day 50   # USD; 0 removes one
  agentwatch budget set --action deny                     # block instead of asking
  agentwatch budget status
  agentwatch budget off
  ```

Details for each, including what the guard protects and how caps are
counted: [guard](https://agentwatch.info/commands/#guard),
[notify](https://agentwatch.info/commands/#notify),
[budget](https://agentwatch.info/commands/#budget).

## Status line

`agentwatch statusline` puts one short word in Claude Code's status line when
the session is unhealthy, and prints nothing when it is healthy:

```text
⚠ loop ~$1.40
```

The word is the most severe current high or critical finding of the plugin's
coach: `loop`, `thrash`, `errors`, `stuck` or `tests weakened` (yellow for
high, red for critical), plus the cost of the API calls behind it when that
is known. It reads only the coach's state for the session, so it needs the
plugin (above). It prints nothing when there is no state yet, when the state
is older than 10 minutes, or on any error, and always exits 0. `--ok` prints a
dim `✓ agentwatch` when all is well, `--cost` adds the current 5-hour usage
block (spend, projected spend, time to reset), and `NO_COLOR` turns colors
off.

Plugins cannot set the main status line, so this is a one-line manual setup
in `~/.claude/settings.json`:

```json
{
  "statusLine": {
    "type": "command",
    "command": "agentwatch statusline"
  }
}
```

On Windows, Claude Code runs the command through Git Bash (or PowerShell
without Git Bash); if you give a full path to `agentwatch`, write it with
forward slashes.

**Already have a status line script?** Call `agentwatch statusline` from
inside it with the same stdin and append what it prints:

```bash
#!/usr/bin/env bash
input=$(cat)
model=$(printf '%s' "$input" | jq -r '.model.display_name')
aw=$(printf '%s' "$input" | agentwatch statusline)
echo "[$model] ${aw}"
```

In a PowerShell script use `$aw = $json | agentwatch statusline`. If the `⚠`
comes out garbled, the console code page is not UTF-8: set
`[Console]::OutputEncoding = [Text.Encoding]::UTF8` first.

## SIEM integration (optional)

`check`, `security-scan`, `watch` and `watch-all` accept `--siem-log FILE`,
which appends each finding as one line of JSON for log forwarders (Splunk
Universal Forwarder, Filebeat, Datadog Agent, ...). It needs the `siem` extra:

```bash
pip install "agentwatch-monitor[siem]"
agentwatch security-scan --log session.jsonl --siem-log findings.jsonl
agentwatch watch-all --siem-log findings.jsonl
```

The file is opened in append mode, so every run can point at the same path.
In `watch` and `watch-all` each open finding is written once, not every
second. `--llm` (the `llm` extra) asks a local AI model running in Ollama for
a second opinion on the warnings; it never changes a score.

## Privacy

No server, no account, no telemetry. Your code and conversations stay on
your computer. See
[Does it send my data anywhere?](https://agentwatch.info/faq/#does-it-send-my-data-anywhere)

## Documentation

- [Get started](https://agentwatch.info/get-started/): install, first check,
  the live dashboard
- [Commands](https://agentwatch.info/commands/): every command and option,
  exit codes for CI
- [What it checks](https://agentwatch.info/what-it-checks/): every check, the
  scores, silencing false alarms
- [Supported agents](https://agentwatch.info/supported-agents/)
- [Questions and answers](https://agentwatch.info/faq/)
- [Changelog](https://github.com/LoomLabs-Venture-Studio/agentwatch/blob/main/CHANGELOG.md)

## Contributing

Pull requests target `develop`. Setup: `pip install -e ".[dev,siem,llm]"`,
then `python -m pytest tests/` and `ruff check .`

## License

MIT licensed. Built by [LoomLabs](https://loomlabs.io).
