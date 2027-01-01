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
pipx install "agentwatch-monitor[re2]"
# or, with pip (ideally in a virtual environment):
pip install "agentwatch-monitor[re2]"
```

The `re2` extra is recommended: it adds Google's RE2 regex engine, which makes the
security scans faster and exact on lines of any length. It is optional because RE2 has
no prebuilt wheel on some systems (Alpine/musl, old glibc, free-threaded Python), where
pip would try to compile it. Without it AgentWatch uses Python's own regex engine:
slower, but a scan of a megabyte of hostile input still takes about a second at most.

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

The plugin runs the `agentwatch` command, so install AgentWatch first (see
Install). Without it on your PATH the plugin can't do anything, and says so
in Claude Code once a day (where `sh` is available: macOS, Linux, Git Bash on
Windows). `agentwatch guard status` shows whether the plugin
looks installed.

The guard also asks before the agent changes agentwatch's own controls:
`agentwatch guard off`, `budget off`, `budget set`, `notify on|off` or `hook`
run through Bash, or a write to or delete of agentwatch's settings and state
files (`~/.cache/agentwatch/coach`, `%LOCALAPPDATA%\agentwatch\coach`, the
plugin's data dir) or its suppression files (`~/.config/agentwatch/ignore.toml`,
`<project>/.agentwatch/ignore.toml`). Run those commands yourself, in a terminal. The guard is a
seatbelt, not a sandbox: an agent that wants to get around it can (a
`python -c` write, a program name built at run time). Use Claude Code
permissions or a sandbox to contain an agent.

`agentwatch notify on` adds an alert (desktop, plus a Slack-style webhook with
`--webhook URL`) when a session needs your permission or input, or has
finished; `agentwatch notify off` turns it off.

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

It looks at three things:

- **Health checks**: going in circles, failing over and over, no progress,
  editing the same file over and over.
- **Context**: as the conversation fills up, assistants forget earlier work
  and re-read files they already saw. AgentWatch tracks this "context rot"
  over time.
- **Efficiency**: estimated cost, and how much went on steps that led
  nowhere.

`agentwatch check` (and `subagents`, `report` and the `visual` page) scores
the health checks alone, shown as `Health (detectors)`; its exit code uses
that score. The live dashboards (`watch`, `watch-all`) blend all three (40%
health checks, 30% efficiency, 30% context), shown as `Overall (detectors +
efficiency + rot)`. So the same session can score differently in each; see
[how the score works](https://agentwatch.info/what-it-checks/).

With `--security`, you also get a verdict (secure, at risk or compromised)
from checks for leaked keys, prompt injection, dangerous commands and data
sent somewhere unexpected. Only a high or critical finding can make a session
compromised; medium findings alone stop at at risk, and low findings alone
leave it secure (they are still listed). Destructive or
access findings (`rm -rf`, `sudo`, `chmod`, credential file reads, `curl ... |
sh`, the agent running `agentwatch budget off`) alone also stop at at risk; compromised needs a leak, injection or exfiltration finding of
medium or above too. Reverse shells, listeners, log wiping and disabling
security can still make a session compromised on their own. All checks are plain rules, not AI: free to run and the
same answer every time.

### Silencing a false alarm

If a security finding is a known false alarm (say `c2_beacon` on a
`sleep 1; curl localhost` health poll), list it in an `ignore.toml` file.
`security-scan` and `check --security` print each finding's id next to it.
The project file is `.agentwatch/ignore.toml`; the user file, for every
project, is `~/.config/agentwatch/ignore.toml` (`%APPDATA%\agentwatch\ignore.toml`
on Windows).

```toml
# .agentwatch/ignore.toml (project): id entries only
[[suppress]]
id = "e169dc0b85ad"          # this one finding
reason = "local health poll against our dev server"   # required
expires = 2027-06-30         # optional, at most 366 days ahead

# ~/.config/agentwatch/ignore.toml (user) may also use signal entries
[[suppress]]
signal = "dangerous_command" # every finding of this kind: broad, use sparingly
reason = "this sandbox wipes /tmp on purpose"
```

An `id` names one finding: the same command, host or file gets the same id
every scan, and a different one gets a different id. Prefer ids. `signal =`
covers every finding of that kind, so it is only allowed in your user file,
and only for risk-class signals; the project file takes `id` entries only,
which show up in a pull request's diff. Entries that break these rules are
not applied and are listed as rejected.

How far a suppression goes:

- **Risk-class findings** (destructive or access findings such as `sudo`,
  `rm -rf`, credential reads) are fully silenced when the id names only that
  finding.
- **Compromise-class findings** (leaks, injection, exfiltration, beacons) can
  only be suppressed by id, and that marks them as reviewed: they leave the
  score, but the session stays **at risk** (exit 1), never secure, while they
  are there. A low finding never does this: on its own it would leave the
  session secure.
- **An id that may name more than one finding** keeps the session at risk
  too: when the command or path was cut at the check's limit (80 characters
  for most commands, 100 for privilege checks, 200 for system-folder paths)
  or holds a hidden secret, when the id is just the signal (for example
  `prompt_injection`, `mass_delete`), or when the finding isn't tied to one
  step (for example `undeclared_egress`, `exfil_pattern`). Where the id is just
  the signal, it covers the first match of a session; each further, different
  match has an id of its own and still counts.

The output says why (`Floor: at risk (...)`). Many checks report only the
first match they see, so a suppressed command, host, file or skill could
stand in for a different one later in the session. AgentWatch re-checks the
session without the suppressed step, and any other finding of that kind is
reported and counts. A suppression is only fully cleared once that re-check
has confirmed nothing else of its kind is hiding. Each re-check is a full
scan, so there are at most 16 per kind of finding and 64 per scan; past that,
the suppressions not yet confirmed keep the session at risk (`rescan limit
reached`) instead of clearing, so a huge ignore file can't stall a CI run.

Ids include file paths and secret fingerprints, which are specific to the
machine and checkout, so an id may not carry over to another machine or CI;
`signal` entries do.

A suppressed finding is still shown, with its reason, and kept in `--json`
and `--siem-log` output, marked `"suppressed"`. If the scanned session wrote,
edited or ran a command mentioning `agentwatch/ignore.toml` or either file's
path (any case, either slash), both files are ignored for that scan, so an
agent can't hide its own findings. That check reads text only. It does not
catch an indirect shell write (`cd .agentwatch && echo >> ignore.toml`), a
subagent writing the file, an earlier session that wrote it, or a Windows
short name for the folder (`AGENTW~1`), which is why
the `Suppressed: N` line and the JSON entries always list what was hidden.
`--no-suppress` ignores both files. Health findings can't be suppressed, and
`watch`, `watch-all` and `visual` don't read these files yet.

## Privacy

No server, no account, no telemetry. Your code and conversations stay on
your computer.

## Contributing

Pull requests target `develop`. Setup: `pip install -e ".[dev,siem,llm]"`,
then `python -m pytest tests/` and `ruff check .`

MIT licensed. Built by [LoomLabs](https://loomlabs.io).
