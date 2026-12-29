---
title: Commands
description: Every AgentWatch command, its most useful options, examples, and the exit codes for use in CI.
hide:
  - navigation
---

# Commands

Every command starts with `agentwatch`. Add `--help` to any of them for the full
list of options, for example `agentwatch check --help`.

| To... | Run |
| --- | --- |
| watch every running assistant live | [`watch-all`](#watch-all) |
| watch one session live | [`watch`](#watch) |
| see every report in your browser | [`visual`](#visual) |
| check a session once | [`check`](#check) |
| check a session for security problems only | [`security-scan`](#security-scan) |
| list the assistants running now | [`ps`](#ps) |
| see the tools a session used, and what failed | [`tools`](#tools) |
| check each subagent of a Claude Code session | [`subagents`](#subagents) |
| see what a session ran, changed, deleted and contacted | [`ledger`](#ledger) |
| see what your assistants cost | [`report`](#report), [`stats`](#stats), [`history`](#history) |
| find secrets in old session logs | [`audit`](#audit) |
| clean a file before sharing it | [`scrub`](#scrub) |
| check your assistants' configs for risky settings | [`config-scan`](#config-scan) |
| see every program using AI on this computer | [`detect`](#detect) |
| see who local AI programs talk to | [`net`](#net) |
| turn Claude Code's command guard off or on | [`guard`](#guard) |
| get an alert when Claude Code needs you or has finished | [`notify`](#notify) |
| cap what Claude Code sessions may spend | [`budget`](#budget) |
| show a warning in Claude Code's status line | [`statusline`](#statusline) |
| list the checks or the word sets | [`list-detectors`](#list-detectors), [`themes`](#themes) |

Two options go before the command name: `agentwatch --version` prints the
version, and `agentwatch --theme <name> <command>` changes the words used for
each score range (see [`themes`](#themes)).

## Watch live

### watch-all

The live dashboard: every assistant running on your computer, one row per
session, with its health, cost, memory use and top problem. CTX is how full
the context window is (yellow from 80%, red from 95%); the Selected strip's
title names the session's git branch (`git:main`).

| Option | What it does |
| --- | --- |
| `-s`, `--security` | Also run the security checks |
| `--headless` | No dashboard: print one line per new warning (again if it gets more severe), with the session's short id, for running in the background |
| `--notify` | Desktop notification when a session turns critical or a critical problem appears |
| `--notify-min high` | Also notify on high-severity problems (the default is `critical`) |
| `--webhook URL` | Post alerts to a Slack-style webhook (or set `AGENTWATCH_WEBHOOK`) |
| `--budget USD` | Alert once per session when its estimated cost reaches this amount |
| `--all-logs` | Read the Claude Code and Moltbot log folders instead of finding running assistants (other assistants' logs are not covered) |
| `--since 6h` | With `--all-logs`, only logs changed in this window (default `24h`, or `all`) |

```bash
agentwatch watch-all --security
agentwatch watch-all --headless --notify --budget 5
```

In the dashboard, press <kbd>?</kbd> for every key.

### watch

The same dashboard, opened on one session. Without `--log` it picks your most
recent Claude Code session.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | The session's log file |
| `-s`, `--security` | Also run the security checks |
| `--notify`, `--webhook URL`, `--budget USD` | Alerts, as for `watch-all` |

```bash
agentwatch watch --security
```

### visual

The reports (`ps`, `check`, `security-scan`, `audit`, `stats`, `report`,
`history`, subagents and each running assistant's last step) in a page in your
browser, refreshed while it is open. It only listens on your own computer
(127.0.0.1), and the printed address holds a one-time key, so other programs
and other computers can't read it. Read only: `audit` and a history sync run
only when you ask for them on the page. Press Ctrl+C to stop.

| Option | What it does |
| --- | --- |
| `--port N` | Use this port (default `0`: any free port) |
| `--no-open` | Print the address; don't open a browser |

```bash
agentwatch visual
```

## Check once

### check

Checks one session and prints a health report. Without `--log` it picks your
most recent Claude Code session for the current folder, or the most recent one
anywhere.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | The log file to check (any supported assistant's) |
| `-s`, `--security` | Also run the security checks |
| `--json` | Output as JSON, for scripts |
| `--no-suppress` | With `--security`: ignore the `ignore.toml` suppression files |
| `--analytics-log FILE` | Aider only: the analytics log, for token counts and cost |

```bash
agentwatch check
agentwatch check --security --log session.jsonl
```

With `--security` the report opens with the security verdict (secure, at risk
or compromised). Below it, `Health (detectors):` is the health score, the same one `check`
without `--security` prints, and `Combined:` weighs the health and security
categories together. The exit code uses the health score and the verdict, so
adding `--security` never turns a failing health check into a pass (see
[Use in CI](#use-in-ci)).

The health score describes the end of the session. `check` also finds the one
stretch with the lowest health score. If that stretch had a high or critical
health finding that is gone by the end, or a worse status, one more line says
where: `Worst stretch: ... at action 412 of 1,300: loop`. `--json` always has it as `worst_stretch`: the lowest
`score` seen, its `status`, the `action` (counted from 1) and `timestamp` it was seen
at, and the `signals` behind it (`signal`, `severity`, `message`). When the end is the
worst point, it describes the end. It is null when there is nothing to scan. It never
changes the score or the exit code.

No `Worst stretch` line does not prove the session went well throughout:

- Only the single worst stretch is kept. A loop in the middle is not mentioned if
  something scoring lower happened elsewhere, for example a run of errors at the end.
- The checks run every 4 actions (less often in sessions over 40,000 actions), so a
  problem that lasts fewer can be missed. Three failures in a row are checked at once,
  up to 2,000 times per session.
- `test_tampering`, `context_rot` and `rediscovery` run less often, up to 28
  actions apart (more in sessions over 40,000 actions), unless something else is already
  going wrong, so one of these that clears sooner can be missed.

### security-scan

Runs only the security checks on one session and prints a verdict: secure, at
risk or compromised.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | The log file to check |
| `--json` | Output as JSON |
| `--no-suppress` | Ignore the `ignore.toml` suppression files |
| `--audit-log FILE` | Add one line per check to this file, whether it found something or not, as a record that the checks ran |

```bash
agentwatch security-scan --log session.jsonl
```

Each finding is printed with an id. To silence a known false alarm, list its
id (or, in your user file only, a risk-class signal name) with a reason in an
`ignore.toml` file; see
[Silencing a false alarm](what-it-checks.md#silencing-a-false-alarm).

`check` and `security-scan` also accept `--siem-log FILE`, which appends each
finding as a line of JSON for security tools, and `--llm`, which asks a local
AI model for a second opinion without changing any score. That model runs in
Ollama, a free app that runs AI models on your own computer. Both need
optional extras, which you add by installing again with their names:

```bash
pipx install --force "agentwatch-monitor[re2,siem,llm]"
agentwatch security-scan --log session.jsonl --siem-log findings.jsonl

ollama pull llama3.2    # once; the default model, --llm-model picks another
agentwatch security-scan --log session.jsonl --llm
```

`watch` and `watch-all` accept them too. Every one of these commands checks
`--siem-log` first: without the extra it stops with exit 1, and with a file it
can't write it stops with exit 2. `watch-all --headless` exits 1 if the engine
stops on an error.

### ps

Lists the assistants AgentWatch can see running right now, with their process
IDs and sessions. `--json` for scripts.

| Column | What it shows |
| --- | --- |
| BRANCH | The git branch the session is on: Claude Code's own record, else the folder's `.git/HEAD` (`(detached abc1234)` for a detached HEAD) |
| CTX | How full the model's context window is after the latest call; yellow from 80%, red from 95%. `-` when the log doesn't say which window the model has, or the assistant keeps no per-session log (Cursor, OpenCode, Kilo Code) |
| POSTURE | Whether approvals are skipped and whether it runs in a sandbox |

`--json` has them as `branch`, `context` (`used_tokens`, `window`, `percent`)
and `posture`, along with CPU, which the table leaves out (one scan can't
measure it).

```bash
agentwatch ps
```

### tools

The tools one session called: calls, failures, the most common kind of error,
and the time they took. Without `--log` it picks the session `check` would.
It shows only tool names, file names and commands (one line, secrets hidden),
never tool arguments, results or error text.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | The session's log file |
| `--calls` | Also list every call |
| `--json` | Output as JSON |
| `--format text\|json\|csv` | Output format; `csv` is one long table: `table,rank,name,metric,value` |

```bash
agentwatch tools --calls
```

### subagents

The health of each subagent (cto, engineer, qa, ...) of a Claude Code session,
each scored like `check`, newest first, with its high and critical health
warnings. Without `--log` it picks the session `check` would.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | A Claude Code session log, or one of its subagent logs |
| `--all` | Every subagent, not just the newest 10 |
| `--active` | Only subagents that wrote something in the last 10 minutes |
| `--json` | Output as JSON |

```bash
agentwatch subagents --active
```

### ledger

What one session ran, changed, deleted and contacted: one row per command, file
write or edit, deleted path and network host. Rows are marked destructive
(`rm`, `git rm`, `git clean`, `git reset --hard`, `git push --force`, `del`,
`Remove-Item`, or anything the command guard would ask about) and outside the
project. Commands are one line with secrets hidden; tool results, file contents
and error text are never shown, and nothing is stored. Without `--log` it picks
the session `check` would. `check` adds a one-line "Blast radius" summary.

| Option | What it does |
| --- | --- |
| `-l`, `--log FILE` | The session's log file |
| `--project DIR` | The project folder, for logs that don't record one (used to mark rows outside it) |
| `--format text\|jsonl\|csv` | Output format; `jsonl` is one JSON row per line |
| `--kind KINDS` | Only these kinds, comma-separated: `command`, `write`, `edit`, `delete`, `network` |

```bash
agentwatch ledger --kind delete,network
```

## Cost

### report

What your assistants cost over the last 7 days: spend, how much went on steps
behind a health warning, the costliest problems, a breakdown by assistant and
project, and the change from the week before.

| Option | What it does |
| --- | --- |
| `--days N` | A different period (1 to 10,000 days) |
| `--agent NAME` | Only one assistant, for example `claude-code`; an unknown name is an error that lists the valid ones |
| `--project NAME` | Only one project folder |
| `--no-sync` | Use the history as it is; don't sync first |
| `--json` | Output as JSON |
| `--format text\|json\|csv` | Output format; `csv` is one long table: `table,rank,name,metric,value` |

```bash
agentwatch report
agentwatch report --days 30
```

A Claude Code subagent's log counts in the session that started it, cost
included, not as a session of its own. The first run reads every log, which can
take a minute; on a terminal it shows `reading N logs...` while it does.

### stats

Claude Code token use, broken down by tool and by kind of command.

| Option | What it does |
| --- | --- |
| `--all` | All projects, not only the current folder's |
| `--session ID` | One session, by its id or the start of it, wherever it is |
| `--burn` | How many tokens went on simple commands you could have run yourself (`ls`, `git status`, ...; test runs and inline scripts never count, and `cd X &&` before a command is skipped) |
| `--json` | Output as JSON |

```bash
agentwatch stats --burn
```

### history

The local history behind `report`, kept in one file on your computer. It stores
a summary of each session (times, tokens, cost, score and findings) and short
warning messages (cut to 120 characters, paths shortened), never your prompts or
the assistant's replies.

| Command | What it does |
| --- | --- |
| `history sync` | Record new or changed sessions (`report` does this for you) |
| `history prune --older-than 90d` | Delete sessions last active more than 90 days ago (whole days, at least `1d`; `90` means `90d`) |
| `history path` | Print where the history file is |

`history sync` takes `--days N` (only logs written in the last N days),
`--include-active` (also logs written in the last minute, from sessions still
running) and `--full` (read every log again, even unchanged ones, for example
after an agentwatch update that fixed a parser; `--days` and `--include-active`
still apply). A pruned session stays out of the history while its log is
unchanged, also with `--full`; if the assistant writes to that log again, the
session counts as active and is recorded again.

## Secrets and privacy

### audit

Searches your past Claude Code session logs for leaked passwords, keys and
tokens.

| Option | What it does |
| --- | --- |
| `--all` | All projects, not only the current folder's |
| `--session ID` | One session |
| `--pii` | Also look for personal information: emails, phone numbers, US Social Security numbers and card numbers |
| `--redact` | Replace what it finds with `[REDACTED]` in the log files |
| `--dry-run` | Report only; change nothing |
| `--json` | Output as JSON |

```bash
agentwatch audit --all --pii
```

### scrub

Hides secrets and personal information in one file before you share it. It
writes a cleaned copy next to the original (`notes.txt` becomes
`notes.scrubbed.txt`).

| Option | What it does |
| --- | --- |
| `--dry-run` | List what would be hidden; write nothing |
| `--in-place` | Overwrite the file, keeping the original as `<file>.bak` |
| `--secrets-only` | Hide secrets only, not personal information |
| `--force` | Replace an existing `.scrubbed` copy (without it, `scrub` stops) |
| `--json` | Output as JSON |

```bash
agentwatch scrub notes.txt --dry-run
agentwatch scrub notes.txt
```

A scrubbed key is hidden, not safe: if a key leaked, replace it.

### config-scan

Checks your assistants' configs for risky settings: MCP servers, hooks, the
status line, permissions, skills, commands, agents, plugins and `CLAUDE.md` of
Claude Code, Cursor, VS Code (Copilot), Codex, Gemini CLI and Cline, both your
user configs and the current project's. Offline and read only: it makes no
network calls, changes nothing and never prints a secret. Scripts inside skills
are checked for piping a download into a shell, decoding and running a payload,
downloading and running a file, and reading credential files.

| Option | What it does |
| --- | --- |
| `--path DIR` | Check this project folder instead of the current one |
| `--baseline` | Record the skills, plugins and MCP servers installed now (as keyed hashes only); later scans report what changed (medium), was added or removed (low). Run it again to accept changes |
| `--json` | Output as JSON |

```bash
agentwatch config-scan
agentwatch config-scan --baseline
```

## Your computer

### detect

Lists the programs on this computer that are using AI right now, including ones
AgentWatch can't monitor. It reads process names and network connections, and
leaves web browsers out. `--json` for scripts.

```bash
agentwatch detect
```

### net

Shows which outside servers local AI programs (Ollama, LM Studio, llama.cpp and
others) connect to, and which of their ports other computers can reach.

| Option | What it does |
| --- | --- |
| `--once` | Take one sample, print a summary and stop |
| `--local` | Also watch running coding assistants |
| `--pid N` | Also watch this process and the processes it started |
| `--duration SECONDS` | Stop after this long and print the summary |
| `--json` | Output as JSON |

```bash
agentwatch net --once
```

## Claude Code plugin

These commands change settings that only AgentWatch's Claude Code plugin reads;
the
[README](https://github.com/LoomLabs-Venture-Studio/agentwatch#claude-code-plugin)
shows how to install it. The plugin runs the `agentwatch` command, so
AgentWatch must be on your PATH; when it isn't, the plugin says so in Claude
Code once a day (where `sh` is available: macOS, Linux, Git Bash on Windows). `guard` and `notify` (except `off`) also say whether the
plugin looks installed for Claude Code started in the current folder (a user
install, or a project or local install for this folder), "hooks disabled" when
`disableAllHooks` is set in your user settings or this folder's
`.claude/settings.json` / `settings.local.json`, or "could not confirm" when
they can't tell (for example an install for another project, or a settings
file they can't read), and warn when `agentwatch` is not on your PATH.

### guard

`agentwatch guard off` turns off the plugin's command guard, which asks you
before a catastrophic command (`rm -rf ~`, `git push --force`, `mkfs`,
`curl ... | sh`, ...) or a read of a secrets file (`.env`, SSH keys, cloud
credentials). `agentwatch guard on` turns it back on (it is on by default), and
`agentwatch guard` or `agentwatch guard status` shows which. Under `claude -p`
an ask becomes a deny, so `off` lets unattended runs through.

```bash
agentwatch guard status
```

### notify

Alerts when a Claude Code session needs you (a permission prompt or a question)
or has finished, as a desktop notification and, with `--webhook`, a post to a
Slack-style webhook. Off by default. `agentwatch notify on` turns them on for
every Claude Code session on this computer (`on` again replaces the settings),
`agentwatch notify off` turns them off, and `agentwatch notify status` shows
them.

| Option | What it does |
| --- | --- |
| `--webhook URL` | With `on`: also post each alert as JSON `{"text": ...}`. Stored in a private settings file and never printed |
| `--events LIST` | With `on`: which alerts, comma-separated: `needs-input`, `done` (default both) |

```bash
agentwatch notify on --events needs-input
```

### budget

Spend caps for Claude Code sessions. Before each tool call the plugin checks
the caps; over one, Claude Code asks you to continue (or, with
`--action deny`, the call is blocked), asking again at each further 25% over the
cap. The assistant is told once at 80%. Costs are estimates at list price; on a
subscription `--block` is the most useful. `--block` and `--day` need
`agentwatch statusline --cost` in your status line, which keeps their numbers
fresh. No caps by default.

| Command | What it does |
| --- | --- |
| `budget set --session USD` | Cap each session (with its subagents) |
| `budget set --block USD` | Cap each 5-hour usage block, all sessions |
| `budget set --day USD` | Cap each day (local time), all sessions |
| `budget set --action ask\|deny` | Over a cap: ask you (the default) or block the call |
| `budget status` | Show the caps and the spend so far, when known |
| `budget off` | Remove every cap |

`budget set` keeps the caps you don't name, and `0` removes one; `budget off`
removes them all.

```bash
agentwatch budget set --session 5 --block 20
```

## Setup and reference

### statusline

Shows a short warning, such as `loop ~$1.40`, in Claude Code's status line when
the session is in trouble, and nothing when it's fine. It needs AgentWatch's
[Claude Code plugin](https://github.com/LoomLabs-Venture-Studio/agentwatch#claude-code-plugin).
A plugin can't set the status line itself, so add this once to
`~/.claude/settings.json`:

```json
{
  "statusLine": {
    "type": "command",
    "command": "agentwatch statusline"
  }
}
```

`--ok` shows a small check mark when all is well.

### list-detectors

Lists every check, health and security, grouped by category.
`--health-only` lists only the health checks. `-s` (`--security`) is still
accepted but no longer needed.

```bash
agentwatch list-detectors
```

### themes

Lists the sets of words AgentWatch can use for each score range. The default is
`agent` (productive, struggling, spinning, stuck); `classic` uses healthy,
degraded, warning and critical; `ascii` uses plain text, for terminals that
can't show symbols.

```bash
agentwatch themes
agentwatch --theme classic check
```

### agentguard

AgentWatch also installs a second command, `agentguard`, with security always
on: `agentguard scan`, `agentguard check`, `agentguard watch`,
`agentguard watch-all`, `agentguard audit`, `agentguard config-scan` and
`agentguard ledger`. Each
takes the same options as its `agentwatch` command (`scan` is `security-scan`),
and `agentguard --theme <name>` works too.

## Use in CI

In automated pipelines, such as a GitHub Actions job that runs an assistant,
AgentWatch can fail the job when a session went wrong. Each command ends with an
exit code: 0 lets the job continue, anything else fails it.

| Command | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| `check` | Health 60 or more | Health 40 to 59 | Health below 40 | No log found or nothing to scan |
| `check --security` | Health 60+ and secure | Health 40 to 59, or at risk | Health below 40, or compromised | No log found or nothing to scan |
| `security-scan` | Secure (100; nothing above low) | At risk (50 to 99) | Compromised (below 50) | No log found or nothing to scan |
| `audit` | No high or critical finding | A high finding | A critical finding | No session logs to scan |
| `config-scan` | Nothing above low | A medium finding | A high finding | |
| `tools`, `ledger` | Done | Log can't be parsed or isn't an agent log | | No log found or nothing to scan |
| `subagents` | Done (also with no subagents) | | | No log found |
| `scrub --dry-run` | Nothing found | Something found | Error | |
| `scrub` | Done | | Error | |

`check --security` exits with the worse of two results: its health score (the
`Health (detectors):` line, the same score and exit code as `check` without `--security`)
and the security verdict, which is also `security-scan`'s exit code. The verdict comes
from the security score: 100 is secure
(exit 0, also when every finding is low), 50 to 99 at risk (exit 1), below 50
compromised (exit 2). A session
can only be compromised when it has a high or critical finding and at least one
leak, injection or exfiltration finding (or another finding outside the list
below) of medium or above. Destructive or access findings alone stop at at risk
and exit 1, even when they are critical: `sudo` and other privilege changes,
`rm -rf` and other dangerous commands, mass deletes or overwrites, sensitive
folder and credential file access, suspicious hosts or ports, uploads,
undeclared connections, downloaded or decoded scripts run unread, changes to
agentwatch's own controls, and new, networked, chained or installed skills. So
`sudo rm -rf` on its own exits 1, while a leaked key in a written file
exits 2. Low findings alone exit 0 and are still listed; medium findings, with
or without low ones, exit 1 at most. Reverse shells,
listeners, log wiping and disabling security can make a session compromised
on their own. While a suppressed finding still counts toward the verdict (one
of the compromise class, or an id that may cover more than one finding; never
a low one), the verdict is at least at risk.

When there's nothing to scan (no log found, or a log with no actions in it), `check`, `security-scan`, `audit`, `tools` and `ledger` exit 3, so a gate
can tell a missing log from a warning; `subagents` exits 3 only when no log is
found. Exit 1 also means a file they can open but can't parse or don't
recognize as an agent log, such as a text file. A `--log` file that doesn't
exist or can't be read is a usage error and exits 2, and so is a `--siem-log`
or `--audit-log` file that can't be written (checked before the scan starts).
If a `--siem-log` write fails later, for example on a full disk, AgentWatch
says so in one line and the report and exit code stay the same.

```yaml
- name: Check the agent's session
  run: agentwatch check --security --log agent-session.jsonl
```

Add `--json` to get a machine-readable report alongside the exit code. When
there's nothing to scan, `check --json` and `security-scan --json` still print
a JSON object: the scores and `status` are `null` and `error` says why.
`unreadable_lines` counts log lines that could not be read and were not scanned;
a note on stderr says so too. They don't change the exit code. A log in a
format AgentWatch doesn't support prints an error, no JSON, and exits 1.

`check --security --json` also has the scores behind its exit code:

| Key | What it is |
| --- | --- |
| `health_score`, `health_status` | The health score and status, as `check` without `--security` gives them. Its exit code part: 0 at 60+, 1 at 40 to 59, 2 below 40 |
| `status` | The status of `overall_score`, or a worse one when the verdict is worse: the lowest label when compromised, no better than the second lowest when at risk |
| `security_score` | The security score, 0 to 100 |
| `security_verdict` | `secure`, `at_risk` or `compromised`: exit 0, 1 or 2. It can be `at_risk` with a score of 100 while a suppressed finding still counts |
| `combined_score` | The health and security categories weighed together (the `Combined:` line). The same as `overall_score`, which keeps this meaning with `--security` |

The exit code is the higher of the health and verdict codes.
