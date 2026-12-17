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
| check a session once | [`check`](#check) |
| check a session for security problems only | [`security-scan`](#security-scan) |
| list the assistants running now | [`ps`](#ps) |
| see what your assistants cost | [`report`](#report), [`stats`](#stats), [`history`](#history) |
| find secrets in old session logs | [`audit`](#audit) |
| clean a file before sharing it | [`scrub`](#scrub) |
| see every program using AI on this computer | [`detect`](#detect) |
| see who local AI programs talk to | [`net`](#net) |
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
| `--headless` | No dashboard: print one line per new warning, for running in the background |
| `--notify` | Desktop notification when a session turns critical or a critical problem appears |
| `--notify-min high` | Also notify on high-severity problems (the default is `critical`) |
| `--webhook URL` | Post alerts to a Slack-style webhook (or set `AGENTWATCH_WEBHOOK`) |
| `--budget USD` | Alert once per session when its estimated cost reaches this amount |
| `--all-logs` | Read every log in the known log folders instead of finding running assistants |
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
or compromised), and the health score on the line below it.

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
optional extras; see the
[README](https://github.com/LoomLabs-Venture-Studio/agentwatch#siem-integration-optional).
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

## Cost

### report

What your assistants cost over the last 7 days: spend, how much went on steps
behind a health warning, the costliest problems, a breakdown by assistant and
project, and the change from the week before.

| Option | What it does |
| --- | --- |
| `--days N` | A different period |
| `--agent NAME` | Only one assistant, for example `claude-code` |
| `--project NAME` | Only one project folder |
| `--json` | Output as JSON |

```bash
agentwatch report
agentwatch report --days 30
```

### stats

Claude Code token use, broken down by tool and by kind of command.

| Option | What it does |
| --- | --- |
| `--all` | All projects, not only the current folder's |
| `--session ID` | One session, by its id or the start of it, wherever it is |
| `--burn` | How many tokens went on simple commands you could have run yourself |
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
| `history prune --older-than 90d` | Delete sessions older than 90 days (at least `1d`) |
| `history path` | Print where the history file is |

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

## Setup and reference

### statusline

Shows a short warning, such as `loop ~$1.40`, in Claude Code's status line when
the session is in trouble, and nothing when it's fine. It needs AgentWatch's
Claude Code plugin; the
[README](https://github.com/LoomLabs-Venture-Studio/agentwatch#status-line)
shows the one-time setup. `--ok` shows a small check mark when all is well.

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
`agentguard watch-all`, `agentguard audit` and `agentguard config-scan`. Each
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
| `security-scan` | Secure (100) | At risk (50 to 99) | Compromised (below 50) | No log found or nothing to scan |
| `audit` | No high or critical finding | A high finding | A critical finding | No session logs to scan |
| `scrub --dry-run` | Nothing found | Something found | Error | |
| `scrub` | Done | | Error | |

`check --security` takes the worse of its health result and its security
result, so one critical security finding exits 2 even when the health score is
high. Only high or critical findings can make a session compromised: low and
medium findings alone exit 1 at most. When there's nothing to scan (no log found, or a log with no actions in
it), `check`, `security-scan`, `audit`, `tools` and `ledger` exit 3, so a gate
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
