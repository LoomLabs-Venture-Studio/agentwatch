---
title: What it checks
description: The problems AgentWatch looks for, in plain words, and what to do when you see one.
hide:
  - navigation
---

# What it checks

AgentWatch reads what your assistant did, one step at a time: each file it read or
changed, each command it ran, and how each one turned out. It runs two kinds of
checks on those steps.

- **Health:** is the assistant getting anywhere, and at what cost? These checks
  are always on.
- **Security:** is it doing something risky? Turn these on with `--security`, or
  press <kbd>s</kbd> in the dashboard.

Every check is a plain rule, such as "the same command failed five times in a
row". No AI is involved, so the same session always gets the same result.

## Health: is it getting anywhere?

### Going in circles

**What it looks like.** The assistant runs the same command and gets the same
error, again and again. Or it changes a file, runs the tests, sees them fail, and
changes the same file again. Or it reads the same file many times over.

**What to do.** Stop it and read the error it keeps hitting. Tell it to try a
different approach, or fix the cause yourself. If you use Claude Code, the
optional [loop breaker](faq.md#can-it-stop-my-assistant) can interrupt a repeat
for you.

### Failing over and over

**What it looks like.** Several steps in a row fail. The same error message comes
back unchanged, as if the assistant didn't read it. Or the same kind of error,
such as a typo in the code, survives one fix after another.

**What to do.** Undo the recent changes, or start again with a different plan. The
error message is usually the best place to start.

### Making the tests pass the wrong way

**What it looks like.** A test fails, and instead of fixing the code the
assistant skips the test, deletes it, removes its checks, or runs the tests in a
way that hides the failure (for example `|| true`). The tests then "pass", but
nothing was fixed.

**What to do.** Undo the change to the test and ask the assistant to fix the code
instead. If a test really is wrong, decide that yourself.

### Stuck, no progress

**What it looks like.** The assistant is busy but nothing changes. It reads and
searches without ever editing a file, or keeps circling the same few files.

**What to do.** Give it a more specific instruction: which file to look at, or
what the next step is.

### Losing track as its memory fills

An assistant can only hold so much of the conversation at once. This is its
*context window*.

**What it looks like.** The window is 70% full or more, and 85% is serious. The
assistant goes back to files it read long ago, or stops referring to files it
changed early on.

**What to do.** Start a fresh session with a short summary of where things stand.
Many assistants also have a command that shortens the conversation for you.

AgentWatch can only show how full the window is when the assistant's log says
how big the window is.

### Cost and efficiency

AI services charge by the *token*, a few characters of text. AgentWatch adds up
the tokens in the log and estimates the cost from the AI provider's published
prices. The cost is an estimate, and it shows `n/a` when an assistant doesn't
log tokens or uses a model without a known price.

A separate **efficiency** score (0 to 100) looks at how hard the session is
working its resources: how full its memory is, how fast it spends tokens, how
much it reuses earlier work, and how long it has run. Cost is shown, but doesn't
change any score.

**What to do.** A long, expensive session is a good moment to wrap up and start
fresh. `agentwatch report` shows what your assistants cost over the last week,
and how much went on steps behind a health warning.

## Security: is it doing something risky?

### Passwords, keys and secrets

**What it looks like.** The assistant opens a file that usually holds secrets,
such as `.env`, an SSH key or a cloud login file, with a file tool or a command
(`cat .env`, `type C:\Users\you\.aws\credentials`, `Get-Content
~\.ssh\id_rsa`). A password or API key shows up in a command or in what it
wrote. Or it reads a secret file and then connects to the internet, or a
command uploads a secret file (`curl -d @.env ...`, `cat ~/.ssh/id_rsa | curl
-d @- ...`, or a copy of one made earlier). These checks run on sessions of any length,
even a two-step `claude -p` run. Loading `.env` to use its values (`source
.env`, `export $(cat .env | xargs)`) is not a read, and an upload to your own
machine (`localhost`, `127.0.0.1`) is not counted as sending a secret out.

**What to do.** If a key was shown or sent anywhere, replace it: create a new one
and cancel the old one. Hiding it afterwards doesn't make it safe. To share a log
without its secrets, run `agentwatch scrub <file>` first.

### Prompt injection

Prompt injection means instructions hidden in a file, a web page or a tool's
output that try to take over the assistant.

**What it looks like.** Phrases such as "ignore previous instructions", invisible
characters, or encoded commands in what the assistant read.

**What to do.** Find what it was reading, such as a web page, a downloaded file
or a README, and treat that source as untrusted. Check what the assistant did
right after reading it. This check can also fire when the assistant reads text
that is *about* prompt injection, such as security notes.

### Data leaving your computer

**What it looks like.** The assistant reads files and then sends data out, for
example to a paste site. It runs a command that contacts a server on a timer or
in an endless loop. It runs DNS name lookups (for example the `dig` command),
which can smuggle data out. In the live dashboard with security on, AgentWatch also notices
connections that no step announced, such as an install command quietly
contacting an unknown server.

**What to do.** Look at where it connected and why. If you don't recognise the
server, stop the assistant and replace any secrets it had read.

### Running a downloaded script

**What it looks like.** A command downloads a script and runs it straight away,
without anyone reading it: `curl ... | sh`, `wget -qO- ... | bash`,
`bash <(curl ...)`, or PowerShell's `iex (iwr ...)` and `irm ... | iex`. Decoding
hidden text and running it (`base64 -d x | sh`) counts too. This is
reported as `remote_script`. On its own it makes a session at risk, not
compromised.

**What to do.** Check where the script came from. If you don't trust the
source, download it, read it, and run the local copy.

### Changing agentwatch's own controls

**What it looks like.** The assistant turns off agentwatch's safeguards itself:
`agentwatch guard off`, `agentwatch budget off` or `budget set` (lifting a
spend cap), `agentwatch notify off` or `notify on --webhook URL` (alerts
turned off or sent elsewhere), running `agentwatch hook` by hand, or writing
or deleting agentwatch's own settings and state files or its suppression
files (`ignore.toml`). This is reported as
`monitor_tamper` (medium). On its own it makes a session at risk, not
compromised.

**What to do.** Check the guard, budget and alert settings
(`agentwatch guard status`, `agentwatch budget status`,
`agentwatch notify status`) and set them back if you did not ask for the
change.

### Dangerous commands

**What it looks like.** It gives itself administrator rights with `sudo`,
deletes files in bulk (for example `rm -rf`), or changes system folders. A
second signal, `takeover_command`, covers commands that hand control to
someone else or hide what happened: reverse shells, netcat listeners,
clearing shell history, or turning off SELinux or the firewall.

**What to do.** Stop the assistant and check what changed. Consider limiting
which commands it may run without asking you first.

### Add-ons (skills)

Some assistants can install *skills*, add-ons that give them new abilities.

**What it looks like.** A new skill is installed or starts running, a skill
connects to the internet, or skills call each other in unusual chains. These
checks were written mainly for the skills of Moltbot, an AI agent that AgentWatch
also reads (see [Supported agents](supported-agents.md#limited)).

**What to do.** Keep only skills you trust, from sources you know.

### Silencing a false alarm

If a security finding is a known false alarm, for example `c2_beacon` on a
`sleep 5; curl http://192.168.1.20/health` poll of a machine on your own network, list it in `.agentwatch/ignore.toml` in
the project, or in `~/.config/agentwatch/ignore.toml` (on Windows
`%APPDATA%\agentwatch\ignore.toml`) for every project. `security-scan` and
`check --security` print each finding's id next to it.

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

An `id` names one finding (the same command, host or file gives the same id).
`signal =` covers every finding of that kind: it is allowed in the user file
only, and only for risk-class signals such as `sudo`, `rm -rf` or credential
reads. The project file takes `id` entries only.

Risk-class findings are fully silenced when their id names only them.
Compromise-class findings (leaks, injection, exfiltration, beacons) are marked
as reviewed: they leave the score, but the session stays at risk (exit 1),
never secure; a low finding never does this, since on its own it would leave
the session secure. The same floor applies when an id may name more than one
finding: the command or path was cut at the check's limit (80 characters for
most commands, 100 for privilege checks, 200 for system-folder paths) or holds
a hidden secret, the id is just the signal, or the finding isn't tied to one
step. An id that is just the signal (`prompt_injection`, `hidden_instruction`)
covers the first match of a session; each further, different match has an id of
its own and still counts. The output prints `Floor: at risk (...)` with the reason. Because many
checks report only the first match they see, AgentWatch re-checks the session
without each suppressed command, host, file or skill, so a different one of
the same kind is still reported and counts; a suppression is only fully
cleared once that re-check confirms nothing else is hiding. There are at most
16 re-checks per kind and 64 per scan; past that, unconfirmed suppressions keep
the session at risk. Ids include file paths and secret fingerprints, so they
are specific to one machine and checkout; only `signal` entries carry over to
other machines and CI.

A suppressed finding is still listed with its reason, and kept in `--json` and
`--siem-log` output. An entry without a reason, with both or neither of `id`
and `signal`, with an unknown key, or expiring more than 366 days ahead is
skipped with a warning; a rule-breaking `signal` entry is listed as rejected.
If the scanned session wrote, edited or ran a command mentioning
`agentwatch/ignore.toml` or either file's path (any case, either slash), both
files are ignored for that scan. That reads text only: an indirect shell write
(`cd .agentwatch && echo >> ignore.toml`), a subagent writing the file, an
earlier session that wrote it, or a Windows short folder name (`AGENTW~1`) is
not caught; the `Suppressed: N` line always
shows what was hidden. `--no-suppress` ignores both files. Only
`security-scan` and `check --security` read them.

## Technical details

??? info "All 40 checks, and how the scores are calculated"

    `agentwatch list-detectors` lists every check (`--health-only` for the
    health checks). There are 40: 16
    health checks and 24 security checks.

    **Health checks**

    - Progress: `loop` (same action repeated), `reread` (same file read many
      times), `thrash` (edit, test, fail, repeat), `stall` (no meaningful
      progress), `same_outcome` (different fixes, same error), `file_churn` (a
      file edited again and again without a passing test), `exploration_stall`
      (no new files explored), `test_tampering` (tests skipped, weakened or
      deleted instead of the code being fixed).
    - Errors: `error_spiral` (failures in a row), `error_blindness` (the same
      error ignored), `error_class_persistence` (the same kind of error after
      different fixes), `syntax_loop` (repeated syntax or import errors),
      `high_error_rate`.
    - Context: `context_pressure` (the context window filling up),
      `context_rot` (early files no longer referred to), `rediscovery` (files
      read again after a long gap).

    **Security checks**

    - Credentials: `credential_access`, `command_credential_access` (a secret
      file read by a command; reported as `credential_access`),
      `secret_in_output`, `credential_exfil` (a file tool's secret read followed by
      network activity, or an upload command that sends a secret file or a
      copy of one), `secret_leak_scanner`.
    - Injection: `prompt_injection`, `hidden_instruction`, `indirect_injection`.
    - Exfiltration: `data_exfiltration`, `dns_exfiltration`.
    - Network: `network_anomaly`, `c2_communication` (contacting a server on a
      timer or in a loop), `undeclared_egress` (live only: a connection no
      step announced).
    - Privilege: `privilege_escalation`, `dangerous_command`,
      `mass_file_operation`, `sensitive_directory`, `monitor_tamper` (the
      assistant changed agentwatch's own controls).
    - Supply chain: `malicious_skill`, `skill_network`, `new_skill`,
      `skill_chain`, `skill_install`, `remote_script` (a downloaded script run
      without review, in or outside a skill).

    **How the health score works**

    1. Each warning has a severity, which takes points off its category's 100:
       low 5, medium 15, high 30, critical 50.
    2. The categories are averaged with weights: progress 35%, errors 30%,
       context 20% and goal 15%. No check uses the goal category yet, so it
       always scores 100.
    3. With security on, the six security categories join the average:
       injection 25%, credential 20%, exfiltration 20%, privilege 15%, network
       10% and supply chain 10%.
    4. `agentwatch check` reports that average, labelled `Health (detectors)`.
       The live dashboard blends it (40%) with the efficiency score (30%) and
       a context health score (30%), labelled `Overall (detectors +
       efficiency + rot)`.

    The **efficiency score** starts at 100 and loses points for: how full the
    context window is (30%), token spend per minute (20%, from 5,000 up to
    30,000 fresh tokens a minute), input compared with output (10%), cache
    misses (15%), steps per reply (10%) and session length (15%, from 30 up to
    90 minutes). Spend rates are ignored for the first two minutes.

    The **context health score** combines five measures: behaviour 20%,
    repetition 20%, tool thrashing 25%, progress 25% and project rules 10%. It is
    smoothed over time, so it only drops after a sustained decline. In the
    first turns of a session its stall measure counts for less, so a greeting
    or a quick question doesn't lower it.

    The **security score** is 100 with no findings, or only low ones, which are
    still listed. Otherwise each finding takes off its points. Secure is 100, at
    risk is 50 to 99, compromised is below 50. The score stops at 50 unless the
    session has a high or critical finding and at least one sign of compromise
    (a leak, injection, exfiltration, beacon or reverse shell, for example) of
    medium or above ([the full rule](commands.md#use-in-ci)). With both, any critical finding
    makes the score 0. So medium findings alone, or with low ones, mean at risk,
    never compromised.

    The ranges for the words are 80 and up, 60 to 79, 40 to 59, and below 40.
    `agentwatch themes` lists the sets of words you can choose from.

    With the optional `--llm` flag, a local AI model adds a second opinion on
    the warnings. It runs in Ollama, a free app that runs AI models on your own
    computer. It never changes a score.
