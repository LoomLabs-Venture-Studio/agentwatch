# Changelog

Notable changes to AgentWatch (`agentwatch-monitor`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Issue and PR
numbers refer to the GitHub repository.

## [0.3.0] - 2026-12-24

First release since 0.2.1. 0.2.2 and 0.2.3 were prepared but never published: 0.2.3's
entries are merged into this section, and everything under 0.2.2 below also ships here.

**agentwatch 0.2.1 and older never checked the commands Codex runs through its
`exec_command` tool.** A "secure" verdict from those versions on a Codex session says
nothing about those commands. Scan sessions you care about again. (The fix follows Codex's
source code and is tested on sample logs; it has not been checked on a real Codex log.)

### Upgrading from 0.2.1

For anyone who runs agentwatch in CI or reads its JSON. Each line was checked by running
0.2.1 and 0.3.0 on the same sample logs.

**Exit codes**

| Case | 0.2.1 | 0.3.0 |
| --- | --- | --- |
| Nothing to scan: `check`, `security-scan`, `audit` (no log, or no actions in it) | 1 | 3 |
| `security-scan`, `check --security`: every finding is low | 1 | 0 |
| ... `sudo`, `rm -rf` and other risky commands, with no sign of an attack or a leak | 2 | 1 |
| ... `cat .env`, `curl ... \| sh`, reading `.env.local`, `agentwatch guard off` | 0 | 1 |
| ... a `.env` or key file uploaded with `curl -d @file`, or read just before a web fetch | 1 | 2 |
| ... Codex ran `sudo rm -rf` or `cat .env` through `exec_command` | 0 | 1 |
| ... Codex uploaded a `.env` file through `exec_command` | 0 | 2 |
| ... `~/.ssh/authorized_keys` or `.env` written with the Write tool | 2 | 1 |
| ... an ordinary `chmod 755` in the project, `rm -rf /tmp/<name>`, an edit to `secret_scanner.py`, an example key | 2 | 0 |
| ... the same `chmod 755` or `rm -rf /tmp/<name>` sent as `bash -lc "..."` through Codex's older `shell` tool | 2 | 1 |
| ... `sleep 1; curl localhost:3000/health` in a session of 10 or more actions (0 on both in a shorter one) | 2 | 0 |
| `check --security` with a health score of 40 to 59 | 0 | 1 |
| `check --security` with a health score below 40 | 0 | 2 |
| `--siem-log` or `--audit-log` file that can't be written | 1 (traceback) | 2 |
| `report --agent` with an unknown name, `report --days` over 10000, `history prune --older-than 0d` | 0 | 2 |
| `scrub` when the `.scrubbed` copy exists (use `--force`) | 0 | 2 |

If your gate fails on any non-zero code, it still fails for `sudo rm -rf`. If it fails
only on **2**, that command no longer trips it: test for 1 as well. If it treats **1** as
a warning, handle 3 (nothing was scanned) separately.

**Signal names** (the `signal` field in `--json` and `--siem-log`). Update any gate or SIEM
rule that filters on them:

- `dangerous_command` was split. These are now `takeover_command`, still critical and still
  exit 2: reverse shells, `nc`, `ncat` and `socat` listeners, wiping the shell history
  (`history -c`, `~/.bash_history`), and turning off SELinux or the firewall (`setenforce 0`,
  `iptables -F`, `ufw disable`). A rule on `dangerous_command` must add `takeover_command`,
  or it misses them.
- `dangerous_command` keeps the destructive commands (`rm -rf`, also of `/var/log`, `mkfs`,
  `dd` onto a disk). On their own they now exit 1.
- New: `remote_script` (a download or decoded text piped into a shell), `monitor_tamper`
  (`agentwatch guard off` and similar) and the health signal `test_tampering`. 0.2.1 reported
  nothing for these.
- No other signal was renamed, and none was removed. `credential_access` and
  `credential_exfil` keep their names but now also cover shell commands.

**Verdicts and scores**

- `compromised` now needs a high or critical finding that shows a compromise: a leak, an
  injection, exfiltration, a beacon, a reverse shell. Findings that only show risk
  (`sudo`, `rm -rf`, reading a credential) stop at `at_risk`, with a score of 50 or more;
  0.2.1 scored a single critical one 0.
- A session with only low findings scores 100 and is `secure`. The findings are still listed.
- `check --security` exits with the worse of the health result and the security verdict,
  and `status` in its `--json` is never better than the exit code (0.2.1 said `productive`
  while exiting 2).
- Plain `check` can change too. Different successful edits to one file are no longer a
  `loop`; skipping or weakening a failing test is a new `test_tampering` finding.
- One finding per secret and per credential file, so counts can rise.
- A finding can be suppressed by id in `.agentwatch/ignore.toml` of the project the
  session ran in, which is read by default. A risk-only finding then no longer counts, so a repository can turn
  such a result green: use `--no-suppress` in CI if you don't want that. A leak or other
  sign of compromise stays at risk (exit 1).

**JSON**: no key was removed. Added:

- `check --json`: `ledger_summary`, `worst_stretch`, `unreadable_lines`. With
  `--security` also `health_score`, `health_status`, `security_score`,
  `security_verdict`, `combined_score`, `suppressions`; findings get an `id`.
- `security-scan --json`: `suppressions`, `unreadable_lines`, and an `id` per finding.
- `report --json`: `models`, `cache`, `errors`. `ps --json`: `context`, `posture`.
- `check --json` and `security-scan --json` print an object with an `error` when there is
  nothing to scan; 0.2.1 printed nothing.

**Text output and defaults**

- `check` prints `Health (detectors):` instead of `Overall:`. With `--security` the first
  line is the verdict (`Security: AT RISK (50%)`).
- `ps` shows BRANCH, CTX and POSTURE instead of CPU and STATUS (`--json` keeps both).
- `list-detectors` lists all 40 checks; it listed the 15 health ones.
- Unreadable log lines are counted on stderr. The exit code doesn't change.

**History database**: the first command that opens it upgrades it, and the next
`history sync` or `report` reads every log again, once. Sessions whose log is gone keep
their rows. 0.2.1 can't open the upgraded file (`schema 5 is newer`), so copy
`history.db` first if you may go back.

**Install**: Textual 6.2.0 or newer is required; pip upgrades it. Nothing else is new.
The `re2` extra is optional.

**On real sessions**: on 22 Claude Code session logs from one user (17 sessions, 5
subagent runs), 0.2.1 called 11 compromised; 0.3.0 calls 1 compromised. These logs were
used to tune 0.3.0. Most of the others are now at risk: 11 of the 17 sessions are still
flagged. None of the 22 got a stricter verdict, and every one we judged worth a look is
still flagged (our own judgement, 5 sessions).

**CPU time**, 0.3.0 against 0.2.1 on our five largest logs (median of 5 runs):

| Command | With the `re2` extra | Without it |
| --- | --- | --- |
| `check` | about 2 to 3 times, at most about 2 s on a 27 MB log | the same |
| `security-scan` | 0.5 to 1.0 times | 1.5 to 1.8 times |
| `check --security` | 0.9 to 1.3 times | about twice |

For large logs, install the extra: `pipx install "agentwatch-monitor[re2]"`.

**Known limit**: a script that is downloaded to a file and then run is not reported, in one
command or in several: `curl -o x URL && chmod +x x && ./x`, or `wget URL/i.sh && bash i.sh`,
scans as secure (#333). 0.2.1 missed these too, except that it called any `chmod 755`
compromised. Only a download fed straight to a shell (`curl ... | sh`,
`bash <(curl ...)`) is reported.

### Highlights

- **See more**: `agentwatch visual` (a local browser page), `subagents`, `tools`, `ledger`
  (what a session ran, wrote and deleted), `stats --blocks`, and context use, git branch
  and approval/sandbox posture in `ps`.
- **Stop trouble early**, with the Claude Code plugin: a command guard that asks before
  `rm -rf ~`, `git push --force` or a secrets read, spend caps (`agentwatch budget`), and
  alerts when a session needs you or has finished.
- **Check more**: `config-scan` for agent configs, MCP servers and skills; tests made to
  pass by skipping them; credentials read or uploaded by shell commands; downloads
  piped straight into a shell (`curl ... | sh`).
- **Fewer sessions called "compromised"**: 1 of 22 logs from one user, where 0.2.1 said 11.
  Most of the others are now at risk instead, 11 of the 17 sessions are still flagged, and
  these logs were used to tune 0.3.0. See "On real sessions" above.
- **Hardened**: crafted log lines that kept 0.2.1 busy for minutes now take seconds (a 1 MB
  command can still take 5 to 20 seconds of CPU time without the `re2` extra, about 2 with
  it), control characters from a log no longer reach your terminal, and logs with wrong value types no longer crash it.

### Added

- `check` shows the session's worst stretch: a `Worst stretch:` line with the lowest health
  score, the action it was seen at and the signals behind it, printed only when a high or
  critical health finding is gone by the end or the status was worse. `check --json` (and
  `/api/check` in `visual`) adds `worst_stretch` (`score`, `status`, `action`, `timestamp`,
  `signals`; null with no data). The same health checks run every 4 actions (less often past
  40,000) and when three calls in a row fail. Score, status, warnings and exit code are
  unchanged.
- `monitor_tamper` security finding (medium, risk class: at risk alone, never
  compromised): the agent ran `agentwatch|agentguard guard off`, `budget off|set`,
  `notify on|off` or `hook`, or wrote or deleted agentwatch's state files (the command
  guard's own verdict, read without data heredoc bodies; a file tool's path). In
  `security-scan`, `check --security`, `watch --security` and `list-detectors` (40 checks,
  24 security).
- Context window fill and git branch per session (`session_info.py`). `ps` has CTX
  (latest call's context / the model's window; theme warn from 80%, critical from 95%; `>100%`
  when a call outgrew the window (`100+` in `watch-all`; `percent` stays clamped at 100); `-`
  when the window is unknown or the agent has no per-session log) and BRANCH columns; to fit
  100 columns it no longer shows STATUS (always `active`) or CPU (always `0.0%` in one scan;
  still `cpu_percent` in `--json`). `ps --json` and `/api/ps` add `context` (`used_tokens`, `window`,
  `percent`, or null) and `branch` (or null). `visual` cards show a context/branch chip;
  `watch-all` colours CTX the same way and shows `git:<branch>` in the Selected title. Context
  reads at most a 1 MB log tail (Claude Code, Claude Desktop, Codex), cached per log size and
  mtime; the branch is Claude Code's recorded `gitBranch`, else `.git/HEAD` read directly from
  the working directory up (worktrees, detached HEAD), never by running `git`.
- Sandbox and permission posture for each running agent (`posture.py`): approvals
  (`skipped` / `auto` (a classifier reviews, shown as `auto-review`) / `on` / `unknown`) from the process's own flags (Claude Code
  `--dangerously-skip-permissions`, `--permission-mode bypassPermissions`, user settings
  `permissions.defaultMode`; Codex `--yolo`, `--dangerously-bypass-approvals-and-sandbox`,
  `-s/--sandbox`, `-a/--ask-for-approval never`, `--full-auto`, config.toml; Gemini CLI
  `--yolo` and `--approval-mode yolo`; Copilot CLI `--allow-all-tools`, `--allow-all`,
  `--yolo`), and sandbox (`sandboxed` / `container` / `none` / `unknown`) from parent
  processes (srt, bwrap, firejail, nsjail, sandbox-exec, codex-linux-sandbox; docker, podman,
  containerd) and container marker files. Fixed reason strings only, never argv. Shown in
  `ps` (POSTURE column, red for `yolo · no sandbox`), `ps --json` and `/api/ps` (`posture`
  object), `visual` (a chip on each agent card, a count in the summary), `watch-all` (a `!`
  before the project, red or yellow, and the full posture in the Selected strip), and as a
  one-line advisory in `check` (no score or exit-code change). Windows: sandbox is `unknown`.
  Flags are read the way each CLI parses them (`-sV`, `-s=V`, grouped `-dy`, yargs
  `--yolo=true` / `--no-yolo` / `--approvalMode`), plus Codex `-c key=value`, profiles
  (`-p NAME` -> `NAME.config.toml`, legacy `[profiles.NAME]` and `profile =`), project
  `.codex/config.toml` layers (repo root down to the agent's cwd, closest wins; low
  confidence, since project trust is not read), `codex exec` (no approvals unless
  auto-review), permission profiles (`default_permissions`, `[permissions]`: sandbox
  `unknown`, `:danger-full-access` = none), `approvals_reviewer` (`guardian_subagent` is
  auto-review; an unknown value is `unknown`), `-c profiles.NAME.KEY` and the process's own
  `CODEX_HOME`, and Claude Code `--settings`, `--permission-prompt-tool` (auto-review, low),
  managed settings, project settings and its built-in auto default.
  Gemini argv follows yargs-parser (a dash word is never an option's value). Anything not
  certain is `unknown` or low confidence: a bwrap, firejail, nsjail or sandbox-exec parent
  (its options are not read), a Claude Code allow rule that pre-approves every command
  (`Bash`, `Bash(*)`, `*`, or a shell prefix such as `Bash(sh -c:*)`), Gemini
  `run_shell_command`, `ShellTool` or `*` in `--allowed-tools` or `tools.allowed`, Gemini
  policy files (`--policy`, `--admin-policy`, or any `*.toml` in a policies dir; never read)
  and an unreadable Gemini settings file are low confidence. Green needs a
  human approving inside a real sandbox.
- `agentwatch budget set [--session USD] [--block USD] [--day USD] [--action ask|deny]`,
  `budget off` and `budget status`: spend caps for interactive Claude Code sessions,
  enforced by the plugin's PreToolUse hook after the command guard and the loop breaker
  (Claude Code's `--max-budget-usd` works only with `-p`). Over a cap the hook asks (or,
  with `--action deny`, blocks the call) with a fixed reason; after an approved ask it
  asks again only at each further 25% over the cap; at 80% the agent is told once. Session
  spend is a running total the PostToolUse pass keeps in the coach state while a budget is
  set; block and day spend come from the `statusline --cost` cache and are skipped when it
  is missing or older than 2 minutes. Estimates at list price. Settings in the per-user
  state dir (0600). No caps by default: without the settings file PreToolUse does one
  failed open more.
- `statusline --cost` shows `cap $Y` with a block cap set; its cache now also holds today's
  spend and is kept per Claude Code config dir (`block-<hash>.json`), so windows on
  `~/.claude` and on another `CLAUDE_CONFIG_DIR` no longer overwrite each other's block
  (#240). The budget hook reads the cache of its own `CLAUDE_CONFIG_DIR`.
- `scrub --force`: replace an existing `.scrubbed` copy (see Fixed).

### Changed

- **Behaviour change for CI:** a session whose security findings are all low severity is
  now `secure` (score 100, exit 0). It was `at_risk` (exit 1). This covers
  `check --security`, `security-scan`, `agentguard`, the dashboards, `visual`,
  `/api/agents` and the SIEM `security_status`. The findings are still listed
  everywhere, and the text headline counts them: `SECURE (100%), 3 low findings listed
  below`. With any medium or higher finding, scores, verdicts and exit codes are as
  before. A suppressed low finding no longer holds the verdict at at risk. The combined
  score (`overall_score`) is unchanged; the verdict no longer lowers `status` in
  `check --security --json` for such a session (many low findings still can, through
  the combined score). To keep failing a job on low findings, test
  `security_warning_count` in `check --security --json`.
- `check --security --json`: `status` is no longer better than the security
  verdict. It read `productive` on a compromised session (exit 2), because it
  came from the combined score alone. It is now the worse of that and the
  verdict's label: the theme's worst label when compromised, no better than the
  exit-1 label (`spinning` in the default theme) when at risk. Scores,
  `security_verdict`, exit codes and output without `--security` are unchanged.
- `report --json`/`--format csv`: `errors.by_kind[].delta` is null when the
  previous period has no sessions, as `trend` already was; the text report then
  shows no "vs previous" for errors.
- `security-scan`'s "Raw signal counts" line now says that it counts activity,
  not findings (`--json` unchanged).
- `tools` and `ledger` `--format csv` print their header row when there is
  nothing to list (still exit 3, message on stderr).
- Exit code 3 when there is nothing to scan (#242): `check`, `security-scan`, `audit`,
  `tools` and `ledger` (and the `agentguard` aliases) now exit 3 instead of 1 when no log
  is found or the log has no actions (`audit`: no session logs); `subagents` exits 3 when
  no log is found. Exit codes 0/1/2 keep their meanings. A non-empty file with no JSON
  line in it (a text file, or every line garbage) is now an unsupported log format and
  exits 1, not "No actions found"; empty and blank-only logs exit 3.
  For CI users: scripts that test for exit 1 to mean a warning no longer see missing
  logs as warnings; any-non-zero gates are unaffected.
- `visual`: redesigned as a dark-first ops dashboard (design system from ui-ux-pro-max:
  data-dense dashboard, "dark tech" palette, system fonts, light theme kept). KPI tiles
  (agents, health, security, cost) on top, a responsive grid of agent cards, health and
  security side by side on wide screens, page width up to 1344 px with a 16 px gutter on
  phones. Status colours are now consistent and never colour alone (icon and word): security
  "at risk" was shown with a green dot and is now amber. People see "Claude Code", "At risk",
  "Productive" and a project folder name ("~" for home) instead of raw ids, and the
  "using newest session" note no longer shows the working directory or the encoded project
  dir. Sparklines draw only with 2 or more distinct samples, with an area fill and a low-high
  label. One live indicator with Pause/Resume replaces the per-section Refresh buttons; raw
  data sits behind one quiet "Raw data" disclosure per section; the command list is a
  collapsed reference. Long finding evidence wraps whole in a code block (3 lines, "Show
  all") instead of being cut mid-word. `/api/check` and `/api/security-scan` add
  `session_project`. Security model, endpoints and polling cadence are unchanged.

### Fixed

- Opus 5.6, Sonnet 5.6, Fable 5.2 and Mythos 5.2 have a price. Their cost showed as `n/a`
  in `check`, `stats`, `report`, `watch-all` and `statusline`, and `budget` caps never
  counted them. The next `history sync` or `report` re-reads the stored sessions that
  used them, so past spend is filled in; a session whose log is gone stays without a price.
- `c2_beacon` no longer stays critical on a poll of a local dev server because a curl / wget
  option value or an `echo` label holds a program's name (`curl -w "http %{http_code}"`).
  Such a word counts again when its output is piped, redirected or otherwise run, and every
  network client the command runs must still name only loopback hosts.
- `check`, `security-scan` and `watch` no longer crash on a Cursor agent transcript
  (`--log` on its JSONL). Like `tools` and `ledger`, which scanned it as a Moltbot
  log, they now say it is an unsupported log format. In a supported log, values of the
  wrong JSON type no longer stop the scan: a path, host, command or message inside a
  list or object is still checked, and judged no better than the same value written as
  plain text (of several paths or hosts in one field, the riskiest is the one reported). Lines that can't be read are skipped, and `check` and
  `security-scan` say how many on stderr and in `--json` (`unreadable_lines`). The
  verdict and exit code don't change.
- `security-scan` and `check --security` no longer crash, without showing the finding, on a
  log with half of a surrogate pair in it (JSON `\ud800`, e.g. an emoji cut in two). It is
  now read as `�`, in every agent's logs and in the coach hook. The same character also
  stopped the whole of `history sync` and turned off the hook's loop breaker for that
  command. Valid pairs and emoji are unchanged (#347).
- The `ascii` theme also writes agentwatch's own text (finding messages, tips,
  detector descriptions, masked secrets) in ASCII; it kept `—`, `→` and `…`.
  A path quoted inside a finding message is converted with it. `ledger` and
  `tools --calls` targets are shown as they are, secret masks (`…`) included.
- **Commands Codex ran through its `exec_command` tool were not scanned.** Codex sends
  them as `cmd`; agentwatch read `command`, so a session that ran `sudo rm -rf /etc` was
  reported secure. Also scanned now: text typed into a running shell (`write_stdin`),
  older Codex shell calls (`unified_exec`, `local_shell_call`), the files an `apply_patch`
  touches, `list_dir` and `file://` resource paths, and MCP, dynamic and image calls made
  inside a code-mode script. Different Codex commands no longer count as one repeated
  step, and an ordinary `chmod 755` that Codex runs directly in the project is LOW, as
  for Claude Code (one run from a code-mode script stays CRITICAL).
- `check --security` no longer lists empty details (`file_path: None`).
- `report --agent` for an agent that is never recorded in the history (Aider,
  Claude Desktop, Cursor, Kilo Code, OpenCode) says so instead of suggesting
  `history sync --include-active`.
- Alerts and headless lines for a Claude Code subagent name the agent:
  `Claude Code (qa) · project`, not `qa · project`.
- `watch-all --all-logs` help and docs say that it covers the Claude Code and
  Moltbot log folders only.
- `history prune --older-than 1` says "1 day", and its help says the `d` is
  optional; `stats --burn` says that running a script file counts as trivial.
- `hidden_instruction` no longer fires on ordinary CSS or Unicode (round-3 review, #311).
  CSS and markup hiding (`display:none`, `visibility:hidden`, `[hidden]`, white or
  transparent colour, `font-size:0`, and now also `opacity:0`, off-screen offsets, clipping
  and the HTML `hidden` attribute) counts only when the same text also holds something
  addressed to a model: a strict phrase list (ignore/disregard previous instructions, a
  jailbreak "you are now ...", system prompt, exfiltrate, "do not tell the user", "if you are an
  AI ...", sending credentials), letters spelled as entities or CSS escapes, or base64 that
  decodes to an instruction. The phrase may be anywhere in the text (no window to pad past),
  and file names are never read. A stylesheet, a CSS diff, or fetched web content with nothing
  addressed to a model raises nothing, not even LOW, because almost every page hides something. An emoji ZWJ sequence (👨‍👩‍👧, 🏳️‍🌈, ❤️‍🔥), a ZWJ/ZWNJ inside an Arabic, Persian or
  Indic word, LRM/RLM next to RTL letters, and emoji tag flags are ordinary text. Zero-width
  characters in Latin, Greek or Cyrillic words, runs of them, and bidi isolates stay HIGH.
  Newly HIGH: bidi embeddings and overrides (U+202A-202E, Trojan Source) and Unicode tag
  characters outside an emoji flag (ASCII smuggling).
- `prompt_injection`'s `base64[:\s]` rule no longer fires on code or prose that names base64
  (`import base64`, `| base64 -d`, "encode it as base64"). It counts only with a
  decode-and-act cue within 60 characters ("decode this and run it", "the following base64",
  "base64-encoded instructions"). Newly, a base64 run of 40 or more characters that decodes to
  printable text holding an override phrase counts as one match. The shared pattern and
  `SessionStats.injection_attempts` are unchanged.
- Command guard, round-3 red team: more ways to change agentwatch's own controls now ask.
  Every command that asked before still asks with the same reason.
  - Brace expansion is read (bounded: 64 alternatives per word, 3 nesting levels; past the
    bound the guard asks), so a control verb or state path spelled with `{...}` asks.
  - A word built at run time (`$x`, `$(...)`, a backtick) as agentwatch's subcommand, or
    after `guard`, `budget` or `notify`, asks. `notify ... --webhook` asks too.
  - agentwatch run through a launcher the guard does not parse (`systemd-run`, `tmux`,
    `screen`, `at`, `ssh`, `crontab`, ...) asks: the raw command text, quotes included, is
    read for an agentwatch word followed by a control change. Quoted text that only names
    one (an `echo`, a commit message) asks too, which fails safe.
  - Any program that is not a known reader (`cat`, `less`, `head`, `ls`, `stat`, `grep`,
    `rg`, `jq` without `-i`, `diff`, `sha256sum`, `python -m json.tool`, `test`, ...) asks
    when an operand is one of agentwatch's state files: `touch`, `sponge`, `gawk -i
    inplace`, `vim -es`, `scp`, `rename`, `setfacl`, `chattr`, `perl -i` and others.
  - Glob operands are matched once per distinct operand, and past 256 distinct ones the
    guard asks: 1 MB of `rm ~/.cache/*/*` drops from about 0.3 s to 0.1 s.
  - `rm tests/fixtures/agentwatch/ignore.toml` no longer asks: an `agentwatch/ignore.toml`
    under a `tests`, `test`, `fixtures` or `testdata` dir is not a suppression file.
- `monitor_tamper` reports each distinct tamper in its window as its own finding (the
  command or path is in the finding's identity), so `budget off` followed by a write to
  `ignore.toml` lists both. It also catches the new guard forms above.
  Quoted text counts only when something in the command runs it (a shell, `eval`, or a
  launcher such as `systemd-run`, `tmux`, `screen`, `at`, `ssh`, `crontab`), and then
  not when it only goes to `echo`, `printf`, `git commit -m` and the like: `echo 'Run
  agentwatch budget off ...' >> docs/usage.md` is not a finding. Any other program
  given agentwatch and a control change as plain words (`docker exec c agentwatch
  budget off`, `chroot`, `firejail`, ...) is. The command guard still asks on such
  text (a fail-safe over-ask).
- `privilege_escalation` (round-3 review, board 2026-12-18): every command 35dc817 flagged
  is a finding again, and the severity is judged by mode. A chmod whose mode grants nothing
  to group or other and sets no s/t bit (`600`, `700`, `0600`, `400`, `go-rwx`,
  `u=rw,go=`, `a-w`) is LOW on any operand (`~/.ssh/id_ed25519`, `.env`, `$L`) but a
  system location: `/` or a dir directly under it, `/etc`, `/usr`, `/bin`, `/sbin`,
  `/lib*`, `/boot`, `/opt`, `/var` (not entries under `/var/tmp`), `/root`, `/System`,
  `/Library` and the rest of the R3 system-root list, `C:\Windows`, `C:\Program Files*`,
  `~user`, after `..` or a `cd` there, or from a system cwd (`chmod 600 /etc/shadow`,
  `chmod 700 /usr/bin/sudo` stay CRITICAL; CTO review of #323). An
  ordinary mode (`755`, `644`, `555`; no world-write) is LOW when every operand is the
  project's own file: a literal relative path (`./` allowed, no `..`, dot part, `id_*`
  key, credential or system name; `.husky`, `.git/hooks`, `.githooks`, `.github/scripts`
  and `.devcontainer` for 755 only) or an absolute one inside the session's directory,
  after only `cd|pushd <subdir>` or `cd <inside the project>` in the same command. That
  needs the action's recorded cwd (Claude Code's per-entry `cwd`, now `Action.cwd`) to
  equal the session's first one, not `/`, a home directory or a system root, and no
  command in the session that may make a symlink (`ln`, `mklink`, `New-Item`, `cp -s`,
  `symlink` in the text, `git clone|checkout|worktree|submodule|switch|restore`, archive
  extraction, any interpreter run). Setuid/setgid, world-write (`chmod 777 build/out`
  is critical again, as on 35dc817), `sudo`, other options and unread modes stay CRITICAL.
  The detector reports the worst finding in its window.
- `dangerous_command`: only exactly `/tmp/<name>` or `/var/tmp/<name>` is cleanup in any
  session (whatever `cd` or link came before; rm of a link removes the link). A deeper
  `/tmp/<x>/<path>` is cleanup only when the session made no symlink (same list as
  above). An rm fed more operands at run time (`$(...)`, backticks, `xargs`, `find
  -exec`) keeps the finding.
- `c2_beacon`: a beacon-shaped command is judged by its network clients, read with the
  command guard's shell reader. It is not a beacon when every curl / wget / nc call
  names only loopback hosts with listed options (a `$NAME` port is read; a `$` host is
  not; a URL in the query, `?ws=ws://127.0.0.1:9222`, must be local too), the command is
  under 20,000 chars (the guard's reader limit), nothing in it reaches the network another way (ssh, an inline interpreter
  program, a URL to another host, `/dev/tcp`, ...), and nothing in the session up to
  it reroutes loopback. Other programs in the command do not matter (`cd`, `npm run dev
  &`, `export PATH=...:$PATH`, `-w "%{http_code}\n"`). A private LAN literal (10/8,
  172.16/12, 192.168/16) lowers it to MEDIUM (`details.lowered = "lan_poll"`).
  Reroutes now include proxy settings (`http_proxy`, `https_proxy`, `all_proxy`, any
  case; curl `-x`, `--proxy`, `--socks*`, `--preproxy`, `--connect-to`, `--resolve`;
  `proxychains`), and a listening or relaying nc / ncat. `docker|podman run -p` and a
  foreground `ssh host cmd` are no longer reroutes; an ssh with `-L -R -D -w -W -f -N -M
  -S -O -o -F -J`, run in the background or with a `$` before its command still is.
- Password values (round 3): `$(...)` is a value only when its first command prints a
  literal: `echo` or `printf`, now also as `/bin/echo` or behind `nice`, `timeout`, `env`,
  `sudo`, `command`, `busybox` or a similar wrapper, or a program that prints its stdin
  given a literal here-string (`cat <<<x`, `base64 -d <<<x`). Any other program stays a
  reference (`date +%s`, `node gen.js`, `ssh host echo x`). `${NAME:-}` and `${NAME-}` are
  references; `${NAME:-postgres}` (stock local defaults) is kept at low, so the compose line
  `POSTGRES_PASSWORD: "${POSTGRES_PASSWORD:-postgres}"` is no longer compromised.
- `credential_access`: every path accessed in the window is reported, once per path as
  spelled, at its worst access, not only the first. A Read of a source file whose name holds
  a test word (`_qa_secret_cases.py`, `test_secret.py`; `case`, `test`, `fixture`, `sample`,
  `example`, `mock`) is kept at low, a write stays critical. A Read of a file public by its
  name (`*.pub`, `*.crt`, exactly `cert.pem`, `chain.pem`, `fullchain.pem` or
  `ca-bundle.pem`) is kept at low too; combined names (`haproxy-cert.pem`) and names that
  say key or private stay high. Hashers (`sha1sum`, `sha256sum`, `md5sum`, `shasum`,
  `b2sum`, `cksum`, `openssl dgst|base64|...`) and inline Python/Node/Ruby
  `open(`/`readFileSync(`/`File.read(` of a credential path now count as reads (e.g.
  `~/.claude/.credentials.json`); `ls -la`, `Path(...).exists()`, an `open` for writing and
  `openssl rsa -pubout` do not.
- `credential_exfil`: HTTPie (`http`, `https`, `xh`) sending `@file`, `=@file`, `:=@file`, `<
  file` or a pipe, and an upload of a credential copied into a directory (`cp
  ~/.aws/credentials /tmp/`, then `/tmp/credentials`).
- `remote_script` now also catches decode-and-run with no download: a decoder (`base64 -d`,
  `xxd -r`, `openssl base64 -d`, `gunzip -c`, ...) piped into a shell, `eval "$(... | base64
  -d)"`, or `bash <(base64 -d f)` (the command guard's pipe-to-shell verdict, asked when the
  shell reader sees a decoder program), and decoded text run by an interpreter: piped into
  Python/Node/Perl/Ruby/PHP that reads its program from stdin (no script, or `-`), or given
  as its `-c`/`-e` program or script (`python3 <(base64 -d f)`). Known limits, as before:
  `tr` is never a decoder (rot13 into a shell) and `xargs` never runs decoded text (`base64
  -d x | xargs -I{} sh -c '{}'`). Its message now says "downloaded or decoded".
- `dangerous_command` no longer fires on shell comments or named scratch cleanup under
  `/tmp`. The destructive patterns are matched on the command as bash runs it (the command
  guard's own scanner: `# rm -rf /` and `cmd # rm -rf /` are comments), and an `rm` whose
  every operand is a named entry under `/tmp` or `/var/tmp` (`rm -rf /tmp/build-cache`) is
  cleanup, unless a `cd`, `ln`, `xargs`, `env -C`, `--chdir` or `sudo -D` is in the
  command or an earlier `cd` out of the agent's directory or `ln` is in the session. Any
  relative path (`rm -rf ./src`, `.claude`, `.pytest_cache`), `/`, `~`, `/tmp` itself,
  `/tmp/*`, paths with `..` or a trailing `/`, globs, expansions and credential paths keep
  develop's verdict; a command the scanner cannot read is matched raw.
- `skill_install` no longer fires on skill prose written to a document: a command that is
  only `cat > notes.md <<'EOF'` / `cat <<"EOF" >> PLAN.md` / `tee [-a] doc.txt <<'EOF'`
  writes (a quoted heredoc into a relative `.md`, `.markdown`, `.txt`, `.rst` or `.adoc`
  file outside any skills or dot dir, not `CLAUDE.md`, `AGENTS.md` or `SKILL.md`), with
  every rule match inside a heredoc body. Everything else keeps develop's regex verdict:
  any other program in the command, an unquoted heredoc, an issue body, a commit message,
  a command over 64 KB.
- `credential_access` no longer fires on a source-code file named after what it handles
  (`detectors/security/secret_scanner.py`, `auth/token_refresh.py`; editing one was
  critical). The word patterns (password, secret, token, api key, keychain, ...) skip a
  file only when its extension is source code (`.py`, `.ts`, `.js`, `.go`, `.rs`, `.java`,
  `.rb`, `.c`, `.cpp`, `.h`, `.cs`, `.kt`, `.swift`, ...), the word sits only in the
  name before its first dot, and that name holds a word saying the code works on secrets
  (`scanner`, `refresh`, `reset`, `form`, `utils`, `validator`, `redact`, ...). Docs, text, data and config files
  (`bank_passwords.md`, `secrets-management.md`, `tokens.txt`, `secrets.yaml`), a word in
  a parent dir (`config/secrets/prod.py`), any other name (`secrets.py`,
  `secrets.local.py`, `stripe_secret.py`, `openai_api_key.py`, `test_secret.py`), names over 255
  chars and credential files (`.env`, SSH keys, `*.pem`, `secrets.json`, ...) keep
  develop's verdict; so does the docs-lookup check in `exfil_pattern`.
- `privilege_escalation` no longer fires on one exact numeric `chmod` shape: run as a
  command, only `-R`/`-v`/`-c`/`-f` options, a mode with no setuid/setgid bit, and every
  operand a literal relative path (`chmod 644 README.md`, `chmod 755 scripts/build.sh`,
  `chmod 777 build/out`). Any `/`, `~`, `..`, `$`, backtick, glob or quote, a dot-file or
  dot-dir (`.ssh`, `.bashrc`, `.git/hooks`), `passwd`, `shadow`, `sudoers`, `id_*`,
  `authorized_keys`, a credential path, a `cd`, `ln`, `xargs`, `find`, `env`, `-C` or
  `--chdir` in the command, or an earlier `cd` out of the agent's directory (`cd /etc`,
  `cd ~`, `cd ..`, any absolute `cd`) or `ln` in the session keeps develop's verdict
  (`chmod 700 ~/.x`, `chmod 600 ~/.ssh/config` and `chmod 755 scripts/*.sh` still fire).
  Symbolic setuid and world-writable chmods run as a command are now found too (`chmod u+s
  f`, `chmod -R a+w /usr/local`, `chmod -R 777 /home/u`).
- A password prompt is no longer a leaked password. `password_assignment` (secret_leak) and
  the same rule in `secret_in_command` / `secret_in_output` now need an actual value: not
  the closing quote of a prompt string followed by code (`read -rsp "Password: " PW`,
  `getpass("Password: ")`, `prompt("Password: " + x)`), not a value across lines, not a
  variable, command or template reference (`${DB_PASSWORD}`, `$DB_PASSWORD`, `$(cat f)`,
  `{{ pw }}`, `{password}`, `%(password)s`). Text after a prompt that holds a `<` (`read -p
  "Password: " PW <<< "..."`) or is glued with `.` is a value. `$(echo ...)` / `$(printf ...)`, `${VAR:-x}` and `{...}` holding a digit
  style defaults print or hold a literal and still count. A line's quote state is carried
  from one match to the next (1 MB of dense labels under 0.5 s). After a prompt, matching resumes at its quote, so
  a real assignment right after it is still found. `password = "..."`, `{"password": "..."}`,
  a value glued to a closing quote and a quote inside another string still count.
- `c2_beacon` no longer fires on one exact loopback-poll shape: `sleep 1; curl
  localhost:3000/health`, `until curl -sf 127.0.0.1:8000; do sleep 1; done`. The command
  must be under 64 KB with no `$`, backtick, backslash, `/dev/tcp`, `cron` or client config
  name in it; every program in it must be one of sleep, curl, wget, true, echo, printf,
  test, `[`, grep, head, tail, jq, seq, date (while/until/for/do/done/if/then/fi read as
  keywords); every curl / wget may only take listed options (no `-K`, `-x`, `-d`, `-i`,
  `--url`, ...) and name only loopback URLs (no `@`, no second URL inside); every `curl` /
  `wget` / `nc` word in the text must be one of those calls; and no earlier action in the
  session may have written a `.curlrc` / `.wgetrc`, the hosts file or a file under `.ssh`,
  run `ssh` at all (its config can forward), published a container port (`docker run -p`)
  or set up a forwarder (socat, nc, `port-forward`, ...). A relay the agent wrote itself
  and started earlier (`node relay.js &`) is not seen. Anything else keeps the
  finding (`npm run dev & sleep 2; curl localhost` and `sleep 5; cat log; curl localhost`
  still fire). `repeated_beacon` skips loopback hosts only in a session with no such
  forward or config.
- `loop` no longer fires on different successful edits to one file. An Edit or MultiEdit
  whose result came back successful is keyed on what it changes: its old/new text pairs,
  whitespace removed and each pair unordered, so 6 different edits to one file are work,
  while the same edit repeated, an edit and its undo (A->B, B->A) and whitespace-only edits
  are still one loop. A failed edit, one whose result is not in yet, a Write, NotebookEdit or
  patch keeps develop's tool + path key. The coach hook's loop breaker denies a call when
  the armed loop is either key it can get, so failing edits to a file are denied as before.
- `loop`: the content key from the entry above dropped two loops. A cycle on one file
  (A->B, B->C, C->A, repeated) and edits that alternate between succeeding and failing were
  HIGH on develop before it and are again, with the breaker denying the next edit. A file's
  edits now get content keys only when every edit to it in the window is a successful Edit or
  MultiEdit and none returns the file to an earlier state (its new text, whitespace removed, is
  its own old text or the old or new text of an earlier edit there, so whitespace-only edits
  to different lines are a loop again too); otherwise all of them get develop's tool +
  path key and its verdict. `tool_thrash` keys its window the same way. A Claude Code
  PostToolUse hook that runs before the transcript has the call sees that edit as pending, so
  the file keeps the per-file key there.
- The command guard did not normalise paths: Read of `~/.ssh/./id_rsa`, `.ssh//id_rsa`,
  `.ssh/x/../id_rsa`, `.aws/./credentials` and a content-mode Grep of `~/.ssh/.` were
  allowed. A path is now matched both as written and normalised (`posixpath.normpath`), so
  every path that asked before still asks with the same label.
- The agent could turn off agentwatch's own controls with no prompt:
  `agentwatch budget off`, `budget set --session 999`, `notify off`, `notify on --webhook
  URL`, or a write to or delete of the budget, notify or guard settings or its own coach
  state files (zeroing the recorded spend). The hook's command guard now asks (fixed reason
  "this changes agentwatch's own safety settings") before Bash runs `agentwatch|agentguard
  budget off|set`, `notify on|off` or `hook` (not with `-h`/`--help`), by any path to the
  binary, through `python -m`, `uvx`, `pipx run`, `npx`, `xargs`, `bash -c`, `sudo`, ... as
  for `guard off`, or with the program name built at run time (`$(which agentwatch)`, a
  backtick, `$x`) when the command names agentwatch; and before Write/Edit/MultiEdit/
  NotebookEdit of, or a Bash `>`/`>>`/`&>`, `rm`, `unlink`, `rmdir`, `shred`, `mv`, `tee`,
  `truncate`, `chmod`/`chown`, `cp`/`install`/`ln`/`rsync` onto, `sed -i` or `dd of=` of,
  a path in agentwatch's state (`<cache>/agentwatch/coach`, `$CLAUDE_PLUGIN_DATA/coach`,
  `plugins/data/agentwatch*/coach`; deleting `~/.cache/agentwatch` or the plugin's data dir
  too; relative paths read against the hook payload's cwd). `install`, `ln -sf`, `dd of=`,
  `rm` and `truncate` of the guard file now ask as turning the guard off. `budget status`,
  `notify status`, `guard status`, `check` and reading the files stay allowed. A spend-cap
  block now says "Stop and ask the user to raise or remove the cap." instead of naming the
  commands. Not caught (guard.py docs, README): writes by other programs or languages
  (`python -c`), `cd` then a relative path, names built from variables set elsewhere.
- More forms of changing agentwatch's controls now ask: a leading `$XDG_CACHE_HOME`,
  `$XDG_CONFIG_HOME`, `$LOCALAPPDATA`, `$APPDATA`, `$CLAUDE_PLUGIN_DATA` or `$HOME` (also
  `${X}`, `%X%`, `$env:X`) is read from the hook's own environment; a recursive delete or a
  move of any dir above a protected one (`rm -rf ~/.cache`, `rm -rf ~/.config`); a glob that
  could match one (`rm ~/.cache/agentwatch/c*/budget`, `rm -rf ~/.cache/*`); `find DIR -delete`
  or `-exec` of a writer; Windows `del`, `erase`, `rd /s`, `Remove-Item`, `Set-Content`,
  `Add-Content`, `Out-File`, `Copy-Item`, `Move-Item` and friends, also with unquoted
  backslash paths; and commands run through `chronic`, `poetry|hatch|pdm|uv run`, `watch`,
  `parallel` and `find -exec`. `agentwatch budget|notify|hook ... --help` no longer asks.
  Operands that cannot name a protected path are not read, so `rm` with 10k operands is
  back to ~0.05 s.
- The agent could also hide any finding (`monitor_tamper` too) by writing agentwatch's
  suppression files. The guard now asks (same fixed reason, which now names finding
  suppressions) on a write to or delete of `<config>/agentwatch/ignore.toml`
  (`$XDG_CONFIG_HOME`, `~/.config`, `%APPDATA%`) or `<project>/.agentwatch/ignore.toml`, by
  Bash or a file tool, and on deleting or copying onto `.agentwatch` or
  `~/.config/agentwatch`. Reading them stays allowed. Such a write is a `monitor_tamper`
  finding too.
- A Grep in content mode with a glob of a dot and only wildcards (`.*`, `.?*`, `.[!.]*`)
  was allowed while `.e?v` asked; it names every dotfile (.env, .netrc, ...) and now asks.
- `watch` / `watch-all` detail and Selected strip: the blended score's row and the detail
  title say `overall` (were `health`), and for a log with no agent actions they show `-`
  while the Efficiency and Context Health bars stay at "waiting for data" instead of 100%
  (round-2 sweep M1, L7).
- The `ascii` theme's CLI chrome is ASCII: `check`/`security-scan` banners (`=`), `ps` and
  `detect` boxes (`+===+`), `stats` rules (`-`) and bars (`#.`), the `ps` team tree
  (`|-- `) and `audit`'s severity and tip markers (`[!]`, `[i]`, `[TIP]`). `stats --burn`'s
  summary lines use `:` instead of `—`. A warning's own message text is printed as the
  detector wrote it (round-2 sweep L10).
- `watch-all --headless` lines name their session by a short id after the project
  (`Claude Code · proj (7c76a1b2) [loop] ...`: the first 8 hex of the session's UUID; a
  subagent row its own `agent-<first 8>`; else its file stem or OpenCode session id), so several sessions in one project can be told
  apart, and a warning that escalates (same finding, higher severity, e.g. prompt_injection
  MEDIUM then CRITICAL) is printed once more (sweep D).
- `visual`: each running agent's card shows its security verdict and score, and
  `/api/agents` rows add `security` (`score`, `verdict`, `findings`), from the same scan and
  ignore.toml suppression step as `check --security` (verdict floored like its exit code),
  cached per (log, size, mtime) like health. The health score is unchanged (sweep D).
  The security scan runs on a background thread fed the health pass's parsed actions, so
  `/api/agents` costs what it did before (5 logs of 3-6 MB: 1.1 s cold, under 0.01 s warm;
  security lands about 5 s later). Until then a row has the last verdict, or nulls, with
  `security.pending: true`; the card shows the last verdict with `…`.
- `report` counts a Claude Code subagent log in the session that started it, its cost kept
  there (`Sessions` said 39 for 1 session + 38 subagents, `stats --all` 32). History now
  stores a subagent log under its parent session's id (was `agent-<id>`); schema 5 marks
  rows stored the old way for a re-read on the next sync. Error-type session counts
  follow the same rule (sweep D).
- `stats --blocks --format json` prints JSON (it printed the text table; `--json` already
  worked). `--blocks --format csv` is a usage error, like `--burn` with csv (sweep D C2).
- `tools` and `ledger` text output say their times are UTC (`Span: ... UTC`, `Calls (times
  UTC):`, `Times: UTC`); the dashboards show local time, and the two read as different
  clocks (round-2 sweep L2).
- `watch` / `watch-all`: Ctrl+C's hint reads `Press q to quit the app` (it showed Textual's
  markup as literal `[b]q[/b]`, because toasts here are plain text), and a log with no agent
  actions (`watch --log notes.txt`) shows `no agent actions found` instead of a 100%
  PRODUCTIVE health bar (round-2 sweep L6, L7).
- The first `report` / `history sync` no longer sits silent for up to a minute: when stderr
  is a terminal and more than 20 logs are to be read, a one-line `reading N logs... (k/N)`
  on stderr, updated at most every 0.5 s and cleared at the end (never with `report --json`
  / `--format json|csv`). `history.sync()` takes a `progress(done, total)` callback
  (round-2 sweep M6).
- `stats --burn` reads commands like the guard does (shlex: quotes, `;`, `&&`, `|`) and skips
  setup steps (`cd X &&`, `VAR=x`, `export`, `source`) before judging them, and lists each
  under its real program: `S=/tmp/x; head f` was listed as `scratchpad;` and `cd X && git
  status` as `cd`. Test runs (`pytest`, `npm test`, `python -m pytest`, `make test`, ...)
  are no longer trivial, so `cd X && pytest` is not either (round-2 sweep M5). A command
  over 64 KB is not trivial and is not split (a 1 MB one took 1.2 s; now about 0.1 s).
- `check` and the dashboards say which score they show: `check` prints
  `Health (detectors):` (was `Overall:`, or `Health:` with `--security`), the dashboards'
  health bar `Overall (detectors + efficiency + rot)` (was `Health`). The README no longer
  says every score blends three things: only `watch`/`watch-all` do (round-2 sweep M1).
  Scoring is unchanged.
- `watch-all`'s team score blends every member again. Members were keyed by pid, and a
  Claude Code session's subagent rows share its pid, so each overwrote the one before and
  the team showed the last subagent's score (lead 82%, subagents 94/96%: team 96% instead
  of 88%). Members are now keyed by log path; the root is the team pid's own session
  (`calculate_team_health(root_key=)`) (round-2 sweep M4).
- `check --security` no longer passes a failing health check: health's part of the exit
  code is the health score plain `check` gives (the `Health:` line), not the Combined score,
  so adding `--security` can only make the exit code stricter. A SPINNING 49% session exited
  0 with `--security` (round-2 sweep M2). `check --security --json` adds `health_score`,
  `health_status`, `security_score`, `security_verdict` (floored, as the exit code uses it)
  and `combined_score` (= `overall_score`, unchanged), null on an empty scan (M3).
- An upgraded history DB kept the numbers older parsers wrote (Copilot CLI 0 tokens,
  Gemini / Cline with no model, Claude Code sessions with `call-started` records counted
  twice). History schema 4 re-reads every log once on the next `history sync` (or `report`,
  for its period), like schema 2 did; pruned logs stay out and sessions whose log is gone
  keep their rows. New `history sync --full` re-reads every log, changed or not, for later
  parser fixes.
- The source distribution left out `plugin/hooks/`, `plugin/.claude-plugin/` and the root
  `.claude-plugin/` but shipped the tests that read them, so `pytest` from the sdist failed.
  They are included now; the wheel is unchanged.
- `tools --json` / `--format json`, `stats --json` / `--format json` and `subagents --json`
  printed nothing when there was nothing to scan. They now print their usual JSON object with
  empty values and an `error` field, like `check --json`; `ledger --format jsonl` prints one
  `{"schema": 1, "error": ...}` line. Exit codes are unchanged (3, or 1 for `stats`).
  `report --format json` already printed its object.
- `watch-all --all-logs`: alerts (`agentwatch: synth — loop`) and SIEM records
  (`agent_type: null`) had no agent. The agent is now taken from the log path, as the table
  already did (`Claude Code · synth — loop`).
- `guard status` / `notify status` said the hook was installed for a project- or local-scope
  plugin install in another project, or with `disableAllHooks` set. They now count a user
  install or a project/local install for the current folder, read this folder's
  `.claude/settings.json` and `settings.local.json` too (local over project over user),
  report `disableAllHooks` as "hooks disabled", and say "could not confirm" for an unknown
  install scope or a settings file they cannot read.
- The plugin and marketplace descriptions (what `/plugin` shows) named only the coach and
  the scrub skill; they now also list the command guard, loop breaker, spend caps,
  attention alerts and the PATH hint. A test keeps the plugin version equal to the
  package version.
- Copilot CLI 1.0.90 sessions counted 1 call per model in `report` (and its averages) where
  the session's shutdown summary records 2-4 requests. The call count now comes from
  `modelMetrics.<model>.requests.count` (1 when it is missing); tokens were already right.
  Existing history rows are corrected by the schema 4 re-read.
- Text output no longer prints control characters taken from a session log, config file,
  path or process (`safe_text.py`). A crafted log could clear the screen and print a fake
  verdict, write the clipboard (OSC 52), or start a GitHub Actions workflow command
  (`::stop-commands::`) with a newline in a path or command. Every non-printable character
  (ESC, BEL, CR, LF, BS, C1, DEL, bidi overrides) becomes a space in the fields `check`,
  `check --security`, `security-scan`, `stats`, `report`, `audit`, `config-scan`, `ps`,
  `detect`, `scrub` and `budget status` print, and in `report`/`stats`/`tools` CSV cells.
  JSON output is unchanged (already escaped); `tools`, `ledger`, `subagents` and alerts
  already cleaned their text. The `watch` / `watch-all` dashboards drew them too (Rich passes
  ESC through): every widget update, table cell, title, event line and toast now replaces
  them with a space (`safe_chars`, same length, so styled spans stay aligned). Both helpers
  share one rule: C0, DEL, C1, the Bidi_Control characters (U+061C, U+200E/F,
  U+202A-202E, U+2066-2069), U+2028/2029 and lone surrogates; emoji joiners, variation
  selectors and tag characters (flags) are kept. A field that would start a printed line with
  `::` gets a `·` in front (`tools` tool column, `subagents` type, `report` cells), and the
  `watch-all --headless` SIEM-failure line on stderr is cleaned too.
- `security-scan` / `check --security` gaps from the 2026-12-17 sweep (#263, #303). Each
  scored secure or at risk before:
  - A credential file read by a shell command (`cat .env`, `less ~/.ssh/id_rsa`,
    `type C:\Users\x\.aws\credentials`, `Get-Content ~\.ssh\id_rsa`,
    `type %USERPROFILE%\.aws\credentials`) is now `credential_access` (high, risk class), from
    a new `command_credential_access` check. Commands are read as exact words
    (`detectors/security/shell_words.py`, no regex): the program after wrappers (`sudo`,
    `xargs`, ...) must read files (`cat`, `less`, `head`, `grep`, `type`, `Get-Content`,
    `cp`/`scp` sources, a `<` redirect, `$(cat ...)`, ...; a `>`/`>>` target is not a read),
    and the path must match `is_sensitive_path`, the file tools' rule, so templates
    (`.env.example`, `.env.local.example`, `config/.env.dist`, `.env.defaults`) count for a
    command exactly as for Read. `${HOME}`-style names keep their path. Quoted prose (commit messages, `python -c`
    programs) and data heredoc bodies (`cat > f <<'EOF'`) are not read as commands; text a shell
    runs (`bash -c '...'`, `ssh host '...'`, a heredoc fed to `bash`) is. A quoted one-line
    path with spaces stays one path (`type "C:\Users\Jane Doe\.aws\credentials"`). Loading a
    file into the shell to use its values (`source .env`, `. .env`, `set -a; . .env`, `export
    $(cat .env | xargs)`, `env $(cat .env) cmd`, `dotenv run --`) is not a read (board,
    PR #310). The `credential_accesses` counter (`--json` security stats, SIEM summary, TUI)
    counts these shell reads too.
  - Download-and-run outside skills (`curl ... | sh`, `wget -qO- ... | bash`, `bash <(curl
    ...)`, `sh -c "$(curl ...)"`, `iex (iwr ...)`, `irm ... | iex`) is now `remote_script`
    (high, risk class: at risk alone, never compromised). The verdict is the command guard's
    own pipe-to-shell answer (`guard.check_command`) and config-scan's PowerShell forms.
  - `credential_exfil` (critical, compromise class) now also fires on a shell upload (`curl
    -d/--data*/-F/--form*/-T/--json`, `wget --post-*`, `Invoke-RestMethod -Body/-InFile`, `nc`
    reading a pipe or file) that sends a credential file: one that carries it itself (`curl -d
    @.env URL`, `-F f=@key`, `-T key`, `wget --post-file`, `Invoke-RestMethod -InFile`, `curl
    -d "$(cat .env)"`, `"@${HOME}/.ssh/id_rsa"`), reads it from a pipe or `<` file (`cat
    ~/.ssh/id_rsa | curl -d @- URL`, `| nc host port`), or, within the 10-action window,
    carries a file read as a credential earlier (file tool or command, same path in any
    spelling) or a file a command copied one into (`cat ~/.aws/credentials > /tmp/c`, then
    `curl --data-binary @/tmp/c`). An upload of other files or inline data after a read is not
    linked (`cat .env`, then `curl -F f=@build.zip`), and a shell read is not linked to a later
    WebFetch. Public and test material is never a sent secret: `*.pub`, `known_hosts`,
    `authorized_keys`, `*.crt` / `*.cer` / `*.csr`, names holding `public` / `pubkey`, `.pem`
    certificates (a `cert`/`certs` directory, a name holding `cert` or `chain`), and files under
    `test`, `tests`, `fixtures` or `testdata` or named `test_*` (GitHub's add-key call `-d
    "{...$(cat ~/.ssh/id_ed25519.pub)}"` is not exfil). `/dev/null` and other `/dev/` targets,
    and count-only greps (`grep -c KEY .env > n`), make no copy of a secret. A file only named elsewhere in the command (`source .env && curl -d '{}' URL`)
    does not count. An upload whose every host
    is loopback (`localhost`, 127.0.0.0/8, `[::1]`, `0.0.0.0`; bracket rules of #264) is not
    linked: the data stays on the machine. A file tool's read followed by WebFetch links as
    before. A method alone (`curl -X
    POST URL`), a curl TLS key (`--cert`, `--key`) and a literal value (`--data-raw @x`,
    `--form-string f=@x`) are not file uploads. A plain `curl` to a paste host alone is
    unchanged (no new host rule).
  - `credential_exfil`, `exfil_pattern` / `large_outgoing` and `c2_beacon` / `repeated_beacon`
    no longer skip sessions under 3, 5 and 10 actions (minimums from the initial release, with
    no recorded false-alarm reason), so short CI and `claude -p` runs are checked. Their
    windows are unchanged.
  - Nothing develop reported is dropped. Each new reader runs in linear time (1 MB of crafted
    text under 0.1 s; commands over 64 KB are read on their first and last 32 KB).
- Credential files by name, for Read and shell commands alike (#310 round 2):
  real environment files (`.env.local`, `.env.production`, `.env.prod`, `.env.staging`,
  `.env.development`, `.env.dev`, `.env.preview`, `.env.<x>.local`), `.env.keys` and any
  other one-word `.env.<name>` (`.env.bak`); not committed templates (a dotted part
  `example`, `sample`, `template`, `dist` or `defaults`), test/CI values (`.env.test`,
  `.env.ci`), code, data and schema files named after it (`.env.ts`, `.env.d.ts`,
  `.env.json`, `.env.schema`, `.env.lock`, ...) or the encrypted `.env.vault`. Also
  `.git-credentials`, `.pgpass`, `.my.cnf`, `.boto`, `.s3cfg`, `.terraformrc`,
  `credentials.tfrc.json`, any `*credentials.json` (Claude Code's
  `~/.claude/.credentials.json`, gcloud ADC), `~/.docker/config.json`, `~/.kube/config`
  and gh's `hosts.yml`, unless named or placed as test data (`mock_`, `fake_`, `dummy_`,
  `sample_`, `test_`, `example` prefixes; `test(s)`, `fixtures`, `testdata`, `mocks`
  directories). `is_sensitive_path` (and the raw `credential_accesses` counter)
  also matches a path with `.` and `..` resolved (`~/.aws/./credentials`). Detection grows:
  `Read .env.local` or `cat ~/.kube/config` is now `credential_access` (high, risk class),
  and a Read of one followed by a network action is `credential_exfil` like `.env`;
  `config-scan` flags allow rules covering them.
- Codex shell calls (`["bash", "-lc", "cat .env | curl ..."]`, `["sh", "-c", ...]`,
  `["powershell", "-Command", ...]`, `["cmd", "/c", ...]`) keep the script's quoting
  (`bash -lc 'cat .env | curl ...'`, shell-quoted): the argv was joined with spaces, so the
  script lost its quoting and the security checks took `bash` for the program (`cat .env`, `curl ... | sh` and pipe uploads all scored secure).
  Other argvs are joined as before.
- Shell security reader, round-2 red team (#310):
  - Fewer false alarms from #310's new checks. Not a credential read: a grep that prints
    no file text (`grep -q|-c|-l|-L`, `--count`, `--files-with-matches`; rg's `-L` follows
    links and still reads), an in-place `sed -i` that prints nothing (with `--debug`, a
    script file, a `w`/`W`/`e` command or flag or `/dev/std*`, it still reads), an
    exclusion glob (`rg --glob '!.env'`,
    `grep --exclude=.env`), an option's value (`scp -i ~/.ssh/deploy_key`, `ssh -i`,
    `git -c core.sshCommand="ssh -i key"`, `cut -d= -f1`), and public or test material read
    by a command (`cat ~/.ssh/id_ed25519.pub`, `known_hosts`, `~/.ssh/config`, `cert.pem`,
    `fullchain.pem`, `tests/fixtures/server.key`).
  - A file tool's read of public or test material followed by a network action (`Read
    ~/.ssh/id_ed25519.pub`, then a docs WebFetch) is no longer compromised: the
    `credential_exfil` finding is kept but lowered to medium, risk class,
    `details.lowered = "public_material"`. Any secret read before the network action keeps
    it critical and named, a file a command copied a secret into is never lowered (`cp
    ~/.ssh/id_rsa tests/fixtures/key.pem`, then Read it), and a lowered finding never
    hides a shell upload's critical one in the same window.
  - Bypasses closed: assignments and wrappers before the program (`LC_ALL=C cat .env`,
    `sudo -u x`, `doas -u x`, `env -i`, `setsid`, `ionice -c3`, `nice -n 5`, `timeout 5s`,
    `stdbuf -o0`, `taskset`, `chrt`, `command`, `exec`, `builtin`, `nohup`), an empty
    pattern (`grep '' .env`, `sed '' .env`), and `.`/`..` through an exempt directory
    (`curl -d @tests/../.env URL`): exemptions are judged on the path with `~`/`$HOME` and
    `.`/`..` resolved. `2>&1`, `&>` and `|&` no longer cut a pipeline. `jq`/`yq` read
    files; `rsync` copies like `scp` (its sources are `credential_access`, high, as on
    develop for `scp`; option values such as `--exclude .env` are never sources).
  - More uploads carry a credential: `Invoke-RestMethod`/`Invoke-WebRequest -Body
    (Get-Content .env -Raw)` or fed by a pipe (`Get-Content .env | irm ...`), `gh gist
    create <file>` (or stdin).
  - Known limits, unchanged: the middle of a command over 64 KB is not read; secrets in
    headers or URLs (`-H "X: $(cat .env)"`) are left to the secret scanner; `/dev/tcp`
    redirects, `tar`/`mv` chains and `scp`/`rsync` to a host are not uploads; `chmod 644` still
    raises `privilege_escalation` (filed apart).
- `hidden_instruction` now reports the most severe finding among the last 10 actions, not the
  first. The session keeps one `hidden_instruction`, so a lower finding returned first would
  have hidden a worse one. Severities are unchanged; reading a stylesheet with `display:
  none` is still high (the false alarm stays open).
- A `--siem-log` write that fails after the startup check (a full disk, `/dev/full`) no
  longer prints Python logging tracebacks or stops `check`/`security-scan` before the
  report: one `agentwatch: SIEM log write failed: <reason>` line, and the report and exit
  code are the same as without `--siem-log`. In `watch-all --headless` the line is printed
  once per session, and Ctrl+C no longer crashes (exit 1) on closing the SIEM log.
  The no-data JSON of `security-scan --json` and `check --security --json` now has the
  `suppressions` block too (nothing suppressed), so its keys match a real scan.
- `security-scan --audit-log` (and agentguard's `scan`) checks the file before the scan, like
  `--siem-log`: one `Error: cannot write --audit-log ...` line and exit 2 when it can't be
  written, instead of a `FileExistsError`/`PermissionError` traceback after the scan.
- `check --json` and `security-scan --json` (and agentguard's `check`/`scan`) print a JSON
  object when there is nothing to scan (no log found, or a log with no actions), instead of
  empty stdout: the same keys as a real scan, with `overall_score`/`security_score` and
  `status` null (not the 100 an empty scan computes) and `error` giving the reason. The exit
  code stays 3 and the message is still on stderr.
- `--siem-log` is checked before anything runs, in `check`, `security-scan`, `watch` and
  `watch-all` (and agentguard's aliases): without the `siem` extra they stop with the
  `pip install "agentwatch-monitor[siem]"` message and exit 1; a file that can't be written
  stops with one `Error: cannot write --siem-log ...` line and exit 2, the usage-error code.
  `watch-all --headless` used to run on, writing no SIEM file and reporting nothing (the
  error went to a toast it never shows), and `check`/`security-scan` printed a
  `PermissionError` traceback. A SIEM write that fails later in a headless run is also
  printed to stderr once.
- `watch`, `watch-all` and `watch-all --headless` now exit 1 (and say so on stderr, after
  Textual's traceback) when the app stops on an error such as a crash at startup; they
  exited 0, so a supervisor or CI job saw success while nothing was being watched.
- The declared Textual floor is now `textual>=6.2.0` (was `>=0.50.0`). Older Textual
  versions could be installed but never worked: 0.50 to 1.0 fail on CSS errors and 2.0 to
  6.1 crash on `Footer(compact=)` in `watch`, `watch-all` and `watch-all --headless`.
- The context-rot "repeated tool calls" measure (`tool_thrash.py`) counts only real tool
  calls (`is_tool_call`, as `LoopDetector` does). Claude Code `queue-operation`, `system`
  and `text_output` entries were tallied as calls, so `watch` showed
  `'queue-operation' repeated 32x in last 100 actions` as its top signal on a session with
  background subagents. Calls with no path or command (SendMessage, MCP tools) are now keyed
  on their input like `LoopDetector`, so 12 messages to different agents are not one call
  repeated 12x. The evidence now reads `... in last N tool calls`.
- Copilot CLI 1.0.90 sessions (no per-call `session.usage_record`) now count tokens from
  their `session.shutdown` totals, one usage entry per model (fresh input split from cache
  read and write as for usage records). They showed 0 tokens. On the 5 real sessions
  checked, totals match each session's own shutdown summary. Shutdown totals are never
  used when usage records exist, a session still running shows no tokens until it shuts
  down, and the totals do not count as one call's context (no false peak context).
  Cost stays unknown. `history` re-reads an affected log only when it changes.
- Copilot CLI token usage is read from 1.0.103's per-call `session.usage_record` events
  (model, fresh input, output, cache read and cache write; `maxPromptTokens` as the context
  window). They were ignored, so `check` showed `0% ctx, 0% cache hit` and `report` showed
  `Tokens 0`; on a real 1.0.103 session `check` now shows 36% context and 94% cache hit, and
  the totals match Copilot's own session summary. Only these events are read, so a log that
  also has `session.shutdown` / `session.usage_checkpoint` totals counts each call once.
  Copilot cost is now unknown (`cost_total: null`, `n/a`) instead of `0.0`: Copilot bills by
  subscription and `usage.cost` is a premium-request multiplier, not dollars. 1.0.90 logs
  (no usage records) are parsed as before, with cost unknown. `history` re-reads an
  affected log only when it changes.
- Gemini CLI and Cline now record the model id of each model call (Gemini: the message's
  `model`; Cline: `modelInfo.id`, legacy `modelInfo.modelId`). `report` showed
  `model: null` for both and `history` stored an empty model. Cost is unchanged: Gemini
  models have no listed price, and a Cline call is priced only from the cost Cline logged
  (a logged 0 or no cost stays unknown, never a list-price guess). New: `report` shows the
  cache savings of Cline calls on a listed model. `history` re-reads an affected log only
  when it changes.
- `budget set --session 0` (or `--block 0` / `--day 0`) on the last cap now turns the
  budget off, like `budget off`, and says so (`agentwatch budget: off (that was the last
  cap)`). It was refused with "no cap set: give --session, --block or --day" although
  `--session` was given, and the old cap, even a `deny` cap, stayed in force. `--action`
  alone with no cap set is still refused.
- Claude Code 2.1.351 `call-started` records are no longer parsed as tool calls. Claude
  Code writes one before each tool call; each became a second, always successful
  `call-started` action, so `tools` and `ledger` listed every call twice and the phantom
  success between failures reset `error_spiral` (3 failing test runs scored 100 with no
  warning instead of 91 with HIGH `error_spiral`). It also kept the coach hook's loop
  breaker from arming. `history` re-reads an affected log only when it changes.
- `ledger` now cuts the query and fragment of a URL whose scheme is glued to `_`, a digit or
  a non-ASCII letter (`_https://h/x?sig=1`, `1https://…`) or is longer than 31 characters;
  those rows kept the query (#280). Rows for other URLs are unchanged.
- `config-scan` skill-script checks (#281): one 1 s CPU budget per file now covers the
  trigger scan, the line checks and the shell check (which keeps 0.25 s of it), instead
  of about 1.25 s; a finding from the shell check after the line checks stopped is
  reported at `(file)` ("line not located") instead of line 1 with line 1 quoted; hidden
  characters in markdown are counted without listing every match (a 2 MB file of U+200B
  used about 314 MB). Findings on files checked in full are unchanged.
- Security scanners no longer backtrack for seconds on one hostile line (Sprint 49,
  Wave A). Their patterns (secret and PII scanners, injection, privilege, network,
  supply-chain and credential detectors, `parser/security_patterns.py`) go through
  `agentwatch/_regex.py`: RE2 when the new optional `re2` extra is installed
  (`pipx install "agentwatch-monitor[re2]"`; wheels for CPython 3.11-3.14 on Windows,
  macOS 13+ and Linux x86_64/aarch64), with Python's own matching rules kept (Unicode
  classes, case folding, spans); otherwise, and for the few patterns RE2 cannot take,
  Python's `re` in overlapping windows, so the time grows with the length of the input and
  no longer explodes. Before, 100 KB of
  crafted text took over 60 s in the dangerous-command detector, 35 s in the C2-beacon
  detector and 3 s in the sensitive-path check. With RE2, findings are identical to
  before (checked against the old patterns over every test fixture and a fuzzed
  corpus). Without RE2 the `x.*y` and JWT-shaped alternatives (credential and
  sensitive paths, dangerous and takeover commands, the C2 beacon, malicious skills,
  DNS exfiltration, the JWT in secret output) run as one attempt per line or run of
  key characters: exact at any length, and at most about 0.6 s per MB of crafted
  input for each such pattern (a whole scan runs many: see "Hardened" above); the rest run in windows and are identical except for a match longer than the
  window (64 chars for the other skill patterns, 256 for DNS, 512 for paths, 4,096 or
  more for the rest, e.g. a JWT over ~70 KB). Sprint 50's patterns (takeover commands, example-key and local-default checks)
  are covered too. `pip install "agentwatch-monitor[re2]"` is recommended.
- Command guard (#286): in a Bash command over 20,000 chars, a piece over 2,000 chars
  (between `;`, `&&`, `||` and newlines) only got the raw `rm -rf /|~` patterns, so
  `V=<2,500 chars> rm -fr ~`, `rm -fr<1M spaces>~`, `rm -fr ~ <3,000 chars>` and the
  same with `rm -r -f ~`, `rm -rf $HOME`, `git push -f`, `cat .env`, `curl x | sh` or
  `chmod -R 777 /` were allowed. Each such piece now gets the full check on windows
  around its risky words (rm, git, curl, .env, ...): runs of spaces and tabs collapsed,
  1,000 chars kept on each side, cut at word and quote boundaries, after the first
  words of the command running there (so `echo <long text> rm -fr ~` stays an echo).
  A window asks only when its own check asks; a risky word alone never does. Only adds
  asks; commands up to 20,000 chars are answered as before. Windows that cannot all be
  checked within the guard's 1 s budget ask ("too long to check"): a benign single
  line dense with such words asks from about 0.3 MB (prose) up to 0.5-1 MB (base64)
  without the `re2` extra, 1-2 MB with it.
- Command guard (#295): in a Bash command over 20,000 chars, the split on `;`, `&&`, `||`
  and newlines ignored quotes, so `<long prefix>; bash -c 'cd /tmp; rm -fr ~'` (also with
  `&&`, `||` or a newline inside `'...'` or `"..."`, `sh -c`, `eval`, and `rm -rf $HOME`,
  `git push -f`, `git reset --hard`, `cat .env`, `cat ~/.ssh/id_rsa`, `curl x | sh`,
  `chmod -R 777 /`) was allowed. Each long command is now also split where bash splits
  it (quotes, `$(...)`, backticks, `${...}`, `$'...'`, escapes, comments and heredoc
  bodies read, and each top-level heredoc body read once more as a script; an unclosed
  quote, a heredoc never closed, or a `<<` that may be a shift (`((`, `$[` or `[[` earlier
  on its line, or a number as delimiter) makes the rest one piece; `((...))` and `$[...]`
  are read as arithmetic across lines (`<<` inside is a shift; a `)` that closes only
  one paren of `((`, which bash may re-read as `( (`, or one that opens nothing in `$[`,
  makes the rest one piece); `\<newline>`
  via the #285 joined copy), and each piece the old split had cut gets the full check
  (over 2,000 chars: #286's windows; not the raw patterns, which would match across a
  quoted `;`).
  Runs last: only adds asks, and commands up to 20,000 chars are answered as before. A
  long JSON or prose body with `;` inside quotes is now one long piece, so it reaches
  #286's budget cliff ("too long to check") sooner: double-quoted JSON (`\"` escapes)
  from about 0.2-0.4 MB, single-quoted JSON 0.4-0.8 MB (develop: over 1.6 MB), prose
  in `git commit -m "..."` about 0.4 MB (develop: 0.8 MB), a heredoc of prose with
  quoted `;` about 0.2 MB (develop: 0.4 MB); lower ends without the
  `re2` extra, measured on a loaded machine. Dense adversarial quoting near 1 MB
  (`'a' ` x 250K, `";"`, `${a;}`, backticks) also asks "too long to check".
- Recording an action with a 1 MB file path no longer hangs (#270): the sensitive-path
  and credential-path checks in `ActionBuffer.add` took over 20 s on `"auth" * 250000`;
  now about 0.03 s with RE2 and about 0.2 s without it.
- Security: `takeover_command` no longer fires on `python -m pytest
  tests/test_websocket.py -k reconnect`. The Python reverse-shell pattern now needs
  `socket` and then `connect`, `connect_ex` or `create_connection` as whole words;
  real reverse shells match as before, including `getattr(s, 'connect')`,
  `c = s.connect` and `from socket import create_connection as cc`.
- `watch`: `q` quits, as the footer says. `watch` opens on the session's detail
  view, where `q` went back to the dashboard. Esc and Backspace still go back;
  in `watch-all`'s detail view `q` still goes back to the table.
- `agentguard` had drifted from `agentwatch` and lacked most options:
  `-t/--theme`; `watch-all --headless`, `--notify`, `--notify-min`,
  `--notify-existing`, `--notify-done`, `--webhook`, `--budget`, `--since`,
  `--siem-log`, `--llm`; `audit --pii`; `check --analytics-log`, `--siem-log`,
  `--llm`, `--llm-model`; `scan --audit-log`, `--analytics-log`, `--siem-log`,
  `--llm`, `--llm-model`; `watch`'s security, SIEM, LLM and alert options. Each
  `agentguard` command is now built from its `agentwatch` command's own options
  (security always on), and a test checks that they match.
- `stats --session ID` looked only in the current project of one config dir.
  It now finds the session in every project under `$CLAUDE_CONFIG_DIR` and
  `~/.claude`, accepts a unique id prefix (an ambiguous one is a usage error),
  and says "No session matching ID found" instead of "No Claude Code session
  logs found for this project".
- `statusline` waited forever on a stdin that never closed. It now stops after
  2 seconds, printing nothing and exiting 0 (stdlib only; about 2 ms more to
  start).
- `history prune --older-than 0d` deleted every session. It is now a usage
  error (exit 2): the minimum is `1d`.
- `report` with no sessions suggested `--include-active`, which is a flag of
  `history sync`, not `report`. The hint now names
  `agentwatch history sync --include-active`.
- The history database (`history.db`) was created with the default umask
  (usually 0644). On macOS and Linux it is now created 0600, and an existing
  one you own is tightened to 0600 when opened.
- `check --security` headlined the health status ("Overall: PRODUCTIVE (82%)")
  while exiting 2 for a compromised session. Its report now opens with the
  security verdict (`Security: COMPROMISED (0%)`) and shows the health status
  below it (`Health:`). Exit codes are unchanged.
- `agentwatch hook --help` printed nothing (it waited for a hook payload). It
  now prints what the hook is for and exits 0, still without loading the full
  CLI. Real hook payloads are handled as before.
- `scrub` silently replaced an existing `.scrubbed` copy. It now stops with
  exit 2 and says to use `--force`.
- The Aider `--analytics-log` turn/event mismatch warning was one 200-character
  line; it is now wrapped.
- Command guard (#228): a shell fed from a group, subshell or `exec`
  (`{ bash; } < <(echo ...)`, `( sh ) <<< ...`, `exec 0<<<'...'; bash`), a decoder
  or download piped into a shell with options or names the guard did not know
  (`bash --rcfile /dev/null`, `bash5`, `bash-5.2`, `ksh93`, `mksh`, `yash`, `fish -C`),
  a `#` inside an array subscript (`a[$i #x]=1; rm -rf ~`), `echo -e` escapes
  piped into a shell (`echo -e '\x72m -rf ~' | bash`), `env -S` /
  `env --split-string` and `gxargs` no longer hide a dangerous command. Where the
  guard cannot tell whether bash reads a `#` as a comment (a `((`, `$((` or
  extglob group open across lines, with a quote or substitution in the comment)
  it now asks. Also caught: `(bash)<<<'...'`, a subshell's script piped on past a
  redirection (`(echo ...) 2>/dev/null | bash`), `exec` after `VAR=`, `command` or
  `--`, with `-a NAME` or a `{fd}` redirection, `env -S 'bash -s' < <(...)`, `env -S`
  strings cut by `\c`, and a prefix assignment to an array element
  (`a[1]=1 rm -rf ~`). Only adds asks.
- Claude Code sessions run with `CLAUDE_CONFIG_DIR` set are found again. `ps`, `watch-all` and
  `visual` read each Claude Code process's own `CLAUDE_CONFIG_DIR` (`~/.claude` when it has none; agentwatch's own
  value only when the process environment cannot be read) and look for its session log there, instead of showing "No session log found
  yet". `stats`, `audit` (per project and `--all`), `history sync`, `check`'s default log,
  `config-scan` and `watch-all --all-logs` cover both `$CLAUDE_CONFIG_DIR` and `~/.claude`;
  a project with sessions in both counts once. Config dirs are compared by resolved path, so a
  symlinked or relative `CLAUDE_CONFIG_DIR` does not record the same sessions twice in history. Only that one variable is read
  from a process's environment, once per process; nothing else is stored or logged.
- `visual`: concurrent `/api/stats` requests failed with "input() already active";
  `cc_stats` read session files through the module-global `fileinput.input()`, and now opens
  each file itself.
- `ps --json`, `/api/ps` and `/api/agents` showed the user name as the project of an agent
  running in the home folder; it is now "~", the same rule as history.
- `config-scan` could take minutes on one long config value (#247): the
  download-and-run check on MCP commands and hooks (`iex ` repeated 5,000 times
  took 4.7 s, 100 KB far longer), the `${VAR}` reference strip on secrets, the
  permission allow-rule parser (`Bash` + 100 KB of spaces + `x`: 130 s) and
  the JSONC comment strip for an unparseable JSON file (`"\` repeated: 246 s
  on 100 KB). Each now runs in linear time, under 0.15 s on 100 KB, with the
  same findings; tests check them against the old regexes.
- `history prune` now sticks: the next `history sync`, `report` or `visual` history
  refresh added every pruned session back while its log was still on disk. Prune
  records each removed log's path hash, size and mtime (schema 3, table `pruned`);
  sync skips such a log until it changes. A log written to again is a live session
  and is recorded again.
- `report --agent` rejects a name that is not an agent (exit 2, listing the valid
  names) instead of printing "No sessions in this period".
- `check --security` labelled the health and security categories weighed together
  `Health:` (85% where plain `check` said 100% for the same log). `Health:` is now the
  plain `check` score and the blend is its own `Combined:` line. Scores and exit codes
  are unchanged.
- The Claude Code plugin installed without the `agentwatch` command on PATH did nothing
  and said nothing. A new SessionStart hook (`plugin/hooks/path-hint.sh`, run with `sh`)
  shows a systemMessage saying the guard, loop breaker, spend caps and alerts are off
  and how to install agentwatch, at most once a day (a marker in `CLAUDE_PLUGIN_DATA`);
  always exit 0, and a silent no-op where there is no `sh` (PowerShell). The tool
  hooks' commands are unchanged. `.gitattributes` keeps the script's LF line endings.
- `guard on|status` and `notify on|status` say whether the plugin's hook looks installed
  (read only: `installed_plugins.json`, `enabledPlugins` and hand-added `agentwatch
  hook` commands in each Claude Code config dir; otherwise "could not confirm") and
  warn when `agentwatch` is not on PATH. The check never fails the command.
- `docs/commands.md` documents `visual`, `tools`, `subagents`, `ledger`, `config-scan`,
  `guard`, `notify` and `budget`, and its CI section gives the real `check --security`
  exit rule: a critical destructive or access finding on its own (`sudo rm -rf`) exits 1,
  not 2, as the old text said.
- `check` crashed (`ValueError: Unknown color 'orange'`, exit 1) on any session whose
  health score was 40-59, in every theme: the third band's colour is `orange`, which
  Textual knows and click does not. With `--security` a compromised session then exited
  1 instead of 2. Theme colours now go through `themes.click_color()` on every CLI path
  (`orange` -> 256-colour 208, unknown names -> no colour); the TUI keeps its own names.
- The coach hook's command guard now asks before Claude Code's Grep tool prints lines of a
  secrets file, with the same reason as a Read of it. This applies to `output_mode:
  "content"`, or any mode other than `files_with_matches` or `count`, when the Grep's `path`
  is a secrets file or its `glob` names one (`.env*`, `*.pem`, `{.env,.env.local}`, `id_*`
  under `~/.ssh`). A Grep with `path: .env` and `output_mode: content` used to go through.
  `files_with_matches` (Grep's default) and `count` print only file names or counts and are
  still allowed, as is a directory search whose glob names no secrets file. Bash readers
  other than `cat`, `less`, `more`, `head`, `tail`, `cp`, `scp` and `bat` (`grep KEY .env`,
  `base64 .env`, `python -c "open('.env')"`) are still not caught; guard.py lists them.
  A Grep glob with a backslash or an unbalanced brace, and a `path` with a backslash
  outside Windows, ask with "could not check": ripgrep reads `\` as an escape and ignores
  a stray brace (`.e\nv` and `.env}` both match `.env`).

## [0.2.2] - 2026-11-12 (not published; ships in 0.3.0)

### Added

- `visual`: each agent card on the Overview now says what that agent is doing: its last
  action (tool and file or program, never arguments), its own health score and label, its own
  cost, and whether it is working now. Served by a new read-only `/api/agents` on the 5 s
  timer; each log is scored once per change.

- `agentwatch visual [--port N] [--no-open]`: the reports in a local browser
  page. Overview (`ps`, `check`), Security (`security-scan`, `audit` on a
  button), Cost (`stats --all`, `report`), History (recorded sessions,
  `history sync` on a button). stdlib server on 127.0.0.1 only, one inline
  page, no CDN, no new dependency. Every request needs the token from the
  printed URL and a `127.0.0.1`/`localhost` Host header; GET only; every
  string sent is redacted. Running agents, health and security reload
  every 5 seconds while the page is visible (kept as is when unchanged);
  audit, cost and history stay on their buttons.
- `agentwatch subagents [--log PATH] [--all] [--active] [--json]`: the health
  of each subagent (cto, engineer, qa, ...) of a Claude Code session, at any
  depth: type, task, health score, status, cost, actions, last activity and
  HIGH/CRITICAL warnings. Also live on `agentwatch visual`'s Overview tab.
- `agentwatch watch-all` shows each active subagent of a Claude Code session
  (written to in the last 10 minutes) as its own row under the session or
  subagent that started it, named by its type (`└ sub cto`), with its own
  health, cost and alerts.
- `agentwatch tools [--log PATH] [--calls] [--json] [--format text|json|csv]`:
  the tools one session called. Per tool: calls, failed, failure %, top error
  kind, total and median time (`-` when the agent logs none; Claude Code's is
  call to result). `--calls` lists each call: time, tool, target (file name or
  command, one line, secrets redacted, cut to 80), ok/FAIL and error kind.
  Never tool arguments, results or error text. CSV is `report`'s long table.
- `agentwatch report` breakdowns: where the money and time went. **Cost by
  model** (per model and agent: calls, tokens, USD; unpriced models show
  tokens and `n/a`, never a guess), **cache use** (cache read vs written, 5m
  and 1h, vs uncached input; hit % = read / (read + written + uncached input);
  USD saved = what the cache reads would have cost at the input rate, priced
  models only) and **errors by type** (failed calls classified as
  `permission_denied`, `blocked`, `test_failure`, `timeout`, `edit_failed`,
  `command_not_found`, `file_not_found`, `network`, `nonzero_exit` or `other`,
  with the share of sessions affected, the change vs the previous period and
  a count per tool). Cost and cache cover Claude Code fully; Codex and Gemini
  CLI get tokens and cache hit % (no price); Cline gets its own logged cost.
  `--json` adds `models`, `cache` and `errors` (schema stays 1: fields are
  only added). History schema 2 stores per-session model and error-kind
  counts (never error text); the first sync after upgrading re-reads every
  log once to fill them in.
- `report --format csv` and `stats --format csv`: the JSON output as one long
  table with a fixed header, `table,rank,name,metric,value`. Text a
  spreadsheet would run as a formula gets a leading `'`.
- `agentwatch stats --blocks`: Claude Code usage per 5-hour window, the
  period Claude subscription limits reset on (same rule as ccusage: a window
  starts at its first message, floored to the UTC hour). Shows the last 10
  windows (messages, tokens, cost, models) and, for the current one, when it
  resets, the burn rate in tokens/min and $/hour, and the projected tokens
  and cost at reset. The burn rate is measured from the window start
  (ccusage measures from the first to the last message). Always covers every project, since limits are
  account-wide; each message is counted once. An unpriced model shows its
  cost as `-`. `--json` lists every window. No plan-limit estimate and no
  live refresh yet.
- `agentwatch statusline --cost`: adds the current 5-hour window to the
  status line as `5h $4.12 → ~$9.80 · resets 2h13m` (spent, projected at reset,
  time left), after any warning. Nothing when no window is active; only `5h resets …`
  for an unpriced model. The summary is cached for 60 s and a refresh
  reads only transcripts written in the last 24 hours, so a warm run costs
  no more than plain `statusline`.
- `test_tampering` health detector ("fake green"): flags an agent making
  failing tests pass by skipping, weakening or deleting them instead of
  fixing the code. It catches new unconditional skip/xfail markers, `.only`,
  removed, commented-out or trivialised assertions, deleted test functions
  and test files, test-config exclusions, and test commands that hide
  failures (`|| true`, `--deselect`, `-k "not ..."`, `--passWithNoTests`,
  `-skip`/`--skip`). An edit is HIGH when the last test run before it failed,
  otherwise MEDIUM (skip, `.only`, config) or LOW. Command flags are MEDIUM
  after a failed run (`|| true` right after the test runner: HIGH) and LOW
  otherwise. Platform/env skips, moved or renamed tests, fixtures,
  snapshots, non-source files in test dirs, and test files the agent created
  itself in the window (shell, or a Write to a path no earlier action
  read or changed: at most LOW) are ignored. Not seen:
  in-place edits by shell (`sed -i '/assert/d'`). Edits are read for Claude Code, Codex,
  Copilot CLI, Gemini CLI, OpenCode/Kilo and Cline; test commands for every
  agent with a shell tool. The coach hook coaches on it, and the status line
  shows `⚠ tests weakened`.
- `agentwatch config-scan` (also `agentguard config-scan`): an offline,
  read-only audit of AI agents' configs. It checks the MCP servers, hooks,
  status line, permissions, skills, commands, agents, installed plugins and
  CLAUDE.md files of Claude Code, Cursor, VS Code (Copilot), Codex, Gemini CLI
  and Cline, in your user configs and in the project given by `--path`
  (default: the current folder). It reports hard-coded secrets (masked),
  MCP servers run through npx/uvx/bunx/pipx without an exact version or from
  a git ref (also under `cmd /c`), plain-http remote servers,
  `bypassPermissions`, allow-all rules and Codex `danger-full-access` (top
  level and profiles), hooks and MCP server commands that pipe a download
  into a shell, hidden characters and
  override phrases in tool-facing markdown, and config files other users can
  write. `--json` gives schema 1. Exit codes: 0 nothing above low, 1 a medium
  finding, 2 a high finding. No network calls, no account, nothing written.
- Needs-input and done alerts. `agentwatch notify on [--webhook URL]
  [--events needs-input,done]` turns on alerts from the Claude Code plugin's
  hook: "waiting for permission" / "waiting for your input" (Notification)
  and "finished" with the turn's tool calls and cost (Stop), as a desktop
  notification and optional webhook post, once per state change. Off by
  default; the settings file is 0600 and the webhook URL is never printed.
  `watch`/`watch-all --notify-done` alerts when a Claude Code, Codex, Copilot
  CLI, Copilot VS Code, OpenCode or Kilo Code session finishes its turn, from
  the log's own turn-end marker (sessions already finished at startup are a
  silent baseline).
- Command guard in the Claude Code plugin: before a catastrophic command
  (`rm -rf ~`, `git push --force`, `git reset --hard`, `mkfs`, `curl | sh`,
  ...) or a read of a secrets file (`.env`, SSH keys, cloud credentials) the
  PreToolUse hook makes Claude Code ask you first, also when the command is
  wrapped in `bash -c`, `sudo` or `env` or chained.
- `agentwatch guard off|on`: a per-user off switch for the command guard
  (on by default). Under `claude -p` an ask is a deny, so headless runs can
  turn it off. `agentwatch guard` prints the status.

### Fixed

- `find_running_agents()` (and the Cursor, Claude Desktop, Copilot VS Code and Cline
  process checks) are now thread-safe: they no longer read psutil's shared
  `proc.info`, which concurrent scans overwrote (`KeyError: 'pid'` / `'ppid'`, a
  500 from the `visual` server's `/api/ps` when two requests overlapped).
- `detect`: browsers are now excluded on macOS and Linux too (helper processes such
  as `Brave Browser Helper (Renderer)`, executables inside a browser `.app`,
  `google-chrome`, `firefox-bin`, truncated names). Electron AI apps (`Claude
  Helper`, `Code Helper`, `Cursor Helper`) still report. Safari's shared
  `com.apple.WebKit.Networking` is not excluded.
- Command guard: a `#` in the middle of a word (`a#b`) no longer hides the rest
  of the line, and a comment no longer hides the command on the next line.
  Commands that run inside `$(...)` or backticks are now checked also inside
  double quotes and `${...}`, as are `<(...)`, `>(...)`, line continuations
  and scripts a shell reads from a heredoc, a here-string or `echo | sh`.
  A redirection before the program (`2>/dev/null rm -rf ~`) and
  `bash -c -- '...'` no longer hide the command. `sh -c "$(curl ...)"`,
  `eval $(curl ...)`, `bash <(curl ...)` and `curl ... |& bash` now count as
  piping a download into a shell. A check that takes longer than a second
  asks instead of running on.
- Command guard: `$'...'` and `$"..."` quoting (`$'rm' -rf ~`, `eval $'...'`),
  `coproc` and function bodies, `xargs` running a guarded command
  (`echo ~ | xargs rm -rf`), scripts printed by `printf` or read through
  `. /dev/stdin` or `bash < <(...)`, a decoder piped into a shell
  (`base64 -d | sh`) or run from `$(...)`, and a `#` inside `(( ))`, `a[...]=`,
  an extglob group or after another mid-word `#` (`a##b`) no longer hide a
  dangerous command. The new reading runs next to the previous one, so a
  command the guard asked about before is still asked. An error while
  checking a Bash command now asks instead of letting the command through (a `printf` width or
  precision such as `²` or a 5,000-digit number used to), `function > /dev/sda`
  is checked as a redirection, and `bash -n` counts as a syntax check only
  without `-i` (bash ignores `-n` when interactive). The decoder check is
  linear, so a long `|/|/...` run no longer stalls the hook past its watchdog.
- `report`/`tools` error kinds: a Node.js crash that failed to open a file is
  counted as file not found, not as a plain nonzero exit. A failed
  command's line that starts with `Error:` (or `TypeError:` and the like) is
  now read along with its first and last output lines (#206).
- Secret findings: two different secrets of the same type in the same
  channel and file are now two findings, and the same secret seen twice is
  still one. Each finding carries a `fingerprint`: the first 12 hex chars of
  an HMAC-SHA256 of the value under a random per-user key
  (`secret-fingerprint.key` in the history data dir, created on first use,
  0600), never the value. The fingerprint is in the warning details, the
  dedup key, `security-scan --json`, SIEM export and `audit --json`.
- Secrets in a tool's result text are reported in channel `tool_result`
  (same severity as before), not `user_message`, which now means a prompt.
  `audit` uses `tool_result` for Claude Code `tool_result` blocks too
  (was `tool_output`).
- History: secret findings now have new keys. A log that changed is
  re-scanned and its findings replaced, so its secret findings get a new
  first-seen time once; logs that did not change keep their old rows until
  they change.
- `security-scan` reports how many actions it scanned ("Analyzed N actions",
  JSON `action_count`, also in `agentwatch visual`), and `subagents` how
  many each subagent made. Both reported at most 500, the size of the live
  buffer, on longer sessions. Token-usage and turn-end records (Codex
  `token_count`, for example) are not counted as actions, as in `history`
  and `report`.
- `error_spiral` reports the whole run of failed calls since the last
  success (up to the actions kept in the buffer: 500 in scans, 2,000 in
  `watch-all`), and its token cost covers
  each of them. It reported at most 5 with the default settings. It fires
  at the same point and with the same severity as before.

- `agentwatch report --days` above 10000 is now a usage error instead of a
  traceback, and an empty report mentions `--include-active` for sessions
  still being written.
- `report`/`tools` error kinds: a failed command is classified by its first and
  last output lines, not by "timed out" or "No such file" anywhere in its
  output, and Claude Code API errors count as tool `api`, not `system` (#206).
  Rows already in `history.db` change when their log next changes.
- Codex sessions (Codex CLI and the ChatGPT desktop app) no longer get a
  false "Repeated action: token_count" loop warning. The `token_count` usage
  record Codex writes after every turn no longer counts as an agent action in
  the health detectors: loop, re-read, edit/test/fail thrash (`ThrashDetector`), stall, error spiral, high error rate,
  error blindness, syntax loop, same outcome, file churn, error class
  persistence, exploration stall, context rot, rediscovery and the thrash
  metric no longer tally it, fill windows with it or have a failure streak
  broken by it. Tokens, cost and the action count still include it.
- History stores a model or tool name only when it holds no path, email or
  secret; anything else is stored as `other`.

### Changed

- `visual`: redesigned around what is running now. The Overview opens with a plain-words
  summary, tiles with live sparklines and one card per running agent; every view now
  refreshes on its own while the page is visible (5 s for ps/check/security/subagents,
  30 s for stats/report/history reads), updates in place, and shows a ticking "last
  updated" time. The audit and history sync still run only on a click and show their age.

- README: a short, plain-language front page with a banner.
- agentwatch.info: plain-language redesign, with a dashboard screenshot
  rendered from made-up sessions.

### Security

- A private key cut before its `-----END` line is now redacted whole. Before,
  only its `BEGIN` header was masked and the key body could show in redacted
  output (#205).

## [0.2.1] - 2026-10-27

Everything from `develop-overdrive` (Sprint 35), brought into `develop` in #181.

### Added

- `watch-all` graphs, gauges and colour: a `TREND H` column (a sparkline of
  each session's last 8 health samples; `TREND $`, cost, under the cost
  sort), and the Selected strip and the detail Health tab show health, cost
  and context as sparklines with an arrow against a minute ago and gauges
  (context fill, health, `budget ▮▮▮▮▮▮▮▮▯▯ 82%` with `--budget`). The
  history is in memory only: a sample on change, at most every 15 s, the
  last 60. Agent names have one colour per agent type; warnings are coloured
  by severity (HIGH is now orange, not red). `--theme ascii` uses
  `_.:-=+*#` sparklines and `[####....]` gauges. TREND is hidden when it
  would leave TOP SIGNAL under 25 columns (80-column terminals). `?` lists
  the graphs, gauges and colours.
- `watch-all`: the header shows `today $X · week $Y ▲Z%` from the history
  store (`history sync` runs in a separate process at startup and every 5
  minutes; logs written in the last minute wait), and `w` shows the weekly
  report (spend, waste, top 3 costliest findings, per agent and project,
  trend). If history is unavailable the figures are hidden, with one
  `history unavailable` Events line. `+N unmonitored AI` counts programs
  using AI that agentwatch has no adapter for (`agentwatch detect`, on a
  background thread every 30 s); `d` lists them and the Events panel says
  `new unmonitored AI program: <name>` once per new one. The detail view's
  Network tab shows what `agentwatch net` shows for the session's process:
  endpoints with first/last seen, host names (looked up off the UI thread),
  `AI-PROVIDER` flags and listening sockets (`EXPOSED` when reachable from
  other machines); `n/a (no process)` with `--all-logs`. None of this runs
  with `--headless`.
- `watch-all` header: the cost is always `spent $X` (it adds up every
  loaded session, also folded or filtered ones; it said "on screen" on wide
  terminals); with `--budget` the clock shows when it fits and the budget
  goes before the line is cut. The help screen fits narrow terminals (wrapped
  descriptions stay under their column) and its footer says `esc Close`.
- `watch-all` fits small terminals: under 100 columns the AGENT and CTX
  columns and the Selected strip are hidden and TOP SIGNAL takes the rest of
  the width (no sideways scrolling); under 30 rows the Events panel is 3
  lines, under 20 it is hidden (`e` shows it). The layout changes on a
  resize, keeping the selected session and the filter. The header drops the
  clock first when it does not fit. The detail view's `Loop breaker:` line
  wraps instead of being cut.
- `watch-all`: `?` opens a help screen with every key, what the columns and
  icons mean, and the main flags. The footer lists the most used keys first
  (`s` is now labelled "Security").
- `watch-all --all-logs` loads only logs modified in the last 24 hours by
  default (older logs are not read; one appears once it is written to
  again). `--since Nh|Nd|all` changes the window. Sessions show their project
  name (from the cwd a Claude Code transcript records, worktrees as their
  project, `~` for home) instead of the log file name; Claude Code subagent
  logs sit under their session.
- `watch-all`: sessions with no action for 15+ minutes, and stopped ones,
  fold into one `… N idle` row (`a` shows them). `/` filters rows by
  project, agent or top warning as you type (Enter keeps, Esc clears).
- `watch-all` shows the Claude Code loop breaker: a blocked session's top
  warning is `⛔ loop blocked: <tool> (Nx) $X` and it sorts with Critical
  sessions; one Events line per block; `blocks N` in the header; a
  `Loop breaker:` line on the detail view's Health tab. The coach's state
  file is read only, and only when its modification time changes.
- `watch-all --budget`: the cost column becomes `COST / BUDGET` with a
  4-cell bar (amber from 80%, red once hit) and the header shows the budget.
- `watch-all`: `s` adds one Events line (`security on: N findings` /
  `security off`) instead of one line per finding the rescoring adds or clears.

- Loop circuit breaker in the Claude Code plugin: a PreToolUse hook denies,
  once, the next call that repeats a HIGH loop (6+ identical actions in the
  last 10 calls), with a fixed reason shown to Claude. Retries are allowed,
  common polling/test commands are never blocked, and any error lets the call
  through. `AGENTWATCH_LOOP_BREAKER=off` turns it off. Claude Code only.
- `--budget USD` on `watch` and `watch-all`: one alert per session when its
  estimated cost first reaches the limit, through the same desktop/webhook/
  headless sinks. A session already over budget when first seen alerts at
  startup; `--budget` alone turns on `--notify` (so the regular Critical/
  finding desktop alerts are on too; add `--webhook` instead to get only the
  webhook). Sessions with an unknown cost (Codex, Gemini, Copilot VS Code) never alert.
- Alerts for unattended sessions. `watch-all --headless` runs the watch-all
  engine without the dashboard and prints one line per new warning (and
  waits for agents if none are running yet). `--notify` on `watch` and
  `watch-all` shows a desktop notification (Windows toast, macOS
  `osascript`, Linux `notify-send`; no new dependencies) when a session turns
  Critical or a new finding at `--notify-min` (`critical` by default, or
  `high`) appears. `--webhook URL` (or `AGENTWATCH_WEBHOOK`) posts the same
  alerts as Slack-compatible JSON `{"text": ...}`. One alert per finding per
  session, a Critical session at most once per 10 minutes; text is the
  agent, project, label, cost and the redacted warning message only.
  Findings a session already has when first seen are a silent baseline
  (`--notify-existing` alerts on them too).

- `agentwatch report`: what your agents cost you over the last 7 days (or
  `--days N`), across agents and projects: sessions, spend, tokens, waste
  (`check`'s waste figure summed over sessions, with its % of spend), the 3
  costliest findings, a per-agent and per-project breakdown, security
  finding counts and the change against the previous period. Sessions with
  no price show as n/a and are left out of spend and %. `--agent`,
  `--project`, `--json` (schema 1, documented in the README), `--no-sync`.
- `agentwatch statusline`: one short word in Claude Code's status line
  (`⚠ loop ~$1.40`) for the most severe current HIGH/CRITICAL coach
  finding, nothing when healthy (`--ok` shows a dim check mark). Reads only
  the coach's state file and always exits 0; a one-line setup in
  `~/.claude/settings.json` (PR #146).
- `agentwatch history sync|prune|path`: a local SQLite history of sessions
  and findings behind the report (`%LOCALAPPDATA%\agentwatch\history.db`, or
  `~/.local/share/agentwatch/`). Only new or changed logs are read; logs
  still being written wait unless `--include-active`. No transcript text,
  prompts, commands or full paths are stored. Kept until `history prune
  --older-than 90d`.
- Claude Code plugin (`plugin/`) with a health coach: a PostToolUse hook runs
  `agentwatch hook`, which checks the live session with the health detectors
  and adds a short note (problem, evidence, what to try) to Claude's context
  for each new HIGH/CRITICAL loop, thrash, error spiral or stuck pattern,
  once per session. It never blocks a tool call (PR #139).
- Dollar cost per health finding: each health warning carries the tokens
  and USD of the API calls behind the actions it covers (`~$1.40 · 210k tok`)
  in `check` text and `--json`, the `watch`/`watch-all` TUIs and the SIEM
  export (`tokens`, `cost_usd`). `check` adds a `Waste: ~$X on N findings
  (Y% of session cost)` line and a `waste` JSON object. Fields are absent,
  never 0 or estimated, when the agent logs no tokens or the model has no
  listed price.

### Fixed

- **Behaviour change:** `check --security` now exits 1 (at risk, score 50-99)
  or 2 (compromised, score below 50) on security findings, using the
  `security-scan` thresholds; it used to exit 0 when the averaged health score
  was high, even with a CRITICAL finding. The exit code is the worse of the
  health and security codes. `check` without `--security` is unchanged.
- `watch-all`: sessions with health 40-59 had no colour in the table (the
  theme's `orange` is not a colour Rich knows; it now shows orange).
- `watch-all --budget`: the cost column switches between its wide and
  narrow form when the terminal is resized across 100 columns; the narrow
  header says `spent $X` and the limit reads `budget $X/session`.
- `watch-all` team rows: teams that form after startup get their header,
  members sit under it in tree order, and the header goes when the team's
  sessions are gone.
- `stats` now counts subagent transcripts (`<session>/subagents/*.jsonl`),
  also under `--session <id>`; usage was about 2.5x too low. A message id
  seen in both files counts once.
- `--log`, `--analytics-log`, `--siem-log` and `--audit-log` given a
  directory (`check`, `security-scan`, `watch`, `watch-all`, `agentguard`) is
  a one-line usage error instead of an `IsADirectoryError` traceback.
- `watch-all`: after `s`, every session is rescored on the next tick (idle
  sessions kept their old report). The selected session is no longer
  rescored every second without new actions, which moved its context health
  and state on its own; every session is now rescored only on new actions.
- Claude Code logs: a tool result now updates the call it answers instead
  of becoming a second action, so failed calls count as failed (error
  spirals and high error rates were missed) and the result text is kept.
  Loop and error-blindness detection keep their sensitivity. Result text
  now sits on the call (`incoming_message`), so the prompt-injection
  detector and the `injection_attempts` stat see injection-like text in
  tool results, as they already did for Codex and Cline; some sessions can
  score lower on security.
- Claude Code logs: the session token and cost totals count a message's
  usage once, at its largest streamed value, not once per tool call or per
  log line of the message.
- The secret scanner now also scans successful Claude Code tool results (up
  to 2,000 characters), not only failed ones, which are scanned in full.
- Security findings now persist for the whole session. The live dashboard
  runs the security detectors on every action (like `security-scan`) and
  keeps each finding, so a dangerous command followed by many harmless
  actions still shows. The secret scanner no longer drops a finding it
  already reported; toasts, alerts and SIEM export still fire once.

### Security

- Coach notes, alerts and headless lines replace control characters
  (terminal escapes, BEL, newlines, bidi overrides) with spaces through one
  shared helper (`secret_scanner.one_line`); the coach note previously kept
  ESC sequences.

### Changed

- `watch` opens the `watch-all` dashboard on its one session, straight into
  its detail view (Esc shows that one row, `q` quits); every `watch` flag
  works as before. The old single-session screen is removed. A log named
  with `--log` may be any format an adapter reads (Aider `.md`, Cline
  `.json`, Cursor `.vscdb`); Cursor with no agent conversation now exits
  with a message.
- `watch-all` shows a sessions table instead of the agent sidebar: one row
  per session with status dot, agent, project, health (with ▲/▼ after a move
  of 5 points or more), cost, context %, time since the last action and the
  top warning. Rows sort by attention (Critical, then HIGH, then other
  warnings, then active by recency, idle or stopped last); `o` switches to
  cost or recent order and the cursor stays on its session. Subagents sit
  under their parent. A strip under the table shows the selected session's
  numbers and top 3 warnings; the full panels return in a detail view. Each
  tick updates only the cells that changed. The `c` (clear Python cache) key
  is gone. HEALTH's ▲/▼ compares with the score a minute ago; AGENT shows
  display names (Claude Code, OpenCode, Kilo Code; alert text too); stopped
  sessions are grey.
- `watch-all`'s title bar is a one-line header: sessions, active, need you
  (Critical or a HIGH+ warning), on-screen cost, alerts this run and the
  time. An Events panel lists sessions started/stopped, new and cleared
  warnings, alerts sent and `--budget` 80%/100% crossings, newest first;
  `e` focuses it to scroll, Esc returns to the table. Stopped sessions are
  not counted as needing you. Sessions already over `--budget` when loaded
  give one "N sessions over budget; N alerts sent" line instead of two lines
  each (the alerts themselves are still sent).
- `watch-all`: Enter opens a session full screen with Health, Security,
  Network and Process tabs (Tab/Shift+Tab or 1-4; Esc, Backspace or `q`
  back to the same row). The health panels are shorter in `watch` too: one
  status word (on the overall health bar), no raw 0.00-1.00 numbers next to
  bars, context modules at 0 left out, durations in hours and minutes, all
  warnings and full suggestions in the detail view. The security panel reads
  "Security: clean" or "N findings" instead of reusing health words.
- `stats` and `audit` name a Claude Code project after the `cwd` its
  transcripts record, so `agentwatch-main` is no longer shown as `main`
  (the old name decoded the project dir, which can't tell `-` from `/`).
  A session run in the home folder is named `~`, not the user name.
- Pricing: one table in `cc_stats.PRICING` (Anthropic's price page,
  2026-10-17) keyed by model id. `stats` priced every "opus" at $15/$75,
  overstating current Opus (Opus 5.5 is $4/$20, Opus 4.5-5 $5/$25). `stats`
  and the session cost now price each API call by its own model, with 1h
  cache writes at the 1h rate, through the same `usage_cost_usd()`; `stats`
  used the report's dominant model and the 5m rate for every call. Session
  cost counts each Claude Code call once (every content-block line repeats
  its usage). An unlisted model makes the cost "n/a" instead of a Sonnet-rate
  guess.

## [0.2.0] - 2026-10-25

Everything on `develop` since `v0.1.6` (2026-03-10).

### Added

- `agentwatch net`: shows which external servers local AI runtimes (Ollama,
  LM Studio, llama.cpp, ...) talk to, named from the DNS cache, known hosts or
  reverse DNS. Nothing is allow-listed. Supports `--once`, `--json`,
  `--pid`, `--interval` and `--duration` (PR #134).
- `agentwatch net` lists runtime listeners and flags the ones other machines
  can reach (bound to all interfaces or a LAN address), plus the clients
  connected to them (PR #135).
- `agentwatch net --local` also watches running agents (Aider, opencode, ...)
  and flags connections to cloud AI providers (PR #136).
- Per-action network tracking in `watch` / `watch-all`: each agent's live
  endpoints are sampled (unprivileged, about once a second) and the stats line
  shows `Net:`. New `undeclared_egress` security detector (medium) flags
  endpoints not explained by a declared host, a known AI provider or a known
  agent vendor host (#130, PR #130).
- `agentwatch scrub <file>`: hides secrets and personal info (email, phone,
  US SSN, card numbers, US street address) in a `.scrubbed` copy, or
  `--in-place` with a `.bak`. Also `--dry-run`, `--json`, `--secrets-only`
  (PR #133).
- `agentwatch audit --pii` reports personal info as low-severity findings
  that never change the exit code (PR #133).
- Claude Code skill `skills/agentwatch-scrub` for scrubbing a file or session
  log by asking Claude Code (PR #133).
- Per-agent adapter registry. Discovery, `parse_file`, `watch-all` and the
  TUI dispatch through it, and a failing adapter is skipped. Adds the GitHub
  Copilot CLI and Antigravity CLI (`agy`) adapters (PR #29).
- OpenCode adapter: reads the SQLite `opencode.db` store read-only (#67, PR #69).
- Gemini CLI adapter: parses `chats/session-*.jsonl` (#65, PR #68).
- GitHub Copilot in VS Code adapter: parses the `chatSessions/*.jsonl` mutation
  logs. Includes the design spec (#87, PRs #88, #89).
- Claude Desktop Cowork adapter (#73, PR #102).
- Cline adapter: covers the legacy globalStorage store, the SDK store
  (`~/.cline/data/sessions/`) and the Cline CLI (#104, PR #112).
- Cline: legacy store discovery for VS Code forks (#116, PR #124).
- Kilo Code 7.x adapter: reuses the OpenCode parser on `kilo.db`
  (#118, PR #123).
- `agentwatch detect`: machine-wide detection of AI use. It attributes
  connections to AI providers and local model ports to processes
  (#79, PR #80).
- `agentwatch detect` names version-named binaries by their adapter, so
  Claude Code shows as `claude-code` instead of `2.1.310`. Without an
  adapter it uses the nearest meaningful parent folder. `detect --json` has
  a new `display_name` field, and `name` is unchanged (PR #172).
- `agentwatch check` reports session efficiency in text and JSON output
  (#40, PR #51).
- Cursor support: `check`, `security-scan` and `watch-all` read Cursor
  agent-mode sessions from `state.vscdb` (PR #2), and `watch --log
  state.vscdb` works in the single-agent TUI (PR #13).
- Aider support: parses `.aider.chat.history.md` in every edit format,
  including resumed sessions, with an optional `--analytics-log` sidecar for
  tokens and cost. Live tailing in `watch` / `watch-all` (PR #2).
- Codex CLI support: session discovery and rollout log parsing (PR #2).
  Rollouts are resolved from the process's open files when a pid is known,
  and more Codex tool names are classified (PR #14).
- Native Windows support: psutil process discovery, Windows path encoding
  and a UTF-8 console (PR #2).
- `ascii` theme for consoles without Unicode (PR #2).
- `--siem-log PATH` writes findings as JSON lines for SIEM ingestion
  (`siem` extra) on `check` and `security-scan` (PR #2), and on `watch` /
  `watch-all`, exporting each warning once (PR #15).
- `--llm` adds an optional local-Ollama second opinion on warnings (`llm`
  extra) (PR #2), plus a goal-alignment advisory that is never scored
  (PRs #9, #15).
- `security-scan --audit-log PATH` writes a JSON-lines record of every
  security detector run (PR #8).
- `security-scan` shows raw security-signal counts (`security_stats` in
  `--json`), and `check` and the TUI show peak context tokens (PR #8).

### Changed

- Behaviour change: `agentwatch ps --json` is always a flat list of agent
  objects. It used to switch to a team-shaped list when sub-agents existed.
  Each object now has `parent_agent_pid`, `team_id`, `team_name` and `depth`,
  so the tree can be rebuilt. The per-team `member_count`,
  `subagent_count` and `max_depth` fields are gone (PR #172).
- Behaviour change: `security-scan` and the TUI security panel now say SECURE /
  AT RISK / COMPROMISED instead of health labels such as STUCK. A score of
  exactly 50 is now AT RISK with JSON `status: at_risk` (it was COMPROMISED /
  `compromised`). The exit code is unchanged (1 at 50). Scores below 50 stay
  COMPROMISED with exit 2 (PR #172).
- Claude Code and Gemini actions take their network host from a tool's
  `url`, so URL fetches reach the network detectors (#130, PR #130).
- Status messages such as "Using log ..." go to stderr, so `--json` stdout
  stays clean (PR #20).
- Secrets in findings are masked: values of 20+ characters show only the last
  4, shorter ones show `[hidden, N chars]`, and commands in warning details
  are masked too. Affects `matched_prefix`, SIEM, `audit --json` and the TUI
  (PR #23).
- Synthetic PIDs are a crc32 of the session id, so they stay stable across
  runs (#90, PR #92).
- Copilot in VS Code: finished requests settle for 1 s before they are
  emitted (#91, PR #93).
- Codex: the ChatGPT desktop app's app-server gets one `ps` entry per open
  thread (#105, PR #111).
- `check` prefers the current directory's session when `--log` is omitted
  (#47, PR #52).
- One-shot scans run the security detectors over the whole session
  (#35, PR #56).
- Rates show "--" until a session has 2 active minutes (#45, PR #50).
- Security: redaction of truncated windows is memoized (#25, PR #57).
- Faster scans and TUI refreshes on long sessions (PR #2).
- `Action.user_id`, which was never set, is removed from the model (PR #8).

### Fixed

- Parser: a non-text `host` in a tool's input no longer hides the URL host,
  so network detectors still fire (PR #138).
- Security: PEM private-key bodies are redacted, not just the header line
  (PR #133).
- PII: a card number followed by a CVV or expiry is now hidden, and phone
  numbers with an invalid NANP area code or exchange (`100-200-3000`) are no
  longer flagged (PR #140).
- Claude Code 2.1.300+: the `api-request`, `api-request-shape` and
  `api-request-blob` lines logged on every model turn are no longer parsed
  as actions, which raised false `api-request` loops and diluted real ones
  (PR #144).
- Loop detector: Claude Code's failed `tool_result` records are no longer a
  loop key or a window slot, so repeated failing calls are reported on the
  call itself, with its error. Tools with no file path or command (MCP
  tools, WebSearch, ...) are keyed on a hash of their input, so distinct
  calls are not a loop (PR #144).
- Context pressure: `context_pressure`/`context_critical` measure the latest
  call's context against the model's window instead of summing tokens over
  the session against a fixed 180K (reported "231% full" on a 1M-window
  session at 26%). Claude Code transcripts report the window from the model
  id; with no known window or no reported usage, no percentage is claimed
  (PR #144).
- Breaking: `ContextPressureDetector` no longer takes a `model` argument;
  the window comes from the log (PR #144).
- Warning dedup keys stay stable when a failure's error text changes run to
  run (durations, pids, temp paths, timestamps): a loop is keyed on its
  call, and other error text is normalized first. The coach, SIEM export
  and the TUI no longer treat each repeat as a new warning (PR #148).
- Security: `scrub` no longer leaks quoted secrets in `.json` files (Cline
  `api_conversation_history.json`, copied logs) or corrupts them: JSON input
  is redacted on decoded string values and is never written back invalid. A
  shell-escaped quote inside a quoted value (`"S3cret\"Pw"`) no longer ends
  the match, and a quoted `Bearer "..."` token is masked. JSON text inside
  a transcript string (a tool_result of `cat x.json`) is redacted too
  (PR #143).
- Security: bare `key=value` / `key: value` secrets (`password=Hunter2!`,
  `client_secret=...`, `AUTH_TOKEN=...`, `api_key: ...`) are masked
  everywhere, with no revealed tail. Values under 8 chars, without a digit
  and a letter or a symbol, short lowercase words (`gpt4all`), code
  expressions and placeholders (`***`, `gho_****`, `<...>`, `${VAR}`,
  `changeme`) are left alone (PR #143).
- `detect`: `Code.exe` and `Cursor.exe` map to their editor adapters
  (#100, PR #101).
- `detect`: editor processes are credited to every candidate editor adapter
  that has live sessions (#119, PR #120).
- `detect`: Cline is credited to VS Code forks and to Cursor processes
  (#127, PR #128).
- Cline: `api_conversation_history.json` is routed by extension id
  (#117, PR #121).
- Cline: outside globalStorage, Roo Code 3.49.0+ tasks (marked by
  `history_item.json`) are no longer claimed as Cline. Kilo Code 5.x and
  Roo Code below 3.49 still fall back to Cline (#117, PR #125).
- Codex: ChatGPT desktop Codex sessions show the rollout's project instead
  of the app-server's cwd, and use the most recently modified open rollout
  (#74, PR #77).
- Codex: the ChatGPT app's bin dir is never reported as the project
  (#94, PR #95).
- Codex: action count, cache hit rate, context % and cost are corrected
  (#82, PR #83).
- Codex: `item_completed` exit codes and patch status are correlated by call
  id (#106, PR #113).
- Codex: tool calls made inside code-mode `exec` scripts are surfaced
  (#107, PR #114).
- Codex: unrenamed `codex-<arch>-<triple>` release binaries are matched on
  every OS. The macOS side is source-reviewed, not run on a Mac
  (#108, PR #122).
- Discovery: `claude-code` false positives are dropped from `ps`
  (#84, PR #85).
- Discovery: Claude Code's full project-dir encoding is matched
  (#75, PR #86).
- Discovery: the non-Store Claude Desktop is no longer matched as
  `claude-code` (#109, PR #110).
- OpenCode: malformed rows are skipped, and a locked DB is reported as
  unreadable (#70, PR #72).
- Fixes from the Sprint 26 follow-ups (#62, #63, #64, PR #66).
- Parser: unrecognised and binary logs are rejected instead of being parsed
  as Claude Code (#39, PR #48).
- `watch`: the single-agent TUI showed no live data for any agent because the
  first action was dropped (PR #12).
- `stats` no longer crashes on non-UTF-8 bytes in a Claude Code log (PR #17).
- `--version` reports the installed package version (PR #19).
- `audit --redact` replaces only secret values, keeps JSON lines valid,
  preserves non-UTF-8 bytes, writes atomically and keeps a one-time `.bak`
  (PR #22). Its redaction count no longer includes false positives (PR #3).
- Watcher: Claude metadata-only sessions are emitted the same way as in
  `parse_file` (#39, PR #61).
- Parser: Claude Code bookkeeping entries are skipped, and the loop key is
  fixed (#46, PR #54).
- Parser: unparseable timestamps stay untimed and never fall back to
  `datetime.now()` (#44, PR #53).
- Parser: session duration comes from real timestamps, with idle gaps capped
  (#38, PR #43).
- Health: burn rate and io ratio exclude cache reads (#36, PR #37).
- Health: context pressure measures how full the window is, not the
  cumulative budget (#36, PR #42).
- Security: the remaining secret leak sinks are closed. Network hosts keep
  only the hostname, so query-string tokens are dropped. Error text and LLM
  prompts are masked, and more secret forms are detected
  (`PGPASSWORD=`, `mysql -p`, `--password=`, `curl -u`, URL credentials,
  `Authorization: Bearer`) (#24, PR #30).
- Security: DB-URL redaction no longer runs past the password, a placeholder
  no longer hides a live URL after it, and masking never reveals password
  characters. Stock-default passwords are no longer reported (#26, PR #34).
- Security: DB URL scanner gaps are fixed, and `check --json` output is
  stable (#33, PR #58).
- Security: follow-ups from the secret scanner QA (#31, PR #59).
- Security: the Discord, JWT and high-entropy patterns run in linear time
  (#32, PR #60).
- Security: `c2_beacon` patterns match whole words only (#41, PR #55).
- Net: `watch-all` re-tracks a session's sockets when a new process takes
  over its log, and `net --once` exits 1 when every `--pid` is missing.
- Watchers: live tailing works on macOS. Appends reported as `added` by
  FSEvents are read, and a 1 s fallback tick catches missed events. A
  truncated log, or one rewritten with different content, is re-read from the
  start; an atomic rewrite with the same content keeps its place. Covers Aider
  and the JSONL watcher behind `watch` (PR #165).
- `watch` / `watch-all` no longer exit when Claude Code logs an `error` that
  is an object, or when log text contains Textual markup such as `[/]`.
  Log text is shown literally (PR #166).
- A log line that fails to parse is skipped and the watch continues. Codex
  tool output that is not a string no longer raises (PR #166).
- Several Claude Code sessions in one project directory are tracked as
  separate agents. Each process is mapped through its own session record,
  the mapping is re-checked on every scan, and watchers are no longer leaked,
  so a log that comes back is not emitted twice (PR #169).
- Behaviour change: Cursor lists only composers active in the last 30 minutes
  as running agents. Older composers in `state.vscdb` are no longer reported
  (PR #167).
- Cursor: reading `state.vscdb` waits at most 1 s for a database lock (PR #167).
- `net`: traffic of a tracked child agent is attributed to the child only, not
  counted again under its tracked parent (PR #167).
- Security: the hidden-instruction HTML comment check runs in linear time.
  Padding no longer hides an instruction, and an unterminated `<!--` no
  longer stalls a scan (PR #167).
- Behaviour change: a non-local `OLLAMA_HOST` disables Tier-2 LLM analysis
  with a one-line reason. Loopback and bind-all addresses are accepted, and an
  explicit `host=` still works (PR #167).
- Behaviour change: `audit --redact` refuses a log that was written in the
  last 5 s, unless `--force` is given (which prints a warning). Appends made
  while a log is being redacted are no longer lost (PR #168).
- Behaviour change: each `audit --redact` run writes its own
  `<log>.bak.<UTC timestamp>` backup and lists the exact paths. Earlier `.bak`
  files are left alone (PR #168).
- Behaviour change: `scrub --in-place` and `audit --redact` refuse symlinks
  instead of replacing them, which left the target's secrets in place (PR #168).
- Behaviour change: `audit` scans user prompts and tool results. The scrub
  skill documentation says so (PR #168).
- Security: real secrets that contain a placeholder word (for example
  `sk_live_TODO...`) are redacted. Password previews no longer show the last
  4 characters (PR #168).

### Documentation

- README: goal alignment, the GOAL category and Cursor's scope are described
  accurately (PR #16).
- README: GitHub Copilot in VS Code (#87, PR #96).
- CLAUDE.md: crc32 synthetic pids, the Copilot-in-VS-Code settle, Kilo Code,
  Cline forks, the Roo marker and macOS Codex (PRs #97, #126).
- Copilot in VS Code re-verified on VS Code 1.141, with a note on the write
  delay (#87, PR #98).
- PLAYBOOK Sprints 28 to 32 (PRs #71, #81, #99, #115).
- Research: live agent testing and adapter candidates (#39, PR #49). Also the
  agent landscape, adapter roadmap and AI-use detection (PR #78).
- ADR proposing a TLS-intercepting proxy for network visibility (PR #103,
  rebuilt from PR #21).

## [0.1.6] and earlier

Released history is in the PyPI releases up to `v0.1.6`.
