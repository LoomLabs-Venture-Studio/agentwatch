# Live file watch for agentwatch: findings and design (2027-01-02)

Status: approved by the board 2027-01-02. Draft PRs to `develop`, held until #250 merges.

## 1. What happened
Written by Claude, which Anthropic makes. Check the linked sources.

### Umber Finch (Claude Desktop)
Confirmed by Anthropic [1]:
- Hidden device check in Claude Desktop, 15-27 Dec 2026, under 10% of Free/Pro/Max/Ultra desktop accounts. Terminal Claude Code, Team, Enterprise and API were not included.
- Collected machine IDs, serials and TPM keys (hashed before sending, except one app-created public key that was hashed only before storage), hardware, antivirus, disk encryption, VPN/proxy use, region, and presence of some tools.
- The code "was broader than the test required". Removed in stable 20.3155.2. iOS/Android had similar code, also off.
- Anthropic says it did not read chats, documents or typed text.

Found by researchers:
- LiteLoaderCC (Windows) [2]: 153 system queries, a 136-field report, sent to Anthropic's own API path `device_check_token`; part of the report encrypted. No separate program described.
- Wardle (macOS, static analysis only) [3]: up to 37 fields. He would not call it spyware based on what he could verify. Others, e.g. Kobeissi, do [4].

- Both reports found five-second counts of keyboard and mouse events (counts, not which keys). Anthropic's list of collected data does not mention them [4][8].

Alleged, not ruled on: the class action filed 30 Dec [4].

### Sift
Anthropic says chat, project and artifact titles went to its fraud vendor Sift by mistake, Jun 2024 - Dec 2026. Claude Code in Desktop was affected Jan - Dec 2026; the Claude Code CLI was not. Claude Code on the web was, Jan - May 2026. Some page URLs, which could contain prompt text, and limited mobile location data were also shared [5].

### Claude Code, earlier in 2026
Press reports say hidden tracking code in Claude Code that looked for signs a user was in China was removed in July [4]. I did not check this one against a primary source. It is the nearest to what agentwatch already watches, the terminal agent.

### Codex (OpenAI): the closest case to "files sent off"
The Codex desktop app uploaded raw Git diffs, including untracked files, with analytics off [6]. OpenAI reportedly confirmed a June bug and switched it off [7] (secondary source).

## 2. Would agentwatch have caught these?
| Case | Today | With this design (v1) |
|---|---|---|
| Umber Finch | No | No clear alarm. It ran inside the app and used Anthropic's own host. **Today's sampler skips desktop apps entirely.** v1 adds app-level traffic: host and bytes only |
| Codex diffs | No | No clear alarm. Same host as normal traffic (chatgpt.com). Host and bytes only |
| Sift | No | Maybe: a third-party host would be listed, if it leaves from the watched app's own processes |
| Agent edits, deletes, uploads, or reads a file into the model | Partly, after the fact | Yes, live, if it is in the agent's log or a watched folder |

Catching the first two needs decrypted traffic (phase 2, opt-in).

## 3. Measured on this machine (Linux, no root)
| Test | Result |
|---|---|
| File event latency (`watchfiles`, debounce 50 ms, no filter) | p50 12 ms, p95 22 ms, 50 creates |
| Burst | 3,000 of 3,000 creates seen |
| Which program changed a file | Not available: inotify has no pid, classic fanotify gives EPERM, unprivileged fanotify reports pid 0 |
| Bytes sent per connection (`ss -ti`) | Available without root. Corrects the Linux row in docs/research/network-tracking-2026-10-14.md |
| One `claude -p "Reply with the single word ok"` through a non-decrypting proxy, 2 s | Model call via local proxy on :8787, 69 KB up. Also api.anthropic.com 476 KB, Datadog 77 KB, mcp-proxy.anthropic.com 31 KB up |
| Live matching, this Claude Code session (1 Write, 1 Edit, 1 Bash) | Log record 50-60 ms after the file event. The Bash call was in the log before its files appeared, so "during command" works live |
| Nested new folders | 200 of 200 files seen |

Matching was tested with Claude Code only. Each other agent needs its own check.

The proxy row is one run, with this machine's MCP servers and plugins loaded. Contents were encrypted, so what was in them is unknown.
Existing code: watchfiles' defaults (1,600 ms debounce, `.git` hidden) must be overridden.

## 4. Design (v1)
Four streams, one page. Every row says what the evidence is.
1. **Changed.** Watch each running agent's project folder and config folders. Show the event at once as "matching…", then settle it: matched to a tool call / during a command / unexplained. Unexplained never names an agent.
2. **Read into the model.** File contents returned by a read or command in the agent's log. Path and range only.
3. **Sent out.** Uploads, copies and pushes found in commands. "Uploaded" only if the command succeeded, else "tried to upload". Socket bytes are extra evidence, often missing for short commands. Secrets-type files are flagged by name; agentwatch does not open them.
4. **Traffic.** Hosts and bytes per agent. Claude Desktop and the ChatGPT/Codex app are added as "app traffic, not tied to a session". Never name a file for encrypted traffic. A model endpoint on this computer (here: 127.0.0.1:8787) is shown as "via local proxy, final destination not seen".

Baseline: a listing (path, size, time) at start, to tell created from edited. An overwrite by rename shows up as "added" and must be joined into one "edited" row.
Noise: `node_modules`, `.venv`, `.git/objects` and similar become one counted row per folder, never dropped. `.git/hooks` and `.git/config` always get their own row.
Verdict, worst first: alert, coverage incomplete, unexplained changes, every change matched.

Delivery: server-sent events in `agentwatch visual`, same token, Host check and redaction. One collector per server. Event ids, bounded replay, heartbeat, and a visible "N events missed" row.
Privacy: in memory only, no file contents, home shown as `~`.
Code: new module(s); `ledger` schema unchanged; guard/ledger calls from one worker thread (#287).

Page: one verdict sentence, four figures, timeline, feed, destinations. Selecting anything opens its evidence. Other tabs get the same style and lose the repeated health/security/cost blocks.

## 5. Acceptance criteria
- [ ] Ground-truth script (create, edit, rename, delete, subprocess write, nested new folders, git checkout, 3,000-file burst, known-size upload): every file event shown, or counted as missed
- [ ] File event to browser p95 under 250 ms on Linux
- [ ] Every tool call in the log is scanned; the page shows scanned vs total
- [ ] Session token totals equal `agentwatch check` and `stats` for the same log
- [ ] Secrets in paths, commands and hosts redacted; no file contents in any response
- [ ] Unmatched change is never credited to an agent
- [ ] Watch-limit errors, overflow and unwatched folders shown on the page
- [ ] Without the token or with a foreign Host: 403, event stream included
- [ ] Works with keyboard, in light and dark, and at 400 px

## 6. Limits
- The mockup draws only the Live tab, and its narrow layout was checked at 500 px, not yet 400.
- "Instant" means milliseconds after a change. Matching waits for the agent to write its log.
- A file read by a program that doesn't log it is not seen.
- Connections shorter than the poll can be missed. Hosts are named from IPs and can stay an IP.
- Byte counts: Linux only in v1. macOS and Windows show "not available".
- The inotify limit here is 61,177 folders; very large trees can exceed it.

## 7. Build order
Fresh worktree from `origin/develop`, draft PRs to `develop`, held until #250 merges.
1. File collector and matching
2. Read-into-model, sent-out, byte counts
3. Event stream
4. Page
5. QA with the ground-truth script

Phase 2, separate decision: opt-in `agentwatch run -- <agent>` with a decrypting proxy, or a root helper that names the program behind each change.

## Sources
1. https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude
2. https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md
3. https://objective-see.org/blog/blog_0x8B.html
4. https://thenextweb.com/news/claude-desktop-hidden-device-check-umber-finch-anthropic
5. https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider
6. https://github.com/openai/codex/issues/71902
7. https://mlq.ai/news/openai-confirms-june-bug-caused-codex-app-to-upload-local-code-changes-disables-feature/
8. https://decrypt.co/385755/anthropic-spyware-claude-desktop-smartphone-too

## 8. Code contract (all PRs build to this)
Package `src/agentwatch/live/` (new; imported lazily, never by `_entry.py`'s hook/statusline path):
- `events.py`: `Event` dataclass and `to_dict()`. Collectors call `emit(event)`; the hub (PR 3) assigns `id`. An update re-emits the same `key`.
- `files.py`: `FileCollector(roots, emit, clock=time.time)` with `start()`, `stop()`, `set_roots(roots)`, `on_actions(agent, actions)`, `coverage()`.
- `traffic.py`: `TrafficCollector(emit, ...)` with `start()`, `stop()`, `set_targets(targets)`, `snapshot()`, `coverage()`.
- `sent.py` (PR 2): `SentCollector(emit, clock=time.time)` with `on_actions(agent, actions, cwd=None)` and `coverage()` (tool calls seen and read in full, per session); `read` / `sent` events out. No threads: call it from the hub's worker. It reports every call it is given, old ones too, with the log's own time. A `read` row appears only once the result is in the log. `sent` detail has `status`: `succeeded`, `failed`, `running`, `unclear`, `partly refused` or `nothing to send` (only the first is `uploaded` / `pushed`), and `what` when no file is named. Tone `bad`: a credential-type file in any send, also an attempt.
- `hub.py` (PR 3): one per server; owns the collectors, agent discovery, log tails, the bounded buffer and subscribers.

Event fields (schema 1, fields only added):

| Field | Meaning |
|---|---|
| `id` | increasing int, set by the hub |
| `key` | stable id of the row; a later event with the same key replaces it |
| `ts` | UTC ISO 8601, ms |
| `kind` | `changed`, `read`, `sent`, `traffic`, `gap` |
| `op` | changed: `created` `edited` `deleted`; read: `read`; sent: `uploaded` `attempted` `pushed`; gap: `overflow` `limit` `unwatched` `error` |
| `path` | shown path: relative to the project, else home as `~`; null if none |
| `location` | full path as shown: home as `~`, a folder named after the user as `<user>`, redacted; over the length limit the middle is cut and the file name stays; null if there is no file. Set on every file row, folder rows and gaps with a path included |
| `project` | folder name |
| `agent`, `session` | null unless matched |
| `match` | `pending`, `tool`, `command`, `none`, `log` (the log itself is the evidence), `process` (the connection belongs to the agent's process tree; `traffic` only, never `changed`) |
| `tone` | `ok`, `warn`, `bad`, `neutral` |
| `count` | rows folded in (noise folders, gaps), else 1 |
| `detail` | flat dict of short strings/ints: `tool`, `command`, `range`, `size_before`, `size_after`, `old_location` (full path before a rename, on the row of the new name), `host`, `bytes_sent`, `evidence`, ... A null value means unknown (e.g. bytes on macOS) and is kept; a key that does not apply is left out |

Rules: every string goes through `secret_scanner.one_line`. File contents are never opened or stored by the collectors. `agent` stays null while `match` is `none`. Guard and ledger calls run on the hub's one worker thread. Collector threads never die on an exception: they emit a `gap`.

## 9. Stream contract (hub to page)
Same checks as every other endpoint: token `t`, Host, GET only, CSP, `no-store`, redaction. Nothing is written to disk.

`GET /api/live` -> JSON
`{"schema":1, "last_id":N, "started":ISO, "events":[Event...], "coverage":Coverage, "totals":Totals, "missed":N}`
`events` = the current version of each row still held (one per key), oldest first.

`GET /api/stream?after=N` -> `text/event-stream` (header `Last-Event-ID` wins over `after`)

| event | data |
|---|---|
| `row` (with `id: N`) | Event; the same key replaces the row |
| `status` | `{"coverage":Coverage,"totals":Totals}`, on change, at most once a second; the first one comes at once. Also every 15 s when nothing changed: a page that hears no event for 30 s can say that the server hangs |
| `missed` | `{"count":n}`: the client asked for ids no longer held, or was too slow. The stream ends; load `/api/live` again |
| `: ping` | with that 15 s status, for proxies; `EventSource` does not show it |

Totals = `{"changed","read","sent","unexplained","alerts","bytes_sent","bytes_received","by_session":[...]}` since the hub started, counted per row key (a folded row counts its `count`), whatever rows are still held. `unexplained` = changed rows with match `none`, and `changed` includes them. `alerts` = rows with tone `bad`. `bytes_*` sum the traffic rows; null = no size known so far, never 0.

`by_session` has `{"agent","session"}` and the same seven fields for each session, the one with the newest row last. They stay right after rows are dropped, and move when a row gets its session later. The entry with both null is what nobody is named for; one with only `session` null is a desktop app or a shared process. Together they add up to the totals, as long as there are at most 200; beyond that the longest idle ones are left out.

Coverage = `{"complete":bool, "problems":[sentences], "agents":n, "files":FileCollector.coverage(), "traffic":TrafficCollector.coverage(), "logs":[{"agent","project","session","calls","scanned"}], "limits":[sentences]}`. `problems` is why it is not complete; `limits` is what is never seen. `calls` is counted where the log is read, `scanned` where the calls are checked, so a backlog or a failed collector shows.

`location`: every row about a file has its full shown path, or null when not known. `path` stays relative to the project.

| `detail` field | on | value |
|---|---|---|
| `old_location` | changed: `renamed`, or a move known from the log | full shown path before the move; the key is missing on every other row |
| `size_before`, `size_after` | changed | bytes; missing when there was no file, `size_before` null when its size was not known |
| `bytes_sent` | read, sent | always null: no log gives the size of what was handed over. Show "not known" |
| `bytes_received` | read, sent | the key is never there |
| `bytes_sent`, `bytes_received` | traffic | payload bytes so far of this agent and endpoint; null where the system gives none (not Linux, no permission) |

**Outside the project folder.** Every `changed` row has `outside_project`:

| value | meaning |
|---|---|
| true / false | the file is outside / inside the project folder of the session that made the change. With no session named: true only if it is in no running session's project |
| null | that folder is not known; also on every row that is no change |

- The project folder is the one the session's log records, else the process's working folder. Links and `..` are followed on both sides, and `/work/app2` is not in `/work/app`. `coverage.projects` lists them: `[{"agent","session","folder"}]`, home as `~`, `folder` null when not known.
- `tone` is `warn` for a change outside that would be `ok`. Unexplained single files are `warn` or `bad` anywhere; a summed noise folder (caches, an agent's own logs) that nobody is named for stays `neutral` outside too. Temporary folders (`/tmp`, `/var/tmp`, `/dev/shm`, `$TMPDIR`) are outside too, without the warning.
- **`match: "log"` on a `changed` row: known from the agent's log only, not seen on disk.** Its `ts` is the log's time, it has no sizes, `detail.evidence` says so, and a folder's `path` ends in `/`. These rows exist only for files in no watched folder: a file tool's own file, and what a command names (`rm`, `mv`, `cp`, `install`, `ln`, `rsync`, `scp`, `tee`, `touch`, `truncate`, `chmod`, `chown`, `shred`, `dd`, `sed -i`, `perl -i`, `curl -o`, `wget -O`, `git rm`, `>` and `>>`, and the Windows forms).
- A call that failed or still runs gives no such row. Where a command line succeeded but the log does not prove that this part of it did (`a; b`), the file on disk must fit, and the evidence says it.
- `op` is `edited` when the log does not say whether the file is new; `detail.note` says that too.
- Such a file is then looked at once a second (the 200 newest, `coverage.files.outside`; not in temporary folders), so later changes of it are ordinary rows with sizes and a match. A change seen on disk and in the log is one row.

`location` is null on traffic rows, on most gap rows, and on read/sent rows whose file the shell works out (`$FILE`), whose folder is not known, or that stand for no file (commits, "3 more files").

Verdict (page), worst first: alert, coverage incomplete, unexplained changes, all matched, nothing yet.

Added while building the hub:
- **Joining rows to agents.** `/api/agents` rows have `sessions`: the session ids in that agent's log, newest first, at most 50 (empty without a log of its own; use the agent's `session_id` from `/api/ps` then). `Event.session` is one of them, character for character. It is null for desktop apps, for one process that serves several sessions, and for changes nobody is named for.
- **Before the start.** Calls that had ended before the hub started are checked (they count in `calls` and `scanned`) but give no rows and no totals.
- **Ids.** They only grow, also when the hub is made again. `started` then differs: drop all rows. An `after` from another hub gets `missed`.
- **Lifetime.** Nothing runs until a page asks for `/api/live` or `/api/stream`. With no client for 5 minutes the hub stops; the next request makes a new one.
- **Errors.** 503 with `{"error": text}`: no live data, or more than 16 streams are open.
- **Broken part.** A collector that fails is named in `problems`, its part of the coverage keeps its shape with zeros, and a `gap` row (`hub:gap:<part>`) says so; the row turns `neutral` when it works again.
- **Held rows.** 5,000 changed/read rows and 5,000 others. `missed` in `/api/live` = rows dropped so far.

Cost measured 2027-01-02 on this machine: see the pull request.
