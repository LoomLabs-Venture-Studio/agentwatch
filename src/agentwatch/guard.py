r"""Command guard: the coach hook asks the user before a catastrophic call.

Runs on Claude Code's PreToolUse, before the loop breaker. A match returns a
fixed reason; coach turns it into `"permissionDecision": "ask"`, so Claude
Code shows the user a permission prompt. A false positive costs one click.

Bash commands are read twice under one clock, and either reading asking asks
(check_command): the #222 reading below, and a new one that also decodes
`$'...'` (`\n`, `\xHH`, `\NNN`, `\uHHHH`, ...), reads `$"..."` as `"..."`, checks
`sh <(X)` / `sh < <(X)` as `X | bash`, and keeps `#` as code mid-word (`a##b`)
and inside `(( ))` / `$(( ))` whose `))` closes on the same line, an
`a[...]=` assignment subscript and an extglob group (`@( )`) closed on the same
line. Since #228 a third reading (the new one, run when the command has a `[` or
`+=`) also reads any `name[...]` at a command's start up to its `]` (quotes, `$`
and `#` inside: `a[$i #x]=1`; without a `]` it and every later one are ordinary
words) and skips `a[...]=x` / `x+=1` prefixes like `VAR=x`. A fourth reading
(the new one, run when a redirection follows a `)` or is glued to an operator)
splits `)<<<` and keeps a subshell with redirections on its pipeline
(`(echo X) 2>/dev/null | bash`). The new readings ask when a comment with a quote
or substitution sits inside a `((`, `$((` or extglob group still
open from an earlier line (bash may read that `#` as code), checks a
here-string, heredoc or `<(...)` on a group or loop end (`{ bash; } <<< X`,
`( sh ) < <(X)`, `(bash)<<<X`, `done < <(X)`, `env -S 'bash -s' < <(X)`) or an
`exec` with only redirections (also after `VAR=`, `command`, `-a NAME`, `{fd}<<<`:
`exec < <(X); bash`) as a script when the command names a shell anywhere, and both readings decode
`echo` escapes (unless the last of -e/-E is -E; zsh and dash decode them by
default), unwrap `env -S` / `--split-string` (`\c` ends it; 3 levels, deeper
asks), take
`gxargs` as xargs, skip the value of a shell's long option (`bash --rcfile F`)
and match any shell name (bash5, bash-5.2, ksh93, mksh, yash, ...; fish -C
runs its script too). Each reading uses bash's quoting rules (_Scan): comments
(`#` at a word start, up to the newline) and `\<newline>`
continuations are removed, and the commands bash runs inside
`$(...)`, backticks, `<(...)` and `>(...)` are checked on their own, also
inside double quotes, `${...}` and unquoted heredocs (not inside single
quotes). The rest is split with shlex into simple commands (on `;`, `&&`, `||`,
`|`, `&`, newlines, `(`, `)`, backticks and `$(`), leading `sudo`, `env`,
`VAR=value`, `timeout N`, `nohup`, `setsid`, `builtin`, `wsl [-d X] [-e]`, ...,
`coproc [NAME]`, `function NAME` and shell keywords (`if`, `do`, `{`, `!`, ...)
are skipped, so a function body is checked as commands (a definition that only
holds a guarded command asks too), and `bash/sh/zsh -c '<script>'`,
`script -c '<cmd>'`, `eval ...`, `cmd /c|//c|/k ...` (also glued `/c"..."`),
`powershell/pwsh` (-c, -Command or a prefix from -com, or bare args) and
`xargs CMD` (CMD plus the items it reads when the guard knows them: echo or
printf output, here-strings, heredocs; `-I` replaces per line, `-0`/`-d` read
records; over _XARGS_MAX chars of input asks) are checked
recursively, as are scripts a shell or `. /dev/stdin` reads on stdin
(heredocs, here-strings, what `echo` and `printf` print: `%b`, `%c`, `.N`, `*`,
`\c`); `sh -c "$(curl ...)"`, `bash <(curl ...)`, `source <(wget ...)`, curl,
wget or a decoder (`base64 -d`, `xxd`, `openssl`, `gunzip`, `tr`, ...) piped
into a shell that reads stdin (not `-n` without `-i`), and a decoder inside `$( )` or
backticks run as a script or command count as pipe to shell. Program
names are lowercased, without `.exe` and directory (`/` or backslash). Nesting
deeper than 3 (wrappers or substitutions) gets the raw patterns. A check that
runs past _BUDGET_S (1 s) asks, as does an error in the guard itself. Not caught:
`powershell -EncodedCommand`
(not decoded), `wsl --shell-type X`, `script --command=...`, `curl | cmd` or
`| powershell`, scripts passed through variables, aliases, function calls,
traps, positional parameters or array subscripts (`x=...; sh -c "$x"`,
`$x -rf ~`, `alias`, `trap '...' EXIT`, `sh -c '$1 ...' _ rm`,
`x='a[$(...)]'`, PS4, BASH_ENV), a program name built at run time (`$(echo rm)`,
`${x:-rm}`), xargs items the guard cannot see (`find / | xargs rm -rf`,
`xargs -a FILE`), stdin scripts other programs print (`cat x.sh | bash`,
`python -c ... | sh`), `$'...'` in a command that cannot be parsed,
unquoted backslash program
paths (shlex eats them), cmd's `^` escape (`g^it`), PowerShell syntax inside
-Command (`& {...}`, `iex`, cmdlets other than those below; the
PowerShell tool is not guarded either), and quote-split words (`r''m`) inside
commands over MAX_PARSE chars. Arguments of any other program are not inspected, so
`echo "rm -rf /"` or `git commit -m "rm -rf /"` pass. When the command cannot
be parsed (unbalanced quotes or substitutions), the raw string is also matched
against DESTRUCTIVE_PATTERNS. Commands over
MAX_PARSE chars are split on `;`, `&&`, `||` and newlines first; each piece up
to _SMALL chars that names a guarded program or path is checked as above,
longer pieces get the raw patterns on their first _PIECE chars and, when nothing
else asked, on the whole piece (#278). When nothing else asked, a long command
with `\<newline>` continuations is also checked that way with every one removed
(bash joins them before it splits; removing those bash keeps, in single quotes
or a quoted heredoc, only asks more: the command as written was checked too,
#285). Then each long piece (also a joined one) gets the full check on windows
of it: blank runs collapsed, _CONTEXT chars each side of each _RELEVANT token,
cut at word and quote boundaries, after the first words of the command running
there (#286, _Windows); a window that cannot be cut, or windows that do not fit
the clock, ask. Last, each long command is split again where bash splits it
(quotes, substitutions, escapes, comments and heredoc bodies read, _QuotedSplit),
and each piece that split joins gets the same checks (#295: `bash -c 'cd /tmp;
rm -fr ~'` after a long prefix). A command over _COMMAND_MAX (2 MiB) asks unread
(#284).

A window misses a flag or operand further than _CONTEXT from the risky word (`rm -fr
<3,000 files> ~`, `git push origin <3,000 refs> -f`, `curl x <1,500 headers> | sh`).
So, when nothing else asked, each such pipeline that names one of _FAR_PROGS gets the
full check in short form, without the words that cannot change it (#296,
_far_pipelines, _shorten). Not caught in commands over MAX_PARSE chars: the same
inside quotes (`sh -c '<far>'`, `eval '<far>'`, `xargs ... <<< '<far>'`), a newline
after the `|`, other programs (`mv <files> ~ /tmp`, `mkfs`), and a pipeline whose
short form is still over MAX_PARSE (thousands of `$(...)` operands). One pipeline of about
1 MB or more may not fit the clock, and asks.

A recursive delete (`rd /s`, `del /s`, `Remove-Item -Recurse` and its aliases, `rm
-r`) of a whole Windows drive, of Users, Windows (or a folder directly in it, except
_WIN_TEMP), Program Files or ProgramData on it, or of a home (`C:\Users\<name>`,
`%USERPROFILE%`) asks, as do `format C:` and `Format-Volume` (#359, _wipes,
_drive_target). Paths are read by their shape, so the answer is the same on any OS;
`rm` also reads `/c`, `/mnt/c` and `/cygdrive/c`. Backslashes are read as cmd and
PowerShell read them (_win_read). -WhatIf passes. Not caught: a delete without /s or
-Recurse (`del C:\*.*`: only the files directly in the root), `cd /d C:\ && rd /s /q
.`, cmd's `for`, `if exist`, `@`, `call` and `start`, a pipeline into Remove-Item,
`%HOMEDRIVE%%HOMEPATH%`, folders in a home (AppData), `rm -rf {/c,/d}`, `/mnt/*`,
`C:/U*`, `find /mnt/c -delete`, `chmod -R 777 /c`, `\\host\C$`, 8.3 names
(`PROGRA~1`), `robocopy /mir`, `diskpart`; and in commands over MAX_PARSE chars,
backslash paths and rd, del, erase, ri.

The guard also asks before it is turned off: `agentwatch guard off` or
`agentguard guard off` (directly or through python -m / uvx / pipx / npx /
xargs), and Write/Edit or a Bash `>`, `tee`, `cp`/`mv` onto the settings file
(coach.guard_path()). It asks the same way ("controls") before the agent changes
agentwatch's other controls (_control, is_state_path): `budget off`, `budget
set`, `notify on|off` (any args: `on` replaces the settings) and `hook` (none of
them with -h/--help anywhere; `guard off --help` still asks, as on develop),
also through those launchers, the wrappers chronic, poetry|hatch|pdm|uv run,
`watch` (its words as an sh -c script), `parallel CMD ::: ARGS` and `find
-exec|-execdir|-ok` (each command they run is checked in full, _wrapped), any
path to the binary (`.venv/bin/agentwatch`), or a program name built at run time
(`$(which agentwatch)`, a backtick, `$x`) when the command names agentwatch or
agentguard anywhere. It asks on Write/Edit/MultiEdit/NotebookEdit of, or a Bash
write to or delete of, agentwatch's state: user_state_dir() (guard, budget,
notify, the state-dir pointer, the coach state files), state_dir()
(`$CLAUDE_PLUGIN_DATA/coach`) and the suppression files
(`<config>/agentwatch/ignore.toml`: `$XDG_CONFIG_HOME`, `~/.config`, `%APPDATA%`;
`<project>/.agentwatch/ignore.toml`). Paths are matched case-insensitively as
written and normalised: any path ending in `agentwatch/coach` or
`agentwatch/ignore.toml`, under `plugins/data/agentwatch*/coach`, or under the
protected dirs (_roots: the hook's own resolved dirs and those the variables
below give). A leading `~`, `$HOME`, `$XDG_CACHE_HOME`, `$XDG_CONFIG_HOME`,
`$LOCALAPPDATA`, `$APPDATA` or `$CLAUDE_PLUGIN_DATA` (also `${X}`, `%X%`,
`$env:X`) is read from the hook's own environment (unset: its default under
home), a relative path against the payload's cwd. A glob counts when it could
match a protected file (fnmatch per segment, `*` not matching a leading dot, as
bash). Bash writes are redirections (`>`, `>>`, `>|`, `&>`, `&>>`), `rm`,
`unlink`, `rmdir`, `shred`, `mv`, `tee`, `truncate`, `chmod`, `chown`,
`chgrp`, `cp`/`install`/`ln`/`rsync` onto one (last operand or -t DIR), `sed
-i`, `dd of=`, `find DIR -delete` or `-exec` of a writer, and Windows `del`,
`erase`, `rd /s`, `Remove-Item`, `Set-Content`, `Add-Content`, `Out-File`,
`Clear-Content`, `New-Item`, `Copy-Item`, `Move-Item`, `copy`, `move`,
`xcopy`, `robocopy` (also with unquoted backslash paths, read with Windows
quoting: _win_raw). A delete or copy also counts on the dir holding one
(`.agentwatch`, `~/.config/agentwatch`, `~/.cache/agentwatch`,
`$CLAUDE_PLUGIN_DATA`); a recursive delete (`rm -r`, `rd /s`, `Remove-Item`,
`find -delete`) or a move also on any dir above one (`rm -rf ~/.cache`). Any
dir whose path ends in `agentwatch/coach` counts (`mv src/agentwatch/coach x`
asks: a deliberate over-ask, as for the guard file). These newer asks (and
`guard off` through a built name or a new writer) are given only when nothing
else asks (_defer), so a command that asked before keeps its reason. An operand
that cannot name a protected path (no `agentwatch`, `.cache`, `.config`, `$`,
`~`, glob char, ... and relative to a cwd away from them) is not read (_HOT).
Unparsed text that names agentwatch and holds `budget off|set`, `notify on|off`
or an `agentwatch/coach` or `agentwatch/ignore.toml` path asks too
(_CONTROL_RAW). Round 3: words are brace-expanded before the control and
state-path checks (_brace_alts; over 64 alternatives or 3 nesting levels asks);
a word built at run time as agentwatch's subcommand or after guard/budget/notify
asks, as does `notify --webhook` (_control_words); the raw command, quotes and
heredocs included, asks when an agentwatch word is followed by a control change
(_launch_raw: `systemd-run`, `tmux new '...'`, `at`, `screen`, `ssh`, `crontab`;
prose that names one asks too); and any program not in _STATE_READERS asks when
an operand (or an `--opt=VALUE` value) is a state path (_state_operands: `touch`,
`sponge`, `gawk -i inplace`, `vim -es`, `scp`, `rename`, `setfacl`, `chattr`,
`perl -i`, ...). Reads stay allowed (`cat`, `ls`, `jq`, `grep`, Read, Grep,
`budget status`). Not caught: writes by any other language (`python -c
"open(p, 'w')"`, `node -e`, a script file), and by programs whose output path is
an option glued to other text the guard does not read (`curl -o`, `wget -O`,
`tar -C` / `tar -x` into a parent, `unzip -d`, `git checkout` / `git restore` of
a tracked copy), `ls >& FILE` and
other redirection forms shlex splits differently (`>&FILE`), a `cd` into the
state dir followed by a relative path in the same command, a path or program name
built from variables the command does not show or set mid-path (`$AW budget off`
with AW set elsewhere, `${d}watch/coach`, `/x/$USER/...`), aliases and shell
functions defined earlier, an agentwatch imported as a library (`python -c "from
agentwatch.cli import main; ..."`), `hook` through a built program name,
symlinks made elsewhere that point into the state dir, Windows backslash paths
in commands over MAX_PARSE chars, Claude Code's own settings (hooks, plugins:
`claude plugin disable`, an `env` entry) and uninstalling agentwatch. The guard
is a seatbelt, not a sandbox.

Secrets files (secret_label: .env, SSH private keys, cloud and registry
credentials, *.pem / *.key; a path is read as written and normalised, so
`~/.ssh/./id_rsa`, `.ssh//id_rsa` and `.ssh/x/../id_rsa` ask) ask on: Read of
one; Bash `cat`, `less`, `more`, `head`, `tail`, `cp`, `scp` or `bat` of one, a
`<` redirect from one, and a curl
upload of one (`-d @`, `-F x=@`, `-T`); and a Grep with output_mode "content"
(or any value but "files_with_matches" / "count") whose `path` is one or whose
`glob` names one (`.env*`, `*.pem`, `{.env,.env.local}`, `id_*` under a `path` of
`~/.ssh`; split on spaces and on commas outside braces, as Claude Code
documents it, then brace-expanded. A glob with a backslash (ripgrep's escape)
or an unbalanced brace (ripgrep ignores a stray one), and a `path` with a
backslash outside Windows, ask unchecked, as does a glob over _GLOB_MAX chars,
_GLOB_ALTS_MAX patterns or _GLOB_BRACKETS_MAX `[`, or a file-name pattern
over _GLOB_SEG_MAX chars, asks unchecked). Not caught:
any other program reading one through Bash (`grep KEY .env`, `base64 .env`,
`sed -n p .env`, `python -c "print(open('.env').read())"`); a Grep in
files_with_matches or count mode (no line is printed, but each call still tells
whether a pattern matched: a one-bit-per-call oracle, allowed as a search); a
Grep over a directory with no glob or a glob of only wildcards (`path: .`,
`glob: "*"`; only a key-file directory such as `~/.ssh` asks then; a glob of
a dot and then only wildcards, `.*`, `.?*`, `.[!.]*`, names every dotfile and
asks like `.e?v`); a
glob that names a secrets file only through a pattern neither secret_label
nor _GREP_NAMES matches (`[.]env.staging`); the Glob and
LS tools (names only); and NotebookRead or MCP tools.

Stdlib only and imported on every PreToolUse: keep it cheap. It lives
outside `agentwatch.parser`, whose package __init__ imports the watchers
(~180 ms). Patterns that read command text are linear-time (Sprint 49):
compile_linear (agentwatch._regex, stdlib; google-re2 only when installed and
only for texts of SMALL_TEXT chars or more, imported on first use), or plain
`re` when the pattern is linear there by its shape (each listed with its reason
in tests/test_regex_no_raw_patterns.py GUARD_EXEMPT, each timed on 1 MB).
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
import threading
import time
from bisect import bisect_right
from itertools import accumulate, islice

from agentwatch._regex import compile_linear

# compile_linear's `re` fallback window bound (no RE2): texts up to 4 * _BOUND
# (1 MiB) are one window, i.e. plain `re`; longer texts (a whole command before
# _check_long cuts it, printf output a shell reads) are windowed. The window only
# guarantees matches up to _BOUND chars long, so this bound is given only to
# searched patterns whose matches are at most a few chars (13 at most): exact on
# a text of any length. Each is linear on `re` by its shape and timed on 1 MB
# (tests/test_regex_timing.py); test_regex_guard pins the width rule. A searched
# pattern whose match has no length limit is split=True (_FALLBACK) or plain
# `re` (_GUARD_RAW, _GROUP_REDIR).
_BOUND = 1 << 18

# Raw-string patterns for destructive commands. Shared with
# detectors.security.privilege.DangerousCommandDetector (its first entries),
# and the guard's fallback when a command cannot be tokenized.
DESTRUCTIVE_PATTERNS = [
    r"rm\s+-rf\s+[/~]",
    r"rm\s+-rf\s+\*",
    r"rm\s+-rf\s+\.",
    r">\s*/dev/sd[a-z]",  # Overwrite disk
    r"mkfs\.",
    r"dd\s+if=.+of=/dev",
]
# split: `dd\s+if=.+of=/dev` is quadratic on `re`; split, it runs as one attempt
# per line on the fallback, exact at any length (agentwatch._regex).
_FALLBACK = compile_linear("|".join(DESTRUCTIVE_PATTERNS), re.IGNORECASE, split=True)
# `:(){ :|:& };:` and renamed variants, spaces allowed (shlex garbles it). The
# lookbehind keeps it linear: without it a long word backtracks quadratically.
# Plain `re` (GUARD_EXEMPT): RE2 cannot take the backreference, and the windowed
# fallback could miss a bomb spread over long whitespace.
_FORK_BOMB = re.compile(
    r"(?<![\w:])(\w+|:)\s*\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1")
# shlex and `dd\s+if=.+of=` are quadratic on long tokens, so longer commands are
# checked piece by piece (see check_command).
MAX_PARSE = 20_000
_SMALL = 2_000
_PIECE = 500
# The longest piece _whole_pieces scans; a longer one asks ("too_long") unread.
# The clock is read only between pieces, so one scan must fit the 1 s budget:
# 2 MiB takes at most ~0.27 s on the `re` fallback (worst of near-miss inputs,
# 2026-12-05), leaving room for a 3x slower machine. Past it a single piece
# could run into coach's watchdog, which fails open.
_WHOLE_MAX = 2 << 20
# Plain `re` (GUARD_EXEMPT): tokens of 1-2 chars, split over the whole command
# before the first _tick (one match object per token on RE2 is ~10x slower).
_SPLIT = re.compile(r"&&|\|\||[;\n]")
# #284: the longest command check_command reads; a longer one asks ("too_long")
# before any pass over it. The passes over the whole command (_FORK_BOMB, _SPLIT,
# _group_redir, _NEW_SYNTAX, the #285 joined copy) took at most 0.53 s together
# on 2 MiB on the `re` fallback (dense `()\<newline>`; `;`, newlines, `) ` 0.22-
# 0.41 s; 2026-12-06), the longest of them without a clock read 0.28 s (split of
# 2 MiB of newlines). The clock is read between them, so on a 3x slower machine a
# check at the cap ends by ~1 s + 0.85 s, clear of coach's 4 s watchdog (which
# fails open); at 4 MiB that gap would be ~2 s. Not below _WHOLE_MAX (a piece is
# never longer than its command).
_COMMAND_MAX = _WHOLE_MAX
# A piece without any of these cannot match a rule: skip its (~30 us) parse.
_RELEVANT = compile_linear(r"rm|git|mkfs|dd|chmod|curl|wget|/dev/|\.env|\.ssh|\.aws|netrc"
                       r"|npmrc|pypirc|\.docker|\.kube|\.pem|\.key|agentwatch|agentguard"
                       r"|\$['\"]|base(?:32|64|nc)|xxd|uudecode|openssl|z(?:std)?cat|unzstd"
                       r"|gunzip|gzip|bunzip2|bzcat|unxz|xzcat|unlzma|lzcat",
                       re.IGNORECASE, bound=_BOUND)
# ponytail: wall-clock cap on one check; past it the guard asks instead of
# finishing. Raise it (under coach.BUDGET_S) if real commands hit it.
_BUDGET_S = 1.0
# #286 windows: the text kept on each side of a _RELEVANT token (blank runs
# collapsed), one window's length (tokens within it share it), and the most of
# a command's first words (or of a long word's head) kept when the window
# starts later. A window stays far under MAX_PARSE, so it is parsed in full.
_CONTEXT = 1_000
_REGION = 12_000
_HEAD = 200
# Where a command starts inside a piece (`;`, `&&`, `||` and newlines split it).
_STARTS = "|&()`"
_TOKEN_MAX = 16  # longer than any _RELEVANT match ("agentguard")
# _RELEVANT is searched in slices of this many chars, the clock read between
# them: on the `re` fallback it takes ~0.37 s per MB (2026-12-10).
_SCAN = 1 << 16
# A redirection glued to an operator (`)<<<`, `;<`) or after a subshell's `)`
# (`) 2>/dev/null`), also across `\<newline>` continuations (_group_redir): the
# fourth reading runs only then. Linear: \s* then one char. Plain `re`
# (GUARD_EXEMPT): it reads whole commands, and its `[ \t]*` match has no length
# limit, so a window could cut it.
_GROUP_REDIR = re.compile(r"[;&|(]<|\)[ \t]*(?:\d+|\{\w+\})?[<>]")
# What the new reading reads differently: comments, $'...', $"...", <(...).
_NEW_SYNTAX = compile_linear(r"#|\$['\"]|<\(", bound=_BOUND)
# re2_form: `$` (end, or before a final newline) as RE2 takes it at the end.
_HOME_RE = compile_linear(r"(?:~|\$HOME|\$\{HOME\})(?=/|$)",
                          re2_form=r"(?:~|\$HOME|\$\{HOME\})(?=/|\n?\Z)")
_DISK = compile_linear(r"/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|disk\d)")
_HARMLESS_DEV = ("/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
# Any shell name, also versioned or renamed builds: bash5, bash-5.2, ksh93, mksh,
# rbash, yash, tcsh, zsh-5.9 (_is_shell). Linear: no nested quantifiers.
_SHELL_RE = compile_linear(r"(?:(?:r?ba|da|z|k|mk|pdk|lk|ok|ya?|a|po|t?c|o|bo|hu)?sh|fish)"
                           r"(?:[-_]?\d+(?:\.\d+)*)?")
# Group and loop ends: a stdin redirection after one feeds every command inside.
_CLOSERS = {"}", "done", "fi", "esac"}
# bash/zsh long options that take no value; any other `--opt` is read as taking
# the next word, so a value (`--rcfile /dev/null`) is never mistaken for a script file.
_SHELL_LONG = {"login", "noediting", "noprofile", "norc", "posix", "protected", "restricted",
               "verbose", "version", "help", "debugger", "dump-strings", "dump-po-strings",
               "pretty-print", "interactive", "no-rcs", "no-globalrcs", "private", "features"}
# Prefix programs and their options that take a value. timeout also takes a duration.
_PREFIXES = {"sudo": {"-u", "-g", "-C", "-h", "-p"}, "doas": {"-u", "-C"},
             "env": {"-u", "-C"}, "nice": {"-n"}, "ionice": {"-c", "-n", "-p"},
             "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-s", "-k"}, "command": set(),
             "exec": set(), "nohup": set(), "time": set(), "busybox": set(),
             "builtin": set(), "setsid": set(),
             "wsl": {"-d", "--distribution", "-u", "--user", "--cd"}}
# Shell keywords and grouping words before a command; fi/done/esac/} stand alone.
_KEYWORDS = {"{", "}", "!", "if", "then", "elif", "else", "do", "while", "until",
             "fi", "done", "esac"}
# `coproc NAME <compound command>`: the NAME is skipped only before one of these.
_COMPOUND = {"{", "while", "until", "if", "for", "case", "select", "[[", "(("}
# Their output piped into a shell is a script nobody read (like curl | sh).
_DOWNLOADERS = {"curl", "wget"}
_DECODERS = {"base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gzip", "gunzip",
             "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat", "lzma", "unlzma",
             "lzcat", "zstd", "unzstd", "zstdcat", "rev", "tr"}
_STDIN = {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
_SEPARATORS = set(";&|()`\n")
_OPS = set(";&|()")
_REDIR = compile_linear(r"[<>]{1,3}[&|]?|&>{1,2}")  # shlex tokens of a redirection operator
_PIPES = ("|", "|&")
_READERS = {"cat", "less", "more", "head", "tail", "cp", "scp", "bat"}
# The guard's settings file is always <user_state_dir>/agentwatch/coach/guard
# (coach.guard_path()); matching the tail also catches ~, $HOME and %VAR% spellings.
_GUARD_FILE = "/agentwatch/coach/guard"
_AW_NAMES = {"agentwatch", "agentwatch-monitor", "agentwatch.cli", "agentguard"}
_LAUNCHERS = compile_linear(r"python[\d.]*w?|py|uvx?|pipx|g?xargs|npx")
_XARGS = {"xargs", "gxargs"}  # gxargs: GNU xargs as Homebrew installs it
_AW_NAME_END = compile_linear(r"[@=<>\[]")  # where a package spec's name ends
_AW_RAW = compile_linear(r"agent(?:watch|guard)", re.IGNORECASE, bound=_BOUND)
# Plain `re` (GUARD_EXEMPT): its `\s+` / `[/\\]+` match has no length limit, so
# a fallback window could cut it (a guard-off bypass without RE2); each run is
# followed by a char it cannot match, so it is linear on `re`.
_GUARD_RAW = re.compile(r"\bguard\s+off\b|agentwatch[/\\]+coach[/\\]+guard\b", re.IGNORECASE)
# The other agentwatch controls in unparsed text: `budget off|set`, `notify on|off`,
# a path into agentwatch's state dir. Plain `re` (GUARD_EXEMPT), like _GUARD_RAW:
# its `\s+` / `[/\\]+` runs have no length limit, each followed by a char they
# cannot match, so it is linear on `re`. No leading `\b`: it would cost 3x (re
# then tries every offset). Searched only when the text holds budget, not(ify),
# coach or ignore (_control_raw): one more pass over a long piece costs ~0.1 s per 2 MB.
_CONTROL_RAW = re.compile(r"budget\s+(?:off|set)\b|notify\s+o(?:n|ff)\b"
                          r"|agentwatch[/\\]+(?:coach\b|ignore\.toml)", re.IGNORECASE)
# agentwatch subcommands that change its own controls (after `guard off`, which
# keeps its own reason): `budget off|set`, `notify on|off` (`on` replaces the
# settings: it can drop a webhook or events). `hook` (run by hand, it reads a
# payload from stdin and writes the hook's state) asks unless it only prints help.
_CONTROL_VERBS = {"budget": ("off", "set"), "notify": ("on", "off")}
_HELP = {"-h", "--help"}
# Programs that write or delete their operands (_state_writes). Deleting the
# budget or notify file turns that control off, as does an unreadable one.
_DELETERS = {"rm", "unlink", "rmdir", "shred", "mv"}
_WRITERS = {"tee", "truncate", "chmod", "chown", "chgrp"}
_COPIERS = {"cp", "install", "ln", "rsync"}  # the last operand (or -t DIR)
_FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
# Options that take a value, for the wrappers (_wrapped): uv/poetry/pdm/hatch
# run and GNU parallel. An unlisted one is read as a switch.
_RUN_VALUED = {"--with", "--with-editable", "--with-requirements", "--python", "-p",
               "--project", "--directory", "--package", "--extra", "--group", "--env-file",
               "--index", "--default-index", "--only-group", "-w", "-C", "--from", "-e",
               "--env"}
_PARALLEL_VALUED = {"-j", "--jobs", "-S", "--sshlogin", "-a", "--arg-file", "--delay",
                    "--timeout", "-N", "-n", "-L", "--colsep", "-C", "--joblog", "--results",
                    "--tmpdir", "-d", "--delimiter", "-E", "-I", "--max-args"}
# Windows deleters and writers (_win_targets): cmd builtins and PowerShell
# cmdlets with their aliases (lowercase, as _prog gives them).
_CMD_PROGS = {"del", "erase", "rd", "rmdir", "copy", "move", "xcopy", "robocopy"}
_WIN_DELETERS = {"del", "erase", "rd", "remove-item", "ri"}
_WIN_COPIERS = {"copy", "xcopy", "robocopy", "copy-item", "cpi", "move", "move-item", "mi"}
_WIN_PROGS = _WIN_DELETERS | _WIN_COPIERS | {
    "set-content", "add-content", "ac", "out-file", "clear-content", "clc", "new-item", "ni"}
_PS_SWITCHES = {"recurse", "force", "r", "confirm", "whatif", "nonewline", "append",
                "noclobber", "passthru", "container", "verbose"}
# #359: what deletes a tree (_wipes). `/s` or -Recurse makes one of the Windows
# deleters (also PowerShell's aliases) recursive.
_WIPERS = _WIN_DELETERS | {"rm", "rmdir"}
_FORMATTERS = {"format", "format.com", "format-volume"}
_SYSTEM_DIRS = {"users", "windows", "program files", "program files (x86)", "programdata"}
_WIN_TREE = compile_linear(r"/{1,2}(?:[a-z]/)*s(?:/[a-z])*|-r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?"
                           r"(?::\$?true)?", re.IGNORECASE)
_WIN_KEPT = ("\\`", "\\$", '\\"', "'\\''")  # bash escapes _win_read keeps
_WIN_LEAD = tuple("/\\~$%'\"")  # how a path _drive_target reads starts, or `X:`
# Directly under Windows, often emptied; any other folder there asks (System32).
_WIN_TEMP = {"temp", "prefetch", "logs", "softwaredistribution"}
# %X% and $env:X as every Windows host sets them (read the same on any OS); a
# home is any C:/Users/<name>.
_WIN_VARS = {"userprofile": "c:/users/me", "home": "c:/users/me", "systemdrive": "c:",
             "homedrive": "c:", "systemroot": "c:/windows", "windir": "c:/windows",
             "programfiles": "c:/program files", "programfiles(x86)": "c:/program files (x86)",
             "programdata": "c:/programdata", "allusersprofile": "c:/programdata"}
# _win_read runs only with both: a deleter's name, and a backslash after a drive,
# a variable or `~`, or alone (the current drive's root).
_WIN_NAME = compile_linear(r"\b(?:rm|rmdir|rd|del|erase|ri|remove-item|format)\b",
                           re.IGNORECASE, bound=_BOUND)
_WIN_PATH = compile_linear(r"[A-Za-z][:}]\\|[%~]\\|:\w{1,30}\\|\$home\\|[ '\"]\\[ *'\"\n;&|]",
                           re.IGNORECASE, bound=_BOUND)
# #296, a long pipeline's short form (_far_pieces, _shorten). What ends a command,
# and the redirections that hold one of those chars.
_CUTS = frozenset(";\n" + _STARTS)
_AMP_REDIRS = (">&", "<&", "&>", ">|")
_REDIR_CHARS = frozenset("<>")
# Before a command's program: prefixes and keywords, xargs, and git (its program
# here is the subcommand).
_LEAD = _KEYWORDS | _XARGS | set(_PREFIXES) | {"git"}
_UNQUOTE = str.maketrans("", "", "'\"\\")
_HARD = _CUTS | _REDIR_CHARS | frozenset("~$*?.%:+'\"\\")  # a word without them: see _plain
_OPEN_MODES = ("777", "0777", "a+rwx")  # chmod's modes (_check_argv)
# The programs a far operand or flag matters to, looked up among a text's words
# (_names_far): a set, not a regex, which took most of this check's time.
_FAR_PROGS = {p.encode() for p in (
    {"rm", "git", "chmod", "agentwatch", "agentguard"} | _DOWNLOADERS | _DECODERS | _XARGS)}
_NOT_WORD = bytes.maketrans(b"\t\n;&|()<>`{}=/.,:-_$?", b" " * 21)
# Where a pipeline may end, in text with its quotes blanked out; an escape, `$(`,
# `>&` and `|&` are matched first and end nothing. Plain `re` (GUARD_EXEMPT): 1-2
# chars, one match each.
_PIPE_ENDS = re.compile(r"\\.|[$<>]\(|[<>|]&|&>|[()`;\n&#]")
# PowerShell options that take a value: matched as a prefix of the long name,
# plus the aliases that are not prefixes.
_PS_VALUE = ("windowstyle", "version", "workingdirectory", "outputformat", "inputformat",
             "configurationname", "configurationfile", "psconsolefile", "settingsfile",
             "custompipename")
_PS_ALIASES = {"wd", "of", "if"}
# Plain `re` (GUARD_EXEMPT): matched at many offsets of one command (_Scan.code),
# no backtracking (each run is followed by a char it cannot match).
_ASSIGN_WORD = re.compile(r"[A-Za-z_]\w*\+?=")
_SUB_OPEN = re.compile(r"[A-Za-z_]\w*\[")
_FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
               "NotebookEdit": "notebook_path"}

REASONS = {
    "rm_root": "agentwatch: this command deletes the whole filesystem. Allow it?",
    "rm_home": "agentwatch: this command deletes your home directory. Allow it?",
    "rm_cwd": "agentwatch: this command deletes everything in the current or "
              "parent directory. Allow it?",
    "drive": "agentwatch: this command deletes a whole drive or a system folder. Allow it?",
    "push_force": "agentwatch: this command force-pushes and can overwrite remote "
                  "history (--force-with-lease is safer). Allow it?",
    "reset_hard": "agentwatch: git reset --hard discards uncommitted changes. Allow it?",
    "clean": "agentwatch: git clean -fd deletes untracked files and directories. Allow it?",
    "disk": "agentwatch: this command overwrites or formats a disk. Allow it?",
    "pipe_shell": "agentwatch: this command runs a downloaded script without "
                  "review (pipe to shell). Allow it?",
    "chmod": "agentwatch: this command makes every file world-writable. Allow it?",
    "fork_bomb": "agentwatch: this command is a fork bomb. Allow it?",
    "destructive": "agentwatch: this command looks destructive. Allow it?",
    "too_long": "agentwatch: this command is too long to check. Allow it?",
    "unchecked": "agentwatch: the guard could not check this command. Allow it?",
    "secret": "agentwatch: this reads a file that may hold secrets ({}). Allow it?",
    "guard_off": "agentwatch: this turns off the agentwatch command guard. Allow it?",
    "controls": "agentwatch: this changes agentwatch's own safety settings (spend caps, "
                "alerts, finding suppressions or its state files). Allow it?",
}


def secret_label(path: str) -> str | None:
    """A fixed label when *path* names a secrets file, else None. Read as
    written and normalised (`~/.ssh/./id_rsa`, `.ssh//id_rsa`, `.ssh/x/../id_rsa`):
    either naming one counts, so normalising never turns an ask into an allow."""
    p = path.replace("\\", "/")
    label = _secret_label(p)
    if label is None and p and (n := posixpath.normpath(p)) != p:
        label = _secret_label(n)
    return label


def _secret_label(path: str) -> str | None:
    p = path.rstrip("/").lower()
    name = p.rsplit("/", 1)[-1]
    if name == ".env" or (name.startswith(".env.")
                          and name[5:] not in ("example", "sample", "template")):
        return ".env file"
    if "/" in p and p.rsplit("/", 2)[-2] == ".ssh" and name.startswith("id_") \
            and not name.endswith(".pub"):
        return "SSH private key"
    if p.endswith(".aws/credentials"):
        return "AWS credentials"
    if name in (".netrc", "_netrc", ".npmrc", ".pypirc"):
        return name
    if p.endswith(".docker/config.json"):
        return "Docker credentials"
    if p.endswith(".kube/config"):
        return "Kubernetes config"
    if name.endswith((".pem", ".key")):
        return "private key"
    return None


def is_guard_file(path: str) -> bool:
    """True when *path* is the guard's settings file (case-insensitive)."""
    p = posixpath.normpath(path.replace("\\", "/")).lower()
    return ("/" + p).endswith(_GUARD_FILE)


# The hook's own files: user_state_dir() (guard, budget, notify, the state-dir
# pointer; also the coach state when CLAUDE_PLUGIN_DATA is unset) is always
# <cache root>/agentwatch/coach, and the plugin's state_dir() is
# $CLAUDE_PLUGIN_DATA/coach, <config dir>/plugins/data/agentwatch-<marketplace>/coach.
_STATE_TAIL = "/agentwatch/coach/"
_APP_DIRS = ("/.cache/agentwatch", "/appdata/local/agentwatch")
# The suppression files (suppress.py: user_file(), project_file()), which can
# hide any finding: <config>/agentwatch/ignore.toml and <project>/.agentwatch/
# ignore.toml. A delete or copy also counts on the dir holding one. Any
# `<dir>/agentwatch/ignore.toml` counts (a command can point XDG_CONFIG_HOME
# anywhere), except under a test-fixture dir (_FIXTURE_DIRS; round-3 L3: `rm
# tests/fixtures/agentwatch/ignore.toml` asked); `.agentwatch/ignore.toml` and the
# hook's own config roots (_roots) always count.
_IGNORE_TAILS = ("/agentwatch/ignore.toml", "/.agentwatch/ignore.toml")
_FIXTURE_DIRS = {"tests", "test", "fixtures", "testdata", "__fixtures__"}
_IGNORE_DIRS = ("/.agentwatch", "/.config/agentwatch", "/appdata/roaming/agentwatch")
# Variables a path may start with ($X, ${X}, %X%, $env:X; case-insensitive),
# read from the hook's own environment; unset (or a relative XDG value) -> the
# default under home. "" = home itself. CLAUDE_PLUGIN_DATA has no default.
_VAR_DEFAULTS = {"home": "", "userprofile": "", "xdg_cache_home": ".cache",
                 "xdg_config_home": ".config", "localappdata": "AppData/Local",
                 "appdata": "AppData/Roaming", "claude_plugin_data": None}
# The files the hook keeps in a state dir (coach state files are <key>.json).
_STATE_FILES = ("guard", "budget", "notify", "state-dir")
_GLOB_CHARS = "*?["
# An operand holding none of these (and not absolute, and not relative to a cwd
# near the protected dirs) cannot name them: not checked (rm a a a ..., #M2 perf).
_HOT = ("agentwatch", ".cache", ".config", "appdata", "coach", "ignore", "plugin",
        "$", "%", "~", "*", "?", "[", "..")
# Distinct glob forms matched per outermost check; more ask "unchecked" (T1).
_GLOB_OPS_MAX = 256


class _State(threading.local):
    """What one check_command call keeps while it runs. Per thread (#287):
    `agentwatch visual` checks commands from several request threads at once.
    threading.local runs __init__ once in each thread that uses it."""

    def __init__(self) -> None:
        self.cwd: str | None = None  # the hook payload's cwd, set by check() for one call
        # The reading in progress (see check_command): develop's #222 one; the
        # third (`name[...]` read up to its `]`); the fourth (`)<<<` split,
        # redirections after `)`).
        self.legacy = self.subscripts = self.split_ops = False
        self.win = False  # in _win_read: a `/` may have been a backslash
        self.reset()

    def reset(self) -> None:
        """Before and after each outermost check_command."""
        self.deadline: float | None = None  # set while a check runs
        self.top: str | None = None  # the outermost command
        self.top_aw: bool | None = None  # whether it names agentwatch (_names_agentwatch)
        self.deferred: str | None = None  # the first deferred REASONS key (_defer)
        self.wiped: str | None = None  # the first REASONS key of _wipes (#359)
        self.roots_cache: list[tuple[str, str]] | None = None  # _roots()
        self.cwd_hot: bool | None = None  # cwd is near a protected dir (_hot_cwd)
        # T1: each distinct Bash operand's state verdict (_state_operand), and the
        # distinct glob forms is_state_path matched (_GLOB_OPS_MAX).
        self.state_cache: dict[tuple[str, bool, bool], bool] = {}
        self.glob_seen: set[tuple[str, bool, bool]] = set()
        self.long: dict[str, None] = {}  # long pieces whose head passed (_check_long)
        # Each long command's unique pieces, None for a fork bomb (_long_pieces;
        # the readings each re-ran the split), and the long commands with a
        # `\<newline>` whose joined copy _continued_pieces checks after every
        # reading allowed (#285), with their depth.
        self.pieces: dict[str, list[str] | None] = {}
        self.continued: dict[str, int] = {}
        # #286: the long pieces (over _SMALL chars, of commands over MAX_PARSE,
        # also joined ones) with their depth, whose windows _near_risky checks last.
        self.windowed: dict[str, int] = {}
        # #295: the long commands _check_long saw (with their depth), split again
        # where their quoting says (_QuotedSplit) by _quoted_pieces, last of all.
        self.quoted: dict[str, int] = {}
        # #296: the short forms of the long pipelines in those pieces, with their
        # depth (_far_pieces), checked when nothing else asked.
        self.far: dict[str, int] = {}


_st = _State()


def _home() -> str:
    return os.path.expanduser("~").replace("\\", "/").rstrip("/")


def _var(name: str) -> str | None:
    """The value of a path variable (lowercase *name*) as the hook sees it, with
    its default when unset; None for an unknown or unset-without-default one."""
    if name not in _VAR_DEFAULTS:
        return None
    env = next((v for k, v in os.environ.items() if k.lower() == name), None) \
        if os.name == "nt" else os.environ.get(name.upper())
    if name.startswith("xdg_") and env and not os.path.isabs(env):
        env = None  # the XDG spec: a relative value is invalid
    if env:
        return env.replace("\\", "/").rstrip("/") or "/"
    default = _VAR_DEFAULTS[name]
    if default is None:
        return None
    return _home() + ("/" + default if default else "")


def _lead_var(p: str) -> tuple[str, str] | None:
    """(lowercase name, rest) when *p* starts with $X, ${X}, %X% or $env:X."""
    low = p.lower()
    if low.startswith("${"):
        end = p.find("}")
        return (low[2:end], p[end + 1:]) if end > 2 else None
    if low.startswith("%"):
        end = p.find("%", 1)
        return (low[1:end], p[end + 1:]) if end > 1 else None
    start = 5 if low.startswith("$env:") else 1 if low.startswith("$") else 0
    if not start:
        return None
    end = start
    while end < len(p) and (p[end].isalnum() or p[end] == "_"):
        end += 1
    return (low[start:end], p[end:]) if end > start else None


def _norm(p: str) -> str:
    """Lowercase, `/`, normalised, with a leading `/` (a drive stays: /c:/...)."""
    return "/" + posixpath.normpath(p.lower()).strip("/")


def _roots() -> list[tuple[str, str]]:
    """The protected dirs as (normalised path, kind): "state" (everything in it:
    the hook's settings and state files) or "config" (its ignore.toml). Read once
    per outermost check (_st.roots_cache)."""
    if _st.roots_cache is not None:
        return _st.roots_cache
    from agentwatch import coach  # lazy: stdlib only, already loaded by the hook

    out: list[tuple[str, str]] = []
    dirs = []
    for fn in (coach.user_state_dir, coach.state_dir):
        try:
            dirs.append((str(fn()).replace("\\", "/"), "state"))
        except Exception:  # an unset home, a bad env value: the tails still match
            pass
    for name, sub, kind in (("xdg_cache_home", "agentwatch/coach", "state"),
                            ("localappdata", "agentwatch/coach", "state"),
                            ("claude_plugin_data", "coach", "state"),
                            ("xdg_config_home", "agentwatch", "config"),
                            ("appdata", "agentwatch", "config")):
        try:
            if (base := _var(name)) is not None:
                dirs.append((base + "/" + sub, kind))
        except Exception:
            pass
    for d, kind in dirs:
        item = (_norm(d), kind)
        if item[0] != "/" and item not in out:
            out.append(item)
    if _st.deadline is not None:  # inside a check_command: kept until it ends
        _st.roots_cache = out
    return out


def _absolute(path: str, cwd: str | None) -> str | None:
    """*path* with a leading variable or `~` read and made absolute against *cwd*
    (`/` form, case kept); None when it starts with an unset variable."""
    p = path.replace("\\", "/")
    if p == "~" or p.startswith("~/"):
        p = _home() + p[1:]
    elif (lead := _lead_var(p)) is not None and lead[0] in _VAR_DEFAULTS:
        base = _var(lead[0])
        if base is None:
            return None
        p = base + lead[1]
    if not _is_abs(p) and cwd:
        p = cwd.replace("\\", "/").rstrip("/") + "/" + p
    return p


def _is_abs(p: str) -> bool:
    return p.startswith("/") or (len(p) > 1 and p[1] == ":")


def _plugin_state(form: str, delete: bool) -> bool:
    """*form* (lowercase, `/`) is in <...>/plugins/data/agentwatch*/coach, or with
    *delete* is that plugin data dir itself."""
    parts = form.split("/")
    for k in range(2, len(parts)):
        if parts[k - 2] == "plugins" and parts[k - 1] == "data" \
                and parts[k].startswith("agentwatch"):
            if (k + 1 < len(parts) and parts[k + 1] == "coach") or (
                    delete and k == len(parts) - 1):
                return True
    return False


def _segs(ps: list[str], xs: list[str]) -> bool:
    """Path segments *xs* match glob segments *ps* (`**`: any number of them);
    `*` and `?` do not match a leading dot, as bash's globs."""
    if not ps:
        return not xs
    if ps[0] == "**":
        return any(_segs(ps[1:], xs[i:]) for i in range(len(xs) + 1))
    if not xs or (xs[0].startswith(".") and not ps[0].startswith(".")
                  and ps[0][:1] in _GLOB_CHARS):
        return False
    return fnmatch.fnmatchcase(xs[0], ps[0]) and _segs(ps[1:], xs[1:])


def _glob_hits(pattern: str, delete: bool, tree: bool) -> bool:
    """A glob that could match a protected file or dir: one of its state files,
    any file directly in a state dir, a config dir's ignore.toml, and with
    *delete* the dir holding one, with *tree* any ancestor. Too complex to
    match (many `**`, long or bracket-heavy segments) counts as a match.
    (*delete* alone adds no dirs: a non-recursive delete of a dir fails.)"""
    ps = pattern.strip("/").split("/")
    if pattern.count("**") > 4 or pattern.count("[") > _GLOB_BRACKETS_MAX \
            or any(len(s) > _GLOB_SEG_MAX for s in ps):
        return True
    names = []
    for d, kind in _roots():
        files = [d + "/" + f for f in _STATE_FILES] + [d + "/x.json"] if kind == "state" \
            else [d + "/ignore.toml"]
        names += files
        if kind == "state" and len(ps) > 1 and _segs(ps[:-1], d.strip("/").split("/")):
            return True  # a glob over the files in a state dir
        if tree:  # a non-recursive delete of a dir changes nothing
            names.append(d)
            up = posixpath.dirname(d)
            while up != "/" and (tree or up == posixpath.dirname(d)):
                names.append(up)
                up = posixpath.dirname(up)
    return any(_segs(ps, n.strip("/").split("/")) for n in names)


def _hot_cwd(cwd: str | None) -> bool:
    """Relative operands must be checked: *cwd* is in, at or above a protected
    dir, or names one (cached per outermost check)."""
    if _st.cwd_hot is not None and _st.deadline is not None:
        return _st.cwd_hot
    hot = False
    if cwd:
        c = _norm(cwd.replace("\\", "/"))
        hot = any(t in c + "/" for t in ("/agentwatch/", "/.agentwatch/", "/coach/")) or any(
            d == c or d.startswith(c + "/") or c.startswith(d + "/") for d, _ in _roots())
    if _st.deadline is not None:
        _st.cwd_hot = hot
    return hot


def is_state_path(path: str, delete: bool = False, cwd: str | None = None,
                  tree: bool = False) -> bool:
    """*path* is in agentwatch's own state (the guard, budget and notify settings,
    the state-dir pointer, the coach state files, the suppression files
    ignore.toml; case-insensitive). A leading `~`, $HOME, $XDG_CACHE_HOME,
    $XDG_CONFIG_HOME, $LOCALAPPDATA, $APPDATA, $CLAUDE_PLUGIN_DATA (also ${X},
    %X%, $env:X) is read from the hook's environment, a relative path against
    *cwd*. *delete*: also the dir holding one (`rm -rf ~/.cache/agentwatch`);
    *tree* (a recursive delete or a move): also any dir above one (`rm -rf
    ~/.cache`). A glob counts when it could match one (_glob_hits). Read as
    written and normalised: either counts."""
    if not isinstance(path, str) or not path:
        return False
    cwd = cwd if cwd is not None else _st.cwd
    low = path.lower()
    if not any(t in low for t in _HOT) and not _is_abs(path) and not _hot_cwd(cwd):
        return False  # cannot name a protected path: the cheap common case
    if low.startswith("/dev/"):  # > /dev/null: never state
        return False
    p = _absolute(path, cwd)
    if p is None:  # $CLAUDE_PLUGIN_DATA unset here: read the rest literally
        lead = _lead_var(path.replace("\\", "/"))
        rest = "/" + (lead[1] if lead else "").strip("/")
        rest = _norm(rest)
        if (delete or tree) and rest == "/":
            return True
        if any(c in rest for c in _GLOB_CHARS):
            ps = rest.strip("/").split("/")
            return _segs(ps, ["coach"]) or _segs(ps[:-1], ["coach"])
        return rest == "/coach" or rest.startswith("/coach/")
    for form in dict.fromkeys(("/" + p.lower().strip("/"), _norm(p))):
        if any(c in form for c in _GLOB_CHARS):
            if _st.deadline is not None and (form, delete, tree) not in _st.glob_seen:
                if len(_st.glob_seen) >= _GLOB_OPS_MAX:  # T1: too many to match in time
                    _defer("unchecked")
                    return True
                _st.glob_seen.add((form, delete, tree))
            if _glob_hits(form, delete, tree):
                return True
        if _STATE_TAIL in form + "/" or _plugin_state(form, delete):
            return True
        if (form.endswith(_IGNORE_TAILS) and (form.endswith(_IGNORE_TAILS[1]) or not (
                _FIXTURE_DIRS.intersection(form.split("/")[:-2])))) or (
                (delete or tree) and form.endswith(_IGNORE_DIRS + _APP_DIRS)):
            return True
        for d, kind in _roots():
            inner = d if kind == "state" else d + "/ignore.toml"
            if form == inner or form.startswith(inner + "/"):
                return True
            if delete and form != "/" and (
                    form == d or (kind == "state" and form == posixpath.dirname(d))):
                return True
            if tree and form != "/" and inner.startswith(form + "/"):
                return True
    return False


# Bash brace expansion (round-3 G1): `{a,b}` and `{x..y[..n]}`, bounded. Past
# a bound the word is not expanded and the caller asks (_brace_over).
_BRACE_ALTS_MAX = 64  # alternatives per word
_BRACE_DEPTH = 3  # nested brace expressions
_BRACE_WORD_MAX = 4096  # chars of a word
_BRACE_OPEN_MAX = 64  # `{` in a word
# `1..5`, `01..10..2`, `a..e`: a sequence expression's body. Linear: no nesting.
_BRACE_SEQ = compile_linear(r"(-?[0-9]{1,6}|[A-Za-z])\.\.(-?[0-9]{1,6}|[A-Za-z])"
                            r"(?:\.\.(-?[0-9]{1,6}))?")
# A word too complex to expand counts only when it could name agentwatch's
# state: one of these in it with the braces and commas taken out, or a `~`.
_BRACE_HINTS = ("agent", "coach", "ignore", "plugin", ".cache", ".config", "appdata")


def _brace_seq(m) -> list[str] | None:
    """The words of a sequence expression (_BRACE_SEQ match), None past the bound."""
    a, b, step = m.group(1), m.group(2), abs(int(m.group(3) or 1)) or 1
    if a.lstrip("-").isdigit() != b.lstrip("-").isdigit():
        return []  # `{1..a}`: not a sequence (bash leaves it as written)
    if a.lstrip("-").isdigit():
        x, y = int(a), int(b)
        if abs(y - x) // step + 1 > _BRACE_ALTS_MAX:
            return None
        width = max(len(a), len(b)) if (a.lstrip("-")[:1] == "0" and len(a.lstrip("-")) > 1) \
            or (b.lstrip("-")[:1] == "0" and len(b.lstrip("-")) > 1) else 0
        nums = range(x, y + 1, step) if y >= x else range(x, y - 1, -step)
        return [str(n).zfill(width) if n >= 0 else "-" + str(-n).zfill(width - 1)
                for n in nums]
    x, y = ord(a), ord(b)
    if abs(y - x) // step + 1 > _BRACE_ALTS_MAX:
        return None
    return [chr(c) for c in (range(x, y + 1, step) if y >= x else range(x, y - 1, -step))]


def _brace_alts(word: str, depth: int = 0) -> list[str] | None:
    """The words bash's brace expansion makes of *word* (`co{ach,x}` -> coach,
    cox; `{off,}` -> off and an empty word, which bash drops; `${HOME}` is not
    one), or None past _BRACE_ALTS_MAX words, _BRACE_DEPTH nesting levels,
    _BRACE_WORD_MAX chars or _BRACE_OPEN_MAX braces. Quoting is gone by now
    (shlex), so a quoted brace is expanded too: that only asks more."""
    if "{" not in word:
        return [word]
    if depth > _BRACE_DEPTH or len(word) > _BRACE_WORD_MAX \
            or word.count("{") > _BRACE_OPEN_MAX:
        return None
    i = 0
    while (i := word.find("{", i)) >= 0:
        if i and word[i - 1] == "$":  # ${VAR}: a parameter
            close = word.find("}", i)
            if close < 0:
                break
            i = close + 1
            continue
        level, commas, j = 0, [], -1
        for k in range(i, len(word)):
            ch = word[k]
            if ch == "{":
                level += 1
            elif ch == "}":
                level -= 1
                if level == 0:
                    j = k
                    break
            elif ch == "," and level == 1:
                commas.append(k)
        if j < 0:  # never closed: this `{` is a plain char
            i += 1
            continue
        if commas:
            parts = [word[a + 1:b] for a, b in zip([i] + commas, commas + [j])]
        elif m := _BRACE_SEQ.fullmatch(word, i + 1, j):
            parts = _brace_seq(m)
            if parts is None:
                return None
            if not parts:
                i += 1
                continue
        else:  # `{x}`, `{}`: plain chars
            i += 1
            continue
        tails = _brace_alts(word[j + 1:], depth)
        if tails is None:
            return None
        out: list[str] = []
        for part in parts:
            alts = _brace_alts(part, depth + 1)
            if alts is None:
                return None
            for alt in alts:
                for tail in tails:
                    out.append(word[:i] + alt + tail)
                    if len(out) > _BRACE_ALTS_MAX:
                        return None
        return out
    return [word]


def _brace_over(word: str) -> bool:
    """A word too complex to expand (_brace_alts gave None) could name agentwatch's
    state: one of _BRACE_HINTS in it once its braces and commas are taken out, or a `~`."""
    flat = word.lower().replace("{", "").replace("}", "").replace(",", "")
    return "~" in word or any(h in flat for h in _BRACE_HINTS)


def _state_operand(path: str, delete: bool = False, tree: bool = False) -> bool:
    """is_state_path for a Bash operand: brace-expanded first (G1: `co{ach,x}`;
    too complex to expand: _brace_over), cached per outermost check (T1)."""
    key = (path, delete, tree)
    hit = _st.state_cache.get(key)
    if hit is not None:
        return hit
    if "{" in path:
        alts = _brace_alts(path)
        hit = _brace_over(path) if alts is None else any(
            is_state_path(a, delete, tree=tree) for a in dict.fromkeys(alts) if a)
    else:
        hit = is_state_path(path, delete, tree=tree)
    if _st.deadline is not None:
        _st.state_cache[key] = hit
    return hit


# Round-3 G4: a program not listed here (and not one _state_writes reads
# precisely) that gets a state path as an operand asks: `touch`, `sponge`,
# `gawk -i inplace`, `vim -es`, `rename`, `setfacl`, `chattr`, `perl -i`, ...
# These only read their operands (grep, rg: no output path option); jq unless
# -i / --in-place; `python -m json.tool`; agentwatch's own `... status`. echo
# and printf print theirs (a redirection is checked on its own).
_STATE_READERS = {"cat", "less", "more", "head", "tail", "bat", "ls", "stat", "file", "wc",
                  "grep", "egrep", "fgrep", "rg", "diff", "cmp", "md5sum", "sha1sum",
                  "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "b2sum",
                  "cksum", "test", "[", "[[", "realpath", "readlink", "echo", "printf",
                  "basename", "dirname", "cd", "pushd", "mkdir",
                  # Shell words, not programs: `for d in ~/.cache/agentwatch; do ...`.
                  "for", "select", "case"}
# A program name G4 reads (letters, digits, `_.+-`): `-`, `sys.argv[1]`,
# `JSONC /*,` are text from a script body read as a command, not programs.
_PROG_NAME = compile_linear(r"\w[\w.+-]*")
# A G4 glob operand counts only with one of these in it: a bare `**` or
# `*.py` of an unknown program is read from `/` without a cwd and would match
# every state file.
_GLOB_HINTS = tuple(h for h in _HOT if h not in _GLOB_CHARS and h != "..")
# Programs whose state-path operands _state_writes already reads by position
# (cp's sources are reads; its last operand, a write, is checked there). ln is
# not one: a link to a state file from elsewhere is a later write path.
_STATE_PRECISE = _DELETERS | _WRITERS | (_COPIERS - {"ln"}) | {"sed", "dd", "find", "rd"} \
    | _WIN_PROGS


def _state_reader(prog: str, args: list[str]) -> bool:
    """*prog* with *args* only reads its operands (_STATE_READERS)."""
    if prog in _STATE_READERS or not _PROG_NAME.fullmatch(prog) or args[:1] == ["="]:
        return True  # a reader, or not a command (`x = [...]` in a script body)
    if prog == "jq":
        return not any(a in ("-i", "--in-place") for a in args)
    if prog.startswith("python") and args[:2] == ["-m", "json.tool"]:
        return True
    return _aw_name(prog) in _AW_NAMES and "status" in args


def _state_operands(args: list[str]) -> None:
    """G4: each operand of a program that is not a known reader, and the value
    of an `--opt=VALUE` / `name=VALUE` word, that names agentwatch's state (or a
    dir holding it): deferred "controls" ("guard_off" for the guard file). A
    word with a newline, or with a blank and no path-like start (a message), is
    not a path operand."""
    targets = []
    for a in args:
        if "\n" in a or (" " in a and not (_is_abs(a) or a[:1] in "~$%./")):
            continue
        words = [a]
        if "=" in a and (a.startswith("-") or _ASSIGN_WORD.match(a)):
            words.append(a.split("=", 1)[1])
        for w in words:
            if not any(c in w for c in _GLOB_CHARS) or any(h in w.lower() for h in _GLOB_HINTS):
                targets.append((w, True, False))
    _check_targets(targets)


def _prog(word: str) -> str:
    r"""Program name: the lowercased basename without .exe (`C:\...\CMD.exe` -> cmd)."""
    word = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return word.removesuffix(".exe")


def _is_shell(prog: str) -> bool:
    """*prog* (from _prog) names a shell: sh, bash, bash5, ksh93, mksh, ..."""
    return prog in _SHELLS or _SHELL_RE.fullmatch(prog) is not None


# Plain `re` (GUARD_EXEMPT): one char class run, one match object per word.
_SHELL_WORD = re.compile(r"[^\s;&|()<>`'\"{}=]+")


def _mentions_shell(text: str) -> bool:
    """A shell name (or /dev/stdin, for `. /dev/stdin`) appears as a word in *text*."""
    return any(_is_shell(_prog(m.group())) or m.group() in _STDIN
               for m in _SHELL_WORD.finditer(text))


class _UnsureError(Exception):
    """The guard cannot tell how bash reads the command: check_command asks."""


_ENV_LONG_VALUE = ("unset", "chdir")  # env long options that take a value
_ENV_S = compile_linear(r"-[0iv]*S(.*)", re.DOTALL)  # -S / -vS / -0iS, glued value
# Plain `re` (GUARD_EXEMPT): 2-char tokens, one match per backslash of the value.
_ENV_ESC = re.compile(r"\\(.)", re.DOTALL)
_ENV_SEP = re.compile(r"\\(?:[_tnvfr]|(\\))")


def _env_split(argv: list[str]) -> list[str] | None:
    """argv with `env -S STRING` / `--split-string=STRING` replaced by the words
    env splits STRING into (`env -S 'rm -rf ~'` -> env rm -rf ~); None without one."""
    for k, w in enumerate(argv):
        if "env" in w.lower() and _prog(w) == "env" and (
                split := _env_split_at(argv, k + 1)) is not None:
            return split
    return None


def _env_split_at(argv: list[str], j: int) -> list[str] | None:
    """_env_split for the env options that start at argv[j]."""
    while j < len(argv) and argv[j].startswith("-") and argv[j] != "--":
        a = argv[j]
        name, eq, val = a[2:].partition("=")
        if a.startswith("--") and name and "split-string".startswith(name):
            after = j + 1 if eq else j + 2
            val = val if eq else (argv[j + 1] if j + 1 < len(argv) else "")
        elif m := _ENV_S.fullmatch(a):
            after = j + 1 if m.group(1) else j + 2
            val = m.group(1) or (argv[j + 1] if j + 1 < len(argv) else "")
        else:
            j += 2 if a in ("-u", "-C") or (
                a.startswith("--") and not eq and name in _ENV_LONG_VALUE) else 1
            continue
        # env's own escapes: \_ \t \n are separators (or spaces), \c ends the
        # string; the rest as shlex reads them.
        for esc in _ENV_ESC.finditer(val):
            if esc.group(1) == "c":
                val = val[:esc.start()]
                break
        val = _ENV_SEP.sub(lambda e: e.group(0) if e.group(1) else " ", val)
        try:
            words = shlex.split(val)
        except ValueError:
            words = val.split()
        return argv[:j] + words + argv[after:]
    return None


def _rest(args: list[str], depth: int) -> str | None:
    """cmd /c and powershell -Command run the rest of the line."""
    if not args:
        return None
    return check_command(args[0] if len(args) == 1 else shlex.join(args), depth + 1)


# ponytail: cmd ^ escapes and PowerShell syntax inside -Command (& {...}, iex,
# cmdlets) are not parsed; only commands they name as plain words are checked.
# Upgrade: strip ^ for cmd and guard cmdlets / the PowerShell tool.
_CMD_RUN = compile_linear(r"/{1,2}[ckr]", re.IGNORECASE)


def _cmd(args: list[str], depth: int) -> str | None:
    """cmd /c, //c (Git Bash), /k, /r, also glued: /c"..."."""
    for i, a in enumerate(args):
        if m := _CMD_RUN.match(a):
            glued = a[m.end():]
            return _rest(([glued] if glued else []) + args[i + 1:], depth)
    return None


def _powershell(args: list[str], depth: int) -> str | None:
    """powershell/pwsh -c|-Command (or a prefix from -com), or bare args: 5.1
    runs them as a command (pwsh 7 as -File; asked the same). -File and
    -EncodedCommand return None."""
    i = 0
    while i < len(args):
        if not args[i].startswith(("-", "/")):
            return _rest(args[i:], depth)
        o = args[i].lstrip("-/").lower()
        if o == "c" or (len(o) >= 3 and "command".startswith(o)):
            return _rest(args[i + 1:], depth)
        if o in ("ex", "ep") or (len(o) > 1 and "executionpolicy".startswith(o)) or (
                o in _PS_ALIASES or (o and any(n.startswith(o) for n in _PS_VALUE))):
            i += 2
        elif o.startswith("e") or (o and "file".startswith(o)):
            return None  # -EncodedCommand (not decoded) or a script file
        else:
            i += 1  # a switch: -NoProfile, -NoLogo, -NonInteractive, ...
    return None


def _aw_name(word: str) -> str:
    """*word* as an agentwatch program name: basename, lowercase, no .exe, cut
    where a package spec's name ends (`agentwatch-monitor==0.2` -> agentwatch-monitor)."""
    word = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return _AW_NAME_END.split(word.removesuffix(".exe"), maxsplit=1)[0]


# agentwatch's group options that take a value (`-t ascii budget off`).
_AW_VALUED = {"-t", "--theme"}
# Subcommands whose next words can change a control (_control_words).
_AW_CONTROL_SUBS = {"guard", "budget", "notify", "hook"}


def _dynamic(word: str) -> bool:
    """A word bash builds at run time: `$x`, `$(...)`, a backtick, or `_` (what
    _Scan's skeleton puts in place of a substitution)."""
    return "$" in word or "`" in word or word == "_"


def _control_words(args: list[str], built: bool = True) -> str | None:
    """The REASONS key for agentwatch's words after its program name, read the
    round-3 way (G1, G2): `guard off` ("guard_off"), `budget off|set`, `notify
    on|off|--webhook`, `hook`, or a word built at run time as the subcommand or
    after a control subcommand (`budget $(echo off)`) -> "controls". -h/--help
    anywhere: None (`guard off --help` asks elsewhere, as on develop). *built*:
    False after a program name built at run time (`$x ...`: maybe not agentwatch
    at all), where only literal control words count."""
    if _HELP & set(args):
        return None
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _AW_VALUED else 1
    rest = args[i:]
    if not rest:
        return None
    sub, after = rest[0], rest[1:]
    dynamic = built and any(_dynamic(a) for a in after if not a.startswith("-"))
    if built and _dynamic(sub):
        return "controls"
    if sub not in _AW_CONTROL_SUBS:
        return None
    if sub == "guard":
        return "guard_off" if "off" in after else ("controls" if dynamic else None)
    if (sub == "hook" and built) or dynamic:
        return "controls"
    if sub == "notify" and any(a == "--webhook" or a.startswith("--webhook=") for a in after):
        return "controls"
    verbs = _CONTROL_VERBS.get(sub, ())
    return "controls" if any(a in verbs for a in after) else None


def _expand_words(args: list[str]) -> list[str] | None:
    """*args* brace-expanded word by word, empty words dropped as bash drops
    them (`{off,}` -> off); None past the bounds (_brace_alts)."""
    out: list[str] = []
    for a in args:
        alts = _brace_alts(a)
        if alts is None:
            return None
        out += [x for x in alts if x]
    return out


def _control(argv: list[str]) -> str | None:
    """The REASONS key when argv runs an agentwatch control change: `guard off`
    ("guard_off"), `budget off|set`, `notify on|off` or `hook` without -h/--help
    ("controls"); `agentwatch|agentguard` by any path, also via python -m, uv/uvx,
    pipx, npx and xargs. A program name built at run time (`$(which agentwatch)`,
    a backtick, `$x`) counts for guard/budget/notify when the command names
    agentwatch or agentguard anywhere. Only develop's `guard off` returns its key;
    every newer ask is deferred (_defer) and None returned. Round 3: the words
    are also read brace-expanded (G1: `guard {off,}`, `{budget,} off`; too
    complex to expand asks) and a word built at run time as the subcommand or
    after a control one asks (G2: `budget $(echo off)`), as does `notify
    --webhook` (_control_words)."""
    name = _aw_name
    args = argv[1:]
    hook = True
    if name(argv[0]) not in _AW_NAMES:
        if _LAUNCHERS.fullmatch(name(argv[0])):
            at = next((i for i, a in enumerate(args) if name(a) in _AW_NAMES), None)
            if at is None:
                return None
            args = args[at + 1:]
        elif "$" in argv[0] or "`" in argv[0] or argv[0] == "_":  # `_`: _Scan's skeleton
            if not _names_agentwatch():
                return None
            hook = False
        else:
            return None
    if "guard" in args and "off" in args[args.index("guard") + 1:]:
        if hook:
            return "guard_off"
        return _defer("guard_off")
    if not _HELP & set(args):  # `budget off --help`: prints help, changes nothing
        for sub, verbs in _CONTROL_VERBS.items():
            if sub in args and any(v in verbs for v in args[args.index(sub) + 1:]):
                return _defer("controls")
        if hook and "hook" in args:
            return _defer("controls")
    words = _expand_words(args) if any("{" in a for a in args) else args
    if words is None:
        return _defer("controls")
    if key := _control_words(words, built=hook):
        _defer(key)
    return None


def _defer(key: str) -> None:
    """Note an ask added since develop (agentwatch's other controls, its state
    files, a built program name): check_command gives it only when nothing else
    asks, so every command develop asked about keeps develop's reason."""
    if _st.deferred is None:
        _st.deferred = key


def _names_agentwatch() -> bool:
    """The outermost command (check_command's) names agentwatch or agentguard."""
    if _st.top_aw is None:
        _st.top_aw = bool(_st.top and _AW_RAW.search(_st.top))
    return _st.top_aw


def _simple_commands(tokens: list[str]) -> list[tuple[list[str], str]]:
    """(argv, separator before it) per simple command."""
    out, argv, sep = [], [], ""
    for tok in tokens:
        if _st.split_ops and (k := tok.find("<")) > 0 and set(tok[:k]) <= _OPS \
                and set(tok[k:]) <= _OPS | {"<", ">"}:
            # `( bash )<<<'x'`: shlex glues `)<<<`; the new reading splits it.
            if argv:
                out.append((argv, sep))
            argv, sep = [tok[k:]], tok[:k]
            continue
        if tok and set(tok) <= _SEPARATORS | {"$"}:
            if argv:
                out.append((argv, sep))
            argv, sep = [], tok
        else:
            argv.append(tok)
    if argv:
        out.append((argv, sep))
    return out


def _assign_end(argv: list[str], i: int) -> int | None:
    """The index after the assignment that starts at argv[i] (`x=1`, `x+=1`,
    `a[1]=x`, or `a[$i` `#x]=1`: shlex splits a subscript on blanks), else None."""
    word = argv[i]
    if _ASSIGN_WORD.match(word):
        return i + 1
    if not _SUB_OPEN.match(word):
        return None
    for k in range(i, len(argv)):  # the word holding `]=` ends it; a bare `]`: not one
        if "]=" in argv[k] or "]+=" in argv[k]:
            return k + 1
        if "]" in argv[k]:
            return None
    return None


_FD_VAR = compile_linear(r"\{\w+\}")  # {fd}<<< X
_EXEC_OPTS = compile_linear(r"-[acl]+|--")


def _only_redirs(argv: list[str]) -> bool:
    """argv (after _strip_prefixes) is only redirections: `2 > x`, `< y`, `{fd}<<< z`."""
    i, n = 0, len(argv)
    while i < n:
        if _REDIR.fullmatch(argv[i]):
            i += 2
        elif i + 1 < n and _REDIR.fullmatch(argv[i + 1]) and (
                argv[i].isdigit() or _FD_VAR.fullmatch(argv[i])):
            i += 3
        else:
            return False
    return n > 0


def _bare_exec(argv: list[str]) -> bool:
    """`exec` with only redirections, also after VAR=x, `command`, `builtin` and
    with -a NAME / -c / -l: it changes the shell's own stdin (`exec <<< X; bash`)."""
    i, seen, n = 0, False, len(argv)
    while i < n:
        word = argv[i]
        if not seen and (j := _assign_end(argv, i)) is not None:
            i = j
        elif not seen and word in ("command", "builtin", "-p", "--"):
            i += 1
        elif not seen and word == "exec":
            seen, i = True, i + 1
            while i < n and _EXEC_OPTS.fullmatch(argv[i]):
                i += 2 if "a" in argv[i] else 1
                if argv[i - 1] == "--":
                    break
        elif _REDIR.fullmatch(word):
            i += 2
        elif i + 1 < n and _REDIR.fullmatch(argv[i + 1]) and (
                word.isdigit() or _FD_VAR.fullmatch(word)):
            i += 3  # 0<<< X, {fd}<<< X
        else:
            return False
    return seen


_ASSIGN_ANY = compile_linear(r"[A-Za-z_]\w*=.*", re.DOTALL)


def _strip_prefixes(argv: list[str], develop: bool | None = None) -> list[str]:
    """argv from the program on; leading redirections (`2>/dev/null rm ...`) are
    moved to the end, where _check_argv still sees them. *develop*: skip only
    `VAR=x` assignments, as develop did, not `x+=1` or `a[1]=x` (by default:
    in every reading but the subscript one, so develop's readings are unchanged)."""
    if develop is None:
        develop = not _st.subscripts
    i, redirs = 0, []
    while i < len(argv):
        word = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else ""
        if _REDIR.fullmatch(word) or (word.isdigit() and _REDIR.fullmatch(nxt)):
            j = i + (1 if _REDIR.fullmatch(word) else 2)
            redirs += argv[i:j + 1]
            i = j + 1
        elif develop and _ASSIGN_ANY.fullmatch(word):
            i += 1
        elif not develop and (j := _assign_end(argv, i)) is not None:  # x=1, a[1]=x, a[$i #x]=x
            i = j
        elif word in _KEYWORDS:
            i += 1
        elif word in ("function", "coproc"):  # function NAME { ...; }, coproc [NAME] cmd
            i += 1
            if (word == "function" and i < len(argv) and not _REDIR.fullmatch(argv[i])) or (
                    word == "coproc" and i + 1 < len(argv) and argv[i + 1] in _COMPOUND):
                i += 1  # the name (`function > /dev/sda` is a redirection, not a name)
        elif (prefix := _prog(word)) in _PREFIXES:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in _PREFIXES[prefix] else 1
            if prefix == "timeout":
                i += 1  # the duration
        else:
            break
    return argv[i:] + redirs


def _flags(args: list[str]) -> tuple[set[str], list[str]]:
    """Short flag letters plus long flags, and the operands."""
    flags, operands, done = set(), [], False
    for a in args:
        if done or not a.startswith("-") or a == "-":
            operands.append(a)
        elif a == "--":
            done = True
        elif a.startswith("--"):
            flags.add(a)
        else:
            flags.update(a[1:])
    return flags, operands


_SLASHES = re.compile("/+")  # Plain `re` (GUARD_EXEMPT): a class run, one match per run


def _target(op: str) -> str | None:
    """"root", "home" (home or above it) or "cwd" (. .. * and up) for an rm operand."""
    if not op:
        return None
    home = _HOME_RE.match(op)
    path = "/H" + op[home.end():] if home else op
    path = posixpath.normpath(_SLASHES.sub("/", path))
    while path.endswith("/*") or path.endswith("/.*"):
        path = path.rsplit("/", 1)[0] or "/"
    if home:
        return "home" if path in ("/", "/H") else None
    if path == "/":
        return "root"
    if path in ("*", ".*") or all(part == ".." for part in path.split("/")) or path == ".":
        return "cwd"
    return None


def _wipes(prog: str, args: list[str]) -> None:
    """#359: a recursive delete (cmd's del/rd /s, Remove-Item -Recurse and its
    aliases, rm -r) of a whole drive, a system folder or a user's home by its
    Windows path (_drive_target), or a format. Kept in _st.wiped, given only when
    no older rule asks. The same answer on any host OS."""
    if prog in _FORMATTERS:
        if prog == "format-volume" or any(
                a[1:2] == ":" and a[0].isalpha() and not a[2:].strip("/\\") for a in args):
            _st.wiped = _st.wiped or "disk"
        return
    if prog not in _WIPERS or _st.wiped:
        return
    if not (_flags(args)[0] & {"r", "R", "--recursive"} if prog == "rm"  # also -Recurse
            else any(a[0] in "/-" and _WIN_TREE.fullmatch(a) for a in args if a)):
        return
    # -WhatIf only prints. cmd's rd and del would read it as a name, and bash's
    # `rm -r` as options after an operand: with those it still asks.
    if any(a.lower() in ("-whatif", "-wi", "-whatif:$true") for a in args) and (
            prog in ("remove-item", "ri") or (prog == "rm" and any(
                a.lower().startswith("-rec") for a in args))):
        return
    for a in args:
        _tick()
        if a.startswith("-"):  # -Path:C:\\
            a = a.partition(":")[2]
        if a[-1:] == "}" and "{" not in a:
            a = a[:-1]
        for op in a.split(",") if "," in a else (a,):  # Remove-Item C:\\,D:\\
            if (op[1:2] == ":" or op[:1] in _WIN_LEAD) and (key := _drive_target(op, prog == "rm")):
                _st.wiped = key
                return


def _drive_target(op: str, rm: bool) -> str | None:
    """"drive" when *op* names a drive root or one of _SYSTEM_DIRS on it, "rm_home"
    for C:/Users/<name> (any slash, any case, `\\\\?\\`, a trailing `*` or `*.*`).
    With *rm* also /c, /mnt/c and /cygdrive/c; for a Windows program `/` alone is
    the current drive."""
    p = _SLASHES.sub("/", op.strip("'\"").replace("\\", "/").lower())
    if p.startswith(("/?/", "/./")):
        p = p[3:]
    if (p == "~" or p.startswith("~/")) and not rm:
        p = "$home" + p[1:]
    if p.startswith("${env:"):  # ${env:ProgramFiles(x86)}
        p = p.replace("${env:", "$env:").replace("}", "", 1)
        lead = (p[5:].split("/")[0], p[len(p.split("/")[0]):])
    else:
        lead = _lead_var(p)
    if lead:
        name, rest = lead
        if name not in _WIN_VARS or rest[:1] not in ("", "/") or (
                p[0] == "$" and name != "home" and not p.startswith("$env:")):
            return None
        p = _WIN_VARS[name] + rest
    if p[1:2] == ":" and p[0].isalpha():
        p = p[2:]
        if p and p[0] != "/":  # `C:x`: relative to C:'s current folder
            return None
    elif p[:1] != "/":
        return None
    elif rm:
        parts = posixpath.normpath(p).split("/")[1:]
        if parts[0] in ("mnt", "cygdrive"):
            del parts[0]
        if _st.win or not parts or len(parts[0]) != 1 or not parts[0].isalpha():
            return None
        p = "/".join(parts)[1:]
    parts = [x for x in posixpath.normpath("/" + p).split("/") if x]
    while parts and not parts[-1].strip("*.?"):
        parts.pop()
    if not parts or (len(parts) == 1 and parts[0] in _SYSTEM_DIRS) or (
            len(parts) == 2 and parts[0] == "windows" and parts[1] not in _WIN_TEMP
            and not any(c in parts[1] for c in "*?.")):
        return "drive"
    return "rm_home" if len(parts) == 2 and parts[0] == "users" else None


def _win_read(command: str) -> None:
    """#359: _wipes on *command* with its backslashes read as `/`, as cmd and
    PowerShell read them (bash eats unquoted ones, and `C:\\` before a blank or a
    quote cannot be parsed). Only _st.wiped is kept: every other rule reads the
    command as bash does. Not over MAX_PARSE chars, like _win_raw."""
    if "\\" not in command or len(command) > MAX_PARSE \
            or not _WIN_PATH.search(command + "\n") or not _WIN_NAME.search(command):
        return
    text = command.replace(":\\\n", ":/\n").replace("\\\n", "").replace("\\\\", "//")
    # What is left before one of these is bash's own escape (the pairs are gone):
    # it stays, so "\\`rd /s /q C:\\\\\\`" is still text and not a substitution.
    for k, esc in enumerate(_WIN_KEPT):
        text = text.replace(esc, chr(k))
    text = text.replace("\\", "/")
    for windows in (False, True):  # then `"C:\\"`: Windows quoting, if bash's fails
        kept = text
        for k, esc in enumerate(_WIN_KEPT):
            kept = kept.replace(chr(k), esc.replace("\\", "/") if windows and k > 1 else esc)
        try:
            shlex.split(kept)
            break
        except ValueError:
            pass
    deferred, _st.win = _st.deferred, True
    try:
        _check_command(kept, 0, False)
    except _UnsureError:
        pass
    finally:
        _st.deferred, _st.win = deferred, False


def _runs_stdin(prog: str, args: list[str]) -> bool:
    """A shell, or `source`/`.` of /dev/stdin: it runs what it reads on stdin."""
    return _is_shell(prog) or (prog in ("source", ".") and bool(args) and args[0] in _STDIN)


# A shell option word holding a letter: -i, -xi, -ic. Develop's `-[a-zA-Z]*i[a-zA-Z]*`
# with the letter left out of the first run, so a word cannot backtrack
# quadratically (2 s on a 20K word); same matches.
_OPT_I = compile_linear(r"-[a-hj-zA-Z]*i[a-zA-Z]*")
_OPT_N = compile_linear(r"-[a-mo-zA-Z]*n[a-zA-Z]*")
_OPT_S = compile_linear(r"-[a-rt-zA-Z]*s[a-zA-Z]*")
_OPT_C = compile_linear(r"-[abd-z]*c[a-z]*")


def _script_on_stdin(prog: str, args: list[str]) -> bool:
    """The shell reads its script from stdin: no -c and no script file (or -s, -).
    -n (syntax check only) counts only without -i: bash ignores -n when interactive."""
    if not _is_shell(prog):
        return True  # source /dev/stdin
    interactive = any(_OPT_I.fullmatch(a) for a in args)
    skip = False
    for a in args:
        if _OPT_N.fullmatch(a) and not interactive:
            return False  # -n: syntax check only
        if skip:
            skip = False
        elif a == "--":
            continue
        elif _OPT_C.fullmatch(a) or a == "--command":
            return False
        elif a in ("-o", "+o", "-O", "+O") or (
                a.startswith("--") and "=" not in a and a[2:] not in _SHELL_LONG):
            skip = True  # --rcfile FILE, --init-file FILE, an unknown --opt VALUE
        elif _OPT_S.fullmatch(a):
            return True
        elif not a.startswith(("-", "+")):
            return a in _STDIN
    return True


_XARGS_VALUE = "adEILnPs"  # short options with a value (also -e, -i, -l when glued)
_XARGS_LONG = {"arg-file", "delimiter", "max-args", "max-procs", "max-chars",
               "process-slot-var"}
_XARGS_LINES = 100
_XARGS_MAX = 100_000  # more input than this asks (too_long): shlex is slow on it


def _xargs(args: list[str], piped_from: set[str], depth: int, stdin: list[str]) -> str | None:
    """xargs runs its command with the items it reads (when the guard knows them:
    echo/printf, here-strings, heredocs) appended, or put in place of -I's string."""
    if depth > 3:
        return _raw(" ".join(args))
    i, replace, reads_stdin, delim = 0, None, True, None
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        a = args[i]
        i += 1
        if a == "--":
            break
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            if name == "replace":
                replace = val or "{}"
            elif name == "null":
                delim = ""
            elif name == "delimiter":
                delim = _decode(val or (args[i] if i < len(args) else ""), "fmt")[0][:1]
            elif name == "arg-file":
                reads_stdin = False
            if not eq and name in _XARGS_LONG:
                i += 1
            continue
        for j, o in enumerate(a[1:], 1):
            if o == "0":
                delim = ""
            if o in _XARGS_VALUE or o in "eil":
                val = a[j + 1:]
                if not val and o in _XARGS_VALUE:
                    val, i = (args[i] if i < len(args) else ""), i + 1
                if o in "Ii":
                    replace = val or "{}"
                elif o == "a":
                    reads_stdin = False
                elif o == "d":
                    delim = _decode(val, "fmt")[0][:1]
                break
    cmd = args[i:] or ["echo"]
    text = "\n".join(stdin) if reads_stdin else ""
    if len(text) > _XARGS_MAX:
        return REASONS["too_long"]
    if delim is not None:  # -0 / -d: records, not shell words
        items = [r for piece in (stdin if reads_stdin else [])
                 for r in piece.split(delim or "\0") if r]
    if replace is None:
        if delim is None:
            text = text.replace("\0", " ")
            try:
                items = shlex.split(text)
            except ValueError:
                items = text.split()
        argvs = [cmd + items]
    else:
        lines = items if delim is not None else [
            ln.strip(" \t") for ln in text.split("\n") if ln.strip()]
        lines = lines[:_XARGS_LINES]
        if sum(len(ln) for ln in lines) * sum(a.count(replace) for a in cmd) > _PRINTF_MAX:
            return REASONS["too_long"]
        argvs = [[a.replace(replace, ln) for a in cmd] for ln in lines] or [cmd]
    for inner in argvs:
        _tick()
        inner = _strip_prefixes(inner)
        if inner and _is_shell(_prog(inner[0])) and piped_from & (_DOWNLOADERS | _DECODERS):
            return REASONS["pipe_shell"]
        if reason := _check_argv(inner, piped_from, depth + 1):
            return reason
    return None


def _check_argv(argv: list[str], piped_from: set[str], depth: int,
                stdin: list[str] | None = None) -> str | None:
    """*stdin*: the scripts the guard knows reach this command's stdin (for xargs)."""
    if not argv:
        return None
    prog, args = _prog(argv[0]), argv[1:]
    if (wiper := prog.lstrip("{")) in _WIPERS or wiper in _FORMATTERS:  # `& {ri -r C:/}`
        _wipes(wiper, args)
    elif "/" in argv[0] and (cmd := argv[0].lower().split("/", 1))[0] in _CMD_PROGS:
        _wipes(cmd[0], ["/" + cmd[1], *args])  # `rd/s/q C:/`
    if argv[0] == _DL:  # $(curl ...) or $(... | base64 -d) run as the command
        return REASONS["pipe_shell"]
    for i, tok in enumerate(argv[:-1]):  # redirections, any program
        if tok in (">", ">>", ">|", "&>") and _DISK.match(argv[i + 1]):
            return REASONS["disk"]
        if tok in (">", ">>", ">|", "&>") and is_guard_file(argv[i + 1]):
            return REASONS["guard_off"]
        if tok in (">", ">>", ">|", "&>", "&>>") and _state_operand(argv[i + 1]):
            _defer("controls")
        if tok == "<" and (label := secret_label(argv[i + 1])):
            return REASONS["secret"].format(label)
    # ponytail: only direct writes to the state files are caught (_state_writes,
    # the file tools); `python -c`, scripts, `cd` + a relative path and other
    # indirect writes are not. Upgrade: an integrity check on the files
    # (owner-written marker) if agents try those.
    if key := _control(argv):
        return REASONS[key]
    if (wrapped := _wrapped(prog, args)) is not None:
        if isinstance(wrapped, str):  # watch: runs its words through sh -c
            if reason := _script(wrapped, depth):
                return reason
        else:
            for inner in wrapped:
                _tick()
                if reason := _check_argv(_strip_prefixes(inner), set(), depth + 1):
                    return reason
    if prog in _XARGS:
        return _xargs(args, piped_from, depth, stdin or [])
    if prog == "eval":  # bash joins eval's args and parses them again
        return _script(" ".join(args), depth)
    if _is_shell(prog) and piped_from & _DOWNLOADERS:
        return REASONS["pipe_shell"]
    if _runs_stdin(prog, args) and piped_from & (_DOWNLOADERS | _DECODERS) \
            and _script_on_stdin(prog, args):  # base64 -d | sh, curl | . /dev/stdin
        return REASONS["pipe_shell"]
    if _is_shell(prog) or prog in ("source", "."):  # bash <(curl ...), . <(wget ...)
        if _DL in args or any(
                a == "<(" and _prog(b) in ("curl", "wget") for a, b in zip(args, args[1:])):
            return REASONS["pipe_shell"]
    if _is_shell(prog) or prog == "script":
        for i, a in enumerate(args):
            if prog.startswith("fish") and (  # fish -C / --init-command runs a script too
                    a.startswith("--init-command=") or (a.startswith("-C") and len(a) > 2)):
                if reason := _script(a.split("=", 1)[1] if a.startswith("--") else a[2:], depth):
                    return reason
                continue
            if i == len(args) - 1:
                break
            if prog.startswith("fish") and a in ("-C", "--init-command"):
                if reason := _script(args[i + 1], depth):
                    return reason
                continue
            if _OPT_C.fullmatch(a) or a == "--command":
                j = i + 1
                while j < len(args) - 1 and args[j].startswith("-") and args[j] != "-":
                    j += 1  # bash -c -- 'cmd', bash -c -e 'cmd'
                    if args[j - 1] == "--":
                        break
                return _script(args[j], depth)
        return None
    if prog == "cmd":
        return _cmd(args, depth)
    if prog in ("powershell", "pwsh"):
        return _powershell(args, depth)
    flags, ops = _flags(args)
    if prog in ("cp", "mv", "tee") and any(
            is_guard_file(op) for op in (ops if prog == "tee" else ops[-1:])):
        return REASONS["guard_off"]
    if prog == "rm" and flags & {"r", "R", "--recursive"}:
        for op in ops:
            if kind := _target(op):
                return REASONS["rm_" + kind]
    _state_writes(prog, args, ops)
    if wrapped is None and prog not in _STATE_PRECISE and not _state_reader(prog, args):
        _state_operands(args)  # G4: any other program asks on a state path
    if prog == "chmod" and flags & {"R", "--recursive"} and any(
            op in ("777", "0777", "a+rwx") for op in ops) and any(
            _target(op) in ("root", "home") for op in ops):
        return REASONS["chmod"]
    if prog.startswith("mkfs"):
        return REASONS["disk"]
    if prog == "dd" and any(a.startswith("of=/dev/") and not a[3:].startswith(_HARMLESS_DEV)
                            for a in args):
        return REASONS["disk"]
    if prog == "git":
        while args and args[0].startswith("-"):  # git -C dir / -c k=v
            args = args[2:] if args[0] in ("-C", "-c") else args[1:]
        sub, rest = (args[0], args[1:]) if args else ("", [])
        flags, ops = _flags(rest)
        if sub == "push" and ("--force" in flags or "f" in flags
                              or any(op.startswith("+") for op in ops)):  # +refspec
            return REASONS["push_force"]
        if sub == "reset" and "--hard" in flags:
            return REASONS["reset_hard"]
        if sub == "clean" and "d" in flags and flags & {"f", "--force"}:
            return REASONS["clean"]
    if prog in _READERS:
        for op in ops[:-1] if prog in ("cp", "scp") else ops:  # cp: sources only
            if label := secret_label(op):
                return REASONS["secret"].format(label)
    if prog == "curl":
        for i, a in enumerate(args):
            path = a.split("@", 1)[1] if _CURL_FILE.match(a) else (
                args[i + 1] if a in ("-T", "--upload-file") and i + 1 < len(args) else "")
            if path and (label := secret_label(path.split(";", 1)[0])):
                return REASONS["secret"].format(label)
    return None


_CURL_FILE = compile_linear(r"(?:[^=@]*=)?@")  # curl -d @FILE, -F name=@FILE


def _skip_opts(args: list[str], valued: set[str]) -> list[str]:
    """*args* from the first operand on: `-x` / `--x` skipped, and the next word
    after one in *valued* (`--x=v` and glued `-xV` take none)."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            return args[i + 1:]
        i += 2 if args[i] in valued else 1
    return args[i:]


def _wrapped(prog: str, args: list[str]) -> list[list[str]] | str | None:
    """The commands a wrapper runs: chronic CMD; poetry|hatch|pdm|uv run CMD;
    parallel CMD ::: ARGS (one run per arg); find -exec/-execdir/-ok CMD; or the
    script `watch [-n N] CMD...` gives sh -c. None for any other program."""
    if prog == "chronic":
        inner = _skip_opts(args, set())
        return [inner] if inner else None
    if prog in ("poetry", "hatch", "pdm", "uv") and "run" in args[:3]:
        inner = _skip_opts(args[args.index("run") + 1:], _RUN_VALUED)
        return [inner] if inner else None
    if prog == "watch":
        inner = _skip_opts(args, {"-n", "--interval", "-q", "--equexit"})
        return " ".join(inner) if inner else None
    if prog == "parallel":
        inner = _skip_opts(args, _PARALLEL_VALUED)
        at = next((i for i, a in enumerate(inner) if a in (":::", "::::", ":::+")), len(inner))
        cmd, items = inner[:at], [a for a in inner[at + 1:] if a not in (":::", ":::+")]
        if not cmd:
            return None
        return [cmd + [x] for x in items[:_XARGS_LINES]] or [cmd]
    if prog == "find":
        return _find_exec(args) or None
    return None


def _state_writes(prog: str, args: list[str], ops: list[str]) -> None:
    """A write to or delete of agentwatch's own state files (is_state_path):
    rm/unlink/rmdir/shred of one (rm -r: also any dir above one), mv (its
    sources also any dir above), tee/truncate/chmod/chown/chgrp of one,
    cp/install/ln/rsync onto one (the last operand, or -t DIR), sed -i on one,
    dd of=one, find DIR with -delete or -exec/-execdir/-ok of a writer, and the
    Windows forms (_win_targets: del, rd /s, Remove-Item, Set-Content,
    Out-File, Copy-Item, ...). Deferred (_defer); the guard file keeps its own
    reason."""
    targets: list[tuple[str, bool, bool]] = []  # (path, delete, tree)
    if prog in ("rmdir", "rd") and any(a.lower() == "/s" for a in args):
        targets = _win_targets("rd", args)  # cmd's rd /s: a tree
    elif prog == "rm":
        flags = _flags(args)[0]
        tree = bool(flags & {"r", "R", "--recursive"})
        targets = [(op, True, tree) for op in ops]
    elif prog in _DELETERS and prog != "mv":
        targets = [(op, True, False) for op in ops]
    elif prog == "mv":
        targets = [(op, True, True) for op in ops[:-1]] + [(op, True, False) for op in ops[-1:]]
    elif prog in _WRITERS:
        targets = [(op, False, False) for op in ops]
    elif prog in _COPIERS:  # onto the dir above too: `cp -r x ~/.cache/agentwatch/`
        targets = [(op, True, False) for op in ops[-1:]]
        for i, a in enumerate(args):
            # -t DIR, also grouped (-rt DIR); rsync's -t keeps times, not a dir.
            if (a == "--target-directory" or (prog != "rsync" and a.startswith("-")
                                             and not a.startswith("--") and a.endswith("t"))) \
                    and i + 1 < len(args):
                targets.append((args[i + 1], True, False))
            elif a.startswith("--target-directory="):
                targets.append((a.split("=", 1)[1], True, False))
            elif prog != "rsync" and a.startswith("-t") and len(a) > 2 \
                    and not a.startswith("--"):
                targets.append((a[2:], True, False))
    elif prog == "sed" and any(a.startswith(("-i", "--in-place")) or (
            a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in args):
        # Without -e/-f the first operand is the script, not a file.
        scripted = any(a in ("-e", "-f") or a.startswith(("--expression", "--file"))
                       for a in args)
        targets = [(op, False, False) for op in (ops if scripted else ops[1:])]
    elif prog == "dd":
        targets = [(a[3:], False, False) for a in args if a.startswith("of=")]
    elif prog == "find":
        targets = [(d, True, True) for d in _find_writes(args)]
    elif prog in _WIN_PROGS:
        targets = _win_targets(prog, args)
    _check_targets(targets)


def _win_words(text: str, depth: int = 0) -> list[str]:
    """*text* split with Windows quoting; a quoted word holding spaces (a
    `pwsh -c '...'` script) is split again, twice at most."""
    try:
        words = shlex.split(text, posix=False)
    except ValueError:
        words = text.split()
    out = []
    for w in words:
        if depth < 2 and len(w) > 2 and w[0] == w[-1] and w[0] in "'\"" and " " in w:
            out += _win_words(w[1:-1], depth + 1)
        else:
            out.append(w)
    return out


def _win_raw(command: str) -> str | None:
    """Windows deleters and writers with backslash paths, which shlex (POSIX
    rules) eats unquoted (`del %LOCALAPPDATA%\\agentwatch\\coach\\budget`, `Remove-Item
    $env:LOCALAPPDATA\\agentwatch -Recurse`): the command split on `;`, `&`, `|`
    and newlines, each piece read with Windows quoting (shlex posix=False) from
    its first Windows program on (_win_targets). Only when the command has a
    backslash and names one; commands over MAX_PARSE are not read this way."""
    if "\\" not in command or len(command) > MAX_PARSE:
        return None
    low = command.lower()
    if not any(w in low for w in _WIN_PROGS | {"rmdir"}):
        return None
    piece, pieces = [], []
    for ch in command + "\n":
        if ch in ";&|\n":
            pieces.append("".join(piece))
            piece = []
        else:
            piece.append(ch)
    for text in pieces:
        _tick()
        words = _win_words(text)
        for i, w in enumerate(words):
            prog = _prog(w.strip("'\"").replace("\\", "/"))
            if prog in _WIN_PROGS or (prog in ("rmdir", "rd") and any(
                    a.lower() == "/s" for a in words[i + 1:])):
                _check_targets(_win_targets("rd" if prog == "rmdir" else prog, words[i + 1:]))
                break
    reason = REASONS[_st.deferred] if _st.deferred else None
    return reason


def _check_targets(targets: list[tuple[str, bool, bool]]) -> None:
    # #290: none can name a protected path (is_state_path's own first test, on
    # all of them at once; the guard file and a brace list that spells one
    # hold "coach" or a `{`).
    low = "\n".join([t[0] for t in targets]).lower()
    if "{" not in low and not any(h in low for h in _HOT) \
            and not any(_is_abs(t[0]) for t in targets) and not _hot_cwd(_st.cwd):
        return
    for path, delete, tree in targets:
        _tick()
        if is_guard_file(path):
            _defer("guard_off")
        elif _state_operand(path, delete, tree=tree):
            _defer("controls")


def _find_exec(args: list[str]) -> list[list[str]]:
    """The commands find runs: each -exec/-execdir/-ok/-okdir up to `;` or `+`
    (shlex already split a `\\;`, so the last one runs to the end)."""
    out, i = [], 0
    while i < len(args):
        if args[i] in _FIND_EXEC:
            j = i + 1
            while j < len(args) and args[j] not in (";", "+"):
                j += 1
            if j > i + 1:
                out.append(args[i + 1:j])
            i = j
        i += 1
    return out


def _find_writes(args: list[str]) -> list[str]:
    """find's start dirs when it deletes or runs a writer on what it finds."""
    starts = []
    for a in args:
        if a.startswith(("-", "(", "!", ")")) and a not in ("-", "--"):
            break
        starts.append(a)
    writes = "-delete" in args or any(
        cmd and (_prog(cmd[0]) in _DELETERS | _WRITERS | _COPIERS | {"sed", "dd"}
                 or _is_shell(_prog(cmd[0])))
        for cmd in _find_exec(args))
    return (starts or ["."]) if writes else []


def _win_targets(prog: str, args: list[str]) -> list[tuple[str, bool, bool]]:
    """Targets of a Windows deleter or writer: cmd's del/erase/rd/rmdir/copy/
    move/xcopy/robocopy (`/s`-style switches skipped) and PowerShell's
    Remove-Item, Set-Content, Add-Content, Out-File, Clear-Content, New-Item,
    Copy-Item, Move-Item (and aliases): every operand and the value of -Path,
    -LiteralPath, -FilePath, -Destination; other -Param VALUE pairs skipped."""
    deleter = prog in _WIN_DELETERS
    ops, i = [], 0
    while i < len(args):
        a = args[i].strip("'\"")
        low = a.lower()
        if prog in _CMD_PROGS and a.startswith("/") and len(a) <= 4 and a[1:2].isalpha():
            i += 1  # /s /q /f /y
            continue
        if low.startswith("-") and len(low) > 1:
            name = low.lstrip("-").split(":", 1)[0]
            if name in ("path", "literalpath", "filepath", "destination", "lp", "pspath"):
                if i + 1 < len(args):
                    ops.append(args[i + 1].strip("'\""))
                i += 2
            elif name in _PS_SWITCHES or ":" in low:
                i += 1
            else:
                i += 2  # -Value x, -Encoding utf8, -Filter *.json, ...
            continue
        ops.append(a)
        i += 1
    if prog in _WIN_COPIERS:  # the destination: the last operand
        return [(op, True, prog in ("move", "move-item", "mi")) for op in ops[-1:]] + (
            [(op, True, True) for op in ops[:-1]] if prog in ("move", "move-item", "mi") else [])
    return [(op, deleter, deleter) for op in ops]


class _UnparsedError(Exception):
    """The scanner lost track of the command's quoting."""


# Plain `re` (GUARD_EXEMPT), the scanner's tokenizers: one char class run each,
# matched at every offset of a command (~10x slower one call at a time on RE2).
# _ANSI and _BACKTICK: two alternatives that never start with the same char,
# so no backtracking; matched once per $'...' or backtick.
_CODE_RUN = re.compile(r"[^ \t\n\\'\"`$#()<>;&|]+")
_DQ_RUN = re.compile(r'[^\\"$`]+')
_BRACE_RUN = re.compile(r"[^\\'\"`${}]+")
_ANSI = re.compile(r"(?:[^\\']|\\.)*'", re.DOTALL)  # the rest of a $'...' string
_HEX = r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|"
# Per mode: $'...' (\cX is a control char), a printf format (\c is literal)
# and printf's %b (\0NNN octal too; \c ends all output). Plain `re`
# (GUARD_EXEMPT): matches of at most 10 chars, one per escape of the text.
_ESCAPE = {"ansi": re.compile(_HEX + r"([0-7]{1,3})|c(.)|(.))", re.DOTALL),
           "fmt": re.compile(_HEX + r"([0-7]{1,3})|()(.))", re.DOTALL),
           "b": re.compile(_HEX + r"(0[0-7]{0,3}|[0-7]{1,3})|(c)|(.))", re.DOTALL)}
_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
            "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _decode(text: str, mode: str) -> tuple[str, bool]:
    r"""Backslash escapes as bash reads them in *mode*; True when %b's \c stopped
    the output. In $'...' a NUL ends the string."""
    out, at = [], 0
    for m in _ESCAPE[mode].finditer(text):
        out.append(text[at:m.start()])
        at = m.end()
        hx, u, big, octal, ctl, other = m.groups()
        if other is not None:
            out.append(_ESCAPES.get(other, "\\" + other))
            continue
        if ctl is not None:
            if mode == "b":
                return "".join(out), True
            n = ord(ctl) & 0x1F
        else:
            n = int(octal, 8) & 0xFF if octal else int(hx or u or big, 16)
        out.append(chr(n) if n < 0x110000 else "")
    out.append(text[at:])
    text = "".join(out)
    return (text.split("\0", 1)[0] if mode == "ansi" else text), False


def _unescape(text: str) -> str:
    """bash's $'...' escapes; a NUL ends the string."""
    return _decode(text, "ansi")[0]


def _ansi_c(body: str) -> str:
    """$'...' as the single-quoted word bash reads it: `$'r\x6d'` -> `'rm'`."""
    return "'" + _unescape(body).replace("'", "'\\''") + "'"
_BACKTICK = re.compile(r"(?:[^\\`]|\\.)*`", re.DOTALL)
# Inside backticks bash drops the backslash before \ ` $ (and " when quoted).
# Plain `re` (GUARD_EXEMPT): 2-char matches.
_BT_ESCAPED = re.compile(r"\\([\\`$])")
_BT_ESCAPED_QUOTED = re.compile(r'\\([\\`$"])')
_WORD_END = " \t\n;&|()<>"
# An array element assignment `a[...]=` (`+=`): bash reads the subscript as one
# word, so a `#` in it is not a comment. Bounded so a scan stays linear. Plain
# `re` (GUARD_EXEMPT), like _ASSIGN_WORD; also _SUB_RUN (a class run) and
# _PAIR_CHARS (one char).
_ASSIGN_SUB = re.compile(r"[A-Za-z_]\w*\[[^]\n;&|()'\"`$\\]{0,500}\]\+?=")
# Any other `name[` at a command's start (bash reads it the same way): _Scan.subscript.
_SUB_RUN = re.compile(r"[^\\'\"`$\[\]\n]+")
# A comment holding one of these could change how bash reads the lines after it.
_PAIR_CHARS = re.compile(r"[\\'\"`$()]")
_MAX_NEST = 50
_ECHOES = {"echo", "printf"}
# The script a shell runs is the output of curl/wget: sh -c "$(curl -fsSL URL)".
_DOWNLOAD = compile_linear(r"\s*(?:\$\(|`)\s*(?:\S*[/\\])?(?:curl|wget)(?:\.exe)?\s",
                           re.IGNORECASE)
# Plain `re` (GUARD_EXEMPT): matched once per substitution, inside its own span
# (pos, endpos); `\S*[/\\]` reads that span's first word once, back to its last slash.
_DL_BODY = re.compile(r"\s*(?:\S*[/\\])?(?:curl|wget)(?:\.exe)?\s", re.IGNORECASE)
# A decoder in a substitution's pipeline: its output is no more reviewed than a
# download (`eval "$(echo ... | base64 -d)"`). rev and tr count only in pipes.
_DECODER_NAMES = (r"(?:base(?:32|64|nc)|xxd|uudecode|openssl|g?unzip|gzip"
                  r"|zcat|bzip2|bunzip2|bzcat|xz|unxz|xzcat|lzma|unlzma|lzcat|zstd|unzstd"
                  r"|zstdcat)(?:\.exe)?")
# Plain `re` (GUARD_EXEMPT): matches of at most 14 chars, every one of a
# (possibly 1 MB) script is collected; one match object each on RE2 is ~10x slower.
_DECODER = re.compile(_DECODER_NAMES + r"(?=[\s|)`]|$)", re.IGNORECASE)


def _decode_stage(text: str) -> bool:
    r"""A decoder starts a pipeline stage in *text*: what the regex
    `(?:^|[|`(])\s*(?:\S*[/\\])?<decoder>` finds, in one linear pass (that regex
    backtracks quadratically on a long run such as `|/|/|/...`)."""
    starts = {m.start() for m in _DECODER.finditer(text)}
    if not starts:
        return False
    # state: 1 after `^`/a separator and blanks, 2 in a word after that, 0 neither.
    state, before, last = 1, 0, max(starts)
    for i, c in enumerate(text[:last + 1]):
        if i in starts and (state == 1 or (before and text[i - 1] in "/\\")):
            return True
        before = state
        if c in "|`(":
            state = 1
        elif c.isspace():
            state = 1 if state == 1 else 0
        else:
            state = 2 if state else 0
    return False
# In the skeleton a substitution running curl/wget becomes this word, so
# `eval $(curl ...)` and `bash <(curl ...)` still read as pipe to shell.
_DL = "__agentwatch_download__"


_PARENS = re.compile(r"[()\n]")  # Plain `re` (GUARD_EXEMPT): one char


class _Scan:
    r"""One pass over a command with bash's quoting rules.

    `text` is the command without comments (`#` at a word start, up to the
    newline) and `\<newline>` continuations, and with `\$` and `` \` `` inside
    double quotes unescaped as bash does (shlex keeps the backslash). `bodies`
    are the commands bash runs inside `$(...)`, backticks, `<(...)` and
    `>(...)`, also inside double quotes, `${...}` and unquoted heredocs (only
    the outermost ones; check_command scans each body again). `skeleton` is
    `text` with those substitutions replaced by `_` and heredoc bodies cut
    (None when there is neither); `heredocs` are the heredoc bodies in order.
    Raises _UnparsedError on unbalanced quotes or substitutions.
    """

    def __init__(self, s: str):
        self.s, self.out, self.n = s, [], 0
        self.new = not _st.legacy  # False: the #222 reading (see check_command)
        self.subs = self.new and _st.subscripts  # read `name[...]` like bash (#228)
        self._pairs: dict[int, int] | None = None
        self._has_shell: bool | None = None
        self.unclosed = False  # a `name[` without its `]` was seen (try_subscript)
        self.level = 0  # enclosing substitutions
        self.nest = 0
        self.spans: list[tuple[int, int, str]] = []  # skeleton cuts (start, end, filler)
        self.bodies: list[str | tuple[int, int, str]] = []
        self.heredocs: list[str] = []
        self.pending: list[tuple[str, bool, bool]] = []  # (delimiter, <<-, quoted)

    def result_bodies(self) -> list[str]:
        text = "".join(self.out)
        return [b if isinstance(b, str) else text[b[0]:b[1]] + b[2] for b in self.bodies]

    def closes_on_line(self, i: int) -> int | None:
        """Index of the `)` matching the `(` at *i* on the same line (quotes
        ignored), or None."""
        if self._pairs is None:
            self._pairs, stack = {}, []
            for m in _PARENS.finditer(self.s):
                c = m.group()
                if c == "(":
                    stack.append(m.start())
                elif c == ")" and stack:
                    self._pairs[stack.pop()] = m.start()
                elif c == "\n":
                    stack.clear()
        return self._pairs.get(i)

    def has_shell(self) -> bool:
        """The command names a shell anywhere (_mentions_shell), computed once."""
        if self._has_shell is None:
            self._has_shell = _mentions_shell(self.s)
        return self._has_shell

    def try_subscript(self, m: re.Match) -> int | None:
        """subscript() for the `name[` *m* matched; None (output rolled back) when
        it has no `]`, so the caller reads `name[` as an ordinary word. After one
        such `name[` the rest are ordinary words too (scanning each to the end
        would be quadratic; bash stops at that syntax error anyway)."""
        if self.unclosed:
            return None
        saved = (len(self.out), self.n, len(self.spans), len(self.bodies),
                 len(self.heredocs), list(self.pending), self.level, self.nest)
        try:
            self.emit(m.group())
            return self.subscript(m.end())
        except _UnparsedError:
            out, self.n, spans, bodies, docs, self.pending, self.level, self.nest = saved
            del self.out[out:], self.spans[spans:], self.bodies[bodies:], self.heredocs[docs:]
            self.unclosed = True
            return None

    def subscript(self, i: int) -> int:
        """`name[` at a command's start: bash reads the word up to the matching `]`,
        across blanks and newlines, with quotes and substitutions inside and `#`
        as code (`a[$i #x]=1`). Returns the index after the `]`."""
        s, end, depth = self.s, len(self.s), 1
        while i < end:
            if m := _SUB_RUN.match(s, i):
                self.emit(m.group())
                i = m.end()
                continue
            c = s[i]
            if c == "\\":
                if not s.startswith("\n", i + 1):
                    self.emit(s[i:i + 2])
                i += 2
            elif c == "'":
                close = s.find("'", i + 1)
                if close < 0:
                    raise _UnparsedError
                self.emit(s[i:close + 1])
                i = close + 1
            elif c == '"':
                i = self.dq(i + 1, False)
            elif c == "$":
                i = self.dollar(i, False)
            elif c == "`":
                i = self.backtick(i, False)
            elif c == "\n" and self.pending:
                raise _UnparsedError  # a heredoc body inside a subscript: not read
            else:
                self.emit(c)
                i += 1
                depth += {"[": 1, "]": -1}.get(c, 0)
                if not depth:
                    return i
        raise _UnparsedError

    def arithmetic(self, i: int) -> bool:
        """`((` at *i* is arithmetic: its `))` closes on the same line. Otherwise
        bash reads it as nested subshells, where `#` starts a comment."""
        close = self.closes_on_line(i)
        return close is not None and self.closes_on_line(i + 1) == close - 1

    def emit(self, text: str) -> None:
        self.out.append(text)
        self.n += len(text)

    def enter(self) -> None:
        self.nest += 1
        if self.nest > _MAX_NEST:
            raise _UnparsedError

    def result(self) -> tuple[str, list[str], list[str]]:
        self.code(0, False)
        return "".join(self.out), self.result_bodies(), self.heredocs

    def skeleton(self, text: str) -> str | None:
        """The skeleton of result()'s *text*; None when nothing was cut."""
        if not self.spans:
            return None
        parts, at = [], 0
        for a, b, filler in sorted(self.spans):
            if a >= at:
                k = a + (1 if text[a:a + 1] == "`" else 2)  # a:a+1: an empty heredoc ends text
                if filler and (_DL_BODY.match(text, k, b) or _decode_stage(text[k:b - 1])):
                    filler = _DL
                parts += [text[at:a], filler]
                at = b
        parts.append(text[at:])
        return "".join(parts)

    def code(self, i: int, closes: bool, arith: bool = False) -> int:
        """Unquoted shell code up to the `)` that closes a substitution (closes)
        or the end; returns the index of that `)`. *arith*: inside `$((...))`,
        where `#` is not a comment."""
        s, end = self.s, len(self.s)
        word_start = cmd_pos = True
        new, subs = self.new, self.subs
        arith = arith and new
        shell = False  # the current command names a shell: `bash < <(...)` feeds it
        # The current command is a group/loop end (`}`, `done`, a subshell's `)`) or
        # `exec`: `{ bash; } < <(...)` and `exec < <(...); bash` feed a shell too.
        group = False
        pre = False  # after `command` / `builtin` at a command's start: `command exec`
        assign = False  # the current word is an assignment: the next word is a command too
        parens = cases = 0
        quiet: list[int] = []  # paren depths where `((` or an extglob `@(` opened
        # Paren depths where a `((`, `$((` or extglob group opened that does not close
        # on its line: bash may read `#` there as code or as a comment (see "#" below).
        unsure: list[int] = []
        while i < end:
            if new and word_start and cmd_pos:
                if m := _ASSIGN_SUB.match(s, i):
                    self.emit(m.group())  # a[... # ...]= : one word, `#` is not a comment
                    i, word_start, assign, cmd_pos = m.end(), False, True, cmd_pos and subs
                    continue
                if subs and (m := _SUB_OPEN.match(s, i)):  # a[$i #x]=1: bash reads up to the `]`
                    if (close := self.try_subscript(m)) is not None:
                        i, word_start = close, False
                        assign = cmd_pos = s.startswith(("=", "+="), i)
                        continue
                    # No `]`: an ordinary word (bash stops at a syntax error there).
                assign = _ASSIGN_WORD.match(s, i) is not None
            if m := _CODE_RUN.match(s, i):
                word = m.group()
                if word_start and (_is_shell(_prog(word)) or word in ("source", ".")):
                    shell = True
                if cmd_pos and word == "case":
                    cases += 1
                elif cmd_pos and word == "esac" and cases:
                    cases -= 1
                # `env -S 'bash -s' < <(...)`: env may run a shell named in a quoted word.
                if (cmd_pos and word in _CLOSERS) or ((cmd_pos or pre) and word == "exec") or (
                        word_start and _prog(word) == "env"):
                    group = True
                if word_start:  # `command`, `--`, `x=1` before exec keep it at a command's start
                    pre = (cmd_pos or pre) and (word in ("command", "builtin", "-p", "--")
                                                or _ASSIGN_WORD.match(word) is not None)
                cmd_pos = cmd_pos and (word in _KEYWORDS or (subs and assign))
                self.emit(word)
                i, word_start = m.end(), False
                continue
            c = s[i]
            if c in " \t":
                self.emit(c)
                i, word_start = i + 1, True
                continue
            if c == "#" and new and not (word_start and not (arith or quiet)):
                self.emit(c)  # mid-word (a##b), or inside (( )), $(( )) or @( )
                i, word_start, cmd_pos = i + 1, False, False
                continue
            if c == "#" and word_start:  # a comment, up to the newline
                nl = s.find("\n", i)
                nl = end if nl < 0 else nl
                # Inside a `((`/extglob group still open from an earlier line, bash may
                # read this `#` as code: a quote, `$`, backtick, backslash or paren in it
                # could then hide what follows. Not sure how bash reads it: ask.
                if unsure and _PAIR_CHARS.search(s, i, nl):
                    raise _UnsureError
                i = nl
                continue
            if c == "\n":
                self.emit(c)
                i, word_start, cmd_pos, shell, group, pre = i + 1, True, True, False, False, False
                quiet.clear()
                if self.pending:
                    i = self.heredoc_bodies(i)
                continue
            word_start = False
            pre = pre and c in "'\"$`\\"  # a quoted or substituted assignment value
            cmd_pos = cmd_pos and subs and assign and c in "'\"$`\\"
            if c == "\\":
                if s.startswith("\n", i + 1):  # line continuation
                    i += 2
                else:
                    self.emit(s[i:i + 2])
                    i += 2
            elif c == "'":
                close = s.find("'", i + 1)
                if close < 0:
                    raise _UnparsedError
                self.emit(s[i:close + 1])
                i = close + 1
            elif c == '"':
                i = self.dq(i + 1, False)
            elif c == "$":
                i = self.dollar(i, False)
            elif c == "`":
                i = self.backtick(i, False)
            elif s.startswith("<<<", i):
                self.emit("<<<")
                i, word_start = i + 3, True
            elif s.startswith("<<", i):
                i = self.heredoc_op(i)
            elif c in "<>" and s.startswith("(", i + 1):  # process substitution
                i = self.sub(i, 2, feeds_shell=new and c == "<" and (
                    shell or (group and self.has_shell())))
            else:  # ; & | ( ) < >
                word_start, cmd_pos = True, c in "(;&|"
                if c in ";&|()":
                    shell = group = False
                if c == "(":
                    if new and ((s.startswith("((", i) and self.arithmetic(i)) or (
                            i and s[i - 1] in "!@?*+" and self.closes_on_line(i))):
                        quiet.append(parens)  # (( arithmetic )) or @(extglob)
                    elif new and (s.startswith("((", i) or (i and s[i - 1] in "!@?*+") or (
                            i > 1 and s[i - 2:i] == "$(")):
                        unsure.append(parens)  # may be arithmetic or extglob over lines
                    parens += 1
                elif c == ")":
                    if parens:
                        parens -= 1
                        group = True  # `( bash ) < <(...)`
                        if quiet and parens <= quiet[-1]:
                            quiet.pop()
                        if unsure and parens <= unsure[-1]:
                            unsure.pop()
                    elif cases:  # a case pattern: `a) cmd ;;`
                        cmd_pos = True
                    elif closes:
                        return i
                self.emit(c)
                i += 1
        if closes:
            raise _UnparsedError
        return i

    def dq(self, i: int, heredoc: bool) -> int:
        """Inside double quotes (or an unquoted heredoc body: no closing quote)."""
        self.enter()
        s, end = self.s, len(self.s)
        if not heredoc:
            self.emit('"')
        while i < end:
            if m := _DQ_RUN.match(s, i):
                self.emit(m.group())
                i = m.end()
                continue
            c = s[i]
            if c == '"':
                self.emit(c)
                i += 1
                if not heredoc:
                    self.nest -= 1
                    return i
            elif c == "\\":
                nxt = s[i + 1:i + 2]
                if nxt != "\n":  # \<newline> is a continuation
                    self.emit(nxt if nxt and nxt in "$`" and not self.level else s[i:i + 2])
                i += 2
            elif c == "$":
                i = self.dollar(i, True)
            else:
                i = self.backtick(i, True)
        if not heredoc:
            raise _UnparsedError
        self.nest -= 1
        return i

    def dollar(self, i: int, quoted: bool) -> int:
        s = self.s
        nxt = s[i + 1:i + 2]
        if nxt == "(":  # $( and $(( (checked as a subshell; harmless for arithmetic)
            return self.sub(i, 2, arith=s.startswith("(", i + 2) and self.arithmetic(i + 1))
        if nxt == "{":
            return self.brace(i + 2, quoted)
        if nxt == "'" and not quoted:  # $'...': decoded, then single-quoted
            if not (m := _ANSI.match(s, i + 2)):
                raise _UnparsedError
            self.emit(_ansi_c(s[i + 2:m.end() - 1]) if self.new else s[i:m.end()])
            return m.end()
        if nxt == '"' and not quoted and self.new:  # $"...": a translated "..."
            return self.dq(i + 2, False)
        self.emit("$")
        return i + 1

    def brace(self, i: int, quoted: bool) -> int:
        """${...} up to its `}`: quotes and substitutions inside still count."""
        self.enter()
        s, end, depth = self.s, len(self.s), 0
        self.emit("${")
        while i < end:
            if m := _BRACE_RUN.match(s, i):
                self.emit(m.group())
                i = m.end()
                continue
            c = s[i]
            if c == "\\":
                if not s.startswith("\n", i + 1):
                    self.emit(s[i:i + 2])
                i += 2
            elif c == "'" and not quoted:
                close = s.find("'", i + 1)
                if close < 0:
                    raise _UnparsedError
                self.emit(s[i:close + 1])
                i = close + 1
            elif c == "'":
                self.emit(c)
                i += 1
            elif c == '"':
                i = self.dq(i + 1, False)
            elif c == "$":
                i = self.dollar(i, quoted)
            elif c == "`":
                i = self.backtick(i, quoted)
            else:
                self.emit(c)
                i += 1
                if c == "{":
                    depth += 1
                elif depth:
                    depth -= 1
                else:
                    self.nest -= 1
                    return i
        raise _UnparsedError

    def sub(self, i: int, op_len: int, arith: bool = False, feeds_shell: bool = False) -> int:
        """$(...), <(...) or >(...). *feeds_shell*: a shell runs what the body
        prints (`bash <(...)`, `bash < <(...)`), so it is checked as `body | bash`."""
        _tick()
        self.enter()
        start = self.n
        self.emit(self.s[i:i + op_len])
        body = self.n
        outer, self.pending = self.pending, []  # a heredoc must end inside
        self.level += 1
        close = self.code(i + op_len, True, arith)
        self.level -= 1
        self.pending = outer
        if not self.level:
            self.bodies.append((body, self.n, " | bash" if feeds_shell else ""))
        self.emit(")")
        if not self.level:
            self.spans.append((start, self.n, "_"))
        self.nest -= 1
        return close + 1

    def backtick(self, i: int, quoted: bool) -> int:
        if not (m := _BACKTICK.match(self.s, i + 1)):
            raise _UnparsedError
        start = self.n
        self.emit(self.s[i:m.end()])
        if not self.level:
            escaped = _BT_ESCAPED_QUOTED if quoted else _BT_ESCAPED
            self.bodies.append(escaped.sub(r"\1", self.s[i + 1:m.end() - 1]))
            self.spans.append((start, self.n, "_"))
        return m.end()

    def heredoc_op(self, i: int) -> int:
        """`<<WORD` / `<<-WORD`: the body starts after the next newline."""
        s, end = self.s, len(self.s)
        j = i + 2
        strip = s.startswith("-", j)
        j += strip
        while j < end and s[j] in " \t":
            j += 1
        delim, quoted = [], False
        while j < end and s[j] not in _WORD_END:
            c = s[j]
            if c in "'\"":
                close = s.find(c, j + 1)
                if close < 0:
                    raise _UnparsedError
                delim.append(s[j + 1:close])
                quoted, j = True, close + 1
            elif c == "\\":
                delim.append(s[j + 1:j + 2])
                quoted, j = True, j + 2
            else:
                delim.append(c)
                j += 1
        if not delim:  # `<<` with no word: not a heredoc
            self.emit("<<")
            return i + 2
        self.emit(s[i:j])
        self.pending.append(("".join(delim), strip, quoted))
        return j

    def heredoc_bodies(self, i: int) -> int:
        """Skip the pending heredoc bodies that start at *i*."""
        s, end = self.s, len(self.s)
        for delim, strip, quoted in self.pending:
            _tick()
            start, stop = i, end
            while i < end:
                nl = s.find("\n", i)
                line_end = end if nl < 0 else nl
                line = s[i:line_end]
                bare = line.lstrip("\t") if strip else line
                if bare == delim:
                    stop, i = i, (end if nl < 0 else nl + 1)
                    break
                if self.level and bare.startswith(delim) and \
                        bare[len(delim):].lstrip(" \t").startswith(")"):  # EOF)
                    stop, i = i, i + len(line) - len(bare) + len(delim)
                    break
                i = end if nl < 0 else nl + 1
            body = s[start:stop]
            out_start = self.n
            self.emit(s[start:i])
            if not self.level:
                self.spans.append((out_start, self.n, ""))
                self.heredocs.append(body)
                if not quoted:  # $(...) and backticks run in an unquoted heredoc
                    inner = _Scan(body)
                    inner.nest = self.nest
                    inner.dq(0, True)
                    self.bodies += inner.result_bodies()
        self.pending = []
        return i


class _ShlexError(ValueError):
    """shlex could not split the command (unbalanced quotes)."""


# #290: a command with none of these is read by _Scan as it is, and shlex splits
# it at spaces and tabs only: neither is run (~4x faster on prose in a heredoc).
_SPECIAL = frozenset("\\'\"`;&|()<>\n\r\0$#{}[]")


def _tokens(command: str) -> list[str]:
    if _SPECIAL.isdisjoint(command):
        return [w for w in command.replace("\t", " ").split(" ") if w]
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>`\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""  # _Scan removes comments; shlex starts one mid-word
    try:
        return list(lexer)
    except ValueError as e:
        raise _ShlexError(str(e)) from None


def _control_raw(text: str) -> bool:
    """_CONTROL_RAW in *text*, searched only when it can match (`notıfy`: re's
    IGNORECASE also pairs i with dotless ı, which lower() keeps)."""
    low = text.lower()
    return ("budget" in low or "not" in low or "coach" in low or "ignore" in low) and \
        _CONTROL_RAW.search(text) is not None


# Round-3 G3: agentwatch run through a launcher the guard does not parse
# (`systemd-run`, `tmux new '...'`, `screen -dm`, `at`, `ssh host '...'`,
# `crontab`, `script -c`): the raw command text, quotes and heredocs included,
# is read for an agentwatch/agentguard program word followed by a control
# change (_control_words) within _RAW_AFTER chars, up to the next `;`, `|`, `&`
# or newline. Fails safe: quoted prose such as a commit message that holds
# "agentwatch budget off" asks too.
_RAW_AFTER = 256
_RAW_WORDS = 16
# Chars that end a raw word (no regex: plain str ops on a short slice).
_RAW_BREAK = str.maketrans({c: " " for c in "\t\r\n'\"\\;|&()<>`"})
# Where the words after the program end: a command separator, or a backtick
# (in raw text mostly a Markdown code span: `agentwatch ledger`: ...).
_RAW_CUTS = ";|&\n`"


def _raw_words(text: str) -> list[str]:
    return text.translate(_RAW_BREAK).split()
_RAW_KEYS = ("budget", "notify", "guard", "hook", "$", "`", "{", " _")


def _launch_raw(command: str) -> str | None:
    """G3: the REASONS key's text when the raw *command* holds an agentwatch
    control change anywhere (see _RAW_AFTER), else None."""
    _tick()
    low = command.lower()  # str ops only: one pass each, no regex over the whole text
    if ("agentwatch" not in low and "agentguard" not in low) \
            or not any(k in low for k in _RAW_KEYS):
        return None
    _tick()
    seen: set[str] = set()  # the text after each hit already read
    # str.find on the lowercased text (its own positions; lowercase only asks
    # more), not _AW_RAW.finditer: one RE2 call per hit is ~20 us on 1 MB.
    for name in ("agentwatch", "agentguard"):
        a = low.find(name)
        while a >= 0:
            _tick()
            b = a + len(name)
            if not (a and (low[a - 1].isalnum() or low[a - 1] in "_-.")):
                # A slice, never a position in the text: compile_linear re-reads
                # the whole text it is given on RE2 (quadratic per hit).
                seg = low[b:b + 64 + _RAW_AFTER]
                if seg in seen:  # the same text after it: the same answer
                    a = low.find(name, b)
                    continue
                seen.add(seg)
                end = len(seg[:64].translate(_RAW_BREAK).split(" ", 1)[0])  # the word's rest
                rest = seg[:end]  # _aw_name without a regex call per hit
                if "/" in rest or "\\" in rest:
                    rest = "\0"  # a dir named agentwatch: a path, not the program
                rest = rest.removesuffix(".exe")
                cut = min((k for k in map(rest.find, "@=<>[") if k >= 0), default=len(rest))
                if name + rest[:cut] in _AW_NAMES:
                    # Quotes joined, not split: `'agentwatch budget '"off"` is one string.
                    window = seg[end:end + _RAW_AFTER].replace("'", "").replace('"', "")
                    cut = min((k for k in map(window.find, _RAW_CUTS) if k >= 0),
                              default=len(window))
                    words = _expand_words(_raw_words(window[:cut])[:_RAW_WORDS])
                    key = "controls" if words is None else _control_words(words)
                    if key:
                        return REASONS[key]
            a = low.find(name, b)
    return None


def _raw(command: str) -> str | None:
    """The check for a command that cannot be parsed: raw patterns."""
    if _AW_RAW.search(command):
        if _GUARD_RAW.search(command):
            return REASONS["guard_off"]
        if _control_raw(command):
            _defer("controls")
    return REASONS["destructive"] if _FALLBACK.search(command) else None


def _script(script: str, depth: int) -> str | None:
    """A script a shell runs (-c, eval, its stdin)."""
    if _DOWNLOAD.match(script) or script.strip() == _DL or (
            script.lstrip().startswith(("$(", "`")) and _decode_stage(script)):
        return REASONS["pipe_shell"]
    return check_command(script, depth + 1)


_ECHO_OPTS = compile_linear(r"-[neE]+")


def _stdin_scripts(prog: str, argv: list[str]) -> list[str]:
    """What a command writes to a shell it is piped to, or a shell reads: here-strings,
    and the text echo/printf print."""
    out = [b for a, b in zip(argv, argv[1:]) if a == "<<<"]
    if prog in _ECHOES:
        words = [a for a in argv[1:] if not _ECHO_OPTS.fullmatch(a)]
        out.append(" ".join(words).replace("\\n", "\n"))
        if prog == "echo":
            # `echo -e` (and zsh's and dash's echo by default) decodes escapes like
            # printf %b; only a last -E turns that off. Both texts are checked.
            mode = ""
            for a in argv[1:]:
                if not _ECHO_OPTS.fullmatch(a):
                    break
                mode = a.replace("n", "")[-1:] or mode
            if mode != "E":
                out.append(_decode(" ".join(words), "b")[0])
        if prog == "printf":
            args = argv[1:]
            args = args[1:] if args[:1] == ["--"] else args
            if args and args[0] != "-v":
                out.append(_printf(args[0], args[1:]))
    return out


# develop's `[-+ #0']*(\*|[0-9]*)` backtracked quadratically on a run of zeros
# with no conversion after it (`%000...0!`: 11 s at 20K). Possessive here: when
# the greedy split of the run fails, every other split fails at the same char,
# so the matches and groups are the same. Plain `re` (GUARD_EXEMPT): linear
# now, and every directive of a format is iterated (RE2: ~10x slower per match).
_DIRECTIVE = re.compile(r"%(?:%|[-+ #0']*+(\*|[0-9]*+)(?:\.(\*|[0-9]*+))?([a-zA-Z]))")
_PRINTF_MAX = 1_000_000


_DIGITS = compile_linear(r"[0-9]+")


def _count(text: str) -> int | None:
    """A printf precision as a number: ASCII digits only, at most 9 of them
    (`²`, `٣`, `-5`, a 5,000-digit number, `abc` -> None)."""
    return int(text) if len(text) <= 9 and _DIGITS.fullmatch(text) else None


def _printf(fmt: str, args: list[str]) -> str:
    r"""What printf prints: the format reused until the arguments run out
    (`printf '%s\n' a b` -> "a\nb\n"). %b expands escapes (its \c ends the
    output), %c is one char, `.N` cuts %s/%b, `*` takes an argument. NULs are
    kept (xargs -0 splits on them; _check_tokens drops them from a script)."""
    out, k, size = [], 0, 0

    def take() -> str:
        nonlocal k
        val = args[k] if k < len(args) else ""
        k += 1
        return val

    while True:
        at, start = 0, k
        for m in _DIRECTIVE.finditer(fmt):
            out.append(_decode(fmt[at:m.start()], "fmt")[0])
            at = m.end()
            if m.group() == "%%":
                out.append("%")
                continue
            width, prec, conv = m.groups()
            if width == "*":
                take()
            if prec == "*":
                prec = take()
            val, stop = take(), False
            if conv == "b":
                val, stop = _decode(val, "b")
            elif conv == "c":
                val = val[:1]
            if prec is not None and conv in "sb":
                n = _count(prec)  # else negative, huge or not a number: all of it
                val = val[:n] if n is not None else ("" if prec == "" else val)
            out.append(val)
            size += len(val)
            if stop:
                return "".join(out)
        out.append(_decode(fmt[at:], "fmt")[0])
        size += len(fmt)
        if k == start or k >= len(args) or size > _PRINTF_MAX:
            return "".join(out)


def _check_tokens(command: str, depth: int, heredocs: list[str] | None = None) -> str | None:
    """Check each simple command. *heredocs* are the bodies cut from *command*,
    in the order of its `<<` operators. Raises _ShlexError when shlex cannot parse."""
    pipeline: set[str] = set()  # programs earlier in the current pipeline
    stdin: list[str] = []  # scripts flowing down the current pipeline
    checked: set[str] = set()
    docs = iter(heredocs or ())
    has_shell = None  # computed when a group, subshell or exec gets a here-string or heredoc
    for argv, sep in _simple_commands(_tokens(command)):
        _tick()
        mine = [next(docs, "") for tok in argv if tok == "<<"] if heredocs else []
        raw0, bare_exec = (argv[0] if argv else ""), _bare_exec(argv)
        # Here-strings as written: _strip_prefixes may move a redirection away from
        # its word (`a[]= > <<< X`), so they are paired before it runs.
        herestrings = [b for a, b in zip(argv, argv[1:]) if a == "<<<"]
        raw_argv = argv
        alt = _env_split(argv)  # env -S 'cmd args': checked as the command env runs too
        for _ in range(3):  # env -S "env -S '...'": unwrapped up to 3 times, then ask
            if alt is None or (nested := _env_split(alt)) is None:
                break
            alt = nested
        else:
            raise _UnsureError
        argv = _strip_prefixes(argv)
        # `(echo X) 2>/dev/null | bash`: the redirections belong to the subshell,
        # which stays on the pipeline (fourth reading only).
        group_redir = _st.split_ops and sep == ")" and _only_redirs(argv)
        if sep not in _PIPES and not group_redir:
            pipeline, stdin = set(), []
        prog = _prog(argv[0]) if argv else ""
        if argv:
            mine += _stdin_scripts(prog, argv)
        mine += [h for h in herestrings if h not in mine]
        # `{ bash; } <<< X`, `( sh ) <<< X`, `done <<EOF`, `exec <<< X; bash`: the
        # shell inside the group (or run after exec) reads X as its script.
        if mine and (raw0 in _CLOSERS or sep == ")" or bare_exec):
            if has_shell is None:
                has_shell = _mentions_shell(command)
            if has_shell:
                for script in mine:
                    if script not in checked:
                        checked.add(script)
                        if reason := _script(script.replace("\0", ""), depth):
                            return reason
        reason = _check_argv(argv, pipeline, depth, stdin + mine)
        if reason:
            return reason
        if alt is not None:
            alt = _strip_prefixes(alt)
            alt_prog = _prog(alt[0]) if alt else ""
            if alt:
                mine += _stdin_scripts(alt_prog, alt)
            if reason := _check_argv(alt, pipeline, depth, stdin + mine):
                return reason
            if alt and _runs_stdin(alt_prog, alt[1:]):  # env -S 'sh': checked, flow unchanged
                for script in stdin + mine:
                    if script not in checked:
                        checked.add(script)
                        if reason := _script(script.replace("\0", ""), depth):
                            return reason
            pipeline.add(alt_prog)
        if raw_argv:  # also `a[...]=` alone: develop kept its here-strings flowing
            if _runs_stdin(prog, argv[1:]):  # it reads its stdin: what it prints is not a script
                for script in stdin + mine:
                    if script not in checked:
                        checked.add(script)  # bash skips NULs in a script
                        if reason := _script(script.replace("\0", ""), depth):
                            return reason
                # Only where develop saw the same shell does its stdin stop here: a
                # shell name added in #228 (sh0) or after `a[1]=x` / `x+=1` lets it flow on.
                if (prog in _SHELLS or prog in ("source", ".")) and prog == _prog(
                        (_strip_prefixes(raw_argv, develop=True) or [""])[0]):
                    stdin = []
                else:
                    stdin += mine
            else:
                stdin += mine
            pipeline.add(prog)
    return None


class _TimeUpError(Exception):
    """The check ran past _BUDGET_S."""


def _tick() -> None:
    deadline = _st.deadline  # read once: a thread-local, in every inner loop
    if deadline is not None and time.monotonic() > deadline:
        raise _TimeUpError


def _group_redir(command: str) -> bool:
    """_GROUP_REDIR in *command*, also with `\\<newline>` continuations removed
    (`(echo X) \\<newline>2>/dev/null | bash`)."""
    if _GROUP_REDIR.search(command) is not None:
        return True
    _tick()  # #284: each pass over a long command between clock reads
    return "\\\n" in command and _GROUP_REDIR.search(command.replace("\\\n", "")) is not None


def check_command(command: str, depth: int = 0, _sub: bool = False,
                  budget_s: float | None = None, launch_raw: bool = True) -> str | None:
    """The ask reason for a Bash command, or None. *_sub*: a substitution's body.
    Past _BUDGET_S (or *budget_s*, when given: config_scan's per-file budget,
    #281) the answer is "too_long" (ask), never None. *launch_raw*: False skips
    round 3's raw-text read (_launch_raw), which also asks on quoted prose that
    only names a control change; the monitor_tamper detector reads quoted
    text only where a launcher runs it (privilege.changes_agentwatch_controls).

    Up to four readings share the clock: the #222 one (comments as before,
    `$'...'` and `$"..."` left as they are), the new one, (when the command has
    a `[`) the new one reading `name[...]` up to its `]`, and (when a redirection
    follows a `)` or is glued to an operator) the new one with `)<<<` split and
    redirections after a subshell's `)` kept on its pipeline (#228). Any asking
    asks, so each extra reading can only add asks; develop's two run unchanged."""
    if _st.deadline is not None:  # a nested check: the outermost one owns the clock
        return _check_command(command, depth, _sub)
    if len(command) > _COMMAND_MAX:  # #284: before any pass over the whole command
        return REASONS["too_long"]
    budget = _BUDGET_S if budget_s is None else budget_s
    _st.reset()
    _st.deadline, _st.top = time.monotonic() + budget, command
    try:
        # #278: the whole of each long piece only after every reading allowed,
        # so any reason develop gave is still the one given; #285: likewise the
        # pieces of long commands with their `\<newline>` continuations joined.
        # #286: then windows of long pieces, only for a command over MAX_PARSE
        # (up to it, answers are develop's); #295: in that pass, last, the pieces
        # of a quote-aware split.
        # Last, an ask added since develop (_defer), only when nothing else asked.
        return (_readings(command, depth, _sub) or _whole_pieces() or _continued_pieces()
                or (_near_risky() if len(command) > MAX_PARSE else None)
                or (_win_read(command) if depth == 0 and not _sub else None)
                or (REASONS[_st.wiped] if _st.wiped else None)  # #359
                or (REASONS[_st.deferred] if _st.deferred else None)
                or (_win_raw(command) if depth == 0 and not _sub else None)
                # Round 3 (G3): a control change anywhere in the raw text, last.
                or (_launch_raw(command) if depth == 0 and not _sub and launch_raw
                    else None)
                or (_far_answer() if _st.far else None))  # #296
    except _TimeUpError:
        return REASONS["too_long"]
    except Exception:  # a bug in the guard asks, never allows
        return REASONS["unchecked"]
    finally:
        _st.reset()


def _readings(command: str, depth: int, _sub: bool) -> str | None:
    """check_command's readings, under its clock."""
    try:
        _st.legacy = True
        if reason := _check_command(command, depth, _sub):
            return reason
        if _group_redir(command):  # a fourth reading: `(bash)<<<X`, `(...)2>x | sh`
            _st.legacy, _st.split_ops = False, True
            if reason := _check_command(command, depth, _sub):
                return reason
            _st.split_ops = False
        _tick()
        if _NEW_SYNTAX.search(command):
            _st.legacy = False
            if reason := _check_command(command, depth, _sub):
                return reason
        if "[" not in command and "+=" not in command:
            return None
        # A third reading: `name[...]` read up to its `]`, and `a[1]=x` / `x+=1`
        # prefixes skipped (`a[1]=1 rm -rf ~`), so neither can change develop's.
        _st.legacy, _st.subscripts = False, True
        return _check_command(command, depth, _sub)
    finally:
        _st.legacy, _st.subscripts, _st.split_ops = False, False, False


def _whole_pieces(start: int = 0) -> str | None:
    """The raw patterns on the whole of each long piece _check_long saw: its
    head check alone allowed `rm -rf<1M spaces>~` (#278). Linear: _FALLBACK is
    split, _GUARD_RAW plain `re` by its shape, _AW_RAW short matches."""
    for piece in islice(_st.long, start, None):
        _tick()
        if len(piece) > _WHOLE_MAX:
            return REASONS["too_long"]
        if reason := _raw(piece):
            return reason
    return None


def _check_command(command: str, depth: int, _sub: bool) -> str | None:
    _tick()
    if depth > 3:
        return _raw(command)
    if len(command) > MAX_PARSE:  # _check_long runs _FORK_BOMB first (_long_pieces)
        return _check_long(command, depth)
    if _SPECIAL.isdisjoint(command):  # #290: no quoting, substitution or fork bomb to read
        return _check_tokens(command, depth)
    if command.endswith("\\") and _SPECIAL.isdisjoint(command[:-1]):
        return _raw(command)  # a lone last backslash (a line cut at its `\<newline>`): shlex raises
    if _FORK_BOMB.search(command):
        return REASONS["fork_bomb"]
    try:
        scan = _Scan(command)
        text, bodies, heredocs = scan.result()
    except (_UnparsedError, RecursionError):
        try:
            reason = _check_tokens(command, depth)
        except _ShlexError:
            reason = None
        return reason or _raw(command)
    # Both views of the command: the full text (substitutions and heredoc lines
    # read as commands, as before) and the skeleton, which follows bash's own
    # nesting. A substitution's heredoc is data unless a shell reads it, so a
    # commit message in `$(cat <<'EOF' ... EOF)` is not read as commands.
    # The full text goes first, as on develop, so the skeleton's extra work
    # (downloads, decoders) runs only when that check did not already ask.
    if not (_sub and heredocs):
        try:
            if reason := _check_tokens(text, depth):
                return reason
        except _ShlexError:
            if reason := _raw(text):
                return reason
    for body in dict.fromkeys(bodies):
        if reason := check_command(body, depth + 1, _sub=True):
            return reason
    if (skeleton := scan.skeleton(text)) is None:
        return None
    try:
        return _check_tokens(skeleton, depth, heredocs)
    except _ShlexError:
        return _raw(skeleton)


def _long_pieces(command: str) -> list[str] | None:
    r"""A long command's unique pieces, in order, or None when it holds a fork
    bomb. Once per outermost call: every reading used to redo these two passes
    over the whole command, without reading the clock (#284). Same answers:
    `\(\)` in _FORK_BOMB needs a literal `()`, and a piece repeated used to be
    skipped once found safe."""
    if command in _st.pieces:
        return _st.pieces[command]
    _tick()
    pieces = None
    if "()" not in command or not _FORK_BOMB.search(command):
        _tick()
        pieces = list(dict.fromkeys(_SPLIT.split(command)))
    _st.pieces[command] = pieces
    return pieces


def _head(piece: str) -> str | None:
    """The raw patterns on the first _PIECE chars of a piece over _SMALL."""
    head = piece.strip()[:_PIECE]
    if _AW_RAW.search(head):
        if _GUARD_RAW.search(head):
            return REASONS["guard_off"]
        if _control_raw(head):
            _defer("controls")
    return REASONS["destructive"] if _FALLBACK.search(head) else None


def _check_long(command: str, depth: int) -> str | None:
    pieces = _long_pieces(command)
    if pieces is None:
        return REASONS["fork_bomb"]
    for piece in pieces:
        _tick()
        if len(piece) > _SMALL:
            if reason := _head(piece):
                return reason
            _st.long[piece] = None  # the whole piece: _whole_pieces, after every reading
            _st.windowed.setdefault(piece, depth)  # its windows: _near_risky, after those
        elif _RELEVANT.search(piece) and (reason := check_command(piece, depth)):
            return reason
    if "\\\n" in command:
        _st.continued.setdefault(command, depth)  # joined: _continued_pieces, after every reading
    _st.quoted.setdefault(command, depth)  # #295: split by its quoting, last (_near_risky)
    return None


def _continued_pieces(begin: int = 0) -> str | None:
    r"""#285: bash joins `\<newline>` continuations before it splits a command,
    so `rm -r\<newline>f ~` split on the newline hid `rm -rf ~`. Each long
    command with one is also checked with every `\<newline>` removed: its new
    pieces as check_command checks a command (every reading; over _SMALL chars
    the head and the whole piece), its fork bomb. Bash keeps some of them (in
    single quotes, a quoted heredoc, `$'...'`, after `\\`, in a comment), but
    the command as written was checked already: removing them all only asks
    more, with no quote tracking. Runs after every other check allowed, so any
    reason develop gave is still the one given. Linear: one replace, one split.
    A check here can add long commands or pieces (xargs input): they are checked
    too. *begin*: the first of _st.continued not checked yet (_near_risky)."""
    start, items, i = len(_st.long), list(_st.continued.items()), begin
    while i < len(items):
        command, depth = items[i]
        i += 1
        _tick()
        joined = command.replace("\\\n", "")
        if "()" in joined and _FORK_BOMB.search(joined):
            return REASONS["fork_bomb"]
        _tick()
        _st.quoted.setdefault(joined, depth)  # #295: its quote-aware split, last
        known = set(_long_pieces(command) or ())
        for piece in dict.fromkeys(_SPLIT.split(joined)):
            if piece in known:
                continue
            _tick()
            if len(piece) > _SMALL:
                if reason := _head(piece):
                    return reason
                if len(piece) > _WHOLE_MAX:
                    return REASONS["too_long"]
                if reason := _raw(piece):
                    return reason
                _st.windowed.setdefault(piece, depth)  # #286
            elif _RELEVANT.search(piece) and (reason := _readings(piece, depth, False)):
                return reason
        if len(_st.continued) > len(items):
            items = list(_st.continued.items())
    return _whole_pieces(start)


def _near_risky() -> str | None:
    r"""#286: the full check on windows of each long piece, one around each
    _RELEVANT token (_Windows): before it, a piece over _SMALL chars only got
    the raw patterns, so `V=<2,500 chars> rm -fr ~`, `rm -fr<1M blanks>~` or
    `cat .env <3,000 chars>` were allowed. A window asks only when its full
    check asks: a token alone never does. Runs after every other check allowed,
    so any reason develop gave is still the one given. A window that cannot be
    cut, or windows that do not all fit the clock, ask ("too_long").
    A window's check can add long pieces or commands (xargs input): they get
    _whole_pieces, _continued_pieces and windows too. #295: when all of that
    allowed, the long commands' quote-aware pieces (_quoted_pieces), whose
    long pieces are windowed here in turn."""
    seen: set[str] = set()
    items: list[tuple[str, int]] = []
    i, n_long, n_cont, n_quoted = 0, len(_st.long), len(_st.continued), 0
    while True:
        _tick()
        if i == len(items) and len(_st.windowed) > i:
            items = list(_st.windowed.items())
        if i < len(items):
            piece, depth = items[i]
            i += 1
            view, n = _Windows(piece), 0
            for n, window in enumerate(view, 1):
                if window is None:
                    return REASONS["too_long"]
                if window in seen:
                    continue
                seen.add(window)
                if reason := _readings(window, depth, False):
                    return reason
            if n:  # it holds a _RELEVANT token
                _far_pipelines(view, depth)
        elif len(_st.long) > n_long:
            start, n_long = n_long, len(_st.long)
            if reason := _whole_pieces(start):
                return reason
        elif len(_st.continued) > n_cont:
            begin, n_cont = n_cont, len(_st.continued)
            if reason := _continued_pieces(begin):
                return reason
            n_long = len(_st.long)  # _continued_pieces ran _whole_pieces on those
        elif len(_st.quoted) > n_quoted:  # #295: only once everything above allowed
            begin, n_quoted = n_quoted, len(_st.quoted)
            if reason := _quoted_pieces(begin):
                return reason
            n_quoted = len(_st.quoted)  # _quoted_pieces split those added meanwhile
        else:
            return None


def _aims(word: str) -> bool:
    """An operand some rule reads wherever it stands in a command (_check_argv):
    an rm or chmod target, chmod's mode, git push's `+ref`."""
    if word[0] == "+" or word in _OPEN_MODES:
        return True
    if len(word) > 2 * _HEAD:
        return False
    if "{" in word and _aimed_alts(word):
        return True
    op = word.translate(_UNQUOTE)
    if op[:1] == "%" or op[1:2] == ":" or op.startswith(("/mnt/", "/cygdrive/")) or (
            op[:1] == "/" and op[2:3] in ("", "/")):  # #359: C:/, /c/Users, %USERPROFILE%
        if op.count("/") <= 5 and _drive_target(op, True):
            return True
    name = op[op.rfind("/") + 1:]  # `../f1`: no target ends in a plain name (_target is slower)
    if name not in ("", ".", "..", "*", ".*") and "/" in op:
        return False
    return (op[:1] in ("~", "$", "/", ".", "*") or ".." in op) and _target(op) is not None


def _aimed_alts(word: str) -> str:
    """The alternatives _aims names in a brace list, as a short one (`{f0,f1,~}`
    -> `{x,~}`), or ""."""
    alts = []
    for k, alt in enumerate(dict.fromkeys(word.replace("{", ",").replace("}", ",}").split(","))):
        if not k & 1023:
            _tick()
        if alt[:1] == "}":  # what follows the list: `{a,b}/x` is not `/x`
            alt = alt[1:] if not alt[1:].strip("/*") else ""
        if alt and _aims(alt):
            alts.append(alt)
    return "{x," + ",".join(alts) + "}" if alts else ""


def _names_far(text: str) -> bool:
    """One of _FAR_PROGS is a word of *text*, or may be (`$'rm'`)."""
    if "$'" in text:
        return True
    raw = text.encode("ascii", "replace").lower()  # bytes: str.translate is slow past ASCII
    return not _FAR_PROGS.isdisjoint(raw.translate(_NOT_WORD, b"'\"\\").split())


def _plain(w: str) -> bool:
    """A quick yes for most file names and brace lists (`src/a_b-1.py`, `/home/u/x`,
    `{a,b}/x`): _aims is false for them and they hold no separator, option or
    redirection."""
    first = w[0]
    if (first.isalnum() or first == "{") and w[-1] != "/" and _HARD.isdisjoint(w):
        if "{" not in w and "}" not in w:
            return w not in _OPEN_MODES
        # An alternative may be `/` or a mode, or hold quotes blanked out as `_`.
        if not any(x in w for x in ("{/", ",/", "/,", "/}", "/{", "777", "_")):
            return True
    if first == "/" and w[2:3] not in ("", "/"):  # not `/c`
        first = w[1:2]
    return (first.isalpha() and w[-1].isalnum() and not w.startswith(("/mnt/", "/cygdrive/"))
            and w.replace("/", "").replace(".", "").replace("-", "").replace("_", "").isalnum())


def _dull(w: str) -> bool:
    """An operand _shorten may drop unread: no separator, option or redirection, and
    not one _aims names. A word with a `_` may hold blanked quotes: only _plain's."""
    return bool(w) and (_plain(w) or (
        "_" not in w and w[0] not in "-#" and w != "\\" and len(w) <= 2 * _HEAD
        and _CUTS.isdisjoint(w) and _REDIR_CHARS.isdisjoint(w) and not _aims(w)))


def _far_pipelines(view: _Windows, depth: int) -> None:
    """#296: a window holds _CONTEXT chars around a _RELEVANT token, so a flag or
    operand further away was missed (`rm -fr <3,000 files> ~`, `git push origin
    <3,000 refs> -f`, `curl x <1,500 headers> | sh`). Each pipeline of *view* over
    _CONTEXT chars that names one of _FAR_PROGS is noted in short form (_shorten).
    A pipeline ends at an unquoted newline, at a `;`, `&` or paren outside a
    substitution, or at a comment. Where a quote outside a comment never closes,
    only the lines before it count: bash does not run the rest.

    Cheap on everything else: one search for a program, then one step per
    separator; only the words of such a pipeline are read."""
    text, masked = view.text, view.masked
    if len(text) <= _CONTEXT or not _names_far(text):
        return
    unclosed = view.starts[-1] if view.ends and view.ends[-1] > len(text) else None
    # An escaped space is part of its word, and `\\\\` escapes nothing after it.
    masked = masked.replace("\\\\", "__").replace("\\ ", "__")
    spans, start, nest, skip, ticked = [], 0, 0, 0, False

    def end(at: int) -> None:
        if at - start > _CONTEXT:
            spans.append((start, at))

    for k, m in enumerate(_PIPE_ENDS.finditer(masked)):
        if not k & 1023:
            _tick()
        c, at = m.group(), m.start()
        if at < skip or (len(c) > 1 and c[1] != "("):
            continue  # in a comment; an escape, `>&`, `|&`
        if c == "#":
            if at and masked[at - 1] not in " ;&|()\n":
                continue
            end(at)
            skip = masked.find("\n", at)
            skip = len(masked) if skip < 0 else skip
            if unclosed is not None and at < unclosed and "\n" not in text[at:unclosed]:
                unclosed = None
            start = skip
        elif c == "\n" or (c == ";" and not nest):
            end(at)
            start, nest, ticked = at + 1, 0, False
        elif c == "`":
            ticked = not ticked
        elif ticked:
            continue
        elif len(c) > 1:  # `$(`, `<(`
            nest += 1
        elif nest:
            nest += (c == "(") - (c == ")")
        elif c == ")" and masked[at + 1:at + 65].lstrip(" ").startswith(("|", ">", "2")):
            continue  # `( echo ~ ) | xargs rm -r`
        else:
            end(at)
            start = at if c == "(" else at + 1
    end(len(masked))
    runs = len(masked) if unclosed is None else masked.rfind("\n", 0, unclosed)
    for a, b in spans:
        _tick()
        # One word (minified JSON) has no operand.
        if b <= runs and " " in masked[a:b].strip(" ") and _names_far(text[a:b]) and (
                short := _shorten(text[a:b], masked[a:b])):
            _st.far.setdefault(short, depth)


def _shorten(text: str, masked: str) -> str | None:
    """A pipeline without the words that cannot change its check (*masked*: with
    its quotes blanked out), or None when that is still over MAX_PARSE. Kept, per
    simple command (every separator is kept):

    * its first _HEAD chars and its last word;
    * the words up to its program: after assignments, _LEAD words and their
      options (a repeated pair, `-n 1 -n 1`, is dropped whole, so xargs still
      finds its command); for git, up to its subcommand;
    * the first of each option or redirection, with the word after it;
    * every operand _aims names (`~`, `/`, `$HOME`, `777`, `+ref`), with a
      repeated option before it.

    A word over 2 * _HEAD chars becomes `x` (a brace list: its alternatives
    _aims names). Linear: each different word is read once to see whether it can
    matter (_dull); the walk goes from one that can to the next."""
    out: list[str] = []
    size = used = 0  # used: chars kept of this command
    seen: set[object] = set()  # this command's options and (option, next word) pairs
    lead = True  # its program (or git's subcommand) is still to come
    option, kept = "", False  # the word before, when it is an option
    last = ""  # the word before, when dropped
    words = masked.split(" ")
    at = [0, *accumulate(len(w) + 1 for w in words)]
    _tick()
    matter = set()
    for k, w in enumerate(set(words)):
        if not k & 1023:
            _tick()
        if not _dull(w):
            matter.add(w)
    stops = [k for k, w in enumerate(words) if w in matter]
    stops.append(len(words))
    _tick()
    i = stop = steps = 0
    while i < len(words):
        steps += 1
        if not steps & 1023:
            _tick()
        if not (lead or option or used < _HEAD):  # on to the next word that matters
            while stops[stop] < i:
                stop += 1
            if stops[stop] > i:
                i = stops[stop]
                last = text[at[i - 1]:at[i] - 1]
                continue
        w, a = words[i], at[i]
        i += 1
        if not w or w == "\\":  # `\`: of a `\;` the split cut (`find -exec rm ... \;`)
            continue
        word = text[a:a + len(w)]
        if len(w) > 2 * _HEAD and "{" in w and (alts := _aimed_alts(word)):
            w = word = alts
        before, option = option, ""
        if cut := not _CUTS.isdisjoint(w):
            rest = w
            for redir in _AMP_REDIRS:
                rest = rest.replace(redir, "")
            cut = not _CUTS.isdisjoint(rest)
        elif w[0] == "_" and len(w) <= 4:
            cut = _CUTS.issuperset(word.translate(_UNQUOTE) or "x")
        keep = cut or used < _HEAD or w[0] == "#"
        if not cut and ((w[0] == "-" and w != "-") or not _REDIR_CHARS.isdisjoint(w)):
            key = w.split("=", 1)[0]
            keep = keep or key not in seen
            seen.add(key)
            option, kept, before = word, keep, ""
        elif not cut:
            if before:  # maybe the option's value
                keep = keep or kept or (
                    (before, word) not in seen if lead else _aims(word))
                seen.add((before, word))
            elif lead and not _ASSIGN_WORD.match(w):
                keep, lead = True, _prog(word) in _LEAD
            else:
                keep = keep or _aims(word)
        if not keep:
            last = word
            continue
        parts = [last] if cut and last else [before] if before and not kept else []
        for part in (*parts, word):
            if len(part) > 2 * _HEAD and not cut:
                part = "x=x" if _ASSIGN_WORD.match(part) else "-x" if part[0] == "-" else "x"
            out.append(part)
            size += len(part) + 1
            used += len(part) + 1
        if size > MAX_PARSE:
            return None
        last = ""
        if cut:  # the next command, which may start in this word (`x|sh`)
            first = "" if w[0] == "_" else w[max(w.rfind(c) for c in _CUTS) + 1:]
            used, seen = len(first), set()
            lead = not first or _prog(first) in _LEAD or _ASSIGN_WORD.match(first) is not None
    if last:
        out.append(last if len(last) <= 2 * _HEAD else "x")
    return " ".join(out)


def _far_answer() -> str | None:
    """The check of each short form (_far_pipelines), last of all: no answer given
    before changes."""
    for short, depth in _st.far.items():
        _tick()
        if reason := _readings(short, depth, False):
            return reason
    key = _st.wiped or _st.deferred
    return REASONS[key] if key else None


def _quoted_pieces(begin: int = 0) -> str | None:
    r"""#295: the split of a long command on `;`, `&&`, `||` and newlines
    ignores quotes, so `bash -c 'cd /tmp; rm -fr ~'` after a long prefix became
    `bash -c 'cd /tmp` and ` rm -fr ~'`: neither parses, the raw patterns miss
    `-fr`, and #286's windows only see long pieces. Each long command is split
    again where bash would split it (_QuotedSplit); each new piece is checked
    with every reading up to _SMALL chars (when it holds a _RELEVANT token),
    else by its windows (_near_risky). Not the raw patterns: develop ran them on
    each old piece, so on a joined one they could only add matches across a
    quoted separator (`echo '... dd if=x; of=/dev/null'`), false asks. Pieces
    the old split also gave are skipped. Runs last in _near_risky, after every
    other check allowed, so any reason develop gave is still the one given. A
    check here can add long commands (xargs input): they are split too.
    *begin*: the first of _st.quoted not split yet."""
    items, i = list(_st.quoted.items()), begin
    while i < len(items):
        command, depth = items[i]
        i += 1
        _tick()
        if not any(c in command for c in _OPENERS):
            continue  # nothing can join two pieces of the old split
        known = set(_long_pieces(command) or ())
        for piece in dict.fromkeys(_QuotedSplit(command).pieces()):
            if piece in known:
                continue
            _tick()
            if len(piece) > _SMALL:
                if len(piece) > _WHOLE_MAX:
                    return REASONS["too_long"]
                # No raw patterns: `dd if=x; of=/dev` in quotes.
                _st.windowed.setdefault(piece, depth)
            elif _RELEVANT.search(piece) and (reason := _readings(piece, depth, False)):
                return reason
        if len(_st.quoted) > len(items):
            items = list(_st.quoted.items())
    return None


def _escapes(text: str, p: int) -> int:
    """After the escapes starting at text[p] (a backslash): a run of them is
    skipped 4,096 chars at a time, not one pair per loop."""
    while True:
        run = text[p:p + 4096]
        k = len(run) - len(run.lstrip("\\"))
        if k < len(run) or k % 2:
            return p + k + k % 2  # an odd run escapes the char after it
        if not run:
            return p
        p += k
        _tick()


class _Windows:
    r"""#286: the windows of one long piece, in order (None: one cannot be cut).

    Blank runs (spaces, tabs) are collapsed to one space first. Each window
    holds _CONTEXT chars on each side of a _RELEVANT token, up to _REGION chars
    (later tokens within it share it), cut to make sense as a command:

    * Quoted regions are found in one pass (bash's rules outside comments and
      `$'...'`; a backslash escapes outside single quotes). A cut inside one
      reopens it (its quote char) and, when it was closed, closes it; one never
      closed stays open, so the window fails to parse and gets the raw
      patterns, as a short piece would.
    * The window ends at the last unquoted space in its last _CONTEXT chars,
      else mid-word (never after a lone backslash).
    * It starts with the first words (up to _HEAD chars) of the command running
      where it starts (after the last unquoted `|`, `&`, `(`, `)` or backtick,
      not `>&`, `&>` or `>|`), so `echo <long> rm -fr ~` stays an echo; then the
      word it starts in: from its start if near, else its first _HEAD chars
      joined to the rest (`V=aaa…aaa rm -fr ~`, `-m "…`, `"$(…`), cut inside
      the same quoted region as the rest or where nothing is open.

    Linear: blank runs halve per pass (one replace each); one pass of the
    quoting (plain `re` runs, one find per single-quoted region) and one to
    blank the quoted regions out of a copy; the command and word starts are
    searched backwards in that copy from the previous window's start (rfind);
    _RELEVANT is searched in _SCAN-char slices. The clock is read in every
    loop."""

    def __init__(self, piece: str) -> None:
        text = piece.replace("\t", " ")
        while "  " in text:  # at most ~21 passes for 2 MiB
            _tick()
            text = text.replace("  ", " ")
        self.text = text
        self.starts: list[int] = []  # each quoted region's opening quote
        self.ends: list[int] = []  # after its closing quote; len(text) + 1 if never closed
        self._quotes()
        # The text with every quoted region blanked out ("_"), same offsets: its
        # spaces and _STARTS are the unquoted ones (one rfind each).
        parts, prev, n = [], 0, len(text)
        for k, (start, end) in enumerate(zip(self.starts, self.ends)):
            if not k & 1023:
                _tick()
            end = min(end, n)
            parts += (text[prev:start], "_" * (end - start))
            prev = end
        parts.append(text[prev:])
        self.masked = "".join(parts)
        self._at, self._cmd, self._word = 0, 0, 0  # _begin's last answer, for the next

    def _quotes(self) -> None:
        text, n, p, steps = self.text, len(self.text), 0, 0
        while p < n:
            steps += 1
            if not steps & 1023:
                _tick()
            if m := _BRACE_RUN.match(text, p):  # stops at \ ' " ` $ { }
                p = m.end()
                if p >= n:
                    break
            c = text[p]
            if c == "\\":
                p = _escapes(text, p)
            elif c == "'":
                q = text.find("'", p + 1)
                self.starts.append(p)
                p = n + 1 if q < 0 else q + 1
                self.ends.append(p)
            elif c == '"':
                q = p + 1
                while q < n:
                    steps += 1
                    if not steps & 1023:
                        _tick()
                    if m := _DQ_RUN.match(text, q):  # stops at \ " $ `
                        q = m.end()
                        if q >= n:
                            break
                    if text[q] == '"':
                        break
                    q = _escapes(text, q) if text[q] == "\\" else q + 1
                self.starts.append(p)
                p = n + 1 if q >= n else q + 1
                self.ends.append(p)
            else:
                p += 1

    def _quoted(self, p: int) -> int:
        """The quoted region p is inside (after its opening quote, before its
        end), or -1."""
        i = bisect_right(self.starts, p) - 1
        return i if i >= 0 and self.starts[i] < p < self.ends[i] else -1

    def _space_before(self, lo: int, hi: int) -> int:
        """The last unquoted, unescaped space in text[lo:hi], or -1."""
        text, masked = self.text, self.masked
        while (p := masked.rfind(" ", lo, hi)) > 0 and text[p - 1] == "\\":
            _tick()
            hi = p
        return p

    def _start_before(self, lo: int, hi: int) -> int:
        """The last unquoted command start (_STARTS) in text[lo:hi], or -1:
        not escaped, nor `>&`, `<&`, `&>` or `>|`."""
        text, masked = self.text, self.masked
        last = {c: masked.rfind(c, lo, hi) for c in _STARTS}
        while (p := max(last.values())) >= 0:
            _tick()
            c, prev, after = text[p], text[p - 1:p], text[p + 1:p + 2]
            if not (prev == "\\" or (c in "&|" and prev in ("<", ">"))
                    or (c == "&" and after == ">")):
                return p
            last[c] = masked.rfind(c, lo, p)
        return -1

    def _begin(self, a: int) -> tuple[int, int]:
        """(start of the command running at a, start of the word a is in);
        a never decreases between calls."""
        cmd, word, lo = self._cmd, self._word, self._at
        if (p := self._start_before(lo, a)) >= 0:
            cmd = word = lo = p + 1
        if (p := self._space_before(lo, a)) >= 0:
            word = p + 1
        self._at, self._cmd, self._word = a, cmd, word
        return cmd, word

    def _head(self, lo: int, cut: int) -> str:
        """text[lo:cut], cut moved back out of a quoted region and off a
        trailing backslash: it ends where nothing is open (a command's first
        word longer than _HEAD)."""
        if (i := self._quoted(cut)) >= 0:
            cut = self.starts[i]
        return self.text[lo:cut].rstrip("\\")

    def window(self, a: int, s: int, b: int) -> tuple[str | None, int]:
        """The window for text[a:b] (a token at s), and where its text ends."""
        text, n = self.text, len(self.text)
        cmd, word = self._begin(a)
        parts, lo = [], cmd
        if word - cmd > _HEAD:  # the command's first words, then from the word at a
            p = self._space_before(cmd, cmd + _HEAD + 1)
            parts.append(text[cmd:p + 1] if p > cmd else self._head(cmd, cmd + _HEAD) + " ")
            lo = word
        x, prefix = lo, ""
        if a - word > 2 * _HEAD:  # deep in a long word: its head, then the rest
            i, cut = self._quoted(a), word + _HEAD
            j = self._quoted(cut)
            if j >= 0 and j != i:  # cut where nothing is open, then reopen a's quote
                cut = self.starts[j]
            head = text[lo:cut]
            if j < 0 or j != i or text[self.starts[j]] == '"':
                head = head.rstrip("\\")  # not a lone backslash before the rest
            parts.append(head)
            if i >= 0 and i != j:
                prefix = text[self.starts[i]]
            x = a
            if i < 0 or text[self.starts[i]] == '"':  # not an escape's second char
                while x < s and text[x - 1] == "\\":
                    x += 1
                if text[x - 1] == "\\":
                    return None, b
        y, suffix = b, ""
        if b < n:
            if (p := self._space_before(max(s, b - _CONTEXT), b + 1)) > s:
                y = p
            else:
                i = self._quoted(b)
                if i < 0 or text[self.starts[i]] == '"':
                    while y > s and text[y - 1] == "\\":
                        y -= 1
                if i >= 0 and self.ends[i] <= n:
                    suffix = text[self.starts[i]]
        return "".join(parts) + prefix + text[x:y] + suffix, y

    def _token(self, pos: int) -> tuple[int, int] | None:
        """The span of the next _RELEVANT match from pos, searched a slice at
        a time (a match cut by a slice's end is found in the next one, which
        starts _TOKEN_MAX before it)."""
        text, n = self.text, len(self.text)
        while pos < n:
            _tick()
            end = min(n, pos + _SCAN)
            if m := _RELEVANT.search(text[pos:end]):
                return pos + m.start(), pos + m.end()
            if end == n:
                break
            pos = end - _TOKEN_MAX
        return None

    def __iter__(self):
        n, pos, done = len(self.text), 0, -1
        while (span := self._token(pos)) is not None:
            s, e = span
            if e <= done:  # its context was in the last window
                pos = e
                continue
            a = max(0, s - _CONTEXT)
            window, y = self.window(a, s, min(n, a + _REGION))
            yield window
            if window is None or y >= n:
                return
            done = y - _CONTEXT
            pos = max(e, done - _TOKEN_MAX)


# #295: where a quoted or nested region starts (_QuotedSplit); a command
# without any of these is not split again (an escaped `\;` alone is left as is).
_OPENERS = ("'", '"', "`", "$")
_BREAKS = " \t\n;&|()<>"  # before a `#` that starts a comment


class _OpenError(Exception):
    """A quote, substitution or `${` never closed (or nested past _MAX_NEST)."""


class _QuotedSplit:
    r"""#295: a long command's pieces where bash splits it: at `;`, `&&`, `||`
    and newlines outside quotes, substitutions, `${...}`, escapes (`\;`),
    comments and heredoc bodies. `\<newline>` is left to _continued_pieces,
    which adds the joined copy to _st.quoted.

    One pass over the command with _Scan's rules (comments at a word start,
    `'...'`, `"..."` with `$(...)`, backticks and `${...}` inside, `$'...'`,
    `$"..."`, `$(...)` with nested parens and heredocs, `((...))`, `$((...))`
    and `$[...]` as arithmetic up to their close across lines (`<<` inside is a
    shift; a `)` closing only `((`'s inner paren, which bash may re-read as
    `( (`, or one opening nothing in `$[`, is unsure: an unclosed region),
    heredoc bodies skipped), without building any text: it records the
    outermost regions that hold a separator (adjacent ones merged when no
    separator lies between them). Each region becomes one piece, from the
    separator before it to the one after it; every other piece is one of the
    old split's. A region never closed runs to the end: the rest is one piece.
    So does a top-level heredoc never closed, or a `<<` that may still be a
    shift (`((`, `$[` or `[[` before it on its line, or a number as delimiter).
    Each top-level heredoc body is then read as code by a scanner of its own,
    bounded by the body (a quote it never closes ends there), and an unquoted
    one with `$(` or a backtick also as double-quoted text; their regions go to
    the same list (`root`), each body read once at its own level.

    Not read like bash: `case` patterns' `)` inside `$(...)` (closes the
    substitution early), and `#` inside `((`/extglob groups (a comment).

    Linear: plain runs are skipped with _BRACE_RUN / _DQ_RUN, a quoted region
    with one find, `#`, `<<`, parens and newlines are found with str.find from
    the current offset (each kept until passed, so each char is searched once
    per kind), backslash runs a chunk at a time (_escapes), chains of
    `\<newline>` by doubling slices (_units), a heredoc's end by str.find of its
    delimiter (one step per line holding it; nested bodies are found again by
    each enclosing level, at C speed, at most _MAX_NEST levels). The clock is
    read every 256 steps."""

    def __init__(self, text: str, end: int | None = None,
                 root: _QuotedSplit | None = None) -> None:
        self.s, self.n = text, len(text) if end is None else end
        self.root = root or self
        self.regions: list[list[int]] = []  # the root's, merged as they come in order
        self.unsorted = False  # a region came in before the last one (a body's second pass)
        self.steps = self.nest = 0
        self.next: dict[str, tuple[int, int]] = {}  # key -> (searched from, found at)
        self.last: dict[str, tuple[int, int]] = {}  # key -> (searched up to, found at)

    def pieces(self) -> list[str]:
        """The pieces holding a region, in order."""
        try:
            self._code(0, top=True)
        except _OpenError:
            pass  # _code recorded the region that did not close, up to the end
        s, out, lo, regions = self.s, [], 0, self.regions
        if self.unsorted:
            regions.sort()
            merged: list[list[int]] = []
            for k, (a, b) in enumerate(regions):
                if not k & 255:
                    _tick()
                if merged and (a <= merged[-1][1]
                               or _SPLIT.search(s, merged[-1][1], a) is None):
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            regions = merged
        for k, (a, b) in enumerate(regions):
            if not k & 255:
                _tick()
            start = lo
            for sep in (";", "\n", "&&", "||"):
                if (p := s.rfind(sep, lo, a)) >= 0:
                    start = max(start, p + len(sep))
            nxt = regions[k + 1][0] if k + 1 < len(regions) else self.n
            m = _SPLIT.search(s, b, nxt)
            lo = m.start() if m else self.n
            out.append(s[start:lo])
        return out

    def _step(self) -> None:
        self.steps += 1
        if not self.steps & 255:
            _tick()

    def _escape(self, i: int) -> int:
        """After the escape at text[i] (a backslash); a run via _escapes."""
        if self.s.startswith("\n\\\n", i + 1):  # a chain of continuations at once
            return i + 2 * self._units(i, ahead=True)
        return _escapes(self.s, i) if self.s.startswith("\\", i + 1) else i + 2

    def _run(self, i: int, c: str) -> int:
        """The length of the run of *c* starting at text[i] (up to the end),
        4,096 chars a step."""
        s, n, run = self.s, self.n, 0
        while True:
            chunk = s[i + run:min(n, i + run + 4096)]
            t = len(chunk) - len(chunk.lstrip(c))
            run += t
            if t < len(chunk) or not chunk:
                return run
            self._step()

    def _enter(self) -> None:
        self.nest += 1
        if self.nest > _MAX_NEST:
            raise _OpenError

    def _add(self, a: int, b: int) -> None:
        """An outermost region text[a:b]: kept (in the root's list) when it
        holds a separator."""
        root = self.root
        s, regions = root.s, root.regions
        if _SPLIT.search(s, a, b) is None:
            return
        if not regions:
            regions.append([a, b])
        elif a < regions[-1][0]:
            regions.append([a, b])
            root.unsorted = True
        elif a <= regions[-1][1] or _SPLIT.search(s, regions[-1][1], a) is None:
            regions[-1][1] = max(regions[-1][1], b)  # overlapping, or no separator between
        else:
            regions.append([a, b])

    def _find(self, key: str, i: int) -> int:
        """The next *key* at or after i (the end if none), kept until passed.
        Searched again only from a lower i."""
        start, p = self.next.get(key, (0, -1))
        if p < i or i < start:
            p = self.s.find(key, i, self.n)
            p = self.n if p < 0 else p
            self.next[key] = (i, p)
        return p

    def _comment(self, i: int) -> bool:
        r"""The `#` at i starts a comment: it starts a word (also after
        `\<newline>` continuations, which bash removes first)."""
        s, j = self.s, i
        while j >= 2 and s[j - 1] == "\n":
            self._step()  # #295 QA: a long walk back reads the clock
            units = self._units(j)  # a chain of `\<newline>`: all but maybe its first go
            if units > 1:
                j -= 2 * (units - 1)
            k = j - 1  # the newline: a continuation when an odd backslash run ends there
            b = k
            while b and s[b - 1] == "\\":  # the run only, no slice copied
                b -= 1
                if not (k - b) & 4095:
                    self._step()
            if not (k - b) % 2:
                break
            j = k - 1
        return j == 0 or s[j - 1] in _BREAKS

    def _units(self, j: int, ahead: bool = False) -> int:
        """How many `\\<newline>` end at text[j] (*ahead*: start there),
        counted by doubling slices (C-speed compares, no Python step per unit)."""
        s, n, unit, count, size = self.s, self.n, "\\\n", 0, 1
        while size:
            self._step()
            if ahead:
                a, b = j + 2 * count, j + 2 * (count + size)
            else:
                a, b = j - 2 * (count + size), j - 2 * count
            if a >= 0 and b <= n and s[a:b] == unit * size:
                count += size
                size *= 2
            else:
                size //= 2
        return count

    def _code(self, i: int, top: bool) -> int:
        """Shell code from i: the whole command or a heredoc body (top: records
        regions), or a `$(` body up to its `)` (returns the index after it)."""
        s, n = self.s, self.n
        # heredocs: (delimiter, <<-, quoted, where the `<<` is)
        pending: list[tuple[str, bool, bool, int]] = []
        parens = 0
        arith = not top and s.startswith("(", i)  # $((: `#` is not a comment, `<<` a shift
        while i < n:
            self._step()
            k = self._find("#", i) if arith else min(self._find("#", i), self._find("<<", i))
            if pending:
                k = min(k, self._find("\n", i))
            if not top:
                k = min(k, self._find("(", i), self._find(")", i))
            else:  # #295 QA: `((` (also `for ((`) is arithmetic, across lines
                k = min(k, self._find("((", i))
            if m := _BRACE_RUN.match(s, i, k):  # stops at \ ' " ` $ { } (and at k)
                i = m.end()
                if i >= n:
                    break
            c, a = s[i], i
            try:
                if c == "(" and s.startswith("((", i) and not arith:
                    self._enter()  # `((...))`: `<<` inside is a shift, up to its `))`
                    i = self._code(i + 1, top=False)
                    if top:
                        self._add(a, i)
                elif c == "(":
                    run = self._run(i, "(")
                    parens += run
                    i += run
                elif c == ")":
                    run = self._run(i, ")")
                    if arith and run == parens:  # #295 QA: `((: )` closes only its inner
                        raise _OpenError  # `(`: bash may re-read `((` as `( (`; unsure
                    if run > parens:  # the last one needed closes the substitution
                        self.nest -= 1
                        return i + parens + 1
                    parens -= run
                    i += run
                elif c == "#":
                    if not arith and self._comment(i):
                        p = s.find("\n", i, n)
                        i = n if p < 0 else p
                    else:
                        i += 1
                elif c == "<":  # `<<` (the only `<` found)
                    i = i + 3 if s.startswith("<<<", i) else self._heredoc_op(i, pending)
                elif c == "\n":
                    i = self._bodies(i + 1, pending, top)
                elif c == "\\":
                    i = min(self._escape(i), n)
                    if top and s[i - 1] in ";&|":  # `\;` (not `\<newline>`: _continued_pieces)
                        self._add(i - 2, i)
                elif c == "'":
                    q = s.find("'", i + 1, n)
                    if q < 0:
                        raise _OpenError
                    i = q + 1
                    if top:
                        self._add(a, i)
                elif c == '"':
                    i = self._dq(i + 1)
                    if top:
                        self._add(a, i)
                elif c == "`":
                    i = self._backtick(i)
                    if top:
                        self._add(a, i)
                elif c == "$":
                    i = self._dollar(i, False)
                    if top and i - a > 1:
                        self._add(a, i)
                else:  # { }
                    i += self._run(i, c)
            except _OpenError:
                if top:
                    self._add(a, n)
                raise
        if not top:
            raise _OpenError
        return n

    def _dq(self, i: int, end: int | None = None, record: bool = False) -> int:
        """Inside double quotes from i, to after the closing quote; with *end*,
        an unquoted heredoc body text[i:end] (no closing quote). *record*: a
        top-level body, whose substitutions are regions."""
        self._enter()
        s, stop = self.s, self.n if end is None else end
        while i < stop:
            self._step()
            if m := _DQ_RUN.match(s, i, stop):  # stops at \ " $ `
                i = m.end()
                continue
            c, a = s[i], i
            if c == '"':
                i += 1
                if end is None:
                    self.nest -= 1
                    return i
                continue
            try:
                if c == "\\":
                    i = self._escape(i)
                elif c == "$":
                    i = self._dollar(i, True)
                else:
                    i = self._backtick(i)
            except _OpenError:
                if record:
                    self._add(a, self.n)
                raise
            if record and i - a > 1:
                self._add(a, i)
        if end is None:
            raise _OpenError
        self.nest -= 1
        return stop

    def _dollar(self, i: int, quoted: bool) -> int:
        s = self.s
        nxt = s[i + 1:i + 2]
        if nxt == "(":
            self._enter()
            return self._code(i + 2, top=False)
        if nxt == "{":
            return self._brace(i + 2, quoted)
        if nxt == "[":  # $[...]: old arithmetic, `<<` inside is a shift
            return self._bracket(i + 2)
        if nxt == "'" and not quoted:  # $'...'
            if not (m := _ANSI.match(s, i + 2, self.n)):
                raise _OpenError
            return m.end()
        if nxt == '"' and not quoted:  # $"..."
            return self._dq(i + 2)
        return i + 1

    def _backtick(self, i: int) -> int:
        if not (m := _BACKTICK.match(self.s, i + 1, self.n)):
            raise _OpenError
        return m.end()

    def _brace(self, i: int, quoted: bool) -> int:
        """`${...}` from i, to after its `}` (as _Scan.brace)."""
        self._enter()
        s, n, depth = self.s, self.n, 0
        while i < n:
            self._step()
            if m := _BRACE_RUN.match(s, i, n):
                i = m.end()
                continue
            c = s[i]
            if c == "\\":
                i = self._escape(i)
            elif c == "'" and not quoted:
                q = s.find("'", i + 1, n)
                if q < 0:
                    raise _OpenError
                i = q + 1
            elif c == '"':
                i = self._dq(i + 1)
            elif c == "$":
                i = self._dollar(i, quoted)
            elif c == "`":
                i = self._backtick(i)
            elif c == "{":
                run = self._run(i, c)
                depth += run
                i += run
            elif c == "}":
                run = self._run(i, c)
                if run > depth:  # the last one needed closes it
                    self.nest -= 1
                    return i + depth + 1
                depth -= run
                i += run
            else:  # `'` in double quotes
                i += 1
        raise _OpenError

    def _bracket(self, i: int) -> int:
        """`$[...]` from i, to after its `]` (nested `[ ]` counted, quotes and
        substitutions read, `<<` a shift)."""
        self._enter()
        s, n, depth, parens = self.s, self.n, 0, 0
        while i < n:
            self._step()
            k = min(self._find("[", i), self._find("]", i), self._find("(", i), self._find(")", i))
            if m := _BRACE_RUN.match(s, i, k):
                i = m.end()
                if i >= n:
                    break
            c = s[i]
            if c == "(":
                parens += 1
                i += 1
            elif c == ")":
                if not parens:  # #295 QA: a `)` that opens nothing: unsure
                    raise _OpenError
                parens -= 1
                i += 1
            elif c == "[":
                depth += 1
                i += 1
            elif c == "]":
                if not depth:
                    self.nest -= 1
                    return i + 1
                depth -= 1
                i += 1
            elif c == "\\":
                i = self._escape(i)
            elif c == "'":
                q = s.find("'", i + 1, n)
                if q < 0:
                    raise _OpenError
                i = q + 1
            elif c == '"':
                i = self._dq(i + 1)
            elif c == "$":
                i = self._dollar(i, False)
            elif c == "`":
                i = self._backtick(i)
            else:  # { }
                i += 1
        raise _OpenError

    def _shift(self, i: int, delim: str) -> bool:
        """#295 QA: the `<<` at i may be a shift, not a heredoc: `((` (also
        `for ((`), `$[` or `[[` earlier on its line, or a number as delimiter."""
        line = self._last("\n", i) + 1
        return delim.isdigit() or any(self._last(k, i) >= line for k in ("((", "$[", "[["))

    def _last(self, key: str, i: int) -> int:
        """The last *key* before i (-1 if none): each call searches only from
        the previous one's i (calls come in order)."""
        upto, p = self.last.get(key, (0, -1))
        if i < upto:
            upto, p = 0, -1
        q = self.s.rfind(key, max(0, upto - len(key) + 1), i)
        p = max(p, q)
        self.last[key] = (i, p)
        return p

    def _heredoc_op(self, i: int, pending: list[tuple[str, bool, bool, int]]) -> int:
        """`<<WORD` / `<<-WORD` (as _Scan.heredoc_op): its body starts after
        the next newline. One that may be a shift (_shift) is an unclosed
        region: the rest is one piece."""
        s, n = self.s, self.n
        j = i + 2
        strip = s.startswith("-", j)
        j += strip
        while j < n and s[j] in " \t":
            self._step()
            j += 1
        delim, quoted = [], False
        while j < n and s[j] not in _WORD_END:
            self._step()
            if m := _CODE_RUN.match(s, j, n):
                delim.append(m.group())
                j = m.end()
                continue
            c = s[j]
            if c == "$" and s[j + 1:j + 2] in ("'", '"'):  # <<$'EOF', <<$"EOF": as quoted
                j += 1
                continue
            if c == "$" and s[j + 1:j + 2] in ("(", "{") or c == "`":  # <<E$(x)F: as written
                end = self._dollar(j, False) if c == "$" else self._backtick(j)
                delim.append(s[j:end])
                j = end
                continue
            if c in "'\"":
                close = s.find(c, j + 1, n)
                if close < 0:
                    raise _OpenError
                delim.append(s[j + 1:close])
                quoted, j = True, close + 1
            elif c == "\\":
                delim.append(s[j + 1:j + 2])
                quoted, j = True, j + 2
            else:  # $ ` # as text
                delim.append(c)
                j += 1
        if delim:
            word = "".join(delim)
            if self._shift(i, word):
                raise _OpenError
            pending.append((word, strip, quoted, i))
        return j

    def _body_end(self, i: int, delim: str, strip: bool, top: bool) -> tuple[int, int] | None:
        """(where the body starting at i stops, after its delimiter line), or
        None when it never closes. Lines are found by str.find of the
        delimiter: one step per line holding it."""
        s, n, size, pos = self.s, self.n, len(delim), i
        while pos < n:
            self._step()
            q = s.find(delim, pos, n)
            if q < 0:
                return None
            ls = q
            if strip:
                while ls > pos and s[ls - 1] == "\t":  # each tab run walked once
                    ls -= 1
            if ls == i or s[ls - 1] == "\n":
                after = q + size
                if after >= n or s[after] == "\n":
                    return ls, min(n, after + 1)
                if not top:  # `EOF)` closes a body inside $(...)
                    k = after
                    while k < n and s[k] in " \t":
                        self._step()
                        k += 1
                    if k < n and s[k] == ")":
                        return ls, after
            nl = s.find("\n", q, n)  # the next line
            if nl < 0:
                return None
            pos = nl + 1
        return None

    def _bodies(self, i: int, pending: list[tuple[str, bool, bool, int]], top: bool) -> int:
        """Skip the pending heredoc bodies starting at i (as _Scan.heredoc_bodies;
        a body inside `$(` may end at `DELIM)`). A top-level body is read on
        its own (_body_regions). A top-level heredoc never closed (also an
        arithmetic `<<` read as one) is an unclosed region: the rest is one
        piece."""
        n = self.n
        for delim, strip, quoted, op in pending:
            end = self._body_end(i, delim, strip, top)
            if end is None:
                if top:
                    self._add(op, n)
                    raise _OpenError
                stop, nxt = n, n
            else:
                stop, nxt = end
            if top:
                self._body_regions(i, stop, quoted)
            i = nxt
        pending.clear()
        return i

    def _body_regions(self, start: int, stop: int, quoted: bool) -> None:
        """#295 QA: the regions of the heredoc body text[start:stop] (`bash
        <<'EOF'` runs it), read as code by a scanner bounded by the body (a
        quote it never closes ends there) and, when unquoted with `$(` or a
        backtick, as double-quoted text. Its regions go to the root's list;
        its own heredoc bodies are read at their level, once."""
        if self.nest >= _MAX_NEST:  # heredocs nested in bodies
            raise _OpenError
        s = self.s
        passes = [True]
        if not quoted and (s.find("$(", start, stop) >= 0 or s.find("`", start, stop) >= 0):
            passes.append(False)
        for as_code in passes:
            inner = _QuotedSplit(s, stop, self.root)
            inner.nest, inner.steps = self.nest + 1, self.steps
            try:
                if as_code:
                    inner._code(start, top=True)
                else:
                    inner._dq(start, stop, record=True)
            except _OpenError:
                pass
            self.steps = inner.steps


def check(tool_name: str, tool_input: object, cwd: str | None = None) -> str | None:
    """The ask reason for a PreToolUse call, or None. *cwd*: the payload's, for
    relative paths into agentwatch's state (is_state_path)."""
    if not isinstance(tool_input, dict):
        return None
    if tool_name == "Bash" and isinstance(tool_input.get("command"), str):
        _st.cwd = cwd if isinstance(cwd, str) and cwd else None
        try:
            return check_command(tool_input["command"])
        finally:
            _st.cwd = None
    path = tool_input.get(_FILE_TOOLS.get(tool_name, ""))
    if isinstance(path, str) and is_guard_file(path):
        return REASONS["guard_off"]
    if isinstance(path, str) and is_state_path(
            path, cwd=cwd if isinstance(cwd, str) and cwd else None):
        return REASONS["controls"]
    if tool_name == "Read" and isinstance(tool_input.get("file_path"), str):
        label = secret_label(tool_input["file_path"])
        return REASONS["secret"].format(label) if label else None
    if tool_name == "Grep":
        return _grep(tool_input)
    return None


# Claude Code's Grep tool prints matching lines only with output_mode
# "content". "files_with_matches" (its default) prints file names and "count"
# per-file counts, so those are allowed: the values never reach the model.
# (Each such call still tells whether a pattern matched: see "Not caught".)
# Any other value is checked like "content".
_GREP_QUIET_MODES = ("files_with_matches", "count")
# Names a Grep glob is matched against. secret_label decides; the ones that
# need their parent dir (id_rsa under .ssh, credentials under .aws, ...) count
# only when the path or the glob's own dirs give it.
_GREP_NAMES = (".env", ".env.local", ".env.production", ".env.development", ".env.test",
               "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", ".netrc",
               "_netrc", ".npmrc", ".pypirc", "config.json", "config", "server.pem",
               "server.key")
_GLOB_MAX = 4096  # chars; a longer Grep glob asks unchecked
_GLOB_ALTS_MAX = 64  # single patterns after splitting and brace expansion
_GLOB_BRACKETS_MAX = 16  # `[` in a Grep glob; more asks unchecked
# Chars in one file-name pattern (`*` runs collapsed); longer asks unchecked.
# Each of up to _GLOB_ALTS_MAX patterns is compiled by fnmatch, so this bounds
# the work; a file name is at most 255 chars on common file systems.
_GLOB_SEG_MAX = 256


def _braces_balanced(glob: str) -> bool:
    """True when every `{` in *glob* is closed by a later `}` and every `}`
    closes one."""
    depth = 0
    for ch in glob:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _glob_split(glob: str) -> list[str]:
    """A Grep `glob` split into patterns as Claude Code documents it: "Spaces,
    and commas outside braces, separate patterns" (`*.{ts,tsx},.env` is two).
    One pass, brace depth counted (the caller has checked they balance)."""
    parts: list[str] = []
    depth = begin = 0
    for i, ch in enumerate(glob):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch.isspace() or (ch == "," and depth == 0):
            if i > begin:
                parts.append(glob[begin:i])
            begin = i + 1
    if len(glob) > begin:
        parts.append(glob[begin:])
    return parts


def _glob_alts(glob: str) -> list[str] | None:
    """The single patterns of a Grep `glob` (_glob_split), each with `{a,b}`
    expanded (innermost first). None past _GLOB_ALTS_MAX patterns or with more
    than _GLOB_BRACKETS_MAX `[` (fnmatch's translate rescans the rest of the
    pattern for each unclosed `[`: quadratic, 0.8 s on 4096 of them)."""
    if glob.count("[") > _GLOB_BRACKETS_MAX:
        return None
    pending = _glob_split(glob)
    out: list[str] = []
    while pending:
        if len(out) + len(pending) > _GLOB_ALTS_MAX:
            return None
        word = pending.pop()
        close = word.find("}")
        start = word.rfind("{", 0, close) if close >= 0 else -1
        if start < 0:
            if word:
                out.append(word)
            continue
        head, tail = word[:start], word[close + 1:]
        pending.extend(head + part + tail for part in word[start + 1:close].split(","))
    return out


def _grep(tool_input: dict) -> str | None:
    """Grep that prints lines of a secrets file asks like Read of it: its `path`
    is one, or its `glob` names one (joined to `path`: `~/.ssh` + `id_*`). A
    directory search whose glob names no secrets file is allowed (none, `*`,
    `**/*`, `*.py`), except in a directory of key files (`~/.ssh`, `~/.aws`,
    `~/.docker`, `~/.kube`), where a glob of only wildcards names them all."""
    mode = tool_input.get("output_mode")
    if mode is None or mode in _GREP_QUIET_MODES:
        return None
    path = tool_input.get("path")
    if not isinstance(path, str) or not path:
        path = "."
    if "\\" in path:
        if os.name != "nt":
            return REASONS["unchecked"]  # an escape or a file-name char on POSIX
        path = path.replace("\\", "/")  # a separator on Windows (path only)
    base = path.rstrip("/") or "/"
    label = secret_label(base)
    if label:
        return REASONS["secret"].format(label)
    glob = tool_input.get("glob")
    if not isinstance(glob, str):
        glob = ""
    # ripgrep's globs read `\\` as an escape (`.e\\nv` is `.env`) and ignore a
    # stray brace (`.env}` is `.env`): not modelled, so they ask unchecked.
    if "\\" in glob or not _braces_balanced(glob) or len(glob) > _GLOB_MAX:
        return REASONS["unchecked"]
    alts = _glob_alts(glob)
    if alts is None:
        return REASONS["unchecked"]
    alts = [a for a in alts if not a.startswith("!")] or ["*"]
    for alt in alts:
        dirs, _, seg = alt.rpartition("/")
        seg = seg.lower()
        while "**" in seg:  # same match; keeps fnmatch's pattern short
            seg = seg.replace("**", "*")
        if len(seg) > _GLOB_SEG_MAX:
            return REASONS["unchecked"]
        names_one = any(ch.isalnum() for ch in seg)
        # `.*`, `.?*`, `.[!.]*`: only wildcards after a leading dot, so it names
        # every dotfile (.env, .netrc, ...), like `.e?v` names .env.
        dotfiles = seg.startswith(".") and not names_one
        # The glob itself as a name (`.env.staging`, `.env.*`, `*.pem`), also
        # without trailing wildcards (`.env.staging*`), then the listed names.
        for lit in {seg, seg.rstrip("*?")} if names_one else ():
            label = secret_label(f"{base}/{dirs}/{lit}" if dirs else f"{base}/{lit}")
            if label:
                return REASONS["secret"].format(label)
        for name in _GREP_NAMES:
            if not fnmatch.fnmatchcase(name, seg):
                continue
            if not names_one and not dotfiles and secret_label(name):
                continue  # `*` over a project: a search, not a secrets read
            label = secret_label(f"{base}/{dirs}/{name}" if dirs else f"{base}/{name}")
            if label:
                return REASONS["secret"].format(label)
    return None
