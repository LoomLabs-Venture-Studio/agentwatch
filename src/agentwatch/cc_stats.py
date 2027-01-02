"""Claude Code token usage statistics parser and analyzer.

Parses JSONL conversation logs from ~/.claude/projects/ to compute
token usage breakdowns by tool type and bash command category.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from functools import lru_cache
from itertools import islice
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

from agentwatch import claude_config
from agentwatch.path_encoding import encode_path_for_claude
from agentwatch.safe_text import json_loads


class ToolCategory(Enum):
    """Categories for Claude Code tool usage."""

    Bash = "Bash"
    Read = "Read"
    Edit = "Edit"
    Write = "Write"
    Grep = "Grep"
    Glob = "Glob"
    Task = "Task"
    Web = "Web"
    MCP = "MCP"
    Planning = "Planning"
    Other = "Other"
    Thinking = "Thinking"


class BashCategory(Enum):
    """Sub-categories for bash/terminal commands."""

    Git = "Git"
    Testing = "Testing"
    PackageMgmt = "Package mgmt"
    ServerDev = "Server/dev"
    FileOps = "File ops"
    Process = "Process"
    Other = "Other"


# The one price table: `stats`, the session cost and per-finding cost all
# read it. USD per million tokens:
#   (input, output, 5m cache write, cache read, 1h cache write)
# Source: Anthropic API pricing, https://platform.claude.com/docs/en/about-claude/pricing
# (first-party rates, fetched 2026-12-28). Bedrock/Vertex bill differently.
# Keyed by model id; a dated snapshot ("-20250514") matches its base id. A
# model not listed here has no price: callers show no cost, never a guess.
PRICING: dict[str, tuple[float, float, float, float, float]] = {
    "claude-fable-5-2": (8.0, 40.0, 10.00, 0.20, 16.0),
    "claude-mythos-5-2": (8.0, 40.0, 10.00, 0.20, 16.0),
    "claude-fable-5-1": (10.0, 50.0, 12.50, 0.25, 20.0),
    "claude-mythos-5-1": (10.0, 50.0, 12.50, 0.25, 20.0),
    "claude-fable-5": (10.0, 50.0, 12.50, 1.00, 20.0),
    "claude-mythos-5": (10.0, 50.0, 12.50, 1.00, 20.0),
    "claude-opus-5-6": (4.0, 20.0, 5.00, 0.20, 8.0),
    "claude-opus-5-5": (4.0, 20.0, 5.00, 0.20, 8.0),
    "claude-opus-5": (5.0, 25.0, 6.25, 0.50, 10.0),
    "claude-opus-4-8": (5.0, 25.0, 6.25, 0.50, 10.0),
    "claude-opus-4-7": (5.0, 25.0, 6.25, 0.50, 10.0),
    "claude-opus-4-6": (5.0, 25.0, 6.25, 0.50, 10.0),
    "claude-opus-4-5": (5.0, 25.0, 6.25, 0.50, 10.0),
    "claude-opus-4-1": (15.0, 75.0, 18.75, 1.50, 30.0),
    "claude-opus-4": (15.0, 75.0, 18.75, 1.50, 30.0),
    "claude-sonnet-5-6": (2.0, 10.0, 2.50, 0.10, 4.0),
    "claude-sonnet-5-5": (2.0, 10.0, 2.50, 0.10, 4.0),
    "claude-sonnet-5": (2.0, 10.0, 2.50, 0.20, 4.0),
    "claude-sonnet-4-6": (3.0, 15.0, 3.75, 0.30, 6.0),
    "claude-sonnet-4-5": (3.0, 15.0, 3.75, 0.30, 6.0),
    "claude-sonnet-4": (3.0, 15.0, 3.75, 0.30, 6.0),
    "claude-haiku-5-5": (0.10, 0.50, 0.125, 0.01, 0.20),  # prompt <= 100k tokens
    "claude-haiku-4-5": (1.0, 5.0, 1.25, 0.10, 2.0),
    "claude-3-5-haiku": (0.80, 4.0, 1.00, 0.08, 1.60),
}
# Haiku 5.5 bills a request whose prompt (input + cache) is over 100k at these.
_HAIKU_5_5_LONG = (0.50, 2.50, 0.625, 0.05, 1.0)
# ponytail: Sonnet 4.5/4 long-context (>200k prompt) surcharge not modelled;
# they bill at the base rate here.

# What may follow a table id: a date snapshot, a Bedrock version, a "[1m]" tag.
_ID_SUFFIX = re.compile(r"(?:[-@]\d{8})?(?:-v\d+(?::\d+)?)?(?:\[[^\]]*\])?")
_KEYS_LONGEST_FIRST = sorted(PRICING, key=len, reverse=True)


@lru_cache(maxsize=256)
def price_for(model: str | None) -> tuple[float, float, float, float, float] | None:
    """Rates for *model*, or None when it is not in ``PRICING``.

    Provider prefixes ("us.anthropic.", "anthropic/") are ignored. Only a date
    or version may follow the table id, so "claude-opus-4-9" is unknown rather
    than priced as "claude-opus-4".
    """
    if not model:
        return None
    m = model.lower()
    start = m.find("claude-")
    if start < 0:
        return None
    m = m[start:]
    for key in _KEYS_LONGEST_FIRST:
        if m.startswith(key) and _ID_SUFFIX.fullmatch(m[len(key):]):
            return PRICING[key]
    return None


def usage_cost_usd(
    model: str | None,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
    cache_write_1h_tokens: int = 0,
) -> float | None:
    """USD for one API call's usage, or None for an unpriced model.

    *cache_write_tokens* is all cache writes; *cache_write_1h_tokens* is the
    part written with the 1-hour TTL (billed at the 1h rate).
    """
    rates = price_for(model)
    if rates is None:
        return None
    prompt = input_tokens + cache_write_tokens + cache_read_tokens
    if rates is PRICING["claude-haiku-5-5"] and prompt > 100_000:
        rates = _HAIKU_5_5_LONG
    write_1h = min(cache_write_1h_tokens, cache_write_tokens)
    return (
        input_tokens * rates[0]
        + output_tokens * rates[1]
        + (cache_write_tokens - write_1h) * rates[2]
        + cache_read_tokens * rates[3]
        + write_1h * rates[4]
    ) / 1_000_000


def _usd(cost: float | None) -> float | None:
    return None if cost is None else round(cost, 2)


@dataclass
class TrivialCall:
    """A single trivial tool call with context."""

    command: str
    total_tokens: int
    estimated_cost_usd: float | None
    session_id: str = ""
    user_prompt: str = ""


@dataclass
class TokenBucket:
    """Accumulated token counts for a category."""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    call_count: int = 0
    # Sum of each call's own price (its model, 1h/5m writes split): the same
    # usage_cost_usd() `check` bills with. None once a call with tokens had
    # no listed price -- no partial sum, no guess.
    cost_usd: float | None = 0.0

    def add_cost(self, cost: float | None) -> None:
        self.cost_usd = None if self.cost_usd is None or cost is None else self.cost_usd + cost

    @property
    def total_tokens(self) -> int:
        return (
            self.input_tokens
            + self.output_tokens
            + self.cache_write_tokens
            + self.cache_read_tokens
        )

    def estimated_cost_usd(self) -> float | None:
        """USD of the calls added to this bucket; None if any was unpriced."""
        return self.cost_usd

    def merge(self, other: TokenBucket) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_write_tokens += other.cache_write_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.call_count += other.call_count
        self.add_cost(other.cost_usd)


@dataclass
class StatsReport:
    """Aggregated token usage statistics."""

    by_tool: dict[ToolCategory, TokenBucket] = field(default_factory=dict)
    by_bash_category: dict[BashCategory, TokenBucket] = field(default_factory=dict)
    totals: TokenBucket = field(default_factory=TokenBucket)
    session_count: int = 0
    message_count: int = 0
    tool_call_count: int = 0
    project_name: str = ""
    model: str = "sonnet"
    trivial: TokenBucket = field(default_factory=TokenBucket)
    substantive: TokenBucket = field(default_factory=TokenBucket)
    top_trivial_commands: dict[str, int] = field(default_factory=dict)
    trivial_calls: list[TrivialCall] = field(default_factory=list)

    def merge(self, other: StatsReport) -> None:
        for cat, bucket in other.by_tool.items():
            if cat not in self.by_tool:
                self.by_tool[cat] = TokenBucket()
            self.by_tool[cat].merge(bucket)
        for cat, bucket in other.by_bash_category.items():
            if cat not in self.by_bash_category:
                self.by_bash_category[cat] = TokenBucket()
            self.by_bash_category[cat].merge(bucket)
        self.totals.merge(other.totals)
        self.session_count += other.session_count
        self.message_count += other.message_count
        self.tool_call_count += other.tool_call_count
        self.trivial.merge(other.trivial)
        self.substantive.merge(other.substantive)
        for cmd, count in other.top_trivial_commands.items():
            self.top_trivial_commands[cmd] = (
                self.top_trivial_commands.get(cmd, 0) + count
            )
        self.trivial_calls.extend(other.trivial_calls)
        # Prefer a concrete model name over the default
        if self.model == "sonnet" and other.model != "sonnet":
            self.model = other.model

    @property
    def cache_hit_ratio(self) -> float:
        total_cache = self.totals.cache_write_tokens + self.totals.cache_read_tokens
        if total_cache == 0:
            return 0.0
        return self.totals.cache_read_tokens / total_cache

    def to_dict(self) -> dict:
        return {
            "project": self.project_name,
            "model": self.model,
            "sessions": self.session_count,
            "messages": self.message_count,
            "tool_calls": self.tool_call_count,
            "totals": {
                "input_tokens": self.totals.input_tokens,
                "output_tokens": self.totals.output_tokens,
                "cache_write_tokens": self.totals.cache_write_tokens,
                "cache_read_tokens": self.totals.cache_read_tokens,
                "total_tokens": self.totals.total_tokens,
                "estimated_cost_usd": _usd(
                    self.totals.estimated_cost_usd()
                ),
                "cache_hit_ratio": round(self.cache_hit_ratio, 4),
            },
            "by_tool": {
                cat.value: {
                    "call_count": bucket.call_count,
                    "total_tokens": bucket.total_tokens,
                    "estimated_cost_usd": _usd(
                        bucket.estimated_cost_usd()
                    ),
                }
                for cat, bucket in sorted(
                    self.by_tool.items(),
                    key=lambda x: x[1].total_tokens,
                    reverse=True,
                )
            },
            "by_bash_category": {
                cat.value: {
                    "call_count": bucket.call_count,
                    "total_tokens": bucket.total_tokens,
                }
                for cat, bucket in sorted(
                    self.by_bash_category.items(),
                    key=lambda x: x[1].total_tokens,
                    reverse=True,
                )
            },
            "efficiency": {
                "trivial_calls": self.trivial.call_count,
                "trivial_tokens": self.trivial.total_tokens,
                "trivial_cost_usd": _usd(
                    self.trivial.estimated_cost_usd()
                ),
                "substantive_calls": self.substantive.call_count,
                "substantive_tokens": self.substantive.total_tokens,
                "substantive_cost_usd": _usd(
                    self.substantive.estimated_cost_usd()
                ),
                "trivial_pct": round(
                    self.trivial.total_tokens
                    / max(self.totals.total_tokens, 1)
                    * 100,
                    1,
                ),
                "top_trivial_commands": dict(
                    sorted(
                        self.top_trivial_commands.items(),
                        key=lambda x: x[1],
                        reverse=True,
                    )[:10]
                ),
            },
        }


# ---------------------------------------------------------------------------
# Classification helpers
# ---------------------------------------------------------------------------

_TOOL_MAP: dict[str, ToolCategory] = {
    "bash": ToolCategory.Bash,
    "read": ToolCategory.Read,
    "edit": ToolCategory.Edit,
    "write": ToolCategory.Write,
    "grep": ToolCategory.Grep,
    "glob": ToolCategory.Glob,
    "task": ToolCategory.Task,
    "webfetch": ToolCategory.Web,
    "websearch": ToolCategory.Web,
    "todoread": ToolCategory.Planning,
    "todowrite": ToolCategory.Planning,
    "enterplanmode": ToolCategory.Planning,
    "exitplanmode": ToolCategory.Planning,
    "notebookedit": ToolCategory.Edit,
}

# ---------------------------------------------------------------------------
# Trivial command detection
# ---------------------------------------------------------------------------

# Programs that any developer types regularly — no AI reasoning needed
_TRIVIAL_PROGRAMS = frozenset({
    # Git / GitHub
    "git", "gh",
    # Directory / file listing
    "ls", "pwd", "tree", "which", "type", "file",
    # File operations
    "mkdir", "cp", "mv", "rm", "touch", "chmod", "chown", "ln",
    "tar", "zip", "unzip", "rsync",
    # Viewing / output
    "echo", "printf", "cat", "head", "tail", "less", "more",
    "wc", "sort", "uniq", "tee", "diff",
    # Process management
    "ps", "kill", "pkill", "lsof", "top", "htop", "pgrep",
    "nohup", "screen", "tmux",
    # Package management
    "pip", "pip3", "npm", "yarn", "pnpm", "bun", "brew",
    "apt", "apt-get", "conda", "poetry", "pipx",
    # Server / dev
    "node", "uvicorn", "gunicorn", "flask", "next", "vite", "webpack",
    # Testing invocation
    "pytest", "jest", "vitest", "mocha", "phpunit",
    # Build
    "make", "cargo", "go", "tsc", "esbuild",
    # Misc
    "cd", "whoami", "date", "env", "export", "source", "open",
    "curl", "wget", "grep", "rg", "find", "xargs",
})


def _split_shell_commands(cmd: str) -> list[str]:
    """Split a shell command into individual sub-commands.

    Handles pipes (|), AND chains (&&), semicolons (;).
    Returns each sub-command as a separate string.
    """
    import re
    # Split on |, &&, ; while preserving quoted strings approximately
    parts = re.split(r'\s*(?:\|\||&&|[|;])\s*', cmd)
    return [p.strip() for p in parts if p.strip()]


# Programs that indicate AI-generated or complex invocations
_SUBSTANTIVE_PROGRAMS = frozenset({
    "awk", "sed",
    "claude",  # spawning AI agents
    "while", "for", "if", "do", "done", "then", "fi",  # shell constructs
})


# Longer commands are not trivial (nobody types 64 KB) and are not split:
# shlex on a 1 MB command took over a second per call.
MAX_TRIVIAL_CHARS = 64 * 1024

# Setup steps before the real work: `cd X && pytest` runs pytest.
_SETUP_PROGRAMS = frozenset({"cd", "pushd", "popd", "export", "source", "."})


def _shell_commands(cmd: str) -> list[tuple[list[str], str]]:
    """(argv, separator before it) per simple command, read like the guard
    reads a shell command (shlex: quotes, `;`, `&&`, `||`, `|`, `&`,
    newlines, subshells). Naive splitting when it can't be parsed."""
    from agentwatch import guard

    if len(cmd) <= guard.MAX_PARSE:
        try:
            return guard._simple_commands(guard._tokens(cmd))
        except Exception:
            pass  # unbalanced quotes: split on the operators instead
    return [(part.split(), "") for part in _split_shell_commands(cmd)]


def _real_commands(cmd: str) -> list[tuple[str, list[str], str]]:
    """(program, args, separator before it) per command that does the work:
    leading `VAR=x` assignments skipped, pure assignments (`S=/tmp/x;`) and
    setup steps (`cd X &&`, `export`, `source`) dropped."""
    out = []
    for argv, sep in _shell_commands(cmd):
        idx = 0
        while idx < len(argv) and "=" in argv[idx] and not argv[idx].startswith("-"):
            idx += 1
        if idx >= len(argv):
            continue
        program = argv[idx].rsplit("/", 1)[-1].lower()
        if program not in _SETUP_PROGRAMS:
            out.append((program, argv[idx + 1:], sep))
    return out


def trivial_label(cmd: str) -> str:
    """The program `stats --burn` lists a trivial command under: the last
    real command's (the head of its pipeline: `git log | head` is git), so
    `cd X && make` is make and `S=/tmp/x; head f` is head; `cd` alone is cd."""
    real = _real_commands(cmd[:MAX_TRIVIAL_CHARS])
    for program, _args, sep in reversed(real):
        if "|" not in sep or "||" in sep:  # not downstream of a pipe
            return program
    if real:
        return real[0][0]
    words = cmd.split()
    return words[0].rsplit("/", 1)[-1] if words else "empty"


def is_trivial_bash(cmd: str) -> bool:
    """Check if a bash command is trivial (user could type it themselves).

    Trivial = a well-known CLI command that doesn't require AI reasoning
    to formulate.  Non-trivial = inline code, complex text processing,
    shell constructs, AI agent spawning, test runs (their result is what
    the agent works from) or unknown programs.

    The command is read like the guard reads it (_shell_commands); setup
    steps (`cd X &&`, `VAR=x`, `export`) are skipped, and ALL remaining
    sub-commands in a pipeline/chain must be trivial.
    """
    cmd = cmd.strip()
    if not cmd:
        return True
    if len(cmd) > MAX_TRIVIAL_CHARS:
        return False

    for program, rest_parts, _sep in _real_commands(cmd):
        # Explicitly substantive programs
        if program in _SUBSTANTIVE_PROGRAMS:
            return False

        # Inline code is substantive — the AI wrote the script
        if program in ("python", "python3", "node", "ruby", "perl"):
            if any(flag in rest_parts for flag in ("-c", "-e")):
                return False
            if classify_bash_command(" ".join([program, *rest_parts])) is BashCategory.Testing:
                return False
            # Running a script file is trivial
            continue

        if program not in _TRIVIAL_PROGRAMS:
            return False
        if classify_bash_command(" ".join([program, *rest_parts])) is BashCategory.Testing:
            return False

    return True


_GIT_PROGRAMS = frozenset({"git", "gh"})
_TEST_PROGRAMS = frozenset({"pytest", "jest", "vitest", "mocha", "phpunit"})
_PKG_PROGRAMS = frozenset({
    "pip", "pip3", "npm", "yarn", "pnpm", "bun", "brew",
    "apt", "apt-get", "conda", "poetry", "pipx",
})
_SERVER_PROGRAMS = frozenset({
    "node", "uvicorn", "gunicorn", "flask", "next", "vite", "webpack",
    "esbuild", "rollup", "parcel",
})
_FILE_PROGRAMS = frozenset({
    "mkdir", "cp", "mv", "rm", "chmod", "chown", "ln", "touch",
    "tar", "zip", "unzip", "rsync",
})
_PROCESS_PROGRAMS = frozenset({
    "ps", "kill", "pkill", "lsof", "top", "htop", "pgrep",
    "nohup", "screen", "tmux", "bg", "fg", "jobs",
})


def classify_tool_name(name: str) -> ToolCategory:
    """Map a tool name to its category."""
    cat = _TOOL_MAP.get(name.lower())
    if cat is not None:
        return cat
    # MCP tools often have a colon or prefix
    if ":" in name or name.startswith("mcp_"):
        return ToolCategory.MCP
    return ToolCategory.Other


def classify_bash_command(cmd: str) -> BashCategory:
    """Classify a bash command by its primary program."""
    cmd = cmd.strip()
    if not cmd:
        return BashCategory.Other

    # Take first command in pipeline/chain
    first_cmd = cmd.split("|")[0].strip()
    for sep in ("&&", ";"):
        first_cmd = first_cmd.split(sep)[0].strip()

    # Skip env var prefixes (KEY=VAL)
    parts = first_cmd.split()
    idx = 0
    while idx < len(parts) and "=" in parts[idx] and not parts[idx].startswith("-"):
        idx += 1
    if idx >= len(parts):
        return BashCategory.Other

    program = parts[idx].rsplit("/", 1)[-1].lower()
    rest = " ".join(parts[idx:]).lower()

    # Git
    if program in _GIT_PROGRAMS:
        return BashCategory.Git

    # Testing
    if program in _TEST_PROGRAMS:
        return BashCategory.Testing
    if program in ("python", "python3") and (
        "pytest" in rest or "unittest" in rest or "-m pytest" in rest
    ):
        return BashCategory.Testing
    if program == "npm" and "test" in rest:
        return BashCategory.Testing
    if program == "npx" and any(t in rest for t in ("jest", "vitest", "mocha")):
        return BashCategory.Testing
    if program in ("cargo", "go") and "test" in rest:
        return BashCategory.Testing
    if program == "make" and "test" in rest:
        return BashCategory.Testing

    # Package management
    if program in _PKG_PROGRAMS:
        if program in ("npm", "yarn", "pnpm", "bun"):
            if any(kw in rest for kw in ("install", "add", "remove", "uninstall", "ci")):
                return BashCategory.PackageMgmt
        elif program == "cargo" and any(kw in rest for kw in ("add", "install")):
            return BashCategory.PackageMgmt
        else:
            return BashCategory.PackageMgmt

    # Server / dev tooling
    if program in _SERVER_PROGRAMS:
        return BashCategory.ServerDev
    if program in ("npm", "npx", "yarn", "pnpm", "bun"):
        if any(kw in rest for kw in ("run", "start", "dev", "build", "serve")):
            return BashCategory.ServerDev
    if program in ("python", "python3") and any(
        kw in rest for kw in ("manage.py", "app.py", "server", "-m http", "runserver")
    ):
        return BashCategory.ServerDev

    # File operations
    if program in _FILE_PROGRAMS:
        return BashCategory.FileOps

    # Process management
    if program in _PROCESS_PROGRAMS:
        return BashCategory.Process

    return BashCategory.Other


# ---------------------------------------------------------------------------
# Project directory mapping
# ---------------------------------------------------------------------------

def __getattr__(name: str):
    # CLAUDE_PROJECTS_DIR is lazy: Path.home() raises without a home dir, and
    # that must not break `import agentwatch.cc_stats` (the coach hook needs it).
    # The primary one: $CLAUDE_CONFIG_DIR/projects, else ~/.claude/projects.
    if name == "CLAUDE_PROJECTS_DIR":
        return claude_config.default_config_dir() / "projects"
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def projects_dirs() -> list[Path]:
    """Every Claude Code projects dir: ``projects/`` under $CLAUDE_CONFIG_DIR
    and ~/.claude (claude_config.config_dirs()). An assigned or monkeypatched
    CLAUDE_PROJECTS_DIR replaces them all."""
    assigned = globals().get("CLAUDE_PROJECTS_DIR")
    if assigned:
        return [assigned]
    return [d / "projects" for d in claude_config.config_dirs()]


def cwd_to_project_dir(cwd: Path | None = None) -> Path | None:
    """Map a working directory to its Claude Code project directory.

    Claude Code stores projects under <config dir>/projects/ keyed by the
    absolute path run through `encode_path_for_claude` (see path_encoding.py).
    With several config dirs (projects_dirs()), the first that has it; see
    cwd_to_project_dirs() for all of them.
    """
    dirs = cwd_to_project_dirs(cwd)
    return dirs[0] if dirs else None


def cwd_to_project_dirs(cwd: Path | None = None) -> list[Path]:
    """Every config dir's project dir for *cwd* (one per projects_dirs() root
    that has it): a project used under both $CLAUDE_CONFIG_DIR and ~/.claude
    has sessions in each."""
    if cwd is None:
        cwd = Path.cwd()
    dir_name = encode_path_for_claude(cwd.resolve())
    return [p / dir_name for p in projects_dirs() if (p / dir_name).is_dir()]


def find_all_project_dirs() -> list[Path]:
    """Find all Claude Code project directories, in every config dir."""
    return [
        p
        for projects in projects_dirs()
        if projects.is_dir()
        for p in projects.iterdir()
        if p.is_dir()
    ]


def projects_root_of(path: Path) -> Path | None:
    """The projects dir (of projects_dirs()) that *path* is under, or None."""
    for projects in projects_dirs():
        try:
            path.relative_to(projects)
        except ValueError:
            continue
        return projects
    return None


_WORKTREE = re.compile(r"[\\/]\.claude[\\/]worktrees(?:[\\/]|$)")
_WINDOWS_PATH = re.compile(r"^[A-Za-z]:|\\")
_ROOT = re.compile(r"/|[a-z]:\\")  # a lowercased POSIX root or drive anchor


def _recorded_path(path: str) -> PurePath:
    """A path a log recorded, parsed by its own OS's rules (whatever this one
    is): a drive letter or a backslash means Windows."""
    return PureWindowsPath(path) if _WINDOWS_PATH.search(path) else PurePosixPath(path)


def project_name(cwd: str | Path | None) -> str | None:
    """Project name of a working directory: its last component, or "~" for
    the home dir (never the user name). None when unknown. A Claude Code
    worktree (``<project>/.claude/worktrees/agent-<id>``) is its project."""
    if not cwd:
        return None
    path = _recorded_path(_WORKTREE.split(str(cwd), maxsplit=1)[0])
    parts = [p.lower() for p in path.parts]
    # Any OS's home layout (C:\Users\<name>, /home/<name>, /Users/<name>), so a
    # log recorded on another OS can't store a user name either.
    if len(parts) == 3 and parts[1] in ("users", "home") and _ROOT.fullmatch(parts[0]):
        return "~"
    try:
        home = os.path.normcase(os.path.abspath(Path.home()))
        if os.path.normcase(os.path.abspath(str(path))) == home:
            return "~"
    except (RuntimeError, OSError, ValueError):
        pass  # no home dir
    return path.name or None


def recorded_cwd(jsonl: Path, max_lines: int = 50) -> str | None:
    """The first ``cwd`` a Claude Code transcript records in its first lines."""
    try:
        with open(jsonl, encoding="utf-8", errors="ignore") as f:
            for line in islice(f, max_lines):
                try:
                    cwd = json_loads(line).get("cwd")
                except (ValueError, AttributeError):
                    continue
                if isinstance(cwd, str) and cwd:
                    return cwd
    except OSError:
        pass
    return None


def project_dir_to_name(project_dir: Path, log: Path | None = None) -> str:
    """Readable project name of a Claude Code project dir: the last component
    of the cwd its transcripts record (*log* first), else decoded from the
    dir name, which can't tell "-" from "/" ("agentwatch-main" reads "main").
    "~" for the home dir."""
    for jsonl in ([log] if log else []) + sorted(project_dir.glob("*.jsonl"))[:3]:
        name = project_name(recorded_cwd(jsonl))
        if name:
            return name
    name = project_dir.name  # e.g. -Users-alice-Projects-agentwatch
    try:
        if name == encode_path_for_claude(Path.home()):
            return "~"
    except (RuntimeError, OSError):
        pass
    parts = name.strip("-").split("-")
    return parts[-1] if parts else name


# ---------------------------------------------------------------------------
# JSONL parsing
# ---------------------------------------------------------------------------


def _resolve_user_prompt(
    msg_id: str,
    parent_map: dict[str, str],
    user_messages: dict[str, str],
    max_depth: int = 10,
) -> str:
    """Walk the parentUuid chain to find the nearest user message."""
    current = parent_map.get(msg_id, "")
    for _ in range(max_depth):
        if not current:
            break
        if current in user_messages:
            return user_messages[current]
        # The parent might be another assistant chunk — walk further
        current = parent_map.get(current, "")
    return ""


def _lines(files: list[Path]):
    """Every line of *files* in order, utf-8 with undecodable bytes dropped.
    Opened here, one file at a time: thread-safe, unlike fileinput.input()."""
    for path in files:
        with open(path, encoding="utf-8", errors="ignore") as f:
            yield from f


def parse_session_stats(jsonl_path: Path) -> StatsReport:
    """Parse a single JSONL session file and compute token stats.

    Handles streaming deduplication: multiple JSONL lines with the same
    message.id are treated as a single API response. Token counts are
    taken as the maximum across all chunks (output_tokens grows as
    streaming progresses).
    """
    # Imported here: statusline imports cc_stats and stays stdlib-light.
    from agentwatch.detectors.security.secret_scanner import redact_truncate

    report = StatsReport(session_count=1)
    session_id = jsonl_path.stem

    # Pass 1: Group lines by message.id, index user messages
    messages: dict[str, dict] = {}
    user_messages: dict[str, str] = {}  # uuid -> content snippet
    parent_map: dict[str, str] = {}  # assistant first_uuid -> parentUuid

    # A session's subagents log to <session>/subagents/*.jsonl; their calls are
    # billed too. One pass over all files, so a message.id seen twice counts once.
    files = [jsonl_path, *sorted(jsonl_path.with_suffix("").glob("subagents/*.jsonl"))]
    # Each file opened here, not through fileinput.input(): that one is
    # module-global state, so two threads (visual's server) collide on it.
    for line in _lines(files):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json_loads(line)
        except ValueError:  # also: nested too deeply, or an absurd number
            continue
        if not isinstance(obj, dict):
            continue

        line_type = obj.get("type")

        # Index user messages for prompt lookups
        if line_type == "user":
            uuid = _str(obj.get("uuid"))
            msg = obj.get("message", {})
            content = msg.get("content", "") if isinstance(msg, dict) else ""
            # Shown by `stats --show-prompts`: redact before cutting.
            if isinstance(content, str) and uuid:
                user_messages[uuid] = redact_truncate(content, 200)
            elif isinstance(content, list) and uuid:
                # Content can be a list of blocks
                texts = [
                    _str(b.get("text"))
                    for b in content
                    if isinstance(b, dict) and b.get("type") == "text"
                ]
                user_messages[uuid] = redact_truncate(" ".join(texts), 200)
            continue

        if line_type != "assistant":
            continue

        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        msg_id = _str(msg.get("id"))
        if not msg_id:
            continue

        usage = msg.get("usage")
        if not isinstance(usage, dict):
            continue

        if msg_id not in messages:
            messages[msg_id] = {
                "model": "",
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_write": 0,
                "cache_write_1h": 0,
                "cache_read": 0,
                "tool_blocks": {},  # block_id -> (tool_name, tool_input)
                "has_thinking": False,
            }
            # Track parentUuid from the first chunk of this message
            p_uuid = _str(obj.get("parentUuid"))
            if p_uuid:
                parent_map[msg_id] = p_uuid

        md = messages[msg_id]

        # Take max across streaming chunks
        md["input_tokens"] = max(
            md["input_tokens"], _count(usage.get("input_tokens"))
        )
        md["output_tokens"] = max(
            md["output_tokens"], _count(usage.get("output_tokens"))
        )
        md["cache_write"] = max(
            md["cache_write"], _count(usage.get("cache_creation_input_tokens"))
        )
        md["cache_read"] = max(
            md["cache_read"], _count(usage.get("cache_read_input_tokens"))
        )
        split = usage.get("cache_creation")
        if isinstance(split, dict):
            md["cache_write_1h"] = max(
                md["cache_write_1h"], _count(split.get("ephemeral_1h_input_tokens"))
            )
        md["model"] = _str(msg.get("model")) or md["model"]

        # Collect content blocks
        content = msg.get("content")
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "tool_use":
                bid = _str(block.get("id"))
                if bid and bid not in md["tool_blocks"]:
                    md["tool_blocks"][bid] = (
                        _str(block.get("name")),
                        block.get("input", {}),
                    )
            elif btype == "thinking":
                md["has_thinking"] = True

    # Pass 2: Attribute tokens
    from collections import Counter

    model_counts: Counter[str] = Counter()

    for msg_id, md in messages.items():
        report.message_count += 1

        if md["model"]:
            model_counts[md["model"]] += 1

        tool_calls = list(md["tool_blocks"].values())

        # Build per-tool categories and track bash commands
        categories: list[ToolCategory] = []
        bash_commands: list[tuple[int, str]] = []  # (index_in_categories, cmd)

        for tool_name, tool_input in tool_calls:
            cat = classify_tool_name(tool_name)
            idx = len(categories)
            categories.append(cat)
            if cat == ToolCategory.Bash:
                cmd = (
                    _str(tool_input.get("command"))
                    if isinstance(tool_input, dict)
                    else ""
                )
                bash_commands.append((idx, cmd))

        report.tool_call_count += len(tool_calls)

        # If no tool calls, attribute to Thinking or Other
        if not categories:
            categories = [
                ToolCategory.Thinking if md["has_thinking"] else ToolCategory.Other
            ]

        n = len(categories)
        # Each call priced on its own model and usage, then split evenly.
        tokens = (
            md["input_tokens"] + md["output_tokens"] + md["cache_write"] + md["cache_read"]
        )
        call_cost = usage_cost_usd(
            md["model"], md["input_tokens"], md["output_tokens"],
            md["cache_write"], md["cache_read"], md["cache_write_1h"],
        ) if tokens else 0.0
        share = None if call_cost is None else call_cost / n
        per_input = md["input_tokens"] // n
        per_output = md["output_tokens"] // n
        per_cw = md["cache_write"] // n
        per_cr = md["cache_read"] // n

        for i, cat in enumerate(categories):
            bucket = report.by_tool.setdefault(cat, TokenBucket())
            # Give remainder to last bucket
            extra = 1 if i == n - 1 else 0
            bucket.input_tokens += per_input + (
                md["input_tokens"] - per_input * n if extra else 0
            )
            bucket.output_tokens += per_output + (
                md["output_tokens"] - per_output * n if extra else 0
            )
            bucket.cache_write_tokens += per_cw + (
                md["cache_write"] - per_cw * n if extra else 0
            )
            bucket.cache_read_tokens += per_cr + (
                md["cache_read"] - per_cr * n if extra else 0
            )
            bucket.call_count += 1
            bucket.add_cost(share)

        # Bash sub-categories
        bash_cmds_by_idx = dict(bash_commands)
        for cat_idx, cmd in bash_commands:
            bash_cat = classify_bash_command(cmd)
            sub = report.by_bash_category.setdefault(bash_cat, TokenBucket())
            sub.input_tokens += per_input
            sub.output_tokens += per_output
            sub.cache_write_tokens += per_cw
            sub.cache_read_tokens += per_cr
            sub.call_count += 1
            sub.add_cost(share)

        # Trivial vs substantive classification
        # Resolve user prompt for this message (walk parentUuid)
        _user_prompt: str | None = None

        for i, cat in enumerate(categories):
            trivial = False
            if cat == ToolCategory.Bash and i in bash_cmds_by_idx:
                cmd = bash_cmds_by_idx[i]
                if is_trivial_bash(cmd):
                    trivial = True
                    # Label and command are displayed (and in --json):
                    # `GH_TOKEN=ghp_... gh pr list` must not show the key.
                    label = redact_truncate(trivial_label(cmd), 60)
                    cmd = redact_truncate(cmd, 200)
                    # Track command label for top-N display
                    report.top_trivial_commands[label] = (
                        report.top_trivial_commands.get(label, 0) + 1
                    )

                    # Build detailed TrivialCall
                    call_tokens = per_input + per_output + per_cw + per_cr
                    tc = TrivialCall(
                        command=cmd,
                        total_tokens=call_tokens,
                        estimated_cost_usd=share,
                        session_id=session_id,
                    )
                    # Lazily resolve user prompt once per message
                    if _user_prompt is None:
                        _user_prompt = _resolve_user_prompt(
                            msg_id, parent_map, user_messages
                        )
                    tc.user_prompt = _user_prompt
                    report.trivial_calls.append(tc)

            target = report.trivial if trivial else report.substantive
            target.input_tokens += per_input
            target.output_tokens += per_output
            target.cache_write_tokens += per_cw
            target.cache_read_tokens += per_cr
            target.call_count += 1
            target.add_cost(share)

        # Totals (full amount, not split)
        report.totals.input_tokens += md["input_tokens"]
        report.totals.output_tokens += md["output_tokens"]
        report.totals.cache_write_tokens += md["cache_write"]
        report.totals.cache_read_tokens += md["cache_read"]
        report.totals.call_count += 1
        report.totals.add_cost(call_cost)

    # Dominant model
    if model_counts:
        report.model = model_counts.most_common(1)[0][0]

    return report


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def find_session_logs(session_id: str) -> list[Path]:
    """Every top-level session log whose id is *session_id* or starts with it
    (a short prefix), in every project of every config dir (projects_dirs()).
    An exact id wins over prefix matches. One log per session id: a session
    copied into two config dirs (or projects) counts once, from its largest
    log, then the newest."""
    session_id = session_id.strip()
    if not session_id or any(c in session_id for c in "/\\*?[]"):
        return []
    exact: dict[str, tuple[tuple[int, int], Path]] = {}
    prefix: dict[str, tuple[tuple[int, int], Path]] = {}
    for pdir in find_all_project_dirs():
        for jsonl in pdir.glob(f"{session_id}*.jsonl"):
            try:
                st = jsonl.stat()
            except OSError:
                continue
            if not jsonl.is_file():
                continue
            found = exact if jsonl.stem == session_id else prefix
            key = (st.st_size, st.st_mtime_ns)
            if jsonl.stem not in found or key > found[jsonl.stem][0]:
                found[jsonl.stem] = (key, jsonl)
    return sorted(path for _, path in (exact or prefix).values())


def compute_stats(
    *,
    project_dir: Path | None = None,
    all_projects: bool = False,
    session_id: str | None = None,
) -> StatsReport:
    """Compute token usage stats.

    Args:
        project_dir: Specific project directory. If None, uses CWD mapping
            (the project's dir in every config dir).
        all_projects: If True, scan all projects under ~/.claude/projects/
            (and $CLAUDE_CONFIG_DIR/projects/).
        session_id: If set, parse only this session (its id or a prefix of it,
            searched in every project of every config dir, whatever
            *project_dir* / *all_projects* say). See find_session_logs().

    Returns:
        Merged StatsReport across all matching sessions.
    """
    merged = StatsReport()

    if session_id:
        for jsonl_path in find_session_logs(session_id):
            try:
                merged.merge(parse_session_stats(jsonl_path))
            except (OSError, json.JSONDecodeError):
                continue
            if not merged.project_name:
                merged.project_name = project_dir_to_name(jsonl_path.parent)
        return merged

    if all_projects:
        dirs = find_all_project_dirs()
    else:
        dirs = [project_dir] if project_dir is not None else cwd_to_project_dirs()
        if not dirs:
            return merged

    names: set[str] = set()  # a project in two config dirs counts once
    for pdir in dirs:
        proj_name = project_dir_to_name(pdir)
        names.add(proj_name)

        for jsonl_path in sorted(pdir.glob("*.jsonl")):
            try:
                session_report = parse_session_stats(jsonl_path)
                merged.merge(session_report)
            except (OSError, json.JSONDecodeError):
                continue

        if not merged.project_name:
            merged.project_name = proj_name

    if all_projects:
        merged.project_name = f"all ({len(names)} projects)"

    return merged


# ---------------------------------------------------------------------------
# 5-hour usage blocks (`stats --blocks`)
# ---------------------------------------------------------------------------

# Claude subscription limits reset per 5-hour window. Same rule as ccusage: a
# block starts at its first message floored to the hour and lasts 5 hours; a
# message at or after the end starts a new block.
BLOCK_LENGTH = timedelta(hours=5)
SLOT_S = 15 * 60  # every UTC offset in use is a multiple of 15 minutes


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _parse_ts(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value)
        dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        dt + BLOCK_LENGTH  # a block's end must exist too
        return dt
    except (ValueError, OverflowError):  # e.g. year 1 with a positive offset
        return None


def _count(value: object) -> int:
    """A token count from a log line; anything not a plain int, or too big to
    be one, is 0."""
    return value if type(value) is int and abs(value) < 2**63 else 0


def _str(value: object) -> str:
    """A name or id from a log line; anything not a string is ""."""
    return value if isinstance(value, str) else ""


@dataclass
class UsageBlock:
    """One 5-hour window of Claude Code usage (all projects)."""

    start: datetime
    usage: TokenBucket = field(default_factory=TokenBucket)  # call_count = messages
    models: set[str] = field(default_factory=set)
    # USD per 15-minute slot (epoch seconds of its start; None: an unpriced
    # call), so day_cost() can cut at any real time zone's midnight.
    cost_by_slot: dict[int, float | None] = field(default_factory=dict)

    @property
    def end(self) -> datetime:
        return self.start + BLOCK_LENGTH

    def is_active(self, now: datetime) -> bool:
        return self.start <= now < self.end

    def burn(self, now: datetime) -> dict | None:
        """Rate over the elapsed part of an active block, projected to its end."""
        if not self.is_active(now):
            return None
        elapsed = max((now - self.start).total_seconds(), 60.0)
        remaining = (self.end - now).total_seconds()
        tokens = self.usage.total_tokens
        cost = self.usage.cost_usd
        return {
            "elapsed_minutes": round(elapsed / 60, 1),
            "remaining_minutes": round(remaining / 60, 1),
            "tokens_per_minute": round(tokens / elapsed * 60),
            "cost_per_hour_usd": None if cost is None else round(cost / elapsed * 3600, 2),
            "projected_tokens": round(tokens + tokens / elapsed * remaining),
            "projected_cost_usd": (
                None if cost is None else round(cost + cost / elapsed * remaining, 2)
            ),
        }

    def to_dict(self, now: datetime) -> dict:
        u = self.usage
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "active": self.is_active(now),
            "messages": u.call_count,
            "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens,
            "cache_write_tokens": u.cache_write_tokens,
            "cache_read_tokens": u.cache_read_tokens,
            "total_tokens": u.total_tokens,
            "cost_usd": _usd(u.cost_usd),
            "models": sorted(self.models),
            "burn": self.burn(now),
        }


def _usage_by_message(files: list[Path]) -> dict[str, dict]:
    """Every assistant message with usage, keyed by message.id: its earliest
    timestamp and, per field, the largest usage any of its lines report."""
    msgs: dict[str, dict] = {}
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        obj = json_loads(line)
                    except ValueError:
                        continue
                    if not isinstance(obj, dict) or obj.get("type") != "assistant":
                        continue
                    msg = obj.get("message")
                    if not isinstance(msg, dict):
                        continue
                    usage, msg_id = msg.get("usage"), msg.get("id")
                    ts = _parse_ts(obj.get("timestamp"))
                    if not isinstance(usage, dict) or not isinstance(msg_id, str) \
                            or not msg_id or ts is None:
                        continue
                    md = msgs.setdefault(msg_id, {"ts": ts, "model": "", "in": 0, "out": 0,
                                                  "cw": 0, "cw1h": 0, "cr": 0})
                    md["ts"] = min(md["ts"], ts)
                    model = msg.get("model")
                    if isinstance(model, str) and model:
                        md["model"] = model
                    for key, src in (("in", "input_tokens"), ("out", "output_tokens"),
                                     ("cw", "cache_creation_input_tokens"),
                                     ("cr", "cache_read_input_tokens")):
                        md[key] = max(md[key], _count(usage.get(src)))
                    split = usage.get("cache_creation")
                    if isinstance(split, dict):
                        md["cw1h"] = max(md["cw1h"], _count(split.get("ephemeral_1h_input_tokens")))
        except OSError:
            continue
    return msgs


def _modified_since(path: Path, since: float) -> bool:
    try:
        return path.stat().st_mtime >= since
    except OSError:
        return False


def compute_blocks(since: float | None = None) -> list[UsageBlock]:
    """5-hour usage blocks across every project, oldest first.

    Limits are account-wide, so this always scans all projects (and their
    subagent transcripts); a message.id is counted once wherever it appears.
    *since* (epoch seconds) reads only transcripts modified at or after it.
    """
    files: list[Path] = []
    for pdir in find_all_project_dirs():
        files += sorted(pdir.glob("*.jsonl")) + sorted(pdir.glob("*/subagents/*.jsonl"))
    if since is not None:
        files = [f for f in files if _modified_since(f, since)]
    blocks: list[UsageBlock] = []
    for md in sorted(_usage_by_message(files).values(), key=lambda m: m["ts"]):
        if not (md["in"] or md["out"] or md["cw"] or md["cr"]):
            continue  # e.g. Claude Code's local "<synthetic>" messages
        if not blocks or md["ts"] >= blocks[-1].end:
            blocks.append(UsageBlock(md["ts"].replace(minute=0, second=0, microsecond=0)))
        b = blocks[-1]
        b.usage.input_tokens += md["in"]
        b.usage.output_tokens += md["out"]
        b.usage.cache_write_tokens += md["cw"]
        b.usage.cache_read_tokens += md["cr"]
        b.usage.call_count += 1
        cost = usage_cost_usd(md["model"], md["in"], md["out"], md["cw"], md["cr"], md["cw1h"])
        b.usage.add_cost(cost)
        slot = int(md["ts"].timestamp()) // SLOT_S * SLOT_S
        old = b.cost_by_slot.get(slot, 0.0)
        b.cost_by_slot[slot] = None if old is None or cost is None else old + cost
        if md["model"]:
            b.models.add(md["model"])
    return blocks


def day_cost(blocks: list[UsageBlock], start: float) -> float | None:
    """USD of the blocks' messages at or after *start* (epoch seconds of a
    local midnight, a multiple of SLOT_S in every real time zone); None if
    any of them was unpriced."""
    total: float | None = 0.0
    for b in blocks:
        for slot, cost in b.cost_by_slot.items():
            if slot >= start:
                total = None if total is None or cost is None else total + cost
    return total


def blocks_to_dict(blocks: list[UsageBlock], now: datetime) -> dict:
    """`stats --blocks --json` (schema 1)."""
    return {
        "schema": 1,
        "now": now.isoformat(),
        "block_hours": 5,
        "blocks": [b.to_dict(now) for b in blocks],
    }
