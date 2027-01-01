"""Command-line interface for agentwatch."""

from __future__ import annotations

import io
import json
import math
import re
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import NoReturn

import click

from agentwatch import __version__, session_info
from agentwatch.detectors import create_registry
from agentwatch.detectors.base import Warning, cut_list, format_tokens, format_usd
from agentwatch.detectors.base import waste_summary as _waste
from agentwatch.discovery import (
    AgentProcess,
    build_agent_tree,
    build_teams,
    find_running_agents,
)
from agentwatch.health import calculate_health, calculate_security_score
from agentwatch.health.score import calculate_efficiency
from agentwatch.health.worst_stretch import WorstStretch, tells_more
from agentwatch.llm import (
    DEFAULT_OLLAMA_MODEL,
    MAX_WARNINGS_TO_ASSESS,
    GoalAlignmentAssessment,
    LlmUnavailableError,
    OllamaAnalyzer,
)
from agentwatch.parser import ActionBuffer, find_latest_session, parse_file
from agentwatch.parser.logs import (
    UNREADABLE,
    LogUnreadableError,
    UnsupportedLogFormatError,
    ensure_supported_log,
)
from agentwatch.safe_text import safe_text
from agentwatch.siem import SiemExportError, SiemLogger
from agentwatch.themes import (
    SECURITY_AT_RISK_FLOOR,
    SECURITY_TIER_EXIT_CODES,
    ascii_safe,
    ascii_text,
    click_color,
    get_theme,
    list_themes,
    security_label_from_score,
    security_status_from_score,
    security_tier_from_score,
    set_theme,
)

# Every --log/--analytics-log names one file: a directory is a clean usage
# error here, not an IsADirectoryError traceback from the parser.
_LOG_FILE = click.Path(exists=True, dir_okay=False, path_type=Path)
# --siem-log/--audit-log are appended to and may not exist yet; same rule.
_OUT_FILE = click.Path(dir_okay=False, path_type=Path)


def _export_siem_log(
    siem_log: Path,
    warnings: list[Warning],
    buffer: ActionBuffer,
    *,
    report_type: str,
    score: float,
    hidden: dict | None = None,
    security_status: str | None = None,
) -> None:
    """Append *warnings* + a run summary to *siem_log* as JSON-lines.

    *hidden* ({id(warning): suppress.Entry}) marks suppressed findings: they
    are exported with a `suppressed` field, never dropped.

    Exits the process with a clear error if the `siem` extra isn't
    installed, rather than silently skipping export the caller explicitly
    asked for.
    """
    session_id = buffer.actions[0].session_id if buffer.actions else None
    security_stats = {
        "credential_accesses": buffer.stats.credential_accesses,
        "privilege_commands": buffer.stats.privilege_commands,
        "network_connections": buffer.stats.network_connections,
        "injection_attempts": buffer.stats.injection_attempts,
    }
    try:
        with SiemLogger(siem_log, session_id=session_id) as siem:
            for warning in warnings:
                entry = (hidden or {}).get(id(warning))
                siem.log_warning(warning, suppressed=None if entry is None else {
                    "source": entry.source, "reason": _suppression_reason(entry)})
            siem.log_report_summary(
                report_type, score, len(warnings), security_stats=security_stats,
                security_status=security_status,
            )
        error = siem.error
    except SiemExportError as exc:
        click.echo(f"Error: {safe_text(exc)}", err=True)
        sys.exit(1)
    except OSError as exc:
        error = exc
    if error is not None:
        # Checked at startup, so the disk filled or the path went away since:
        # say so once, and keep the report and exit code (SIEM is a side copy).
        click.echo(f"agentwatch: SIEM log write failed: {safe_text(error.strerror or error)}",
                   err=True)


def _check_siem_log(siem_log: Path | None) -> None:
    """Fail fast on a --siem-log that can't be used, before any scan or watch.

    Opens (and closes) the real `SiemLogger`, so the same import, mkdir and
    append-mode open as the export itself are tried: a missing `siem` extra
    exits 1 (as `_export_siem_log` always has), an unwritable path exits 2,
    the usage-error code. The live `watch`/`watch-all` export only reported
    these in a toast, which `--headless` never shows. A write that fails
    later (a full disk) is reported once and does not stop the run.
    """
    if siem_log is None:
        return
    try:
        SiemLogger(siem_log).close()
    except SiemExportError as exc:
        click.echo(f"Error: {safe_text(exc)}", err=True)
        sys.exit(1)
    except OSError as exc:
        _write_failed("--siem-log", siem_log, exc)


def _check_audit_log(audit_log: Path | None) -> None:
    """Fail fast on an --audit-log that can't be written, before the scan:
    the same mkdir and append-mode open as `_export_audit_log`."""
    if audit_log is None:
        return
    try:
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        with audit_log.open("a", encoding="utf-8"):
            pass
    except OSError as exc:
        _write_failed("--audit-log", audit_log, exc)


def _write_failed(option: str, path: Path, exc: OSError) -> NoReturn:
    """One line, no traceback, exit 2 (a usage error, like an unreadable --log)."""
    # mkdir(exist_ok=True) on a parent that is a file says "File exists".
    reason = ("a parent is not a directory" if isinstance(exc, FileExistsError)
              else exc.strerror or exc)
    click.echo(f"Error: cannot write {option} {safe_text(path)}: {safe_text(reason)}", err=True)
    sys.exit(2)


def _export_audit_log(path: Path, audit_entries: list[dict], buffer: ActionBuffer) -> None:
    """Append one JSON-line per security detector's `check_with_audit()`
    entry to *path* -- a "prove you checked" compliance trail covering
    every detector that ran this scan, whether it triggered a `Warning` or
    not. Deliberately distinct from `--siem-log`, which only ever records
    positive findings; this is a full accounting of what was checked.

    Opens in append mode (like `SiemLogger`) so repeated runs against the
    same path accumulate rather than clobber each other.
    """
    session_id = buffer.actions[0].session_id if buffer.actions else None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as f:
            for entry in audit_entries:
                record = dict(entry)
                record["session_id"] = session_id
                f.write(json.dumps(record) + "\n")
    except OSError as exc:
        _write_failed("--audit-log", path, exc)


def _run_llm_assessment(warnings: list[Warning], llm_model: str) -> OllamaAnalyzer | None:
    """Best-effort Tier-2 triage of up to the first `MAX_WARNINGS_TO_ASSESS`
    *warnings*, mutating `warning.details["llm_assessment"]` in place.

    Deliberately never raises out to the caller: Tier 2 being unavailable
    (Ollama not running, model not pulled) or a single assessment call
    failing must never fail the surrounding `check`/`security-scan` run --
    it degrades to a printed warning and Tier-1-only results, matching this
    feature's "opt-in enrichment, not a dependency" design (see
    `llm.py`'s module docstring).

    Returns the constructed, already-`check_available()`-gated
    `OllamaAnalyzer` on success (or `None` if Tier 2 is unavailable) so
    callers can reuse the same instance for other Tier-2 calls -- e.g.
    goal-alignment assessment -- without re-checking availability.
    """
    try:
        analyzer = OllamaAnalyzer(model=llm_model)
        analyzer.check_available()
    except LlmUnavailableError as exc:
        click.echo(f"  (Tier-2 LLM analysis skipped: {safe_text(exc)})", err=True)
        return None

    assessed = 0
    for warning in warnings:
        if assessed >= MAX_WARNINGS_TO_ASSESS:
            break
        try:
            assessment = analyzer.assess_warning(warning)
        except Exception as exc:
            click.echo(f"  (Tier-2 LLM assessment failed for one warning: {safe_text(exc)})",
                       err=True)
            continue
        warning.details["llm_assessment"] = assessment.to_dict()
        assessed += 1

    return analyzer


def _run_goal_alignment(
    analyzer: OllamaAnalyzer, buffer: ActionBuffer
) -> GoalAlignmentAssessment | None:
    """Best-effort Tier-2 goal-alignment advisory for *buffer*, called once
    per scan (not once per warning). Reuses an already-`check_available()`-
    gated *analyzer* (from `_run_llm_assessment`) rather than re-checking
    Ollama availability a second time.

    Like `_run_llm_assessment`, a failed call here must never fail the
    surrounding `check`/`security-scan` run -- it degrades to no advisory
    output. Returns `None` both when the assessment call itself fails and
    when `assess_goal_alignment()` honestly reports "nothing to assess"
    (no stated task found -- see `llm.py`'s docstring); `_print_goal_
    alignment` treats both the same way: print nothing.
    """
    try:
        return analyzer.assess_goal_alignment(buffer)
    except Exception as exc:
        click.echo(f"  (Tier-2 goal-alignment assessment failed: {safe_text(exc)})", err=True)
        return None


def _print_llm_assessments(warnings: list[Warning]) -> None:
    """Print a dedicated section for any warnings carrying a Tier-2
    `llm_assessment` (set by `_run_llm_assessment`)."""
    assessed = [w for w in warnings if "llm_assessment" in w.details]
    if not assessed:
        return

    click.echo()
    click.echo(click.style("  TIER-2 LLM ASSESSMENT (local Ollama, advisory only)", bold=True))
    click.echo("  " + "-" * 48)
    for w in assessed:
        verdict = w.details["llm_assessment"]
        ltp = verdict["likely_true_positive"]
        verdict_label = (
            "likely real" if ltp is True else "likely false positive" if ltp is False else "unclear"
        )
        click.echo(f"  [{w.signal}] {verdict_label} "
                   f"({safe_text(verdict['confidence'])} confidence)")
        if verdict["rationale"]:
            click.echo(f"      {safe_text(verdict['rationale'])}")
    click.echo()


def _print_goal_alignment(assessment: GoalAlignmentAssessment | None) -> None:
    """Print the Tier-2 goal-alignment advisory block, if any.

    Prints nothing when *assessment* is `None` -- covers both
    `assess_goal_alignment()`'s own "no stated task found in this buffer"
    short-circuit (the documented Codex-session case) and
    `_run_goal_alignment`'s failure catch alike; neither is an error worth
    a placeholder line, matching how a Codex session simply never gets this
    section at all.

    ASCII-only, plain bracketed labels by design -- this deliberately does
    not route through `themes.py`. Wiring every new status concept into the
    theme system has its own multi-sprint history in this repo (see
    PLAYBOOK.md Task #8/#9); a two-state advisory label isn't worth
    repeating that here.
    """
    if assessment is None:
        return

    if assessment.aligned is True:
        label = "[ALIGNED]"
    elif assessment.aligned is False:
        label = "[POSSIBLE DRIFT]"
    else:
        label = "[UNCLEAR]"

    summary = safe_text(assessment.drift_summary or "(model response could not be parsed)")

    click.echo()
    click.echo(click.style("  TIER-2 GOAL ALIGNMENT (advisory, not scored)", bold=True))
    click.echo("  " + "-" * 48)
    click.echo(f"  {label} {summary}")
    click.echo()


def _default_log() -> tuple[Path | None, str | None]:
    """Pick a log when --log is omitted (#47).

    Prefers the newest Claude Code session for the current directory. If
    there is none, falls back to the newest session anywhere and returns a
    note naming that project, so reports can say so.
    """
    from agentwatch.cc_stats import cwd_to_project_dirs, projects_root_of

    # The newest across this project's dir in every config dir.
    logs = [log for d in cwd_to_project_dirs() if (log := find_latest_session(d))]
    if logs:
        return max(logs, key=_mtime), None
    log = find_latest_session()
    if log is None:
        return None, None
    projects = projects_root_of(log)
    project = log.relative_to(projects).parts[0] if projects else str(log.parent)
    return log, f"No session for {Path.cwd()}; using newest session from {project}"


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


# Exit code when there is nothing to scan: no log found, or a log with no
# actions (#242). 1 and 2 stay the warning/critical results for CI gates.
EXIT_NO_DATA = 3


def _security_exit_code(security_score: int, floor: int = 0) -> int:
    """Exit code for a security score: 0 secure, 1 at risk, 2 compromised;
    never 0 while *floor* floored suppressed findings remain.

    Shared by `security-scan` and `check --security`.
    """
    return SECURITY_TIER_EXIT_CODES[_security_tier(security_score, floor)]


def _security_tier(security_score: int, floor: int = 0) -> str:
    """The verdict tier: the score's, floored at at risk while *floor*
    suppressed findings still count toward the verdict (suppress.Outcome.floor:
    compromise class, or an id that may name more than one finding). The
    score is not changed."""
    tier = security_tier_from_score(security_score)
    return "at_risk" if floor and tier == "secure" else tier


# One score per tier, to reuse the score-keyed label/colour helpers for a tier.
_TIER_SCORE = {"secure": 100, "at_risk": SECURITY_AT_RISK_FLOOR, "compromised": 0}


def _low_only(warnings, tier: str) -> int:
    """How many LOW security findings a secure verdict rests on: kept findings
    that do not change it, but must not read as "nothing found"."""
    return sum(1 for w in warnings if w.is_security) if tier == "secure" else 0


def _low_note(n: int) -> str:
    return f", {n} low finding{'' if n == 1 else 's'} listed below" if n else ""


def _waste_line(waste: dict) -> str:
    """'Waste: ~$X on N findings (Y% of session cost)'; tokens when unpriced."""
    def pct(part: float, whole: float) -> str:
        share = part / whole * 100
        return "<1%" if share < 0.5 else f"{share:.0f}%"

    n = waste["findings"]
    cost, session_cost = waste["cost_usd"], waste["session_cost_usd"]
    if cost is not None:
        amount = format_usd(cost)
        share = f" ({pct(cost, session_cost)} of session cost)" if session_cost else ""
    else:
        amount = f"{format_tokens(waste['tokens'])} tok"
        session = waste["session_tokens"]
        share = f" ({pct(waste['tokens'], session)} of session tokens)" if session else ""
    return f"  Waste: {amount} on {n} finding{'s' if n != 1 else ''}{share}"


def _worst_stretch_line(worst: dict, stats) -> str:
    """'Worst stretch: STUCK (35%) at action 120 of 900 (<time> UTC): loop, thrash'.
    Signal names only: a finding's message may not be plain ASCII."""
    theme = get_theme()
    when = ""
    if worst["timestamp"]:
        when = f" ({datetime.fromisoformat(worst['timestamp']):%Y-%m-%d %H:%M} UTC)"
    total = f" of {stats.activity_count:,}" if stats is not None else ""
    names = [s["signal"] for s in worst["signals"]]
    more = f" +{len(names) - 3} more" if len(names) > 3 else ""
    return (
        f"  {'Worst stretch:':20} {theme.emoji_for(worst['status'])} "
        + click.style(f"{worst['status'].upper()} ({worst['score']}%)",
                      fg=click_color(theme.color_for(worst["status"])), bold=True)
        + f" at action {worst['action']:,}{total}{when}: {', '.join(names[:3])}{more}"
    )


def _rule(char: str = "═", width: int = 50) -> str:
    """A horizontal line: `═` (`=`) or `─` (`-`) under the ascii theme."""
    return ascii_safe(char, "-" if char == "─" else "=") * width


def _box(edge: str, width: int = 50) -> str:
    """A banner box's top or bottom edge (`+===+` under the ascii theme)."""
    left, right = ("╔", "╗") if edge == "top" else ("╚", "╝")
    return ascii_safe(left, "+") + _rule("═", width) + ascii_safe(right, "+")


def print_health_report(
    report,
    security_mode: bool = False,
    stats=None,
    efficiency=None,
    note: str | None = None,
    security_score: int | None = None,
    show_ids: bool = False,
    security_floor: int = 0,
    health_report=None,
    worst_stretch: dict | None = None,
) -> None:
    """Print a formatted health report to stdout.

    With *security_score* (`check --security`), the headline is the security
    verdict (SECURE / AT RISK / COMPROMISED, the tier the exit code uses),
    with the health status on the line below it: *health_report*'s (health
    findings only, the score plain `check` prints), then *report*'s, which
    also weighs the security categories, as `Combined:`.

    `stats` (a `SessionStats`, optional) surfaces `peak_context_tokens` --
    the high-water mark of any single action's context size, which survives
    compaction and so is a more durable signal than the current window fill.
    Purely informational: not folded into `report.overall_score`. So is
    *worst_stretch* (WorstStretch.result()): one line, only when it says
    something the end score does not.
    """
    click.echo()
    click.echo(_rule())
    if security_mode:
        click.echo("  SECURITY REPORT")
    else:
        click.echo("  HEALTH REPORT")
    click.echo(_rule())
    if note:
        click.echo(click.style(f"  Fallback: {safe_text(note)}", fg="yellow"))
    click.echo()

    # Overall score - use theme-aware colors
    theme = get_theme()
    if security_score is not None:
        tier = _security_tier(security_score, security_floor)
        tier_score = _TIER_SCORE[tier]
        tier_status = security_status_from_score(tier_score)
        click.echo(
            f"  {'Security:':20} {theme.emoji_for(tier_status)} "
            + click.style(
                f"{security_label_from_score(tier_score)} ({security_score}%)",
                fg=click_color(theme.color_for(tier_status)),
                bold=True,
            )
            + _low_note(_low_only(report.warnings, tier))
        )
    def score_line(label: str, rep) -> None:
        click.echo(
            f"  {label:20} {rep.emoji} "
            + click.style(
                f"{rep.status.upper()} ({rep.overall_score}%)",
                fg=click_color(theme.color_for(rep.status)),
                bold=True,
            )
        )

    # Detector findings only: the dashboards' Overall also blends efficiency
    # and context rot (docs/what-it-checks.md).
    score_line("Health (detectors):", report if health_report is None else health_report)
    if security_score is not None and health_report is not None:
        # The health and security categories weighed together (JSON
        # `overall_score`); informational: the exit code uses Health.
        score_line("Combined:", report)
    if worst_stretch and tells_more(worst_stretch, health_report or report):
        click.echo(_worst_stretch_line(worst_stretch, stats))
    click.echo()

    # Category breakdown
    for cat, score in report.category_scores.items():
        if score.warnings or score.score < 100:
            click.echo(f"  {cat.value.title():12} {score.emoji} {score.score}%")

    click.echo()

    if efficiency is not None:
        click.echo(
            f"  Efficiency: {efficiency.score}% ({efficiency.status}), "
            f"{efficiency.context_usage_pct:.0f}% ctx, "
            f"{efficiency.cache_hit_rate * 100:.0f}% cache hit"
        )
    if stats is not None and stats.peak_context_tokens:
        click.echo(f"  Peak context: {stats.peak_context_tokens:,} tokens (single action)")
    waste = _waste(report.warnings, stats) if stats is not None else None
    if waste:
        click.echo(click.style(_waste_line(waste), bold=True))
    if efficiency is not None or (stats is not None and stats.peak_context_tokens) or waste:
        click.echo()

    # Warnings
    if report.warnings:
        click.echo(f"  {theme.emoji_for(theme.level_2)} {len(report.warnings)} warning(s):")
        click.echo()
        for w in cut_list(report.warnings, 10):
            severity_color = {
                "low": "blue",
                "medium": "yellow",
                "high": "red",
                "critical": "red",
            }
            click.echo(
                f"     {w.emoji} "
                + click.style(f"[{w.signal}]", fg=severity_color[w.severity.value])
                + f" {_own_text(w.message)}"
                + (click.style(f"  {w.cost_label}", bold=True) if w.cost_label else "")
                + _id_tag(w, show_ids)
            )
            _print_more_note(w, " " * 8)
            # Show key details
            if w.details:
                arrow = ascii_safe("→", "->")
                for key in ("last_error", "error_pattern", "last_command", "file"):
                    if key in w.details and w.details[key]:
                        click.echo(f"        {arrow} {_own_text(w.details[key])[:100]}")
                        break
                if "sample_errors" in w.details and w.details["sample_errors"]:
                    sample = _own_text(w.details["sample_errors"][0])[:100]
                    click.echo(f"        {arrow} {sample}")
            # Show suggestion
            if w.suggestion:
                marker = ascii_safe("💡", "[TIP]")
                tip = _own_text(w.suggestion)[:120]
                click.echo(click.style(f"        {marker} {tip}", dim=True))
            click.echo()

        if len(report.warnings) > 10:
            click.echo(f"     ... and {len(report.warnings) - 10} more")
    else:
        click.echo(f"  {theme.emoji_for(theme.level_0)} No issues detected")

    click.echo()


def _own_text(text) -> str:
    """Agentwatch's own wording (finding messages, tips, masks), safe to print
    and ASCII under the ascii theme."""
    return ascii_text(safe_text(text))


def _id_tag(w, show_ids: bool) -> str:
    """'  (id 3fa2b1c4d5e6)' for a security finding, to copy into ignore.toml."""
    if not show_ids or not w.is_security:
        return ""
    from agentwatch.suppress import finding_id

    return click.style(f"  (id {finding_id(w)})", dim=True)


def _print_more_note(w, indent: str) -> None:
    """In words, that a capped signal had more matches (SessionScan._full)."""
    if w.details.get("more_not_listed"):
        what = "commands" if "command" in w.details else "matches"
        click.echo(f"{indent}More {what} like this were seen and are not listed.")


def print_security_alert(warnings, show_ids: bool = False, include_lower: bool = False) -> None:
    """Print security alerts in a prominent format. *show_ids* adds each
    finding's suppression id; *include_lower* also lists medium/low ones."""
    critical = [w for w in warnings if w.severity.value == "critical"]
    high = [w for w in warnings if w.severity.value == "high"]
    lower = [w for w in warnings if w.severity.value in ("medium", "low")]
    theme = get_theme()

    if critical:
        click.echo()
        critical_marker = theme.emoji_for(theme.level_3)
        click.echo(
            click.style(
                f"{critical_marker} CRITICAL SECURITY ALERTS {critical_marker}",
                fg="red",
                bold=True,
            )
        )
        click.echo("=" * 50)
        for w in critical:
            click.echo(f"  {w.emoji} [{w.signal}] {_own_text(w.message)}{_id_tag(w, show_ids)}")
            if w.details:
                for k, v in list(w.details.items())[:3]:
                    if k in ("fingerprint", "more_not_listed"):
                        continue  # a hash; said in words below
                    if v is None or v == "" or v == [] or v == {}:
                        continue  # nothing to show (`file_path: None`)
                    click.echo(f"      {safe_text(k)}: {_own_text(v)}")
            _print_more_note(w, " " * 6)
        click.echo()

    if high:
        click.echo()
        click.echo(
            click.style(
                f"{theme.emoji_for(theme.level_2)} HIGH SEVERITY WARNINGS", fg="yellow", bold=True
            )
        )
        click.echo("-" * 50)
        for w in high:
            click.echo(f"  {w.emoji} [{w.signal}] {_own_text(w.message)}{_id_tag(w, show_ids)}")
            _print_more_note(w, " " * 6)
        click.echo()

    if include_lower and lower:
        click.echo(click.style("OTHER FINDINGS", bold=True))
        click.echo("-" * 50)
        for w in lower:
            click.echo(f"  {w.emoji} [{w.signal}] {_own_text(w.message)}{_id_tag(w, show_ids)}")
            _print_more_note(w, " " * 6)
        click.echo()


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--theme", "-t",
    type=click.Choice(list_themes()),
    default="agent",
    help="Status label theme (default: agent)",
)
def cli(theme: str):
    """AgentWatch - Health and security monitoring for AI agents."""
    set_theme(theme)


@cli.command()
@click.option(
    "--log", "-l",
    type=_LOG_FILE,
    help="Path to agent log file (JSONL, Aider Markdown chat history, or "
         "Cursor's state.vscdb); auto-detects if not specified",
)
@click.option(
    "--analytics-log",
    type=_LOG_FILE,
    default=None,
    help="Path to an Aider --analytics-log JSONL sidecar (optional, "
         "backfills tokens/cost onto an Aider Markdown --log)",
)
@click.option(
    "--security", "-s",
    is_flag=True,
    help="Enable security detectors",
)
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON",
)
@click.option(
    "--no-suppress",
    is_flag=True,
    help="Ignore the suppression files (user and project ignore.toml); "
         "every security finding counts",
)
@click.option(
    "--siem-log",
    type=_OUT_FILE,
    default=None,
    help="Append findings as JSON-lines to this file for SIEM ingestion "
         "(requires the 'siem' extra: pip install \"agentwatch-monitor[siem]\")",
)
@click.option(
    "--llm",
    is_flag=True,
    help="Enable Tier-2 semantic triage of warnings via a local Ollama model "
         "(requires the 'llm' extra and a running `ollama serve`; degrades "
         "to Tier-1-only if unavailable)",
)
@click.option(
    "--llm-model",
    default=DEFAULT_OLLAMA_MODEL,
    show_default=True,
    help="Local Ollama model to use for --llm",
)
def check(
    log: Path | None,
    analytics_log: Path | None,
    security: bool,
    json_output: bool,
    no_suppress: bool,
    siem_log: Path | None,
    llm: bool,
    llm_model: str,
):
    """Run a one-time health check on agent logs.

    \b
    Exit codes: 0 = healthy or degraded, 1 = warning, 2 = critical.
    With --security, the exit code is the worse of that (from the same
    health score as plain `check`) and the security result:
    1 = at risk (score 50-99), 2 = compromised (score below 50).
    Security findings listed in an ignore.toml suppression file are shown
    but not scored (--no-suppress counts them).
    3 = no log found, or nothing in it to check.
    """
    _check_siem_log(siem_log)
    # Find log file
    note = None
    if log is None:
        log, note = _default_log()
        if log is None:
            _no_data("No log files found. Specify a path with --log",
                     _check_no_data_json(security, no_suppress) if json_output else None,
                     note)
        click.echo(f"Using log: {safe_text(log)}", err=True)

    # Parse logs and run checks over the whole session
    mode = "all" if security else "health"
    registry = create_registry(mode=mode)
    buffer = ActionBuffer()
    UNREADABLE.set([])
    actions: list = []  # the same parse pass, kept for the ledger summary
    worst = WorstStretch()  # informational: watches the stream, never scored
    try:
        warnings = registry.scan(
            worst.watch(_kept(parse_file(log, analytics_log=analytics_log), actions), buffer),
            buffer)
    except (UnsupportedLogFormatError, LogUnreadableError) as e:
        click.echo(f"Error: {safe_text(e)}", err=True)
        sys.exit(1)

    _unreadable_note()
    if len(buffer) == 0:
        _no_data("No actions found in log file",
                 _check_no_data_json(security, no_suppress) if json_output else None, note)
    ledger_summary = _ledger_summary(log, actions)  # informational: never scored

    # Suppressed security findings stay in the output but are not scored.
    all_warnings = warnings
    supp = outcome = hidden = None
    floor = 0
    if security:
        supp, outcome = _suppress_step(log, actions, warnings, no_suppress)
        all_warnings, warnings = outcome.warnings, outcome.kept
        hidden, floor = outcome.hidden, outcome.floor

    # Calculate scores (Tier-1 only -- LLM assessment below is advisory
    # enrichment applied to warning.details after scoring, never before)
    report = calculate_health(warnings, include_security=security)
    # The health score plain `check` gives (health categories only): the
    # exit code's health part, with or without --security.
    health = calculate_health(warnings) if security else report
    security_score = calculate_security_score(warnings) if security else None
    worst_stretch = worst.result(health, buffer)
    # Informational, like the TUI's efficiency bar: not part of the exit code.
    efficiency = calculate_efficiency(warnings, buffer)

    goal_alignment: GoalAlignmentAssessment | None = None
    if llm:
        analyzer = _run_llm_assessment(warnings, llm_model)
        if analyzer is not None:
            goal_alignment = _run_goal_alignment(analyzer, buffer)

    if siem_log is not None:
        _export_siem_log(
            siem_log, all_warnings, buffer, report_type="health", score=report.overall_score,
            hidden=hidden,
            security_status=(_security_tier(security_score, floor)
                             if security else None),
        )

    if json_output:
        output = _check_json(report, efficiency, warnings, buffer, note, goal_alignment,
                             worst_stretch=worst_stretch)
        output["ledger_summary"] = ledger_summary
        output["unreadable_lines"] = _unreadable_lines()
        if security:
            output.update(_score_fields(health, security_score, floor, report))
            output["status"] = _worse_status(report.status, output["security_verdict"])
        if supp is not None:
            output["warnings"] = _finding_dicts(all_warnings, hidden)
            output["suppressions"] = _suppressions_json(supp, outcome)
        click.echo(json.dumps(output, indent=2))
    else:
        print_health_report(
            report,
            security_mode=security,
            stats=buffer.stats,
            efficiency=efficiency,
            note=note,
            security_score=security_score,
            show_ids=security,
            security_floor=floor,
            health_report=health if security else None,
            worst_stretch=worst_stretch,
        )

        # Extra security output
        if security and report.security_warnings:
            # The report above lists 10 warnings, worst first: LOW findings
            # behind a secure verdict could be cut, so list them here.
            cut = len(report.warnings) > 10
            print_security_alert(
                report.security_warnings, show_ids=True, include_lower=bool(
                    cut and _low_only(warnings, _security_tier(security_score, floor))))
        if supp is not None:
            _print_suppressions(supp, outcome)

        if llm:
            _print_llm_assessments(warnings)
            _print_goal_alignment(goal_alignment)

        _print_blast_radius(ledger_summary)
        _print_posture_advisory(log)

    # Exit code based on score thresholds (theme-independent)
    # < 40 = level_3 (critical/stuck) -> exit 2
    # < 60 = level_2 (warning/spinning) -> exit 1
    # >= 60 = level_0/level_1 (healthy/productive or degraded/struggling) -> exit 0
    # Health's part is the health score alone, never the Combined one, so
    # adding --security can only make the exit code stricter.
    exit_code = _health_exit_code(health.overall_score)
    if security:
        # The averaged health score can hide a CRITICAL finding, so the
        # security tier also decides the exit code (the worse one wins).
        exit_code = max(exit_code, _security_exit_code(security_score, floor))
    sys.exit(exit_code)


def _health_exit_code(score: int) -> int:
    """`check`'s exit code for a health score: 2 below 40, 1 below 60, else 0."""
    return 2 if score < 40 else 1 if score < 60 else 0


def _worse_status(status: str, verdict: str) -> str:
    """`check --security --json`'s `status`: *status*, or the theme label of
    the security *verdict* when that is worse. The label's exit code is the
    verdict's: compromised = level_3 (2), at risk = level_2 (1)."""
    theme = get_theme()
    levels = [theme.level_0, theme.level_1, theme.level_2, theme.level_3]
    floor = {"secure": 0, "at_risk": 2, "compromised": 3}[verdict]
    return levels[max(levels.index(status), floor)]


def _score_fields(health, security_score: int | None, floor: int, combined) -> dict:
    """`check --security --json`'s score keys: the health score (as plain
    `check`), the security score and its verdict (floored, as the exit code
    uses it) and the Combined score (= `overall_score`). Null when empty."""
    if health is None:
        return dict.fromkeys(("health_score", "health_status", "security_score",
                              "security_verdict", "combined_score"))
    return {
        "health_score": health.overall_score,
        "health_status": health.status,
        "security_score": security_score,
        "security_verdict": _security_tier(security_score, floor),
        "combined_score": combined.overall_score,
    }


def _kept(actions, into: list):
    """Yield *actions*, appending each to *into*: one parse pass feeds both the
    scan and the ledger, and the scan sees the stream exactly as before."""
    for action in actions:
        into.append(action)
        yield action


def _ledger_summary(log: Path, actions: list) -> dict | None:
    """`check`'s ledger counts (no targets); None if the ledger fails."""
    from agentwatch import ledger

    try:
        agent = _agent_name(log)
        project = ledger.session_cwd(log, actions, agent)
        return ledger.summary(ledger.build(actions, agent, project), project is not None)
    except Exception:
        return None


def _suppress_step(log: Path, actions: list, warnings: list, no_suppress: bool):
    """(Suppressions, suppress.Outcome) for one scan's security *warnings*.

    The project file is the session's recorded cwd's, else the process cwd's.
    Any failure here leaves every finding counting, with one warning: a crash
    in suppression never hides a finding and never changes the exit code."""
    from agentwatch import suppress

    if no_suppress:
        return suppress.Suppressions(enabled=False), suppress.unsuppressed(warnings)
    try:
        from agentwatch.ledger import session_cwd

        try:
            project = session_cwd(log, actions, _agent_name(log))
        except Exception:
            project = None
        supp = suppress.load(project, actions,
                             warn=lambda m: click.echo(f"agentwatch: {safe_text(m)}", err=True))

        def rescan(acts: list) -> list:
            return create_registry(mode="security").scan(acts, ActionBuffer())

        return supp, suppress.resolve(supp, warnings, actions, rescan)
    except Exception as e:
        click.echo(f"agentwatch: suppression skipped ({type(e).__name__}); "
                   "every finding counts", err=True)
        return (suppress.Suppressions(enabled=False, error=type(e).__name__),
                suppress.unsuppressed(warnings))


def _suppression_reason(entry) -> str:
    from agentwatch.detectors.security.secret_scanner import one_line

    return one_line(entry.reason, 120)


def _finding_dicts(warnings, hidden: dict) -> list[dict]:
    """Every finding as JSON with its `id`; a suppressed one also carries
    `suppressed` ({source, reason}) and is never dropped."""
    from agentwatch.suppress import finding_id

    out = []
    for w in warnings:
        d = w.to_dict()
        d["id"] = finding_id(w)
        entry = hidden.get(id(w))
        if entry is not None:
            d["suppressed"] = {"source": entry.source, "reason": _suppression_reason(entry)}
        out.append(d)
    return out


def _suppressions_json(supp, outcome) -> dict:
    hidden = outcome.hidden
    by_source = {"user": 0, "project": 0}
    for entry in hidden.values():
        by_source[entry.source] += 1
    floor = outcome.floor
    return {
        "enabled": supp.enabled,
        "error": supp.error,
        "suppressed": len(hidden),
        **by_source,
        "expired": [{**e.matcher, "source": e.source, "expires": e.expires.isoformat(),
                     "reason": _suppression_reason(e)} for e in supp.expired],
        "rejected": [{**e.matcher, "source": e.source, "reason": _suppression_reason(e),
                      "why": e.why} for e in supp.rejected],
        "ignored_files": [dict(f) for f in supp.ignored_files],
        "floor": ({"status": "at_risk", "count": floor, "reasons": outcome.floor_reasons()}
                  if floor else None),
    }


def _floor_line(outcome) -> str:
    """`Floor: at risk (...)`: the compromise-class wording when that is the
    only reason, else a breakdown of the reasons."""
    from agentwatch.suppress import AMBIGUOUS_ID, COMPROMISE_CLASS, RESCAN_LIMIT

    floor, reasons = outcome.floor, outcome.floor_reasons()
    if reasons[COMPROMISE_CLASS] == floor and not reasons[AMBIGUOUS_ID] \
            and not reasons[RESCAN_LIMIT]:
        return f"  Floor: at risk ({floor} suppressed compromise-class finding(s))"
    labels = ((COMPROMISE_CLASS, "compromise class"),
              (AMBIGUOUS_ID, "id may cover other findings"),
              (RESCAN_LIMIT, "rescan limit reached"))
    why = ", ".join(f"{label}: {reasons[k]}" for k, label in labels if reasons[k])
    return f"  Floor: at risk ({floor} suppressed finding(s) still count; {why})"


def _print_suppressions(supp, outcome) -> None:
    """The `Suppressed: N finding(s)` line with each finding's reason, plus
    the floor, expired entries and ignored files. Nothing when none apply."""
    from agentwatch.detectors.security.secret_scanner import one_line
    from agentwatch.suppress import finding_id

    warnings, hidden, floor = outcome.warnings, outcome.hidden, outcome.floor
    theme = get_theme()
    for f in supp.ignored_files:
        click.echo(click.style(
            f"  {f['source'].title()} suppression file ignored: {safe_text(f['reason'])}.",
            fg=click_color(theme.color_1)))
    if hidden:
        by = {"user": 0, "project": 0}
        for entry in hidden.values():
            by[entry.source] += 1
        click.echo(f"  Suppressed: {len(hidden)} finding(s) "
                   f"(user: {by['user']}, project: {by['project']})")
        for w in warnings:
            entry = hidden.get(id(w))
            if entry is not None:
                click.echo(click.style(
                    f"     [{w.signal}] id {finding_id(w)} ({entry.source}): "
                    f"{_suppression_reason(entry)}", dim=True))
                _print_more_note(w, " " * 8)
    if floor:
        click.echo(click.style(_floor_line(outcome), fg=click_color(theme.color_1)))
    for e in supp.expired:
        what = f"id {e.id}" if e.id else f"signal {one_line(e.signal, 64)}"
        click.echo(click.style(
            f"  Expired suppression ({e.source}, {what}, expired {e.expires.isoformat()}): "
            "no longer applied", fg=click_color(theme.color_1)))
    if hidden or supp.expired or supp.ignored_files:
        click.echo()


def _print_blast_radius(summary: dict | None) -> None:
    """One line, only when the session has destructive or out-of-project rows."""
    from agentwatch.ledger import blast_radius_line

    line = blast_radius_line(summary) if summary else None
    if line:
        click.echo(click.style(line, fg=click_color(get_theme().color_1)))
        click.echo()


def _agent_name(log: Path) -> str:
    from agentwatch.agents import adapter_for

    adapter = adapter_for(log)
    return adapter.name if adapter is not None else "unknown"


POSTURE_ADVISORY_RECENT_S = 600  # check's advisory: only logs written in the last 10 min


def _print_posture_advisory(log: Path) -> None:
    """One line when the process writing *log* runs with approvals skipped
    and no sandbox. Advisory only: never changes the score or exit code."""
    if log.suffix == ".vscdb":
        return  # Cursor: no process of its own
    try:
        # A log nobody wrote lately has no live agent: skip discovery (~350 ms).
        if time.time() - log.stat().st_mtime > POSTURE_ADVISORY_RECENT_S:
            return
        target = log.resolve()
        proc = next((a for a in find_running_agents()
                     if a.log_file and a.log_file.resolve() == target), None)
        p = posture_of(proc) if proc is not None else None
    except Exception:
        return
    if p is None or not p.risky:
        return
    why = ", ".join(r for r in p.reasons if r.startswith("-") or r.startswith("settings"))
    click.echo(click.style(
        "  Advisory: this session's agent runs with approvals skipped and no sandbox"
        + (f" ({why})" if why else "") + ". Not scored.", fg=click_color(get_theme().color_1)))
    click.echo()


def _check_json(report, efficiency, warnings, buffer, note, goal_alignment=None,
                worst_stretch: dict | None = None) -> dict:
    """`check --json` payload (also served by `agentwatch visual`).
    *worst_stretch* is WorstStretch.result(), null when there is no data."""
    output = report.to_dict()
    output["session_fallback"] = note
    output["efficiency"] = efficiency.to_dict()
    output["goal_alignment"] = goal_alignment.to_dict() if goal_alignment else None
    output["waste"] = _waste(warnings, buffer.stats)
    output["worst_stretch"] = worst_stretch
    return output


def _no_data(message: str, json_payload=None, note: str | None = None) -> NoReturn:
    """Nothing to scan: *message* on stderr, exit 3. With --json,
    *json_payload*(message, note) is printed too, so a `jq` pipeline gets a
    JSON object rather than empty input."""
    click.echo(message, err=True)
    if json_payload is not None:
        click.echo(json.dumps(json_payload(message, note), indent=2))
    sys.exit(EXIT_NO_DATA)


def _empty_suppressions_json(no_suppress: bool) -> dict:
    """The `suppressions` block of a scan that suppressed nothing."""
    from agentwatch import suppress

    return _suppressions_json(suppress.Suppressions(enabled=not no_suppress),
                              suppress.unsuppressed([]))


def _unreadable_lines() -> int:
    return len(UNREADABLE.get() or ())


def _unreadable_note() -> None:
    if n := _unreadable_lines():
        click.echo(f"{n} line{'' if n == 1 else 's'} could not be read and "
                   f"{'was' if n == 1 else 'were'} not scanned", err=True)


def _check_no_data_json(security: bool, no_suppress: bool):
    """`check --json` keys for an empty scan (a payload for _no_data). Scores
    are null, not the 100 an empty scan would compute, and `error` says why
    (the wording `visual` already uses); --security adds `suppressions`."""
    def payload(message: str, note: str | None) -> dict:
        buffer = ActionBuffer()
        output = _check_json(calculate_health([]), calculate_efficiency([], buffer), [],
                             buffer, note)
        output.update(overall_score=None, status=None, categories={}, efficiency=None,
                      ledger_summary=None, error=message, unreadable_lines=_unreadable_lines())
        if security:
            output.update(_score_fields(None, None, 0, None))
            output["suppressions"] = _empty_suppressions_json(no_suppress)
        return output
    return payload


def _security_no_data_json(no_suppress: bool):
    """`security-scan --json` keys for an empty scan; see _check_no_data_json."""
    def payload(message: str, note: str | None) -> dict:
        output = _security_json([], ActionBuffer(), note)
        output.update(security_score=None, status=None, error=message,
                      unreadable_lines=_unreadable_lines(),
                      suppressions=_empty_suppressions_json(no_suppress))
        return output
    return payload


def _check_webhook(ctx, param, value: str | None) -> str | None:
    """http(s) only. The URL is a secret: never echoed, even when invalid."""
    if value is None:
        return None
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(value)
        ok = parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:  # e.g. "http://[::1/x"
        ok = False
    if not ok:
        raise click.BadParameter("must be an http:// or https:// URL (value not shown)")
    if parts.scheme == "http":
        from agentwatch.alerts import mask_url

        click.echo(f"agentwatch: warning: webhook {mask_url(value)} is plain http; "
                   "alert text is sent unencrypted", err=True)
    return value


def _check_budget(ctx, param, value: float | None) -> float | None:
    # FloatRange would let nan through.
    if value is not None and not (math.isfinite(value) and value > 0):
        raise click.BadParameter("must be a positive amount in USD")
    return value


def _alert_options(f):
    """--notify / --notify-min / --webhook / --budget / --notify-done, shared by
    watch and watch-all."""
    f = click.option(
        "--notify-done",
        is_flag=True,
        help="Also alert each time a session finishes its turn and waits for "
             "you (Claude Code, Codex, Copilot CLI and VS Code, OpenCode, Kilo "
             "Code; turns on --notify unless --webhook is given)",
    )(f)
    f = click.option(
        "--budget",
        type=float,
        callback=_check_budget,
        default=None,
        metavar="USD",
        help="Alert once per session when its estimated cost reaches USD "
             "(turns on --notify unless --webhook is given)",
    )(f)
    f = click.option(
        "--webhook",
        envvar="AGENTWATCH_WEBHOOK",
        show_envvar=True,
        callback=_check_webhook,
        default=None,
        metavar="URL",
        help='POST each alert as JSON {"text": ...} (Slack-compatible) to URL. '
             "The URL is treated as a secret and never printed",
    )(f)
    f = click.option(
        "--notify-existing",
        is_flag=True,
        help="Also alert on findings a session already has when it is first "
             "seen (default: those are a silent baseline)",
    )(f)
    f = click.option(
        "--notify-min",
        type=click.Choice(["high", "critical"]),
        default="critical",
        show_default=True,
        help="Lowest finding severity that alerts (--notify and --webhook)",
    )(f)
    return click.option(
        "--notify",
        is_flag=True,
        help="Desktop notification when a session turns Critical or a new "
             "finding at --notify-min or above appears",
    )(f)


def _make_alerter(notify: bool, notify_min: str, notify_existing: bool, webhook: str | None,
                  budget: float | None = None, headless: bool = False,
                  notify_done: bool = False):
    if (budget is not None or notify_done) and not webhook:
        notify = True  # --budget alone needs a sink: desktop (board decision)
    if not (notify or webhook or headless):
        return None
    from agentwatch.alerts import Alerter, print_line

    return Alerter(notify=notify, notify_min=notify_min, webhook=webhook,
                   log=print_line if headless else None, notify_existing=notify_existing,
                   budget=budget, notify_done=notify_done)


@cli.command()
@click.option(
    "--log", "-l",
    type=_LOG_FILE,
    help="Path to agent log file (JSONL, Aider Markdown chat history, or "
         "Cursor's state.vscdb); auto-detects if not specified",
)
@click.option(
    "--security", "-s",
    is_flag=True,
    help="Enable security detectors",
)
@click.option(
    "--siem-log",
    type=_OUT_FILE,
    default=None,
    help="Append findings as JSON-lines to this file for SIEM ingestion, "
         "as new warnings appear (requires the 'siem' extra: pip install "
         "\"agentwatch-monitor[siem]\")",
)
@click.option(
    "--llm",
    is_flag=True,
    help="Enable Tier-2 semantic triage of warnings via a local Ollama model, "
         "refreshed periodically in the background (requires the 'llm' extra "
         "and a running `ollama serve`; degrades to Tier-1-only if unavailable)",
)
@click.option(
    "--llm-model",
    default=DEFAULT_OLLAMA_MODEL,
    show_default=True,
    help="Local Ollama model to use for --llm",
)
@_alert_options
def watch(
    log: Path | None,
    security: bool,
    siem_log: Path | None,
    llm: bool,
    llm_model: str,
    notify: bool,
    notify_min: str,
    notify_existing: bool,
    webhook: str | None,
    budget: float | None,
    notify_done: bool,
):
    """Watch one agent session in real-time (the watch-all dashboard, opened
    on that session)."""
    _check_siem_log(siem_log)
    # Import here to avoid slow startup for non-watch commands
    from agentwatch.ui.multi_app import MultiAgentWatchApp

    # Find log file
    if log is None:
        log, _ = _default_log()
        if log is None:
            click.echo("No log files found. Specify a path with --log", err=True)
            sys.exit(1)
    try:
        ensure_supported_log(log)
    except UnsupportedLogFormatError as e:
        click.echo(f"Error: {safe_text(e)}", err=True)
        sys.exit(1)

    app = MultiAgentWatchApp(
        session=log,
        session_proc=_session_proc(log),
        security_mode=security,
        siem_log=siem_log,
        llm=llm,
        llm_model=llm_model,
        alerter=_make_alerter(notify, notify_min, notify_existing, webhook, budget,
                              notify_done=notify_done),
    )
    _run_app(app)


def _session_proc(log: Path):
    """The running agent writing *log* (its pid feeds the Net and Process
    tabs), or None. For Cursor's shared state.vscdb, the newest agent-mode
    composer, as `check` picks it; exits when there is none."""
    if log.suffix == ".vscdb":
        from agentwatch.parser.cursor_source import (
            fetch_composer_headers,
            open_readonly,
            select_latest_agent_composer,
        )

        try:
            conn = open_readonly(log)
            try:
                composer = select_latest_agent_composer(fetch_composer_headers(conn))
            finally:
                conn.close()
        except Exception:
            composer = None
        if composer is None:
            click.echo(f"No Cursor agent-mode conversation found in {safe_text(log)}", err=True)
            sys.exit(1)
        from agentwatch.cursor_discovery import _synthetic_pid

        return AgentProcess(pid=_synthetic_pid(composer), agent_type="cursor",
                            working_directory=None, log_file=log, session_id=composer,
                            cursor_db_path=log)

    def resolved(p: Path) -> Path:
        try:
            return p.resolve()
        except OSError:
            return p

    # ponytail: resolved once at start; an agent started after `watch` is not
    # picked up (the log is still followed, only the pid is missing).
    target = resolved(log)
    return next((p for p in find_running_agents()
                 if p.log_file and resolved(p.log_file) == target), None)


def json_project(agent: AgentProcess) -> str:
    """An agent's project for JSON: its folder name, "~" for the home dir (never
    the user name), "" when unknown. Same rule as history (folder_name)."""
    from agentwatch.cc_stats import project_name

    if agent.working_directory is None:
        return ""
    return project_name(str(agent.working_directory)) or ""


def _ps_json(agents: list[AgentProcess]) -> list[dict]:
    """`ps --json` payload (also served by `agentwatch visual`).

    Always a flat list of agent objects, with or without sub-agents, so
    scripts can rely on one shape. Rebuild the tree from parent_agent_pid,
    depth and team_id.
    """
    team_names = {t.team_id: t.name for t in build_teams(agents)}
    return [
        {
            "pid": a.pid,
            "parent_pid": a.parent_pid,
            "parent_agent_pid": a.parent_agent_pid,
            "team_id": a.team_id,
            "team_name": team_names.get(a.team_id),
            "depth": a.depth,
            "agent_type": a.agent_type,
            "project": json_project(a),
            "working_directory": str(a.working_directory) if a.working_directory else None,
            "log_file": str(a.log_file) if a.log_file else None,
            "session_id": a.session_id,
            "cpu_percent": a.cpu_percent,
            "memory_mb": round(a.memory_mb, 1),
            "uptime": a.uptime,
            "posture": posture_of(a).to_dict(),
            "context": session_info.context_of(a),
            "branch": session_info.branch_of(a),
        }
        for a in agents
    ]


def posture_of(agent: AgentProcess):
    """The agent's sandbox/permission posture (agentwatch.posture)."""
    from agentwatch.posture import posture

    return posture(agent)


def _context_cell(agent: AgentProcess, width: int) -> str:
    """CTX: the context window fill right-aligned in *width* ('-' unknown),
    the theme's warn colour from 80%, its critical colour from 95%."""
    ctx = session_info.context_of(agent)
    pct = ctx["percent"] if ctx else None
    text = session_info.context_text(ctx)
    tone = session_info.context_tone(pct)
    cell = f"{text:>{width}}"
    if tone is None:
        return cell
    theme = get_theme()
    return click.style(cell, fg=click_color(theme.color_3 if tone == "bad" else theme.color_1),
                       bold=True if tone == "bad" else None)


def _branch_cell(agent: AgentProcess, width: int) -> str:
    """BRANCH: one safe line cut to *width* - 1 chars ('---' unknown)."""
    branch = session_info.branch_of(agent) or "---"
    if len(branch) > width - 1:
        branch = branch[: width - 4] + "..."
    return f"{branch:<{width}}"


def _posture_cell(agent: AgentProcess) -> str:
    """'yolo · no sandbox' in the theme's critical colour, 'approvals ·
    sandboxed' in its best colour; yellow for skipped approvals otherwise."""
    from agentwatch.posture import label, tone

    p = posture_of(agent)
    text = label(p, ascii_safe(" · ", " / "))
    theme = get_theme()
    color = click_color(
        {"bad": theme.color_3, "warn": theme.color_1, "good": theme.color_0}.get(tone(p)))
    return click.style(text, fg=color, bold=tone(p) == "bad") if color else text


@cli.command()
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON for scripting",
)
def ps(json_output: bool):
    """Discover and list running AI agent processes."""
    agents = find_running_agents()

    has_subagents = any(a.depth > 0 for a in agents)

    if json_output:
        click.echo(json.dumps(_ps_json(agents), indent=2))
        return

    click.echo()
    click.echo(_box("top"))
    click.echo("  ACTIVE AGENTS")
    click.echo(_box("bottom"))
    click.echo()

    if not agents:
        click.echo("  No running agent processes found.")
        click.echo()
        return

    if has_subagents:
        _print_teams_view(agents)
    else:
        _print_agents_view(agents)


@cli.command()
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON for scripting",
)
def detect(json_output: bool):
    """List programs on this machine that are using AI right now."""
    from agentwatch import ai_detect  # call-time lookup: tests monkeypatch detect

    result = ai_detect.detect()

    if json_output:
        click.echo(json.dumps({
            "usages": [
                {
                    "pid": u.pid,
                    "name": u.name,
                    "display_name": u.display_name,
                    "exe": u.exe,
                    "providers": sorted(u.providers),
                    "connections": u.connections,
                    "local_runtime": u.local_runtime,
                    "adapter": u.adapter,
                }
                for u in result.usages
            ],
            "partial": result.partial,
            "unresolved": result.unresolved,
        }, indent=2))
        return

    click.echo()
    click.echo(_box("top"))
    click.echo("  AI IN USE ON THIS MACHINE")
    click.echo(_box("bottom"))
    click.echo()

    all_domains = sum(len(d) for d in ai_detect.AI_PROVIDERS.values())
    if len(result.unresolved) == all_domains:
        click.echo(
            "  Could not resolve any AI domain (offline?); only local runtimes were checked."
        )
        click.echo()

    if not result.usages:
        click.echo("  No programs using AI found.")
    else:
        click.echo(
            f"  {'PID':<8}{'PROGRAM':<20}{'PROVIDERS':<22}{'CONNS':>6}  {'LOCAL':<11}SUPPORTED"
        )
        for u in result.usages:
            label = safe_text(u.display_name)
            name = label if len(label) <= 18 else label[:15] + "..."
            providers = ",".join(sorted(u.providers)) or "-"
            if len(providers) > 20:
                providers = providers[:17] + "..."
            supported = (
                click.style(u.adapter, fg="green") if u.adapter
                else click.style("no", fg="yellow")
            )
            click.echo(
                f"  {u.pid:<8}{name:<20}{providers:<22}{u.connections:>6}  "
                f"{u.local_runtime or '-':<11}{supported}"
            )
        unmonitored = sum(1 for u in result.usages if u.adapter is None)
        click.echo()
        click.echo(
            f"  {len(result.usages)} program(s) using AI "
            f"({unmonitored} not monitored by agentwatch)"
        )

    if result.partial:
        click.echo("  Partial scan: run as administrator/root to see all processes")
    if result.unresolved and len(result.unresolved) < all_domains:
        click.echo(f"  Could not resolve: {safe_text(', '.join(result.unresolved))}")
    click.echo()


def _clock(dt) -> str:
    return dt.astimezone().strftime("%H:%M:%S")


def _hostport(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _proc(name: str, pid: int) -> str:
    from agentwatch.net import _printable  # process names can carry control chars

    return f"{_printable(name)}({pid})"


def _ai_warn(text: str) -> str:
    return click.style(text, fg="yellow", bold=True)


def _net_line(ep) -> str:
    lan = " LAN" if ep.lan else ""
    flag = _ai_warn(f" AI-PROVIDER {ep.ai_provider}") if ep.ai_provider else ""
    return (
        f"{_clock(ep.first_seen)}  OUT  {ep.runtime}  {_proc(ep.process, ep.pid)} -> "
        f"{ep.host} [{ep.host_source}] {_hostport(ep.ip, ep.port)} {ep.kind}{lan}{flag}"
    )


def _unwatched_line(unwatched) -> str:
    return (f"{len(unwatched)} agent(s) without a verifiable own process not watched "
            "(editor-hosted, Codex app-server threads, or unreadable; use --pid <pid>)")


def _print_net_summary(endpoints, targets) -> None:
    click.echo("  Watched: " + (", ".join(f"{t.runtime} {_proc(t.process, t.pid)}" for t in targets)
                                or "nothing"))
    if not endpoints:
        click.echo("  No outgoing connections seen.")
        return
    head, *lines = _table_lines(
        [("RUNTIME", "PROCESS", "HOST", "ENDPOINT", "FIRST SEEN", "LAST SEEN")] + [
            (e.runtime, _proc(e.process, e.pid),
             f"{e.host} [{e.host_source}]" + (" LAN" if e.lan else "")
             + (f" AI-PROVIDER {e.ai_provider}" if e.ai_provider else ""),
             f"{_hostport(e.ip, e.port)}/{e.kind}", _clock(e.first_seen), _clock(e.last_seen))
            for e in endpoints])
    click.echo(head)
    for e, line in zip(endpoints, lines):
        click.echo(_ai_warn(line) if e.ai_provider else line)
    click.echo(f"\n  {len(endpoints)} outgoing endpoint(s)")
    flagged = [e for e in endpoints if e.ai_provider]
    if flagged:
        names = {t.pid: t.process for t in targets}
        sources = dict.fromkeys(f"{e.runtime} {_proc(names.get(e.target_pid, '?'), e.target_pid)}"
                                for e in flagged)
        click.echo("  " + _ai_warn(f"{len(flagged)} connection(s) to cloud AI providers "
                                   f"(from {', '.join(sources)})"))


def _warn(listener, text: str) -> str:
    if not listener.exposed:
        return text
    return click.style(text, fg="red" if listener.scope == "all interfaces" else "yellow")


def _listen_line(lst) -> str:
    where = f"EXPOSED ({lst.scope})" if lst.exposed else lst.scope
    return _warn(lst, f"{_clock(lst.first_seen)}  LISTEN  {lst.runtime}  "
                      f"{_proc(lst.process, lst.pid)} {_hostport(lst.ip, lst.port)}  {where}")


def _client_desc(c) -> str:
    if c.scope == "local":
        return (_proc(c.process, c.pid) if c.pid else _hostport(c.ip, c.port)) + " [local]"
    name = "" if c.host_source == "ip" else f" {c.host} [{c.host_source}]"
    return f"{_hostport(c.ip, c.port)} [{c.scope}]{name}"


def _client_line(c) -> str:
    return (f"{_clock(c.first_seen)}  IN  {c.runtime}  "
            f"{_hostport(c.listener_ip, c.listener_port)} <- {_client_desc(c)}")


def _table_lines(rows) -> list[str]:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return ["  " + "  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows]


def _print_incoming(listeners, clients) -> None:
    click.echo()
    if not listeners:
        click.echo("  No listening sockets seen.")
        return
    click.echo("  LISTENERS")
    head, *lines = _table_lines(
        [("RUNTIME", "PROCESS", "ADDRESS", "SCOPE", "FIRST SEEN", "LAST SEEN")] + [
            (lst.runtime, _proc(lst.process, lst.pid), _hostport(lst.ip, lst.port),
             f"EXPOSED ({lst.scope})" if lst.exposed else lst.scope,
             _clock(lst.first_seen), _clock(lst.last_seen))
            for lst in listeners])
    click.echo(head)
    for lst, line in zip(listeners, lines):
        click.echo(_warn(lst, line))
    click.echo()
    if clients:
        click.echo("  CLIENTS")
        for line in _table_lines(
            [("RUNTIME", "LISTENER", "CLIENT", "FIRST SEEN", "LAST SEEN")] + [
                (c.runtime, _hostport(c.listener_ip, c.listener_port), _client_desc(c),
                 _clock(c.first_seen), _clock(c.last_seen))
                for c in clients]):
            click.echo(line)
    else:
        click.echo("  No clients seen.")
    exposed = sum(lst.exposed for lst in listeners)
    if exposed:
        click.echo("\n  " + click.style(f"{exposed} listener(s) reachable from other machines",
                                         fg="red", bold=True))


@cli.command()
@click.option("--interval", type=click.FloatRange(min=0.1), default=1.0, show_default=True,
              help="Seconds between polls")
@click.option("--once", is_flag=True, help="Take one sample, print the summary and exit")
@click.option("--json", "json_output", is_flag=True,
              help="NDJSON events (one JSON document with --once)")
@click.option("--pid", "pids", type=click.IntRange(min=1), multiple=True,
              help="Also watch this process and its children (repeatable; not 0, which "
                   "is the System Idle Process on Windows)")
@click.option("--duration", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Stop after this many seconds and print the summary (headless runs)")
@click.option("--local", is_flag=True,
              help="Also watch running agents with their own process (Claude Code, Aider, "
                   "...); their AI-provider traffic is flagged, like every target's")
def net(interval: float, once: bool, json_output: bool, pids: tuple[int, ...],
        duration: float | None, local: bool):
    """Show which external servers local AI runtimes (Ollama, LM Studio, ...) talk to,
    and which of their listeners are reachable from other machines."""
    import signal
    import time
    from dataclasses import asdict
    from datetime import datetime, timezone

    from agentwatch import net as netmod  # call-time lookup: tests monkeypatch it

    if once and duration is not None:
        raise click.UsageError("--duration has no effect with --once; use one of them")
    tracker = netmod.Tracker(netmod.Namer())
    agents = netmod.LocalAgents() if local else None
    no_target = netmod.NO_TARGET_LOCAL if local else netmod.NO_RUNTIME

    def find_targets():
        if agents is None:
            return netmod.find_targets(pids)
        agents.scan()
        return netmod.find_targets(pids, agents.targets)

    def unwatched() -> list[str]:
        return agents.unwatched if agents else []

    if once:
        missing = netmod.missing_pids(pids)
        status = 1 if pids and set(pids) <= set(missing) else 0  # every --pid gone
        targets = find_targets()
        tracker.poll(targets)
        endpoints = tracker.summary(wait=0)  # poll() already waited for rDNS
        listeners, clients = tracker.incoming()
        if json_output:
            doc = {"targets": [asdict(t) for t in targets],
                   "outgoing": [e.to_dict() for e in endpoints],
                   "listeners": [r.to_dict() for r in listeners],
                   "clients": [r.to_dict() for r in clients], "missing_pids": missing,
                   "unwatched_agents": unwatched()}
            if not targets:
                doc["message"] = no_target
            click.echo(json.dumps(doc, indent=2))
            sys.exit(status)
        for pid in missing:
            click.echo(f"pid {pid} not found", err=True)
        if not targets:
            click.echo(no_target)
        else:
            _print_net_summary(endpoints, targets)
            _print_incoming(listeners, clients)
        if unwatched():
            click.echo("\n  " + _unwatched_line(unwatched()))
        sys.exit(status)

    def emit(event: str, text: str, **fields) -> None:
        click.echo(json.dumps({"event": event, **fields}) if json_output else text)

    def stop(signum, frame):
        raise KeyboardInterrupt

    # SIGTERM / SIGBREAK (Ctrl+Break, console close on Windows) take the Ctrl+C path.
    previous = {}
    for name in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                previous[sig] = signal.signal(sig, stop)
            except (ValueError, OSError):  # not the main thread
                pass

    if not json_output:
        click.echo("Watching connections of local AI runtimes" + (" and agents" if local else "")
                   + " (Ctrl+C for summary)")
    current: dict[int, object] = {}
    watched: dict[int, object] = {}
    missing: set[int] = set()
    waiting = False
    told_unwatched = False
    deadline = time.monotonic() + duration if duration else None
    try:
        while True:
            gone = set(netmod.missing_pids(pids)) - missing
            targets = find_targets()
            now = datetime.now(timezone.utc)
            if unwatched() and not told_unwatched:  # once: the count, not every change
                told_unwatched = True
                emit("unwatched", _unwatched_line(unwatched()), time=now.isoformat(),
                     unwatched_agents=unwatched())
            if gone:
                missing |= gone
                if json_output:
                    emit("missing", "", time=now.isoformat(), missing_pids=sorted(gone))
                else:
                    for pid in sorted(gone):
                        click.echo(f"{_clock(now)}  pid {pid} not found", err=True)
            seen = {t.pid: t for t in targets}
            for state, pid_set, side in (("started", seen.keys() - current.keys(), seen),
                                         ("stopped", current.keys() - seen.keys(), current)):
                for pid in sorted(pid_set):
                    t = side[pid]
                    emit("target", f"{_clock(now)}  {state.upper()} {t.runtime}  "
                         f"{_proc(t.process, t.pid)}", state=state, time=now.isoformat(),
                         **asdict(t))
            current = seen
            watched.update(seen)
            if not targets and not waiting:
                emit("waiting", f"{no_target} Waiting for one to start...", message=no_target)
            waiting = not targets
            for rec in tracker.poll(targets, now):
                if isinstance(rec, netmod.Listener):
                    emit("listener", _listen_line(rec), **rec.to_dict())
                elif isinstance(rec, netmod.Client):
                    emit("client", _client_line(rec), **rec.to_dict())
                else:
                    emit("outgoing", _net_line(rec), **rec.to_dict())
            if deadline is None:
                time.sleep(interval)
            elif (left := deadline - time.monotonic()) > 0:
                time.sleep(min(interval, left))
            else:
                break
    except KeyboardInterrupt:
        pass
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    endpoints = tracker.summary()
    listeners, clients = tracker.incoming()
    if json_output:
        emit("summary", "", targets=[asdict(t) for t in watched.values()],
             outgoing=[e.to_dict() for e in endpoints],
             listeners=[r.to_dict() for r in listeners], clients=[r.to_dict() for r in clients],
             missing_pids=sorted(missing), unwatched_agents=unwatched())
    else:
        click.echo()
        _print_net_summary(endpoints, list(watched.values()))
        _print_incoming(listeners, clients)


def _print_agents_view(agents: list[AgentProcess]) -> None:
    """Print agents as a simple list (no sub-agents present)."""
    # Table header
    # 100 columns with the longest posture label: no CPU (always 0.0% in a
    # one-shot scan: psutil needs two samples; still `cpu_percent` in --json)
    # and no STATUS (always "active").
    click.echo(
        f"  {'PID':<11}{'TYPE':<15}{'PROJECT':<13}{'BRANCH':<13}{'SESSION':<9}"
        f"{'MEM':>7}{'CTX':>5} POSTURE"
    )

    for a in agents:
        project = safe_text(a.project_name or "---")
        if len(project) > 12:
            project = project[:9] + "..."

        session = safe_text(a.session_id)[:8] if a.session_id else "---"
        mem_str = f"{a.memory_mb:.0f}MB"

        click.echo(
            f"  {a.pid:<11}{a.agent_type:<15}{project:<13}{_branch_cell(a, 13)}{session:<9}"
            f"{mem_str:>7}{_context_cell(a, 5)} {_posture_cell(a)}"
        )

    click.echo()
    click.echo(f"  {len(agents)} active agent(s) found.")
    click.echo()


def _print_teams_view(agents: list[AgentProcess]) -> None:
    """Print agents grouped by team."""
    team_list = build_teams(agents)

    for team in team_list:
        # Team header
        team_label = f"TEAM: {safe_text(team.name)}"
        if team.subagent_count > 0:
            team_label += f" ({team.member_count} agents, {team.subagent_count} sub)"
        click.echo(click.style(f"  {team_label}", fg="yellow", bold=True))

        # Table header
        click.echo(
            f"    {'PID':<11}{'TYPE':<15}{'PROJECT':<13}{'BRANCH':<13}{'SESSION':<9}"
            f"{'MEM':>7}{'CTX':>5} {'ROLE':<5}POSTURE"
        )

        for a in team.members:
            if a.depth == 0:
                prefix = ""
                role = click.style("root", fg="green")
            else:
                prefix = "  " * a.depth + ascii_safe("├── ", "|-- ")
                role = click.style(f"L{a.depth}", fg="cyan")

            project = safe_text(a.project_name or "---")
            # The cell (tree prefix + project) stays <= 12 chars: a space
            # before BRANCH at any depth; a deep prefix is cut from the left.
            if len(prefix) > 6:
                prefix = prefix[-6:]
            max_proj_len = 12 - len(prefix)
            if len(project) > max_proj_len:
                project = project[: max_proj_len - 3] + "..."

            session = safe_text(a.session_id)[:8] if a.session_id else "---"
            mem_str = f"{a.memory_mb:.0f}MB"
            proj_col = f"{prefix}{project}"

            click.echo(
                f"    {a.pid:<11}{a.agent_type:<15}{proj_col:<13}{_branch_cell(a, 13)}"
                f"{session:<9}{mem_str:>7}{_context_cell(a, 5)} "
                f"{role}{' ' * (5 - len(click.unstyle(role)))}{_posture_cell(a)}"
            )

        click.echo()

    # Summary
    total_teams = len(team_list)
    multi_teams = sum(1 for t in team_list if t.subagent_count > 0)
    click.echo(
        f"  {len(agents)} agent(s) in {total_teams} team(s)"
        + (f" ({multi_teams} with sub-agents)" if multi_teams > 0 else "")
        + "."
    )
    click.echo()


ALL_LOGS_SINCE_S = 86400  # watch-all --all-logs: logs modified in the last 24h


def _parse_since(value: str | None) -> float | str | None:
    """--since: 'Nh' / 'Nd' as seconds, 'all', or None when not given."""
    if value is None:
        return None
    value = value.strip().lower()
    if value == "all":
        return value
    match = re.fullmatch(r"([1-9]\d*)([hd])", value)
    if not match:
        raise click.BadParameter("use Nh, Nd or all (e.g. 24h, 2d)", param_hint="--since")
    return int(match[1]) * (3600 if match[2] == "h" else 86400)


@cli.command()
@click.option(
    "--security", "-s",
    is_flag=True,
    help="Enable security detectors",
)
@click.option(
    "--all-logs",
    is_flag=True,
    help="Watch the Claude Code and Moltbot log directories (and ./logs, "
         "./.logs) instead of running processes. Other agents' logs are "
         "not covered",
)
@click.option(
    "--since",
    callback=lambda ctx, param, value: _parse_since(value),
    metavar="Nh|Nd|all",
    help="With --all-logs: only logs modified in this window (default 24h; "
         "`all` for every log). Older logs appear once they are written to",
)
@click.option(
    "--siem-log",
    type=_OUT_FILE,
    default=None,
    help="Append findings as JSON-lines to this file for SIEM ingestion, "
         "as new warnings appear, per agent (requires the 'siem' extra: "
         "pip install \"agentwatch-monitor[siem]\")",
)
@click.option(
    "--llm",
    is_flag=True,
    help="Enable Tier-2 semantic triage of warnings via a local Ollama model, "
         "refreshed periodically in the background, per agent (requires the "
         "'llm' extra and a running `ollama serve`; degrades to Tier-1-only "
         "if unavailable)",
)
@click.option(
    "--llm-model",
    default=DEFAULT_OLLAMA_MODEL,
    show_default=True,
    help="Local Ollama model to use for --llm",
)
@click.option(
    "--headless",
    is_flag=True,
    help="No dashboard: print one line per new warning to stdout (for "
         "background runs). Waits for agents if none are running yet",
)
@_alert_options
def watch_all(
    security: bool,
    all_logs: bool,
    since: float | str | None,
    siem_log: Path | None,
    llm: bool,
    llm_model: str,
    headless: bool,
    notify: bool,
    notify_min: str,
    notify_existing: bool,
    webhook: str | None,
    budget: float | None,
    notify_done: bool,
):
    """Watch agent logs in real-time with a multi-agent dashboard.

    By default, auto-discovers active agent processes and monitors only their
    log files. Use --all-logs to watch the Claude Code and Moltbot log
    directories instead; other agents' logs are not covered by it.
    """
    if since is not None and not all_logs:
        raise click.UsageError("--since applies to --all-logs only")
    _check_siem_log(siem_log)
    alerter = _make_alerter(notify, notify_min, notify_existing, webhook, budget, headless,
                            notify_done)
    from agentwatch.parser.logs import DEFAULT_SEARCH_PATHS
    from agentwatch.ui.multi_app import MultiAgentWatchApp

    if all_logs:
        # Scan the Claude Code and Moltbot log directories (DEFAULT_SEARCH_PATHS)
        watch_paths = [p for p in DEFAULT_SEARCH_PATHS if p.exists()]
        if not watch_paths:
            click.echo("No agent log directories found.", err=True)
            sys.exit(1)
        app = MultiAgentWatchApp(
            watch_paths=watch_paths,
            security_mode=security,
            siem_log=siem_log,
            llm=llm,
            llm_model=llm_model,
            alerter=alerter,
            machine_checks=not headless,
            since=None if since == "all" else since or ALL_LOGS_SINCE_S,
        )
    else:
        # Process-based discovery
        from agentwatch.subagents import with_subagents

        agents = with_subagents(build_agent_tree(find_running_agents()))
        if not agents and not headless:
            click.echo("No running agent processes found.", err=True)
            click.echo("Use --all-logs to watch the Claude Code and Moltbot log directories "
                       "instead.", err=True)
            sys.exit(1)
        app = MultiAgentWatchApp(
            agent_processes=agents,
            security_mode=security,
            siem_log=siem_log,
            llm=llm,
            llm_model=llm_model,
            alerter=alerter,
            machine_checks=not headless,
        )

    if headless:
        # Same engine, Textual's headless driver: no screen I/O; Ctrl+C exits
        # through the app's normal shutdown (on_unmount closes SIEM logs).
        click.echo("agentwatch: watching headless (Ctrl+C to stop)", err=True)
        _run_app(app, headless=True)
        return
    _run_app(app)


def _run_app(app, **kwargs) -> None:
    """Run a Textual app; exit with its return code when it stopped on an error.

    On an unhandled exception (a crash in compose or on mount, say) Textual
    prints the traceback to stderr and sets `return_code` to 1, but `run()`
    returns normally: without this the command exited 0, and a supervisor
    running `watch-all --headless` saw success while nothing was watched.
    """
    app.run(**kwargs)
    code = app.return_code
    if code:
        click.echo(f"agentwatch: stopped after an error (exit {code})", err=True)
        sys.exit(code)


@cli.command()
@click.option(
    "--security", "-s",
    is_flag=True,
    help="Include security detectors (the default now; kept for old scripts)",
)
@click.option(
    "--health-only",
    is_flag=True,
    help="List only the health detectors",
)
def list_detectors(security: bool, health_only: bool):
    """List all available detectors, health and security."""
    mode = "health" if health_only else "all"
    registry = create_registry(mode=mode)

    click.echo()
    click.echo("Available Detectors:")
    click.echo("=" * 50)

    detectors_by_cat = registry.list_detectors()

    for cat, detectors in sorted(detectors_by_cat.items()):
        click.echo()
        click.echo(click.style(f"  {cat.upper()}", bold=True))
        bullet = ascii_safe("•", "*")
        for d in detectors:
            click.echo(f"    {bullet} {ascii_text(d)}")

    click.echo()
    click.echo(f"Total: {len(registry.detectors)} detectors")
    click.echo()


@cli.command()
@click.option(
    "--log", "-l",
    type=_LOG_FILE,
    help="Path to agent log file (JSONL, Aider Markdown chat history, or "
         "Cursor's state.vscdb)",
)
@click.option(
    "--analytics-log",
    type=_LOG_FILE,
    default=None,
    help="Path to an Aider --analytics-log JSONL sidecar (optional, "
         "backfills tokens/cost onto an Aider Markdown --log)",
)
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON",
)
@click.option(
    "--no-suppress",
    is_flag=True,
    help="Ignore the suppression files (user and project ignore.toml); "
         "every security finding counts",
)
@click.option(
    "--siem-log",
    type=_OUT_FILE,
    default=None,
    help="Append findings as JSON-lines to this file for SIEM ingestion "
         "(requires the 'siem' extra: pip install \"agentwatch-monitor[siem]\")",
)
@click.option(
    "--audit-log",
    type=_OUT_FILE,
    default=None,
    help="Append one JSON-lines entry per security detector's run (triggered "
         "or not) to this file -- a 'prove you checked' compliance trail, "
         "distinct from --siem-log which only records positive findings.",
)
@click.option(
    "--llm",
    is_flag=True,
    help="Enable Tier-2 semantic triage of warnings via a local Ollama model "
         "(requires the 'llm' extra and a running `ollama serve`; degrades "
         "to Tier-1-only if unavailable)",
)
@click.option(
    "--llm-model",
    default=DEFAULT_OLLAMA_MODEL,
    show_default=True,
    help="Local Ollama model to use for --llm",
)
def security_scan(
    log: Path | None,
    analytics_log: Path | None,
    json_output: bool,
    no_suppress: bool,
    siem_log: Path | None,
    audit_log: Path | None,
    llm: bool,
    llm_model: str,
):
    """Run a security-focused scan on agent logs.

    Exit codes: 0 = secure (score 100), 1 = at risk (score 50-99),
    2 = compromised (score below 50), 3 = no log found, or nothing in it
    to scan. Findings listed in an ignore.toml suppression file are shown
    but not scored (--no-suppress counts them).
    """
    _check_siem_log(siem_log)
    _check_audit_log(audit_log)
    note = None
    if log is None:
        log, note = _default_log()
        if log is None:
            _no_data("No log files found. Specify a path with --log",
                     _security_no_data_json(no_suppress) if json_output else None, note)
        click.echo(f"Using log: {safe_text(log)}", err=True)

    # Parse logs and run only security detectors, over the whole session
    registry = create_registry(mode="security")
    buffer = ActionBuffer()
    UNREADABLE.set([])
    actions: list = []  # the same parse pass, kept for the suppression files
    try:
        all_warnings = registry.scan(
            _kept(parse_file(log, analytics_log=analytics_log), actions), buffer)
    except (UnsupportedLogFormatError, LogUnreadableError) as e:
        click.echo(f"Error: {safe_text(e)}", err=True)
        sys.exit(1)

    _unreadable_note()
    if len(buffer) == 0:
        _no_data("No actions found in log file",
                 _security_no_data_json(no_suppress) if json_output else None, note)

    # Suppressed findings stay in the output but are not scored.
    supp, outcome = _suppress_step(log, actions, all_warnings, no_suppress)
    all_warnings, warnings = outcome.warnings, outcome.kept
    hidden, floor = outcome.hidden, outcome.floor
    security_score = calculate_security_score(warnings)
    tier = _security_tier(security_score, floor)

    if audit_log is not None:
        # Separate pass via check_with_audit() -- deliberately not reused
        # for `warnings` above, so the default (no --audit-log) path's
        # detector-ordering/behavior is provably unchanged.
        _, audit_entries = registry.check_security_with_audit(buffer)
        _export_audit_log(audit_log, audit_entries, buffer)

    goal_alignment: GoalAlignmentAssessment | None = None
    if llm:
        analyzer = _run_llm_assessment(warnings, llm_model)
        if analyzer is not None:
            goal_alignment = _run_goal_alignment(analyzer, buffer)

    if siem_log is not None:
        _export_siem_log(siem_log, all_warnings, buffer, report_type="security",
                         score=security_score, hidden=hidden, security_status=tier)

    security_stats = _security_stats(buffer)

    if json_output:
        output = _security_json(all_warnings, buffer, note, goal_alignment,
                                suppression=(supp, outcome))
        output["unreadable_lines"] = _unreadable_lines()
        click.echo(json.dumps(output, indent=2))
    else:
        click.echo()
        click.echo(_rule())
        click.echo("  SECURITY SCAN RESULTS")
        click.echo(_rule())
        if note:
            click.echo(click.style(f"  Fallback: {safe_text(note)}", fg="yellow"))
        click.echo()

        # Theme-driven, sharing security_status_from_score() with
        # ui/app.py's SecurityStatus widget rather than hand-copying the
        # same SECURE/AT-RISK/COMPROMISED thresholds a second time (that
        # duplication is exactly how this class of bug -- fix the emoji in
        # one copy, miss the other -- was introduced).
        # Verdict text is security wording (SECURE / AT RISK / COMPROMISED);
        # emoji and colour still come from the theme's tier for that score.
        theme = get_theme()
        tier_status = security_status_from_score(_TIER_SCORE[tier])
        emoji = theme.emoji_for(tier_status)
        color = click_color(theme.color_for(tier_status))
        label = security_label_from_score(_TIER_SCORE[tier])
        click.echo(
            click.style(f"  {emoji} {label} ({security_score}%)", fg=color, bold=True)
            + _low_note(_low_only(warnings, tier))
        )

        click.echo()
        # Every action scanned, not len(buffer) (the buffer keeps only the
        # newest); token-usage/turn-end records are not agent actions.
        click.echo(f"  Analyzed {buffer.stats.activity_count} actions")
        click.echo(f"  Found {len(warnings)} security issue(s)")
        click.echo(
            "  Activity, not findings (actions by what they touched; "
            "leaked secrets are not counted here):"
        )
        click.echo(
            f"    credential files {security_stats['credential_accesses']}, "
            f"privileged commands {security_stats['privilege_commands']}, "
            f"network {security_stats['network_connections']}, "
            f"injection-like messages {security_stats['injection_attempts']}"
        )
        click.echo()

        if warnings:
            print_security_alert(warnings, show_ids=True, include_lower=True)
        _print_suppressions(supp, outcome)

        if llm:
            _print_llm_assessments(warnings)
            _print_goal_alignment(goal_alignment)

    sys.exit(_security_exit_code(security_score, floor))


def _security_stats(buffer: ActionBuffer) -> dict:
    # Raw per-action security-stat counters (SessionStats.credential_accesses
    # / .privilege_commands / .network_connections / .injection_attempts --
    # see the design-decision comment on SessionStats in parser/models.py:
    # these are raw pattern-match counts, not "how many Warnings fired").
    return {
        "credential_accesses": buffer.stats.credential_accesses,
        "privilege_commands": buffer.stats.privilege_commands,
        "network_connections": buffer.stats.network_connections,
        "injection_attempts": buffer.stats.injection_attempts,
    }


def _security_json(warnings, buffer: ActionBuffer, note, goal_alignment=None,
                   suppression=None) -> dict:
    """`security-scan --json` payload (also served by `agentwatch visual`).

    *suppression* = (Suppressions, suppress.Outcome): its findings (the scan's
    plus any a rescan surfaced) are listed, suppressed ones marked, and only
    the counted ones scored."""
    hidden: dict = {}
    floor = 0
    if suppression:
        outcome = suppression[1]
        warnings, hidden, floor = outcome.warnings, outcome.hidden, outcome.floor
    security_score = calculate_security_score([w for w in warnings if id(w) not in hidden])
    out = {
        "security_score": security_score,
        "status": _security_tier(security_score, floor),
        "warnings": _finding_dicts(warnings, hidden),
        # All scanned, not the buffer size; usage records excluded (as history).
        "action_count": buffer.stats.activity_count,
        "security_stats": _security_stats(buffer),
        "goal_alignment": goal_alignment.to_dict() if goal_alignment else None,
        "session_fallback": note,
    }
    if suppression:
        out["suppressions"] = _suppressions_json(*suppression)
    return out


@cli.command()
def themes():
    """List all available status themes."""
    from agentwatch.themes import THEMES

    click.echo()
    click.echo("Available Status Themes:")
    click.echo("=" * 60)
    click.echo()

    arrow = ascii_safe("→", "->")
    for name, theme in THEMES.items():
        is_default = " (default)" if name == "agent" else ""
        click.echo(click.style(f"  {name}{is_default}", bold=True))
        click.echo(
            f"    {theme.emoji_0} {theme.level_0} {arrow} {theme.emoji_1} {theme.level_1} "
            f"{arrow} {theme.emoji_2} {theme.level_2} {arrow} {theme.emoji_3} {theme.level_3}"
        )
        click.echo()

    click.echo("Use --theme <name> to select a theme.")
    click.echo()


@cli.command()
@click.option(
    "--all", "all_projects",
    is_flag=True,
    help="Show stats across all projects (default: current project only)",
)
@click.option(
    "--session", "session_id",
    type=str,
    default=None,
    help="Analyze one session: its ID or a unique prefix of it (searched in "
         "every project and config dir)",
)
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON",
)
@click.option(
    "--format", "fmt",
    type=click.Choice(["text", "json", "csv"]),
    default="text",
    show_default=True,
    help="csv: the --json output as one long table (table,rank,name,metric,value)",
)
@click.option(
    "--burn",
    is_flag=True,
    help="Show where tokens burn: trivial vs substantive breakdown",
)
@click.option(
    "--list", "list_trivial",
    is_flag=True,
    help="List every trivial command (use with --burn)",
)
@click.option(
    "--prompts",
    is_flag=True,
    help="Include the user prompt that triggered each trivial call (use with --burn --list)",
)
@click.option(
    "--blocks",
    is_flag=True,
    help="Usage per 5-hour billing window, with burn rate and projection "
    "(always all projects: limits are account-wide)",
)
def stats(
    all_projects: bool,
    session_id: str | None,
    json_output: bool,
    fmt: str,
    burn: bool,
    list_trivial: bool,
    prompts: bool,
    blocks: bool,
):
    """Show Claude Code token usage statistics.

    Parses conversation logs from ~/.claude/projects/ (or $CLAUDE_CONFIG_DIR)
    and displays a breakdown of token usage by tool type and bash command category.

    \b
    Use --burn to see how many tokens went to trivial commands
    (git, ls, npm run dev, etc.) that you could have run yourself.
    Use --burn --list to see every trivial command.
    Use --burn --list --prompts to also show what you said that triggered them.
    Use --blocks for usage per 5-hour window (when Claude subscription limits
    reset; a window starts at its first message floored to the UTC hour): the
    last 10 windows, and for the current one its reset time, burn rate
    (measured from the window start) and projected total. Scans all
    projects; --json lists every window.
    """
    from agentwatch.cc_stats import compute_stats

    if fmt == "csv" and json_output:
        raise click.UsageError("--json and --format csv conflict; pick one")
    if blocks:
        if burn or list_trivial or prompts or session_id:
            raise click.UsageError(
                "--blocks can't be combined with --burn, --list, --prompts or --session"
            )
        if fmt == "csv":
            raise click.UsageError("--blocks has no --format csv output; use --format json")
        _print_blocks(json_output or fmt == "json")
        return

    # --list / --prompts imply --burn
    if list_trivial or prompts:
        burn = True
    if prompts:
        list_trivial = True
    if fmt == "csv" and burn:
        raise click.UsageError("--burn (or --list/--prompts) has no --format csv output")

    if session_id:
        from agentwatch.cc_stats import find_session_logs

        ids = sorted({p.stem for p in find_session_logs(session_id)})
        if not ids:
            _stats_no_data(f"No session matching {session_id} found.",
                           json_output or fmt == "json")
        if len(ids) > 1:
            shown = safe_text(", ".join(ids[:5])) + (", ..." if len(ids) > 5 else "")
            raise click.UsageError(
                f"--session {session_id} matches {len(ids)} sessions ({shown}); "
                "give more of the id"
            )

    report = compute_stats(all_projects=all_projects, session_id=session_id)

    if report.message_count == 0:
        if session_id:
            message = f"Session {session_id} has no messages to count."
        elif all_projects:
            message = "No Claude Code session logs found."
        else:
            message = ("No Claude Code session logs found for this project.\n"
                       "Run from a project directory or use --all for all projects.")
        _stats_no_data(message, json_output or fmt == "json", report)

    if json_output or fmt == "json":
        click.echo(json.dumps(report.to_dict(), indent=2))
    elif fmt == "csv":
        from agentwatch.report import write_csv

        buf = io.StringIO()
        write_csv(report.to_dict(), buf, root="stats")
        click.echo(buf.getvalue(), nl=False)
    elif burn:
        _print_burn_report(report)
        if list_trivial:
            _print_trivial_list(report, show_prompts=prompts)
    else:
        _print_stats_report(report)


def _stats_no_data(message: str, as_json: bool, report=None) -> NoReturn:
    """Nothing to count: *message* on stderr, exit 1. As JSON, the usual keys
    (all zero, model null) plus `error`, so a `jq` pipeline gets an object."""
    click.echo(message, err=True)
    if as_json:
        from agentwatch.cc_stats import StatsReport

        output = (report or StatsReport()).to_dict()
        output.update(model=None, error=message.splitlines()[0])
        click.echo(json.dumps(output, indent=2))
    sys.exit(1)


def _make_bar(fraction: float, width: int = 40) -> str:
    """Render a unicode bar chart (`#` and `.` under the ascii theme)."""
    filled = int(fraction * width)
    return ascii_safe("\u2588", "#") * filled + ascii_safe("\u2591", ".") * (width - filled)


def _fmt_tokens(n: int) -> str:
    """Format a token count with commas."""
    return f"{n:,}"


def _usd(cost: float | None) -> str:
    """Dollar amount for `stats`; "n/a" when the model has no listed price."""
    return "n/a" if cost is None else f"${cost:,.2f}"


def _print_blocks(json_output: bool) -> None:
    """`stats --blocks`: 5-hour usage windows, all projects."""
    from agentwatch import cc_stats

    now = cc_stats._utcnow()
    blocks = cc_stats.compute_blocks()
    if json_output:
        click.echo(json.dumps(cc_stats.blocks_to_dict(blocks, now), indent=2))
        return
    if not blocks:
        click.echo("No Claude Code usage found.")
        return

    def short(model: str) -> str:
        return re.sub(r"-\d{8}$", "", model.removeprefix("claude-"))

    def local(dt) -> str:
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")

    def usd(cost: float | None) -> str:  # unpriced model: "-", never a guess
        return "-" if cost is None else f"${cost:,.2f}"

    click.echo()
    click.echo("  USAGE BLOCKS (5-hour windows, all projects, local time)")
    click.echo("  " + _rule("─", 96))
    click.echo(
        f"  {'Start':<17} {'Msgs':>5} {'Input':>10} {'Output':>10} {'Cache wr':>12}"
        f" {'Cache rd':>14} {'Total':>14} {'Cost':>9}  Models"
    )
    for b in blocks[-10:]:
        u = b.usage
        mark = " *" if b.is_active(now) else ""
        models = safe_text(", ".join(short(m) for m in sorted(b.models)))
        click.echo(
            f"  {local(b.start):<17} {u.call_count:>5,} {_fmt_tokens(u.input_tokens):>10}"
            f" {_fmt_tokens(u.output_tokens):>10} {_fmt_tokens(u.cache_write_tokens):>12}"
            f" {_fmt_tokens(u.cache_read_tokens):>14} {_fmt_tokens(u.total_tokens):>14}"
            f" {usd(u.cost_usd):>9}  {models}{mark}"
        )
    if len(blocks) > 10:
        click.echo(f"  ({len(blocks) - 10} older blocks not shown; --json lists all)")
    click.echo()

    active = blocks[-1]
    burn = active.burn(now)
    if burn is None:
        click.echo("  No active block: the next message starts a new 5-hour window.")
        click.echo()
        return
    fraction = burn["elapsed_minutes"] / 300

    def dur(minutes: float) -> str:
        m = int(minutes)
        return f"{m // 60}h {m % 60:02d}m"

    click.echo("  ACTIVE BLOCK *")
    click.echo("  " + _rule("─"))
    click.echo(
        f"  Started:   {local(active.start)}    Resets: "
        + click.style(active.end.astimezone().strftime("%H:%M"), bold=True)
        + f" (in {dur(burn['remaining_minutes'])})"
    )
    click.echo(f"  Elapsed:   {dur(burn['elapsed_minutes'])}  {_make_bar(min(fraction, 1.0))}")
    click.echo(
        f"  Used:      {_fmt_tokens(active.usage.total_tokens)} tokens"
        f"   {usd(active.usage.cost_usd)}"
    )
    rate = usd(burn["cost_per_hour_usd"])
    click.echo(
        f"  Burn rate: {_fmt_tokens(burn['tokens_per_minute'])} tokens/min"
        f"   {rate}{'/h' if burn['cost_per_hour_usd'] is not None else ''}"
    )
    click.echo(
        f"  Projected: {_fmt_tokens(burn['projected_tokens'])} tokens"
        f"   {usd(burn['projected_cost_usd'])}  at reset"
    )
    click.echo()


def _print_stats_report(report) -> None:
    """Print a formatted token usage report."""
    from agentwatch.cc_stats import ToolCategory

    click.echo()
    click.echo(_box("top"))
    click.echo("  TOKEN USAGE STATS")
    click.echo(_box("bottom"))
    click.echo()

    # Session info
    click.echo(f"  Project:  {safe_text(report.project_name)}")
    click.echo(
        f"  Sessions: {report.session_count}"
        f" | Messages: {report.message_count:,}"
        f" | Tool calls: {report.tool_call_count:,}"
    )
    click.echo()

    # Totals
    est_cost = report.totals.estimated_cost_usd()
    click.echo("  TOTALS")
    click.echo("  " + _rule("─"))
    click.echo(
        f"  Input:   {_fmt_tokens(report.totals.input_tokens):>12}"
        f"    Cache write: {_fmt_tokens(report.totals.cache_write_tokens):>12}"
    )
    click.echo(
        f"  Output:  {_fmt_tokens(report.totals.output_tokens):>12}"
        f"    Cache read:  {_fmt_tokens(report.totals.cache_read_tokens):>12}"
    )
    click.echo(
        f"  Total:   {_fmt_tokens(report.totals.total_tokens):>12}"
        f"    Est. cost:   {click.style(f'{_usd(est_cost):>11}', bold=True)}"
    )
    click.echo()

    # Breakdown by tool
    if report.by_tool:
        click.echo("  BREAKDOWN BY TOOL")
        click.echo("  " + _rule("─"))

        total = report.totals.total_tokens or 1
        sorted_tools = sorted(
            report.by_tool.items(),
            key=lambda x: x[1].total_tokens,
            reverse=True,
        )

        for cat, bucket in sorted_tools:
            pct = bucket.total_tokens / total * 100
            cost = bucket.estimated_cost_usd()
            count_str = (
                f"{bucket.call_count:>5}"
                if cat != ToolCategory.Thinking
                else "  ---"
            )
            click.echo(
                f"  {cat.value:<14} {count_str}"
                f" {_fmt_tokens(bucket.total_tokens):>12}"
                f" {pct:>5.1f}%"
                f"   {_usd(cost):>7}"
            )
            click.echo(f"    {_make_bar(pct / 100)}")

        click.echo()

    # Bash sub-breakdown
    if report.by_bash_category:
        click.echo("  BASH COMMAND BREAKDOWN")
        click.echo("  " + _rule("─"))

        bash_total = sum(
            b.total_tokens for b in report.by_bash_category.values()
        ) or 1
        sorted_bash = sorted(
            report.by_bash_category.items(),
            key=lambda x: x[1].total_tokens,
            reverse=True,
        )

        for cat, bucket in sorted_bash:
            pct = bucket.total_tokens / bash_total * 100
            click.echo(
                f"  {cat.value:<14} {bucket.call_count:>5}"
                f" {_fmt_tokens(bucket.total_tokens):>12}"
                f" {pct:>5.1f}%"
            )

        click.echo()

    # Cache efficiency
    click.echo("  CACHE EFFICIENCY")
    click.echo("  " + _rule("─"))
    ratio = report.cache_hit_ratio
    click.echo(f"  Hit ratio: {ratio * 100:.1f}%  {_make_bar(ratio)}")
    click.echo()


def _print_burn_report(report) -> None:
    """Print trivial vs substantive token burn analysis."""
    click.echo()
    click.echo(_box("top"))
    click.echo("  TOKEN BURN ANALYSIS")
    click.echo(_box("bottom"))
    click.echo()

    click.echo(f"  Project:  {safe_text(report.project_name)}")
    click.echo(
        f"  Sessions: {report.session_count}"
        f" | Messages: {report.message_count:,}"
        f" | Tool calls: {report.tool_call_count:,}"
    )
    click.echo()

    total = report.totals.total_tokens or 1
    triv = report.trivial
    sub = report.substantive

    triv_pct = triv.total_tokens / total * 100
    sub_pct = sub.total_tokens / total * 100
    triv_cost = triv.estimated_cost_usd()
    sub_cost = sub.estimated_cost_usd()

    # Trivial
    click.echo(
        "  "
        + click.style("TRIVIAL", fg="yellow", bold=True)
        + "  (simple commands you could type yourself, running a script file included)"
    )
    click.echo("  " + _rule("─"))
    click.echo(
        f"  Calls: {triv.call_count:>6,}"
        f"    Tokens: {_fmt_tokens(triv.total_tokens):>12}"
        f"    {triv_pct:>5.1f}%"
    )
    click.echo(
        f"  Est. cost: {click.style(_usd(triv_cost), fg='yellow', bold=True)}"
    )
    click.echo(f"    {_make_bar(triv_pct / 100)}")
    click.echo()

    # Top trivial commands
    if report.top_trivial_commands:
        sorted_cmds = sorted(
            report.top_trivial_commands.items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        click.echo("  Top trivial commands:")
        times_symbol = ascii_safe("\u00d7", "x")
        for cmd, count in sorted_cmds:
            cmd = safe_text(cmd)
            click.echo(f"    {cmd:<20} {click.style(f'{times_symbol}{count}', dim=True)}")
        click.echo()

    # Substantive
    click.echo(
        "  "
        + click.style("SUBSTANTIVE", fg="green", bold=True)
        + "  (AI reasoning, code generation, search)"
    )
    click.echo("  " + _rule("─"))
    click.echo(
        f"  Calls: {sub.call_count:>6,}"
        f"    Tokens: {_fmt_tokens(sub.total_tokens):>12}"
        f"    {sub_pct:>5.1f}%"
    )
    click.echo(
        f"  Est. cost: {click.style(_usd(sub_cost), fg='green', bold=True)}"
    )
    click.echo(f"    {_make_bar(sub_pct / 100)}")
    click.echo()

    # Verdict
    click.echo("  VERDICT")
    click.echo("  " + _rule("─"))
    if triv_pct > 30:
        click.echo(
            "  "
            + click.style(
                f"{triv_pct:.0f}% of tokens went to trivial ops.",
                fg="red",
                bold=True,
            )
        )
        click.echo(
            f"  You could save ~{_usd(triv_cost)} by running simple commands yourself."
        )
    elif triv_pct > 15:
        click.echo(
            "  "
            + click.style(
                f"{triv_pct:.0f}% of tokens on trivial ops: room to improve.",
                fg="yellow",
            )
        )
    else:
        click.echo(
            "  "
            + click.style(
                f"Only {triv_pct:.0f}% trivial: good token efficiency.",
                fg="green",
            )
        )
    click.echo()


def _print_trivial_list(report, *, show_prompts: bool = False) -> None:
    """Print detailed list of trivial calls."""
    calls = sorted(
        report.trivial_calls,
        key=lambda c: c.total_tokens,
        reverse=True,
    )

    if not calls:
        click.echo("  No trivial calls found.")
        click.echo()
        return

    click.echo()
    click.echo(
        f"  TRIVIAL CALLS ({len(calls)})"
    )
    click.echo("  " + _rule("─"))

    from agentwatch.detectors.security.secret_scanner import redact_truncate

    for tc in calls:
        # Redact the whole text before cutting (a cut key would not match),
        # then drop control characters.
        cmd = safe_text(redact_truncate(tc.command, 61))
        cmd_display = cmd if len(cmd) <= 60 else cmd[:57] + "..."
        click.echo(
            f"  $ {click.style(cmd_display, bold=True)}"
            f"   {_fmt_tokens(tc.total_tokens):>10} tok"
            f"   {_usd(tc.estimated_cost_usd)}"
        )
        if show_prompts and tc.user_prompt:
            prompt = safe_text(redact_truncate(tc.user_prompt.strip().replace("\n", " "), 81))
            if len(prompt) > 80:
                prompt = prompt[:77] + "..."
            click.echo(
                click.style(f"    prompt: \"{prompt}\"", dim=True)
            )

    click.echo()
    costs = [tc.estimated_cost_usd for tc in calls]
    total_cost = None if None in costs else sum(costs)
    click.echo(
        f"  {len(calls)} trivial calls"
        f" | {_fmt_tokens(sum(tc.total_tokens for tc in calls))} tokens"
        f" | {_usd(total_cost)} est. cost"
    )
    click.echo()


@cli.command()
@click.option(
    "--all", "all_projects",
    is_flag=True,
    help="Scan all projects under ~/.claude/projects/ (or $CLAUDE_CONFIG_DIR) "
    "(default: current project only)",
)
@click.option(
    "--session", "session_id",
    type=str,
    default=None,
    help="Restrict scan to a specific session ID",
)
@click.option(
    "--json", "json_output",
    is_flag=True,
    help="Output as JSON for scripting/piping",
)
@click.option(
    "--redact",
    is_flag=True,
    help="Replace detected secrets with [REDACTED] in the log files",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Run scan and impact assessment, print report, but don't modify any files",
)
@click.option(
    "--force",
    is_flag=True,
    help="Redact active or just-written logs too (default: skip/refuse them). "
    "Risky: lines a running agent writes during the rewrite can be lost.",
)
@click.option(
    "--pii",
    is_flag=True,
    help="Also find (and with --redact, hide) personal info: emails, phones, SSNs, cards",
)
def audit(
    all_projects: bool,
    session_id: str | None,
    json_output: bool,
    redact: bool,
    dry_run: bool,
    force: bool,
    pii: bool,
):
    """Scan log history for leaked secrets and credentials.

    Performs a passive forensic audit of existing JSONL session logs,
    checking for API keys, tokens, passwords, and other secrets across
    all action channels (file writes, bash commands, model output, etc.).

    \b
    By default scans the current project. Use --all for all projects.
    Use --redact to replace found secrets with [REDACTED] in the log files.

    \b
    Exit codes: 0 = no high or critical findings, 1 = at least one high,
    2 = at least one critical, 3 = no session logs to scan. Medium, low
    and --pii findings never fail.
    """
    from agentwatch.cc_stats import (
        cwd_to_project_dirs,
        find_all_project_dirs,
    )
    from agentwatch.detectors.security.pii import _PII_PATTERNS
    from agentwatch.detectors.security.secret_scanner import (
        _SECRET_PATTERNS,
        LogBusyError,
        assess_impact,
        redact_log_file,
    )

    # Without --pii, call exactly as before (no patterns kwarg).
    pat = {"patterns": _SECRET_PATTERNS + _PII_PATTERNS} if pii else {}

    if all_projects:
        dirs = find_all_project_dirs()
    else:
        dirs = cwd_to_project_dirs()  # this project in every config dir
        if not dirs:
            click.echo(
                "No Claude Code session logs found for this project.\n"
                "Run from a project directory or use --all for all projects.",
                err=True,
            )
            sys.exit(EXIT_NO_DATA)

    all_findings, sessions_scanned, project_names = _audit_scan(dirs, session_id, pat)

    if sessions_scanned == 0:
        if all_projects:
            click.echo("No Claude Code session logs found.", err=True)
        else:
            click.echo(
                "No Claude Code session logs found for this project.\n"
                "Run from a project directory or use --all for all projects.",
                err=True,
            )
        sys.exit(EXIT_NO_DATA)

    # Always run impact assessment
    assess_impact(all_findings)

    # Determine which log files belong to active sessions
    active_log_files: set[str] = set()
    for f in all_findings:
        if f.impact and f.impact.is_active_session:
            active_log_files.add(f.log_file)

    # --redact: replace secrets in affected log files
    redact_count = 0
    skipped_active: list[str] = []
    backups: list[Path] = []
    redact_errors: list[dict[str, str]] = []
    if redact and all_findings and not dry_run:
        affected_files: dict[str, Path] = {}
        for pdir in dirs:
            for f in all_findings:
                fp = pdir / f.log_file
                if fp.is_file():
                    affected_files[str(fp)] = fp
        if force and affected_files:
            click.echo(
                click.style(
                    "  WARNING: --force rewrites logs that a running agent may still be "
                    "writing. Lines appended during the rewrite are detected and the run "
                    "aborts if the file keeps changing, but an agent that holds the log "
                    "open can keep writing to the replaced copy and lose those lines. "
                    "Close the session first when you can.",
                    fg="red",
                    bold=True,
                ),
                err=True,
            )
        for fp_str, fp in affected_files.items():
            # Skip active session logs unless --force
            if not force and fp.name in active_log_files:
                skipped_active.append(fp.name)
                continue
            # One bad file must not abort the run and skip the remaining files.
            try:
                redact_count += redact_log_file(fp, backups=backups, force=force, **pat)
            except LogBusyError:
                # Written to a moment ago: same outcome as an active session.
                skipped_active.append(fp.name)
            except (OSError, UnicodeError, ValueError, NotImplementedError) as exc:
                redact_errors.append({"log_file": str(fp), "error": str(exc)})

    if json_output:
        output = _audit_json(
            all_findings, sessions_scanned, project_names,
            redacted=redact_count if redact and not dry_run else None,
            skipped_active=skipped_active, backups=backups, redact_errors=redact_errors,
        )
        click.echo(json.dumps(output, indent=2))
    else:
        _print_audit_report(all_findings, sessions_scanned, project_names)

        if dry_run:
            click.echo(
                click.style("  --dry-run: no files modified.", dim=True)
            )
            click.echo()
        elif redact and (redact_count > 0 or backups or redact_errors):
            if redact_count > 0:
                click.echo(
                    click.style(
                        f"  Redacted {redact_count} secret(s) from log files.",
                        fg="green",
                        bold=True,
                    )
                )
            for err in redact_errors:
                click.echo(
                    click.style(
                        f"  Failed to redact {safe_text(err['log_file'])}: "
                        f"{safe_text(err['error'])}",
                        fg="red",
                    )
                )
            if backups:
                click.echo(
                    click.style(
                        "  Backups with the ORIGINAL (unredacted) secrets were kept at:",
                        fg="yellow",
                        bold=True,
                    )
                )
                for b in backups:
                    click.echo(f"    {safe_text(b)}")
                click.echo(
                    click.style(
                        "  Delete them once you've verified the redacted logs.",
                        fg="yellow",
                    )
                )
            click.echo()

        if skipped_active:
            for log_name in sorted(set(skipped_active)):
                click.echo(
                    click.style(
                        f"  Skipped {safe_text(log_name)} (active session or modified in the last "
                        "few seconds). Use --force to redact.",
                        fg="yellow",
                    )
                )
            click.echo()

    # Exit code: 2 if critical, 1 if high, 0 if clean
    severities = {f.severity for f in all_findings}
    if "critical" in severities:
        sys.exit(2)
    elif "high" in severities:
        sys.exit(1)
    sys.exit(0)


def _audit_scan(dirs: list[Path], session_id: str | None, pat: dict) -> tuple[list, int, list[str]]:
    """Audit every session log in *dirs*: (findings, sessions scanned, project names)."""
    from agentwatch.cc_stats import project_dir_to_name
    from agentwatch.detectors.security.secret_scanner import audit_log_file

    all_findings: list = []
    sessions_scanned = 0
    project_names: list[str] = []

    for pdir in dirs:
        proj_name = project_dir_to_name(pdir)
        if proj_name not in project_names:  # one project in two config dirs
            project_names.append(proj_name)

        if session_id:
            jsonl = pdir / f"{session_id}.jsonl"
            files = [jsonl] if jsonl.is_file() else []
        else:
            files = sorted(pdir.glob("*.jsonl"))

        for jsonl_path in files:
            sessions_scanned += 1
            try:
                findings = audit_log_file(jsonl_path, project_name=proj_name, **pat)
                all_findings.extend(findings)
            except (OSError, json.JSONDecodeError, UnsupportedLogFormatError):
                continue
    return all_findings, sessions_scanned, project_names


def _audit_json(
    all_findings: list,
    sessions_scanned: int,
    project_names: list[str],
    redacted: int | None = None,
    skipped_active=(),
    backups=(),
    redact_errors=(),
) -> dict:
    """`audit --json` payload (also served by `agentwatch visual`)."""
    finding_dicts = []
    for f in all_findings:
        d: dict = {
            "secret_type": f.secret_type,
            "channel": f.channel,
            "severity": f.severity,
            "file_path": f.file_path,
            "matched_prefix": f.matched_prefix,
            "fingerprint": f.fingerprint,
            "log_file": f.log_file,
            "session_id": f.session_id,
            "project_name": f.project_name,
            "remediation": f.remediation,
            "timestamp": f.timestamp,
        }
        if f.impact:
            d["is_active_session"] = f.impact.is_active_session
            d["active_pid"] = f.impact.active_pid
            d["still_in_source"] = f.impact.still_in_source
            d["source_line"] = f.impact.source_line
            d["env_var_matches"] = f.impact.env_var_matches
        finding_dicts.append(d)

    return {
        "projects": project_names,
        "sessions_scanned": sessions_scanned,
        "total_findings": len(all_findings),
        "redacted": redacted,
        "skipped_active": sorted(set(skipped_active)) if skipped_active else [],
        "backups": [str(b) for b in backups],
        "redact_errors": list(redact_errors),
        "findings": finding_dicts,
    }


def _history_db():
    from agentwatch.history import connect

    try:
        return connect()
    except (OSError, RuntimeError, sqlite3.Error) as e:
        click.echo(f"Error: history DB: {safe_text(e)}", err=True)
        sys.exit(1)


SYNC_PROGRESS_MIN = 20  # more logs than this to read: a progress line on a TTY
SYNC_PROGRESS_EVERY_S = 0.5


def _stderr_is_tty() -> bool:
    try:
        return sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


class _SyncProgress:
    """history.sync's progress callback: `reading N logs... (k/N)` on stderr,
    rewritten in place at most every 0.5 s and cleared by close(). Only on a
    TTY and only when more than 20 logs are to be read (a first sync can
    take a minute)."""

    def __init__(self) -> None:
        self.on = _stderr_is_tty()
        self.width = 0  # of the line on screen; 0 = nothing shown
        self.last = 0.0

    def __call__(self, done: int, total: int) -> None:
        if not self.on or total <= SYNC_PROGRESS_MIN:
            return
        now = time.monotonic()
        if self.width and now - self.last < SYNC_PROGRESS_EVERY_S:
            return
        self.last = now
        text = f"reading {total} logs... ({done}/{total})"
        click.echo("\r" + text.ljust(self.width), nl=False, err=True)
        self.width = max(self.width, len(text))

    def close(self) -> None:
        if self.width:
            click.echo("\r" + " " * self.width + "\r", nl=False, err=True)
            self.width = 0


def _sync_line(counts: dict, seconds: float) -> str:
    scanned = counts["new"] + counts["updated"]
    line = (f"Synced {scanned} log(s) ({counts['new']} new, {counts['updated']} updated), "
            f"{counts['unchanged']} unchanged in {seconds:.1f}s")
    if counts["active"]:
        line += f"; {counts['active']} still being written (--include-active)"
    if counts.get("pruned"):
        line += f"; {counts['pruned']} pruned earlier, skipped"
    return line


@cli.group()
def history():
    """Local session history behind `agentwatch report`.

    Stores per session: agent, session id, project folder name, times,
    actions, tokens, cost, health score and findings (signal, severity, cost,
    a short redacted message). No transcript text, prompts, commands or full
    paths. Kept until `history prune`.
    """


@history.command("sync")
@click.option("--days", type=click.FloatRange(min=0, min_open=True), default=None,
              help="Only logs written in the last N days")
@click.option("--include-active", is_flag=True,
              help="Also logs written in the last 60 s (sessions still running)")
@click.option("--full", is_flag=True,
              help="Re-read every log, changed or not (pruned ones stay out)")
def history_sync(days: float | None, include_active: bool, full: bool):
    """Record every agent's sessions (only new or changed logs are read,
    unless --full)."""
    import time

    from agentwatch.history import sync

    t = time.perf_counter()
    progress = _SyncProgress()
    try:
        counts = sync(_history_db(), days=days, include_active=include_active, full=full,
                      progress=progress)
    finally:
        progress.close()
    click.echo(_sync_line(counts, time.perf_counter() - t))


@history.command("prune")
@click.option("--older-than", "older_than", required=True, metavar="Nd",
              help="Delete sessions last active more than N days ago: a whole number "
                   "of days, at least 1, with or without the d (90d or 90)")
def history_prune(older_than: str):
    """Delete old sessions. A later sync (or `report`) skips their logs while
    they stay unchanged; a log written to again is a live session and is
    read again."""
    import re

    from agentwatch.history import prune

    m = re.fullmatch(r"(\d+)d?", older_than.strip())
    if not m:
        raise click.BadParameter("use a number of days, e.g. 90d", param_hint="--older-than")
    if int(m.group(1)) < 1:  # 0d would delete every session
        raise click.BadParameter("must be at least 1 day (0d would delete everything); "
                                 "to start over, delete the file `agentwatch history path` "
                                 "prints", param_hint="--older-than")
    days = int(m.group(1))
    n = prune(_history_db(), days)
    click.echo(f"Removed {n} session(s) last active more than {days} "
               f"day{'' if days == 1 else 's'} ago")


@history.command("path")
def history_path():
    """Print the history DB location."""
    from agentwatch.history import db_path

    click.echo(str(db_path()))


def _check_agent(ctx, param, value: str | None) -> str | None:
    """An adapter name (history stores sessions under it), else a usage error."""
    from agentwatch.agents import ADAPTERS

    names = [a.name for a in ADAPTERS]
    if value is not None and value not in names:
        raise click.BadParameter(f"unknown agent {value!r}; one of: {', '.join(names)}")
    return value


@cli.command()
@click.option("--days", type=click.IntRange(min=1, max=10000), default=7, show_default=True,
              help="Report period")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON (stable schema)")
@click.option("--agent", default=None, callback=_check_agent,
              help="Only this agent (e.g. claude-code)")
@click.option("--project", default=None, help="Only this project folder name")
@click.option("--no-sync", is_flag=True, help="Use the history DB as is")
@click.option("--format", "fmt", type=click.Choice(["text", "json", "csv"]), default="text",
              show_default=True, help="csv: one long table, table,rank,name,metric,value")
def report(days: int, json_output: bool, agent: str | None, project: str | None,
           no_sync: bool, fmt: str):
    """What your agents cost you: spend, waste, costliest findings, trend,
    cost by model, cache savings and errors by type.

    Syncs the history first (this period and the one before), then reports
    on sessions whose last action is in the last N days.
    """
    from agentwatch.history import sync
    from agentwatch.report import build, render, write_csv

    if fmt == "csv" and json_output:
        raise click.UsageError("--json and --format csv conflict; pick one")
    fmt = "json" if json_output else fmt
    conn = _history_db()
    if not no_sync:
        # The progress line only in text mode: --json/--format csv print nothing extra.
        progress = _SyncProgress() if fmt == "text" else None
        try:
            counts = sync(conn, days=2 * days, progress=progress)
        finally:
            if progress is not None:
                progress.close()
        if counts["new"] + counts["updated"] and fmt == "text":
            click.echo(f"(synced {counts['new'] + counts['updated']} log(s))", err=True)
    rep = build(conn, days=days, agent=agent, project=project)
    if fmt == "json":
        click.echo(json.dumps(rep, indent=2))
    elif fmt == "csv":
        buf = io.StringIO()
        write_csv(rep, buf)
        click.echo(buf.getvalue(), nl=False)
    else:
        click.echo("\n".join(render(rep)))


@cli.command()
@click.option("--port", type=click.IntRange(0, 65535), default=0, show_default=True,
              help="Port on 127.0.0.1 (0 = any free port)")
@click.option("--no-open", is_flag=True, help="Print the URL, don't open a browser")
def visual(port: int, no_open: bool):
    """The reports (ps, check, security-scan, audit, stats, report, history)
    in a local browser page. Binds 127.0.0.1 only; the printed URL holds a
    one-time token. Read only. Ctrl+C to stop."""
    from agentwatch.visual import serve

    try:
        serve(port, open_browser=not no_open)
    except OSError as e:
        click.echo(f"Error: cannot listen on 127.0.0.1:{port}: {safe_text(e)}", err=True)
        sys.exit(1)


@cli.command()
@click.option("--log", "-l", type=_LOG_FILE,
              help="Agent log file; default: the newest session, as `check` picks it")
@click.option("--calls", "with_calls", is_flag=True, help="Also list every call")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
@click.option("--format", "fmt", type=click.Choice(["text", "json", "csv"]), default="text",
              show_default=True, help="csv: one long table, table,rank,name,metric,value")
def tools(log: Path | None, with_calls: bool, json_output: bool, fmt: str):
    """Tools one session called: calls, failures, error kinds, time.

    Shows only tool names, file names and commands (one line, secrets
    redacted), never tool arguments, results or error text.

    Exit codes: 0 = done, 1 = error (an unreadable or unrecognized log),
    3 = no log found, or nothing in it to scan.
    """
    from agentwatch.report import CSV_HEADER, write_csv
    from agentwatch.tools_view import build, render

    if fmt == "csv" and json_output:
        raise click.UsageError("--json and --format csv conflict; pick one")
    fmt = "json" if json_output else fmt

    def no_data(message: str, log_name: str | None) -> NoReturn:
        def payload(message: str, note: str | None) -> dict:
            data = build([], log_name or "", with_calls)
            if log_name is None:
                data["session"]["log"] = None
            return {**data, "error": message}
        if fmt == "csv":  # the header alone, so a CSV reader gets an empty table
            click.echo(",".join(CSV_HEADER))
        _no_data(message, payload if fmt == "json" else None)

    if log is None:
        log, note = _default_log()
        if log is None:
            no_data("No log files found. Specify a path with --log", None)
        click.echo(f"Using log: {safe_text(log)}", err=True)
        if note:
            click.echo(safe_text(note), err=True)
    try:
        actions = list(parse_file(log))  # whole log: results merge into earlier calls
    except (UnsupportedLogFormatError, LogUnreadableError) as e:
        click.echo(f"Error: {safe_text(e)}", err=True)
        sys.exit(1)
    if not actions:
        no_data("No actions found in log file", log.name)
    data = build(actions, log.name, with_calls)
    if fmt == "json":
        click.echo(json.dumps(data, indent=2))
    elif fmt == "csv":
        buf = io.StringIO()
        write_csv(data, buf, root="tools")
        click.echo(buf.getvalue(), nl=False)
    else:
        click.echo("\n".join(render(data)))


def _ledger_kinds(ctx, param, value: str | None) -> tuple[str, ...] | None:
    from agentwatch.ledger import KINDS

    if not value:
        return None
    kinds = tuple(k.strip().lower() for k in value.split(",") if k.strip())
    if not kinds or any(k not in KINDS for k in kinds):
        raise click.BadParameter(f"pick from {', '.join(KINDS)} (comma-separated)")
    return kinds


@cli.command()
@click.option("--log", "-l", type=_LOG_FILE,
              help="Agent log file; default: the newest session, as `check` picks it")
@click.option("--project", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Project dir for outside-project rows when the log records no "
                   "working directory")
@click.option("--format", "fmt", type=click.Choice(["text", "jsonl", "csv"]), default="text",
              show_default=True, help="jsonl: one JSON row per line (schema 1)")
@click.option("--kind", "kinds", callback=_ledger_kinds, default=None, metavar="KINDS",
              help="Only these kinds, comma-separated: command,write,edit,delete,network")
def ledger(log: Path | None, project: Path | None, fmt: str, kinds: tuple[str, ...] | None):
    """What one session ran, changed, deleted and contacted.

    One row per command, file write or edit, deleted path and network host,
    marked destructive (rm, git rm/clean/reset --hard/push --force, del,
    Remove-Item, or anything the command guard would ask about) and outside
    the project. Commands are one line with secrets redacted; tool results,
    file contents and error text are never shown. Nothing is stored.

    Exit codes: 0 = done, 1 = error (an unreadable or unrecognized log),
    3 = no log found, or nothing in it to scan.
    """
    import csv

    from agentwatch import ledger as ledger_mod

    def no_data(message: str) -> NoReturn:
        """jsonl: one line {"schema", "error"} (never a row: it has no "kind");
        csv: the header alone."""
        click.echo(message, err=True)
        if fmt == "jsonl":
            click.echo(json.dumps({"schema": ledger_mod.SCHEMA, "error": message}))
        elif fmt == "csv":
            click.echo(",".join(ledger_mod.FIELDS))
        sys.exit(EXIT_NO_DATA)

    if log is None:
        log, note = _default_log()
        if log is None:
            no_data("No log files found. Specify a path with --log")
        click.echo(f"Using log: {safe_text(log)}", err=True)
        if note:
            click.echo(safe_text(note), err=True)
    try:
        actions = list(parse_file(log))  # whole log: results merge into earlier calls
    except (UnsupportedLogFormatError, LogUnreadableError) as e:
        click.echo(f"Error: {safe_text(e)}", err=True)
        sys.exit(1)
    if not actions:
        no_data("No actions found in log file")
    agent = _agent_name(log)
    where = ledger_mod.session_cwd(log, actions, agent)
    source = "the log" if where else None
    if where is None and project is not None:
        where, source = str(project.expanduser().resolve()), "--project"
    all_rows = ledger_mod.build(actions, agent, where)
    rows = [r for r in all_rows if r["kind"] in kinds] if kinds else all_rows
    if fmt == "jsonl":
        for r in rows:
            click.echo(json.dumps({"schema": ledger_mod.SCHEMA, **r}))
    elif fmt == "csv":
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows(ledger_mod.csv_rows(rows))
        click.echo(buf.getvalue(), nl=False)
    else:
        sid = next((a.session_id for a in actions if a.session_id), None)
        # The header counts the whole session; --kind only filters the list.
        click.echo("\n".join(ledger_mod.render(all_rows, log.name, sid, agent, where, source,
                                               kinds)))


@cli.command()
@click.option("--log", "-l", type=_LOG_FILE,
              help="A Claude Code session log (or one of its subagent logs); "
                   "default: the newest session, as `check` picks it")
@click.option("--all", "show_all", is_flag=True, help="Every subagent, not just the newest 10")
@click.option("--active", "active_only", is_flag=True,
              help="Only subagents that wrote in the last 10 minutes")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def subagents(log: Path | None, show_all: bool, active_only: bool, json_output: bool):
    """Health of each subagent (cto, engineer, qa, ...) of a Claude Code session.

    Each subagent's log is scored like `check`. Newest first; HIGH and
    CRITICAL health warnings are listed under their subagent.

    Exit codes: 0 = done (also when the session has no subagents),
    3 = no log found.
    """
    from agentwatch.subagents import SCHEMA, build, render, session_of

    if log is None:
        log, note = _default_log()
        if log is None:
            _no_data("No log files found. Specify a path with --log",
                     (lambda message, note: {"schema": SCHEMA, "session": None, "total": 0,
                                             "active": 0, "subagents": [], "error": message})
                     if json_output else None)
        if note:
            click.echo(safe_text(note), err=True)
    data = build(session_of(log), show_all, active_only)
    if json_output:
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo("\n".join(render(data)))


@cli.command(hidden=True, add_help_option=False)
@click.option("--help", "-h", "show_help", is_flag=True, hidden=True)
def hook(show_help: bool):
    """Claude Code coach hook: reads hook JSON on stdin (see plugin/)."""
    from agentwatch import coach

    if show_help:  # same text as the console script's fast path (_entry.py)
        click.echo(coach.HELP)
        sys.exit(0)
    coach.main()


@cli.command()
@click.argument("state", type=click.Choice(["on", "off", "status"]), default="status")
def guard(state: str):
    """Turn the Claude Code command guard on or off (on by default).

    The guard (the agentwatch plugin's hook) asks before catastrophic commands
    and secrets reads. Under `claude -p` an ask becomes a deny, so `off` lets
    headless runs through. `off` writes a per-user settings file; `on` deletes it.
    """
    from agentwatch.coach import guard_enabled, guard_path, set_guard

    try:
        if state != "status":
            set_guard(state == "on")
    except OSError as e:
        click.echo(f"agentwatch: cannot write {guard_path()}: {e.strerror or e}", err=True)
        sys.exit(1)
    click.echo(f"agentwatch guard: {'on' if guard_enabled() else 'off'}")
    click.echo(f"Settings: {guard_path()}")
    if state != "off":
        _echo_hook_status()


def _echo_hook_status() -> None:
    """Whether the plugin hook that reads these settings looks installed."""
    from agentwatch.claude_plugin import status_lines

    for line in status_lines():
        click.echo(line)


@cli.command()
@click.option("--ok", is_flag=True, help="When healthy, print a dim check mark and 'agentwatch'")
@click.option(
    "--cost", is_flag=True,
    help="Add the current 5-hour block's spend, projected spend and reset time "
    "(all projects; cached 60 s)",
)
def statusline(ok: bool, cost: bool):
    """Claude Code status line: a short warning (loop ~$1.40) when unhealthy.

    Reads the status line JSON on stdin and the coach's state for that
    session (needs the agentwatch plugin's hook). Prints nothing when healthy,
    with no recent state, or on any error. See the README for settings.json.
    """
    from agentwatch.statusline import main as statusline_main

    statusline_main(ok, cost)


def _check_events(ctx, param, value: str) -> list[str]:
    from agentwatch.coach import NOTIFY_EVENTS

    events = [e.strip() for e in value.split(",") if e.strip()]
    if not events or set(events) - set(NOTIFY_EVENTS):
        raise click.BadParameter(f"a comma list of: {', '.join(NOTIFY_EVENTS)}")
    return list(dict.fromkeys(events))


@cli.command()
@click.argument("state", type=click.Choice(["on", "off", "status"]), default="status")
@click.option("--webhook", callback=_check_webhook, default=None, metavar="URL",
              help='Also POST each alert as JSON {"text": ...} (Slack-compatible). '
                   "Stored in the settings file (0600) and never printed")
@click.option("--events", callback=_check_events, default="needs-input,done",
              show_default=True, help="Which alerts: needs-input, done")
def notify(state: str, webhook: str | None, events: list[str]):
    """Claude Code alerts when a session needs you or has finished.

    `on` turns them on for every Claude Code session on this machine (needs
    the agentwatch plugin's hook): a desktop notification, plus a webhook
    post with --webhook. `on` again replaces the settings; `off` deletes them.
    """
    from agentwatch.alerts import mask_url, notify_command
    from agentwatch.coach import load_notify, notify_path, save_notify

    if state != "on" and (webhook or events != ["needs-input", "done"]):
        raise click.UsageError("--webhook and --events go with `notify on`")
    try:
        if state == "on":
            save_notify({"on": True, "events": events, **({"webhook": webhook} if webhook else {})})
        elif state == "off":
            save_notify(None)
    except OSError as e:
        click.echo(f"agentwatch: cannot write {notify_path()}: {e.strerror or e}", err=True)
        sys.exit(1)
    settings = load_notify()
    if settings is None:
        click.echo("agentwatch notify: off")
        if state == "status":
            _echo_hook_status()
        return
    sinks = ["desktop" if notify_command("t", "b") else "desktop (no notifier found)"]
    if isinstance(settings.get("webhook"), str):
        sinks.append(f"webhook {mask_url(settings['webhook'])}")
    shown = settings.get("events") if isinstance(settings.get("events"), list) else events
    click.echo(f"agentwatch notify: on ({', '.join(map(str, shown))}) -> {', '.join(sinks)}")
    click.echo(f"Settings: {notify_path()}")
    click.echo("Alerts come from the agentwatch Claude Code plugin's hook.")
    _echo_hook_status()


def _check_cap(ctx, param, value: float | None) -> float | None:
    if value is not None and not (math.isfinite(value) and 0 <= value < 1_000_000):
        raise click.BadParameter("a dollar amount from 0 to 999,999 (0 removes the cap)")
    if value is not None and 0 < value < 0.01:
        raise click.BadParameter("the smallest cap is $0.01 (0 removes the cap)")
    return value


@cli.group(invoke_without_command=True)
@click.pass_context
def budget(ctx):
    """Spend caps for Claude Code sessions (ask or block over a cap).

    \b
    The agentwatch plugin's hook checks the caps before each tool call and
    asks you (or, with --action deny, blocks the call) once the estimated
    spend reaches one; the agent is told once at 80%. After you approve,
    it asks again at each further 25% over the cap. Costs are estimates
    at list price; on a subscription, prefer --block. --block and --day
    need `agentwatch statusline --cost` in your status line, which keeps
    their numbers fresh. No caps by default.
    """
    if ctx.invoked_subcommand is None:
        ctx.invoke(budget_status)


@budget.command("set")
@click.option("--session", type=float, callback=_check_cap, metavar="USD",
              help="Cap per Claude Code session (with its subagents)")
@click.option("--block", type=float, callback=_check_cap, metavar="USD",
              help="Cap per 5-hour usage block, all sessions")
@click.option("--day", type=float, callback=_check_cap, metavar="USD",
              help="Cap per day (local time), all sessions")
@click.option("--action", type=click.Choice(["ask", "deny"]), default=None,
              help="Over a cap: ask you (default) or block the call")
def budget_set(session: float | None, block: float | None, day: float | None,
               action: str | None):
    """Set or change caps; other caps are kept, 0 removes one."""
    from agentwatch.budget import CAPS, budget_path, load_budget, save_budget

    if session is None and block is None and day is None and action is None:
        raise click.UsageError("give at least one of --session, --block, --day, --action")
    settings = load_budget() or {}
    had_cap = any(name in settings for name in CAPS)
    for name, value in zip(CAPS, (session, block, day)):
        if value == 0:
            settings.pop(name, None)
        elif value is not None:
            settings[name] = value
    if action is not None:
        settings["action"] = action
    if not any(name in settings for name in CAPS):
        if 0 not in (session, block, day):
            raise click.UsageError("no cap set: give --session, --block or --day")
        # A 0 removed the last cap: the same as `budget off`.
        _budget_off(" (that was the last cap)" if had_cap else "")
        return
    try:
        save_budget(settings)
    except OSError as e:
        click.echo(f"agentwatch: cannot write {budget_path()}: {e.strerror or e}", err=True)
        sys.exit(1)
    budget_status.callback()


@budget.command("off")
def budget_off():
    """Remove every cap."""
    _budget_off()


def _budget_off(note: str = "") -> None:
    from agentwatch.budget import budget_path, save_budget

    try:
        save_budget(None)
    except OSError as e:
        click.echo(f"agentwatch: cannot write {budget_path()}: {e.strerror or e}", err=True)
        sys.exit(1)
    click.echo(f"agentwatch budget: off{note}")


def _latest_session_spend() -> tuple[str, float, float] | None:
    """(session id, spend, seconds since its last update) of the newest
    session with a running cost in the coach's state."""
    import time

    from agentwatch.budget import STATE_SUFFIX, session_spend
    from agentwatch.statusline import state_dirs

    newest = None
    for directory in state_dirs():
        try:
            paths = list(directory.glob("*.json"))
        except OSError:
            continue
        for path in paths:
            if path.name.endswith(STATE_SUFFIX):
                continue
            try:
                mtime = path.stat().st_mtime
                has_cost = "cost_usd" in json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if has_cost and (newest is None or mtime > newest[2]):
                newest = (directory, path.name.split(".")[0], mtime)
    if newest is None:
        return None
    spent = session_spend(newest[0], newest[1])
    return None if spent is None else (newest[1], spent, time.time() - newest[2])


@budget.command("status")
def budget_status():
    """Show the caps and the spend so far, when known."""
    import time

    from agentwatch.budget import budget_path, load_budget, money

    settings = load_budget()
    if settings is None:
        click.echo("agentwatch budget: off (no caps)")
        return
    caps = ", ".join(f"{name} {money(settings[name])}" for name in ("session", "block", "day")
                     if name in settings)
    click.echo(f"agentwatch budget: {caps}; over a cap: {settings['action']}")
    if "session" in settings:
        latest = _latest_session_spend()
        if latest is None:
            click.echo("Session: no spend recorded yet (the hook records it after "
                       "each tool call while a budget is set)")
        else:
            sid, spent, age = latest
            click.echo(f"Latest session {safe_text(sid)[:8]} (updated {int(age // 60)}m ago): "
                       f"about {money(spent)} of {money(settings['session'])}")
    if "block" in settings or "day" in settings:
        try:
            from agentwatch.statusline import usage_summary

            summary = usage_summary(time.time())
        except Exception:
            summary = {}
        for name, label in (("block", "5-hour block"), ("day", "Today")):
            if name not in settings:
                continue
            spent = (summary.get(name) or {}).get("cost_usd")
            shown = f"about {money(spent)}" if isinstance(spent, (int, float)) else "unknown"
            click.echo(f"{label}: {shown} of {money(settings[name])}")
        click.echo("Block and day caps are enforced only while `agentwatch statusline "
                   "--cost` keeps their numbers fresh.")
    click.echo("Costs are estimates at list price.")
    click.echo(f"Settings: {budget_path()}")


@cli.command()
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--secrets-only", is_flag=True, help="Hide secrets only, not personal info")
@click.option(
    "--in-place", is_flag=True, help="Overwrite the file, keeping the original as <file>.bak"
)
@click.option("--dry-run", is_flag=True, help="List what would be hidden; write nothing")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
@click.option("--force", is_flag=True, help="Overwrite an existing .scrubbed copy")
def scrub(path: Path, secrets_only: bool, in_place: bool, dry_run: bool, json_output: bool,
          force: bool):
    """Hide secrets and personal info in one file before sharing it.

    \b
    Writes a cleaned copy beside the file (notes.txt -> notes.scrubbed.txt)
    unless --in-place; an existing copy is kept unless --force. Exit codes:
    0 done (dry run: nothing found), 1 dry run found something, 2 error.
    """
    from agentwatch.detectors.security.pii import _PII_PATTERNS
    from agentwatch.detectors.security.secret_scanner import _SECRET_PATTERNS, scrub_file

    patterns = _SECRET_PATTERNS if secrets_only else _SECRET_PATTERNS + _PII_PATTERNS
    try:
        r = scrub_file(path, patterns=patterns, in_place=in_place, dry_run=dry_run,
                       force=force)
    except (OSError, ValueError, UnicodeError) as exc:
        click.echo(f"Error: {safe_text(exc)}", err=True)
        sys.exit(2)

    if json_output:
        click.echo(json.dumps({
            "file": str(r.file),
            "output": str(r.output) if r.output else None,
            "backup": str(r.backup) if r.backup else None,
            "dry_run": r.dry_run,
            "redacted": r.redacted,
            "findings": r.findings,
        }, indent=2))
    else:
        if dry_run:
            click.echo(f"Would hide {r.redacted} value(s) in {safe_text(r.file)} "
                       "(dry run, nothing written).")
        else:
            click.echo(f"Hid {r.redacted} value(s) in {safe_text(r.file)}.")
        if r.output and not r.backup:
            click.echo(f"Clean copy: {safe_text(r.output)}")
        if r.backup:
            click.echo(click.style(
                f"Original (with the unhidden values) kept at {safe_text(r.backup)}. "
                "Delete it once you've checked the file.",
                fg="yellow",
            ))
        for f in r.findings:
            click.echo(f"  line {f['line']:>5}  {f['type']:<24} {safe_text(f['preview'])}")
    sys.exit(1 if dry_run and r.redacted else 0)


@cli.command("config-scan")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON (schema 1)")
@click.option(
    "--path", "project",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Project folder whose configs to check (default: current folder)",
)
@click.option(
    "--baseline", "pin", is_flag=True,
    help="Pin the skills, plugins and MCP servers installed now; later scans report "
         "what changed since. Run it again to accept changes.",
)
def config_scan(json_output: bool, project: Path | None, pin: bool):
    """Check AI agents' configs for risky settings. Offline and read-only.

    \b
    Reads MCP servers, hooks, the status line, permissions, skills,
    commands, agents, plugins and CLAUDE.md of Claude Code, Cursor,
    VS Code (Copilot), Codex, Gemini CLI and Cline: your user configs
    and those of --path. Makes no network calls, needs no account,
    changes nothing, and never prints secret values.

    \b
    Scripts inside skills are checked for pipe-to-shell, decode-then-run,
    download-then-run and credential reads. With --baseline it pins what
    is installed now (keys and keyed digests only, in the agentwatch data
    folder); while a baseline exists, each scan reports skills, plugins
    and MCP servers changed (medium), added or removed (low) since.

    \b
    Exit codes: 0 = nothing above low, 1 = at least one medium,
    2 = at least one high.
    """
    from agentwatch import config_baseline as cb

    try:
        report, notes = cb.run(project or Path.cwd(), pin)
    except cb.BaselineError as exc:
        raise click.ClickException(f"could not write the config baseline: {exc}") from None
    for note in notes:
        click.echo(safe_text(note), err=True)
    if json_output:
        click.echo(json.dumps(report.to_json(), indent=2))
    else:
        _print_config_report(report)
        if report.scripts_over_budget:
            click.echo(f"agentwatch: script checks stopped after {report.scripts_checked} "
                       f"files (time limit); {report.scripts_over_budget} not checked",
                       err=True)
    sys.exit(report.exit_code())


_SEVERITY_STYLE = {"high": "yellow", "medium": "blue", "low": "cyan"}


def _print_config_report(report) -> None:
    """Findings grouped by agent, then file; counts at the end."""
    from agentwatch.agents import display_name

    click.echo()
    click.echo("=" * 54)
    click.echo("  CONFIG SCAN")
    click.echo("=" * 54)
    agents = {f["agent"] for f in report.scanned}
    click.echo(f"\n  Scanned {len(report.scanned)} file(s) for {len(agents)} agent(s)\n")
    order = {s: i for i, s in enumerate(("high", "medium", "low"))}
    by_agent: dict[str, dict[str, list]] = {}
    drift = []
    for f in sorted(report.findings, key=lambda f: order[f.severity]):
        if f.kind.startswith("drift_"):
            drift.append(f)
            continue
        by_agent.setdefault(f.agent, {}).setdefault(f.file, []).append(f)
    for agent, files in by_agent.items():
        click.echo("  " + click.style(display_name(agent), bold=True))
        for file, findings in files.items():
            click.echo(f"    {safe_text(file)}")
            for f in findings:
                sev = click.style(f"{f.severity.upper():<6}", fg=_SEVERITY_STYLE[f.severity],
                                  bold=True)
                click.echo(f"      {sev} {f.kind}  {safe_text(f.location)}")
                click.echo(f"             {_own_text(f.message)}")
                click.echo(click.style(f"             Why: {safe_text(f.why)}", dim=True))
                click.echo(click.style(f"             Fix: {safe_text(f.fix)}", dim=True))
        click.echo()
    if report.baseline is not None:
        _print_drift(report.baseline, drift)
    for skip in report.skipped:
        click.echo(click.style(f"  Skipped {safe_text(skip['file'])}: {safe_text(skip['reason'])}",
                               dim=True))
    if report.skipped:
        click.echo()
    s = report.summary()
    if not s["total"]:
        click.echo(click.style("  No issues found.", fg="green", bold=True))
    else:
        click.echo(f"  {s['total']} finding(s): {s['high']} high, {s['medium']} medium, "
                   f"{s['low']} low")
    click.echo()


def _print_drift(baseline: dict, drift: list) -> None:
    """config-scan's baseline section: what was pinned, or what changed."""
    from agentwatch import config_baseline as cb

    when = cb.when(baseline["created"])
    if baseline.get("pinned"):
        click.echo(click.style(
            f"  Baseline saved ({when}): {baseline['items']} skill(s), plugin(s) and MCP "
            f"server(s) pinned in {cb.show(cb.path())}", fg="green"))
        click.echo()
        return
    click.echo("  " + click.style(f"Changed since baseline ({when})", bold=True))
    if not drift:
        click.echo(click.style("    Nothing changed.", fg="green"))
    for f in drift:
        sev = click.style(f"{f.severity.upper():<6}", fg=_SEVERITY_STYLE[f.severity], bold=True)
        click.echo(f"    {sev} {f.kind}  {safe_text(f.file)}")
        click.echo(f"           {_own_text(f.message)}")
        click.echo(click.style(f"           Fix: {safe_text(f.fix)}", dim=True))
    click.echo()


def _print_audit_report(
    findings: list,
    sessions_scanned: int,
    project_names: list[str],
) -> None:
    """Print a formatted secret audit report."""
    click.echo()
    click.echo("=" * 54)
    click.echo("  SECRET AUDIT REPORT")
    click.echo("=" * 54)
    click.echo()
    click.echo(
        f"  Scanned: {sessions_scanned} session(s) across"
        f" {len(project_names)} project(s)"
    )
    click.echo()

    if not findings:
        clean = sessions_scanned
        click.echo(click.style("  No secrets found.", fg="green", bold=True))
        click.echo(f"  {clean} session(s) clean.")
        click.echo()
        return

    # Group by severity
    critical = [f for f in findings if f.severity == "critical"]
    high = [f for f in findings if f.severity == "high"]
    medium = [f for f in findings if f.severity == "medium"]
    low = [f for f in findings if f.severity == "low"]

    for label, color, group in [
        ("CRITICAL", "red", critical),
        ("HIGH", "yellow", high),
        ("MEDIUM", "blue", medium),
        ("LOW", "cyan", low),
    ]:
        if not group:
            continue
        emoji = {
            "CRITICAL": ascii_safe("\U0001f6a8", "[!]"), "HIGH": ascii_safe("\u26a0\ufe0f ", "[!]"),
            "MEDIUM": ascii_safe("\u2139\ufe0f ", "[i]"), "LOW": ascii_safe("\u2139\ufe0f ", "[i]"),
        }[label]
        click.echo(
            f"  {emoji} "
            + click.style(f"{label} ({len(group)})", fg=color, bold=True)
        )
        click.echo()

        for f in group:
            click.echo(
                f"     {click.style(safe_text(f.secret_type), bold=True)}"
                f" in {safe_text(f.channel)}"
            )
            parts = []
            if f.file_path:
                parts.append(f"File: {safe_text(f.file_path)}")
            parts.append(f"Match: {_own_text(f.matched_prefix)}")
            click.echo(f"        {' | '.join(parts)}")

            # Log line with active session annotation
            log_line = f"        Log: {safe_text(f.log_file)}"
            if f.session_id:
                log_line += f" | Session: {safe_text(f.session_id)[:8]}"
            if f.impact and f.impact.is_active_session:
                log_line += click.style(
                    f" (ACTIVE SESSION pid={f.impact.active_pid})",
                    fg="red",
                    bold=True,
                )
            click.echo(log_line)

            # Impact: still in source
            if f.impact and f.impact.still_in_source:
                click.echo(
                    click.style(
                        f"        Still in source: {safe_text(f.file_path)}:{f.impact.source_line}",
                        fg="yellow",
                    )
                )

            # Impact: env var matches
            if f.impact and f.impact.env_var_matches:
                click.echo(
                    click.style(
                        f"        In env: {safe_text(', '.join(f.impact.env_var_matches))}",
                        fg="yellow",
                    )
                )

            tip = ascii_safe("\U0001f4a1", "[TIP]")
            click.echo(click.style(f"        {tip} {ascii_text(f.remediation)}", dim=True))
            click.echo()

    # Summary: sessions with no findings
    sessions_with_findings = len({f.session_id for f in findings if f.session_id})
    clean = sessions_scanned - sessions_with_findings
    if clean > 0:
        click.echo(f"  No issues: {clean} session(s) clean")
    click.echo()


def _ensure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr.

    Windows consoles default Python's stdout/stderr to the legacy code page
    (e.g. cp1252), which can't encode the box-drawing characters used in
    report output and crashes with UnicodeEncodeError. macOS/Linux terminals
    are already UTF-8, so this is a no-op there.
    """
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")


def main():
    """Main entry point for agentwatch CLI."""
    _ensure_utf8_stdio()
    cli()


# agentguard command -> (its agentwatch command, help). Each alias takes the
# command's own options (copied from the Click command, so they can't drift);
# the only difference is security on by default (`-s` is accepted, a no-op).
_GUARD_ALIASES = {
    "scan": ("security_scan", "Run security scan."),
    "watch": ("watch", "Watch one session for security issues in real-time."),
    "check": ("check", "Run full check with security enabled."),
    "watch-all": ("watch_all", "Watch all agents for security issues."),
    "audit": ("audit", "Audit log history for leaked secrets."),
    "config-scan": ("config_scan", "Check agent configs (MCP, hooks, permissions, skills) "
                                   "offline."),
    "ledger": ("ledger", "What one session ran, changed, deleted and contacted."),
}


def _guard_alias(name: str, target: click.Command, help_text: str) -> click.Command:
    """*target* under the name *name*, with its options and security forced on."""
    import copy

    params = []
    for param in target.params:
        param = copy.copy(param)
        if param.name == "security":
            param.default = True
            param.help = "Security detectors (always on in agentguard)"
        params.append(param)

    def callback(**kwargs):
        if "security" in kwargs:
            kwargs["security"] = True
        return click.get_current_context().invoke(target.callback, **kwargs)

    return click.Command(name, params=params, callback=callback, help=help_text)


def _build_guard_cli():
    """Construct the `agentguard` Click group (security-focused CLI).

    Factored out of `security_main()` so it can be reached directly (e.g. by
    tests using Click's `CliRunner`) without spawning a real process.
    """
    import copy

    guard_cli = click.Group(
        "agentguard",
        params=[copy.copy(p) for p in cli.params],  # --version, -t/--theme
        callback=cli.callback,
        help="AgentGuard - Security monitoring for AI agents.",
    )
    commands = globals()
    for name, (target, help_text) in _GUARD_ALIASES.items():
        guard_cli.add_command(_guard_alias(name, commands[target], help_text))
    return guard_cli


def security_main():
    """Entry point for agentguard CLI (security-focused)."""
    _ensure_utf8_stdio()
    guard_cli = _build_guard_cli()
    guard_cli()


if __name__ == "__main__":
    main()
