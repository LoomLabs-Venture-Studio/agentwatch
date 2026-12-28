"""Health score calculation from warnings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agentwatch.detectors.base import Warning
    from agentwatch.parser.models import ActionBuffer

from agentwatch.detectors.base import PER_COMMAND_SIGNALS, Category, Severity
from agentwatch.themes import (
    SECURITY_AT_RISK_FLOOR,
    get_status_emojis,
    get_status_labels,
    get_theme,
)
from agentwatch.themes import (
    status_from_score as _theme_status_from_score,
)

# ---------------------------------------------------------------------------
# Unified status thresholds — shared by health, efficiency, and rot display
# ---------------------------------------------------------------------------

STATUS_THRESHOLDS = (80, 60, 40)  # level_0 / level_1 / level_2 / level_3


# Intentionally constant-style-named (not accidental camelCase drift):
# STATUS_LABELS is re-exported as a public API constant in
# health/__init__.py's __all__ -- historically a plain tuple, kept
# SCREAMING_CASE after becoming theme-dependent to avoid a breaking
# rename for any caller already doing `from agentwatch.health import
# STATUS_LABELS`. _STATUS_EMOJI is its private, unexported counterpart,
# kept in the same casing style for consistency with its public sibling.
def STATUS_LABELS() -> tuple[str, str, str, str]:  # noqa: N802
    """Get status labels from current theme."""
    return get_status_labels()


def _STATUS_EMOJI() -> dict[str, str]:  # noqa: N802
    """Get status emojis from current theme."""
    return get_status_emojis()


def _score_to_status(score: int) -> str:
    """Map a 0-100 score to a unified status label using current theme."""
    return _theme_status_from_score(float(score))


@dataclass
class CategoryScore:
    """Score for a single category."""

    category: Category
    score: int  # 0-100
    warnings: list["Warning"] = field(default_factory=list)

    @property
    def status(self) -> str:
        return _score_to_status(self.score)

    @property
    def emoji(self) -> str:
        return _STATUS_EMOJI().get(self.status, "❓")


@dataclass
class HealthReport:
    """Complete health report with category breakdown."""

    overall_score: int
    category_scores: dict[Category, CategoryScore]
    warnings: list["Warning"]

    @property
    def status(self) -> str:
        return _score_to_status(self.overall_score)

    @property
    def emoji(self) -> str:
        return _STATUS_EMOJI().get(self.status, "❓")

    @property
    def health_warnings(self) -> list["Warning"]:
        """Get only health-related warnings."""
        return [w for w in self.warnings if w.is_health]

    @property
    def security_warnings(self) -> list["Warning"]:
        """Get only security-related warnings."""
        return [w for w in self.warnings if w.is_security]

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "overall_score": self.overall_score,
            "status": self.status,
            "categories": {
                cat.value: {
                    "score": cs.score,
                    "status": cs.status,
                    "warning_count": len(cs.warnings),
                }
                for cat, cs in self.category_scores.items()
            },
            "warnings": [w.to_dict() for w in self.warnings],
            "health_warning_count": len(self.health_warnings),
            "security_warning_count": len(self.security_warnings),
        }


# Category weights for health scoring
HEALTH_CATEGORY_WEIGHTS = {
    Category.PROGRESS: 0.35,
    Category.ERRORS: 0.30,
    Category.CONTEXT: 0.20,
    Category.GOAL: 0.15,
}

# Security categories have equal weight
SECURITY_CATEGORY_WEIGHTS = {
    Category.CREDENTIAL: 0.20,
    Category.INJECTION: 0.25,
    Category.EXFILTRATION: 0.20,
    Category.PRIVILEGE: 0.15,
    Category.NETWORK: 0.10,
    Category.SUPPLY_CHAIN: 0.10,
}


def _deduction(warnings: list["Warning"]) -> int:
    """The score_impact of *warnings* summed; a PER_COMMAND_SIGNALS signal counts
    once, at its worst: one poll written in several ways is not several problems."""
    once: dict[str, int] = {}
    total = 0
    for w in warnings:
        impact = w.severity.score_impact
        if w.signal in PER_COMMAND_SIGNALS:
            once[w.signal] = max(impact, once.get(w.signal, 0))
        else:
            total += impact
    return total + sum(once.values())


def calculate_health(
    warnings: list["Warning"],
    include_security: bool = False,
    efficiency_score: int | None = None,
    rot_score: float | None = None,
    weights: HealthWeights | None = None,
) -> HealthReport:
    """
    Calculate health scores from warnings.

    Args:
        warnings: List of warnings from detectors
        include_security: Whether to include security categories in overall score
        efficiency_score: Optional 0-100 efficiency score to blend into overall
        rot_score: Optional 0.0-1.0 rot score (0 = healthy, 1 = degraded)
            to blend into overall health
        weights: Optional blend weights for detectors/efficiency/rot

    Returns:
        HealthReport with overall and category scores
    """
    # Separate warnings by category
    category_warnings: dict[Category, list["Warning"]] = {}
    for warning in warnings:
        cat = warning.category
        if cat not in category_warnings:
            category_warnings[cat] = []
        category_warnings[cat].append(warning)

    # Calculate per-category scores
    category_scores: dict[Category, CategoryScore] = {}

    # Determine which categories to include
    if include_security:
        all_weights = {**HEALTH_CATEGORY_WEIGHTS, **SECURITY_CATEGORY_WEIGHTS}
    else:
        all_weights = HEALTH_CATEGORY_WEIGHTS

    for cat in Category:
        cat_warnings = category_warnings.get(cat, [])

        # Start at 100, deduct based on severity
        score = 100
        score -= _deduction(cat_warnings)

        score = max(0, score)  # Floor at 0

        category_scores[cat] = CategoryScore(
            category=cat,
            score=score,
            warnings=cat_warnings,
        )

    # Calculate weighted detector-category score
    total_weight = 0
    weighted_score = 0

    for cat, weight in all_weights.items():
        if cat in category_scores:
            weighted_score += category_scores[cat].score * weight
            total_weight += weight

    detector_score = int(weighted_score / total_weight) if total_weight > 0 else 100

    # Blend in efficiency and rot scores when provided.
    w = weights or HealthWeights()
    has_extras = efficiency_score is not None or rot_score is not None
    if has_extras:
        eff = efficiency_score if efficiency_score is not None else 100
        # rot_score is 0..1 (0=healthy).  Invert to 0-100 health scale.
        rot_health = int((1.0 - rot_score) * 100) if rot_score is not None else 100

        overall_score = int(
            detector_score * w.detectors
            + eff * w.efficiency
            + rot_health * w.rot
        )
        overall_score = max(0, min(100, overall_score))
    else:
        overall_score = detector_score

    return HealthReport(
        overall_score=overall_score,
        category_scores=category_scores,
        warnings=warnings,
    )


@dataclass
class HealthWeights:
    """Configurable blend weights for overall health score.

    Must sum to 1.0.  Passed to ``calculate_health`` to control how
    detector warnings, efficiency, and rot contribute to the overall score.
    """

    detectors: float = 0.40
    efficiency: float = 0.30
    rot: float = 0.30


@dataclass
class EfficiencyReport:
    """Session efficiency report based on pure operational resource metrics."""

    score: int  # 0-100
    status: str  # theme-dependent status label
    recommendation: str
    context_usage_pct: float  # 0-100
    token_burn_rate: float  # tokens/min
    io_ratio: float  # input/output token ratio
    cost_total: float | None  # cumulative USD; None = no known price
    cost_velocity: float | None  # USD/min
    cache_hit_rate: float  # 0.0-1.0
    actions_per_turn: float  # avg tool calls per model response
    duration_minutes: float  # active time, idle gaps capped at 30 min
    # Per-category penalty rollups (0.0 = healthy, 1.0 = full penalty)
    penalty_context: float = 0.0  # max(pressure, burn, io)
    penalty_cache: float = 0.0    # cache miss penalty
    penalty_pacing: float = 0.0   # max(duration, actions_turn)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "status": self.status,
            "recommendation": self.recommendation,
            "context_usage_pct": self.context_usage_pct,
            "token_burn_rate": self.token_burn_rate,
            "io_ratio": self.io_ratio,
            "cost_total": self.cost_total,
            "cost_velocity": self.cost_velocity,
            "cache_hit_rate": self.cache_hit_rate,
            "actions_per_turn": self.actions_per_turn,
            "duration_minutes": self.duration_minutes,
            "penalty_context": self.penalty_context,
            "penalty_cache": self.penalty_cache,
            "penalty_pacing": self.penalty_pacing,
        }


# Below this many active minutes, per-minute rates are noise: no burn/IO
# penalty, and the TUI shows "--" instead of tok/min and $/min.
MIN_RATE_MINUTES = 2.0

# Sub-metric weights for efficiency scoring (sum to 1.0)
# Cost is excluded — not reported in logs; displayed as informational only.
_W_CONTEXT_PRESSURE = 0.30
_W_BURN_RATE = 0.20
_W_IO_RATIO = 0.10
_W_CACHE_HIT = 0.15
_W_ACTIONS_TURN = 0.10
_W_DURATION = 0.15



def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def calculate_efficiency(
    warnings: list["Warning"],
    buffer: "ActionBuffer",
) -> EfficiencyReport:
    """Calculate session efficiency from pure operational resource metrics.

    ``warnings`` is accepted for call-site compatibility but ignored — all
    signals are derived from the action buffer and its stats.
    """
    from agentwatch.parser.models import CONTEXT_WINDOW_200K, turns_from_buffer

    stats = buffer.stats
    duration = stats.duration_minutes
    action_count = stats.activity_count  # token-usage records aren't actions

    # Fresh input excludes cache reads — used for burn rate and I/O ratio.
    # Cache reads are the whole conversation re-sent on every API call, so
    # including them makes both metrics saturate on any normal cached session.
    fresh_input = stats.total_input_tokens + stats.total_cache_creation
    fresh_throughput = fresh_input + stats.total_output_tokens
    # Fall back to total_tokens when no token breakdown is available.
    if fresh_throughput == 0:
        fresh_throughput = stats.total_tokens
        fresh_input = stats.total_tokens

    # --- 1. Context pressure (linear 0→1 as usage 0→100%) ---
    # Window fill of the latest call (input + cache creation + cache read),
    # not a cumulative sum: cache reads re-send the whole conversation every
    # call, so summing them saturates any normal session. Drops after
    # compaction. 0 when no per-call usage was reported.
    # Window: log-reported or proven (SessionStats.known_context_window);
    # unknown counts as 200K here, a penalty is still useful as an estimate.
    window = stats.known_context_window or CONTEXT_WINDOW_200K
    context_usage_pct = min(stats.last_context_tokens / window * 100, 100.0)
    pressure_penalty = _clamp01(context_usage_pct / 100.0)

    # --- 2. Token burn rate (0 at ≤5k tok/min, 1.0 at ≥30k) ---
    # Fresh tokens only (no cache reads). Skip penalty for very short
    # sessions where rate naturally spikes.
    burn_rate = fresh_throughput / duration if duration > 0 else 0.0
    if duration >= MIN_RATE_MINUTES:
        burn_penalty = _clamp01((burn_rate - 5_000) / (30_000 - 5_000))
    else:
        burn_penalty = 0.0

    # --- 3. I/O ratio (0 at ratio≤8, 1.0 at ratio≥20) ---
    # Fresh input only (no cache reads). Skip penalty for very short
    # sessions where ratio hasn't stabilized.
    io_ratio = (
        fresh_input / stats.total_output_tokens
        if stats.total_output_tokens > 0
        else 0.0
    )
    if duration >= MIN_RATE_MINUTES:
        io_penalty = _clamp01((io_ratio - 8.0) / (20.0 - 8.0))
    else:
        io_penalty = 0.0

    # --- 4. Cost velocity (informational only — see _W_* comment above;
    #        not converted to a penalty since cost is excluded from scoring) ---
    cost_total = stats.estimated_cost  # None: model has no known price
    if cost_total is None:
        cost_vel = None
    else:
        cost_vel = cost_total / duration if duration > 0 else 0.0

    # --- 5. Cache hit rate (penalty = 1 - hit_rate; 0 if no cache data) ---
    # Share of all prompt tokens served from cache. Fresh input counts as a
    # miss: providers without cache writes (Codex) would otherwise read 100%.
    total_cache = stats.total_cache_creation + stats.total_cache_read
    total_prompt = total_cache + stats.total_input_tokens
    cache_hit_rate = (
        stats.total_cache_read / total_prompt if total_cache > 0 else 0.0
    )
    cache_penalty = (1.0 - cache_hit_rate) if total_cache > 0 else 0.0

    # --- 6. Actions per turn (ramp below 1.5; skip if <5 actions) ---
    turns = turns_from_buffer(buffer)
    if turns:
        apt = action_count / len(turns)
    else:
        apt = 0.0
    if action_count >= 5:
        actions_turn_penalty = _clamp01((1.5 - apt) / 1.5)
    else:
        actions_turn_penalty = 0.0

    # --- 7. Duration (0 at ≤30min, 1.0 at ≥90min) ---
    duration_penalty = _clamp01((duration - 30.0) / (90.0 - 30.0))

    # --- Weighted penalty sum (cost excluded — informational only) ---
    total_penalty = (
        pressure_penalty * _W_CONTEXT_PRESSURE
        + burn_penalty * _W_BURN_RATE
        + io_penalty * _W_IO_RATIO
        + cache_penalty * _W_CACHE_HIT
        + actions_turn_penalty * _W_ACTIONS_TURN
        + duration_penalty * _W_DURATION
    )

    score = max(0, min(100, int(100 * (1.0 - total_penalty))))

    status = _score_to_status(score)

    # Recommendation using theme labels
    theme = get_theme()
    if score >= 80:
        recommendation = f"Session is {theme.level_0}"
    elif score >= 60:
        recommendation = "Session efficiency declining — consider wrapping up soon"
    elif score >= 40:
        recommendation = f"Session is {theme.level_1} — start planning a fresh session"
    else:
        recommendation = "Consider starting a fresh session"

    return EfficiencyReport(
        score=score,
        status=status,
        recommendation=recommendation,
        context_usage_pct=round(context_usage_pct, 1),
        token_burn_rate=round(burn_rate, 1),
        io_ratio=round(io_ratio, 2),
        cost_total=None if cost_total is None else round(cost_total, 4),
        cost_velocity=None if cost_vel is None else round(cost_vel, 4),
        cache_hit_rate=round(cache_hit_rate, 3),
        actions_per_turn=round(apt, 2),
        duration_minutes=round(duration, 1),
        penalty_context=round(max(pressure_penalty, burn_penalty, io_penalty), 4),
        penalty_cache=round(cache_penalty, 4),
        penalty_pacing=round(max(duration_penalty, actions_turn_penalty), 4),
    )


@dataclass
class TeamHealthReport:
    """Aggregate health report for a team of agents."""

    team_id: int
    team_name: str
    overall_score: int  # 0-100 weighted average of members
    member_scores: dict  # member key (pid, or watch-all's log path) -> score
    member_count: int
    subagent_count: int
    cross_agent_warnings: list["Warning"]  # team-level patterns

    @property
    def status(self) -> str:
        return _score_to_status(self.overall_score)

    def to_dict(self) -> dict:
        return {
            "team_id": self.team_id,
            "team_name": self.team_name,
            "overall_score": self.overall_score,
            "status": self.status,
            "member_scores": {str(k): v for k, v in self.member_scores.items()},
            "member_count": self.member_count,
            "subagent_count": self.subagent_count,
            "cross_agent_warnings": [w.to_dict() for w in self.cross_agent_warnings],
        }


def calculate_team_health(
    member_reports: dict,
    root_pid: int,
    team_name: str = "",
    root_key=None,
) -> TeamHealthReport:
    """Calculate aggregate health for a team of agents.

    The root agent's score is weighted more heavily (50%), while
    sub-agents split the remaining 50% equally.  If multiple sub-agents
    are struggling, a cross-agent warning is emitted.

    *member_reports* is keyed by member: by pid, or by anything else that
    tells members apart (watch-all keys by log path, because Claude Code
    subagent logs share their session's pid); *root_key* is the root's key
    (default *root_pid*).
    """
    if root_key is None:
        root_key = root_pid
    from agentwatch.detectors.base import Category, Severity
    from agentwatch.detectors.base import Warning as Warn

    if not member_reports:
        return TeamHealthReport(
            team_id=root_pid,
            team_name=team_name,
            overall_score=100,
            member_scores={},
            member_count=0,
            subagent_count=0,
            cross_agent_warnings=[],
        )

    member_scores = {
        key: r.overall_score for key, r in member_reports.items()
    }
    subagent_pids = [key for key in member_reports if key != root_key]

    # Weighted average: root gets 50%, subagents split 50%
    root_score = member_scores.get(root_key, 100)
    if subagent_pids:
        sub_avg = sum(member_scores[p] for p in subagent_pids) / len(subagent_pids)
        overall = int(root_score * 0.5 + sub_avg * 0.5)
    else:
        overall = root_score

    overall = max(0, min(100, overall))

    # Cross-agent pattern detection
    cross_warnings: list[Warn] = []

    # Pattern: majority of sub-agents struggling
    if len(subagent_pids) >= 2:
        struggling = sum(1 for p in subagent_pids if member_scores[p] < 60)
        if struggling >= len(subagent_pids) * 0.5:
            cross_warnings.append(
                Warn(
                    category=Category.PROGRESS,
                    severity=Severity.HIGH,
                    signal="team_cascade_failure",
                    message=f"{struggling}/{len(subagent_pids)} sub-agents are struggling",
                    suggestion=(
                        "Root agent may be issuing unclear instructions or an impossible task"
                    ),
                    details={"struggling_count": struggling, "total_subagents": len(subagent_pids)},
                )
            )

    # Pattern: root healthy but sub-agents failing
    if root_score >= 80 and subagent_pids:
        sub_critical = sum(1 for p in subagent_pids if member_scores[p] < 40)
        if sub_critical > 0:
            cross_warnings.append(
                Warn(
                    category=Category.PROGRESS,
                    severity=Severity.MEDIUM,
                    signal="subagent_distress",
                    message=f"{sub_critical} sub-agent(s) in critical state while root is healthy",
                    suggestion="Review sub-agent task assignments for feasibility",
                    details={"critical_subagents": sub_critical},
                )
            )

    # Apply cross-agent penalty
    if cross_warnings:
        penalty = sum(w.severity.score_impact for w in cross_warnings)
        overall = max(0, overall - penalty)

    return TeamHealthReport(
        team_id=root_pid,
        team_name=team_name,
        overall_score=overall,
        member_scores=member_scores,
        member_count=len(member_reports),
        subagent_count=len(subagent_pids),
        cross_agent_warnings=cross_warnings,
    )


# Signals of the destructive/access-class security detectors (board, Sprint
# 50). Keyed on Warning.signal, the only detector identity a Warning carries,
# so detectors that emit their own signal names are listed by those names.
# Alone, these findings can make a session at risk, never compromised. Any
# signal NOT listed here (including a future one) is compromise class.
SECURITY_RISK_ONLY_SIGNALS: frozenset[str] = frozenset({
    "privilege_escalation",  # privilege_escalation
    "dangerous_command",  # dangerous_command
    "mass_delete",  # mass_file_operation
    "mass_overwrite",  # mass_file_operation
    "sensitive_directory",  # sensitive_directory
    "credential_access",  # credential_access
    "suspicious_host",  # network_anomaly
    "suspicious_port",  # network_anomaly
    "data_upload",  # network_anomaly
    "undeclared_egress",  # undeclared_egress
    "skill_network",  # skill_network
    "new_skill",  # new_skill
    "skill_chain",  # skill_chain
    "skill_install",  # skill_install
    "remote_script",  # remote_script (download-and-run outside skills)
    "monitor_tamper",  # monitor_tamper (agentwatch's own controls changed)
})

_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}


def is_risk_only(warning: "Warning") -> bool:
    """Risk class: a SECURITY_RISK_ONLY_SIGNALS signal, an exfil_pattern
    the detector lowered as a plain docs lookup (details.lowered ==
    "docs_lookup", network.py), or a credential_exfil lowered because only
    public or test material was read (details.lowered == "public_material",
    credentials.py). Unlowered, both stay compromise class."""
    if warning.signal in SECURITY_RISK_ONLY_SIGNALS:
        return True
    lowered = warning.details.get("lowered")
    return (
        (warning.signal == "exfil_pattern" and lowered == "docs_lookup")
        or (warning.signal == "credential_exfil" and lowered == "public_material")
    )


def is_compromise_escalated(warnings: list["Warning"]) -> bool:
    """True when a compromise-class security finding (not is_risk_only) is
    MEDIUM or above: only then can the security score reach compromised."""
    return any(
        w.is_security
        and not is_risk_only(w)
        and _SEVERITY_RANK[w.severity] >= _SEVERITY_RANK[Severity.MEDIUM]
        for w in warnings
    )


def calculate_security_score(warnings: list["Warning"]) -> int:
    """
    Calculate a security-specific score.

    Findings are risk class (destructive/access signals in
    ``SECURITY_RISK_ONLY_SIGNALS``) or compromise class (every other signal,
    including unknown ones). A session is escalated when it has a
    compromise-class finding at MEDIUM or above.

    Escalated: any CRITICAL finding scores 0. Otherwise each finding deducts
    its ``Severity.score_impact`` from 100; without a HIGH finding the score
    is floored at ``SECURITY_AT_RISK_FLOOR``.

    Not escalated: the same deduction, always floored at
    ``SECURITY_AT_RISK_FLOOR``. Risk-class findings alone (even CRITICAL) can
    make a session at risk, never compromised. Finding severities themselves
    are never changed.

    A PER_COMMAND_SIGNALS signal deducts once, for its worst command.

    Only LOW findings: 100, secure (board, 2026-12). They are still listed.
    Next to anything above LOW they deduct as usual.

    Returns:
        Score from 0-100 (100 = secure, 0 = compromised)
    """
    security_warnings = [w for w in warnings if w.is_security]

    if all(w.severity is Severity.LOW for w in security_warnings):  # or none
        return 100

    score = 100
    score -= _deduction(security_warnings)

    if not is_compromise_escalated(security_warnings):
        return max(SECURITY_AT_RISK_FLOOR, score)

    # Security is more strict - critical = immediate 0
    if any(w.severity == Severity.CRITICAL for w in security_warnings):
        return 0

    if not any(w.severity == Severity.HIGH for w in security_warnings):
        return max(SECURITY_AT_RISK_FLOOR, score)
    return max(0, score)
