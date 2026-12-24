"""The lowest health score a session reached, for `agentwatch check`.

Health detectors look at a window of recent actions and `check` runs them once,
at the end of the log, so a loop in the middle of a session that then ended
cleanly leaves no trace. `WorstStretch.watch()` wraps the action stream on its
way into the scan and scores the buffer every few actions with the same
detectors and `calculate_health`; `result()` is the worst of those samples and
the final score. It uses its own detector instances and a read-only view of
the buffer, so the final warnings, score and exit code cannot change.
"""

from __future__ import annotations

from datetime import timezone
from operator import attrgetter
from typing import TYPE_CHECKING, Any

from agentwatch.detectors.base import Severity
from agentwatch.detectors.registry import DetectorRegistry, create_registry
from agentwatch.parser.models import ActionBuffer, is_usage_record

from .score import STATUS_THRESHOLDS, HealthReport, _score_to_status, calculate_health

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from agentwatch.detectors.base import Warning
    from agentwatch.parser.models import Action

# Actions between samples. Six identical calls in a row, then other work, keep
# `loop` HIGH for only 5 tool calls, so 5 or more can step over a short loop.
SAMPLE_EVERY = 4
# The interval also never drops below 1/MAX_DENSITY of the log so far: past
# 40,000 actions it grows with the log, so the number of samples grows only
# with the logarithm of its length.
MAX_DENSITY = 10_000
# These look back 50 actions or more, so their answer changes slowly, and
# test_tampering costs more than all the others together. They run every
# SLOW_EVERY actions (a problem only they see, gone sooner, can be missed),
# and whenever the others (with their last answer) would set a new worst
# score: a recorded score always comes from every detector.
SLOW_DETECTORS = ("test_tampering", "context_rot", "rediscovery")
SLOW_EVERY = 25
# error_spiral (3 failures in a row) ends at the next success, so a new streak
# is sampled at once, at most this many times per log.
STREAK = 3
MAX_STREAK_SAMPLES = 2_000

_MESSAGE_LIMIT = 200
_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
_BAD = ("high", "critical")
_ERROR_MERGED = attrgetter("error_merged")


class _View(ActionBuffer):
    """A read-only copy of a buffer at one moment. The detectors ask for its
    lengths and last actions many times per pass: computed once here."""

    prices_findings = False  # a sample keeps no spend, and pricing it is half the work

    def __init__(self, buffer: ActionBuffer) -> None:
        # `stats` merges the results that landed since the last add. The next
        # add would do the same first, so the buffer is as the scan expects.
        stats = buffer.stats
        self.__dict__.update(buffer.__dict__)
        self._stats = stats
        self.actions = list(buffer.actions)
        self._activity = (
            [a for a in self.actions if not is_usage_record(a)]
            if stats.usage_records else self.actions
        )
        self._history_len = len(self.actions) + list(map(_ERROR_MERGED, self.actions)).count(True)

    def _sync_results(self) -> None:
        pass  # done on the real buffer in __init__

    @property
    def history_len(self) -> int:
        return self._history_len

    @property
    def activity_len(self) -> int:
        return len(self._activity)

    @property
    def activity_history_len(self) -> int:
        return self._history_len - (len(self.actions) - len(self._activity))

    def last(self, n: int, *, activity: bool = False) -> list[Action]:
        source = self._activity if activity else self.actions
        return source[-n:] if n > 0 else []

    def first(self, n: int, *, activity: bool = False) -> list[Action]:
        return (self._activity if activity else self.actions)[:n]


def _rank(score: int, warnings: Iterable[Warning]) -> tuple[int, int]:
    """Lower is worse: the score, then the worst severity behind it."""
    return score, -max((_RANK[w.severity] for w in warnings), default=0)


class WorstStretch:
    """Samples one session; see the module docstring."""

    def __init__(self, sample_every: int = SAMPLE_EVERY) -> None:
        self.samples = 0
        self._every = sample_every
        self._fast = create_registry(mode="health")
        self._slow = DetectorRegistry(include_health=False)
        for name in SLOW_DETECTORS:
            detector = self._fast.get_detector(name)
            if detector is not None:
                self._fast.remove_detector(name)
                self._slow.add_detector(detector)
        self._slow_last: list[Warning] = []
        self._slow_at = 0
        self._seen = self._sampled_at = 0
        self._in_streak = False
        self._streak_samples = 0
        self._scores: dict[tuple, int] = {}
        self._best: tuple[int, int] = (100, 0)
        self._record: dict[str, Any] | None = None

    def watch(self, actions: Iterable[Action], buffer: ActionBuffer) -> Iterator[Action]:
        """Yield *actions* unchanged. The caller adds each to *buffer* before
        asking for the next, so a sample is taken just before an add: by then
        the parser has merged the results of the calls already there."""
        for action in actions:
            if self._due(buffer):
                self._sample(buffer)
            yield action
            self._seen += 1

    def _due(self, buffer: ActionBuffer) -> bool:
        streak = self._new_streak(buffer)
        if self._seen - self._sampled_at >= max(self._every, self._seen // MAX_DENSITY):
            return True
        if streak and self._streak_samples < MAX_STREAK_SAMPLES:
            self._streak_samples += 1
            return True
        return False

    def _new_streak(self, buffer: ActionBuffer) -> bool:
        """The last STREAK actions all failed, and had not at the last call."""
        if not buffer.actions:
            return False
        newest = buffer.actions[-1]
        was = self._in_streak
        if newest.success and not is_usage_record(newest):
            self._in_streak = False
        else:
            recent = buffer.last(STREAK, activity=True)
            self._in_streak = len(recent) == STREAK and not any(a.success for a in recent)
        return self._in_streak and not was

    def _sample(self, buffer: ActionBuffer) -> None:
        self.samples += 1
        self._sampled_at = self._seen
        view = _View(buffer)
        fast = self._fast.check_health(view)
        if self._seen - self._slow_at < SLOW_EVERY and not self._is_worse(
                fast + self._slow_last):
            return
        self._slow_at = self._seen
        self._slow_last = self._slow.check_health(view)
        warnings = fast + self._slow_last
        if self._is_worse(warnings):
            score = self._score(warnings)
            self._best = _rank(score, warnings)
            self._record = _record(score, warnings, view)

    def _score(self, warnings: list[Warning]) -> int:
        """`calculate_health`'s score, which depends only on each finding's
        category and severity: few combinations, so each is computed once."""
        key = tuple((w.category, w.severity) for w in warnings)
        if key not in self._scores:
            self._scores[key] = calculate_health(warnings).overall_score
        return self._scores[key]

    def _is_worse(self, warnings: list[Warning]) -> bool:
        return bool(warnings) and _rank(self._score(warnings), warnings) < self._best

    def result(self, final: HealthReport, buffer: ActionBuffer) -> dict[str, Any]:
        """`check --json`'s `worst_stretch`. *final* is the end-of-session
        health report (health categories only). On a tie the end wins, then
        the earliest sample, so a session that was never worse than at its end
        reports the end: that score, the last action, the final signals."""
        ending = final.health_warnings
        if self._record is None or _rank(final.overall_score, ending) <= self._best:
            record = _record(final.overall_score, ending, buffer)
        else:
            record = self._record
        # The label depends on the theme, so it is looked up last.
        return {"score": record["score"], "status": _score_to_status(record["score"]), **record}


def _record(score: int, warnings: list[Warning], buffer: ActionBuffer) -> dict[str, Any]:
    # Imported here: the security detectors import the parser package.
    from agentwatch.detectors.security.secret_scanner import one_line

    when = next((a.timestamp for a in reversed(buffer.actions) if a.timestamp), None)
    if when is not None:
        try:
            when = (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).astimezone(
                timezone.utc)
        except OverflowError:  # year 1 or 9999 with an offset
            when = None
    return {
        "score": score,
        "action": buffer.stats.activity_count,
        "timestamp": when.isoformat() if when else None,
        # Plain data, not Warnings: those hold on to the actions they cover.
        "signals": [
            {"signal": w.signal, "severity": w.severity.value,
             "message": one_line(w.message, _MESSAGE_LIMIT)}
            for w in sorted(warnings, key=lambda w: -_RANK[w.severity])
        ],
    }


def _tier(score: int) -> int:
    return sum(score < t for t in STATUS_THRESHOLDS)


def tells_more(worst: dict[str, Any], final: HealthReport) -> bool:
    """The worst stretch says something the end score does not: a high or
    critical signal that is not among the final warnings, or a worse status."""
    ending = {w.signal for w in final.health_warnings}
    return _tier(worst["score"]) > _tier(final.overall_score) or any(
        s["severity"] in _BAD and s["signal"] not in ending for s in worst["signals"])
