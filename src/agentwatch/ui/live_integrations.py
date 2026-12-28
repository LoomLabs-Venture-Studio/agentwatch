"""Shared live-TUI wiring for `--siem-log` export and `--llm` Tier-2 triage.

`AgentWatchApp` (`ui/app.py`, single-agent) and `MultiAgentWatchApp`
(`ui/multi_app.py`, one of these per tracked agent) both re-run the
detectors on a 1s `set_interval` render tick (the multi-agent dashboard via
`SessionScan.warnings()`, which also keeps security findings for the whole
session). `Warning` is a plain `@dataclass` (`detectors/base.py`) freshly
constructed by whichever health detector fires on *every* check, and by
`check_all()` (`detectors/registry.py`) --
there is no persisted object identity to key off of tick-over-tick, so a
still-open issue is a brand new `Warning` instance every second.

That has two consequences this module exists to handle:

1. **SIEM export** must not re-append the same still-open warning every
   tick (log spam, and not how a real event stream behaves -- a
   still-open event is logged once, and again only if its severity rises,
   not re-emitted every second). We need a content-based "have I already
   exported this" key.
2. **Tier-2 LLM assessment** (`llm.py`'s `OllamaAnalyzer.assess_warning`)
   is a real local HTTP round-trip. Calling it once per still-open warning
   per second would hammer the local Ollama daemon continuously and, if
   ever called synchronously, stall the render loop. It needs both a
   coarser cadence than 1s and to run off the render path.

`warning_dedup_key()` is the content-based identity substitute. It
deliberately does NOT use `warning.message`: several detectors embed a
live counter directly in the message (e.g. `errors.py`'s "Error spiral: 4
consecutive failures" -> "5 consecutive failures" as more turns arrive),
which would change every tick and defeat dedup entirely. Instead it keys
on `signal` plus whichever "identity-ish" detail fields are present
(file/path/error-class/...), mirroring the dedup key `ui/app.py`'s
`_fire_secret_alerts` already uses for its secret-leak toast
notifications -- this module generalizes that same pattern rather than
inventing a new one.
"""

from __future__ import annotations

# Bound as a private module-level name (not `import time` + `time.monotonic()`)
# specifically so tests can `monkeypatch.setattr(module, "_monotonic", fake)`
# to control the throttle clock deterministically -- patching `time.monotonic`
# itself would mutate the actual shared stdlib `time` module for the whole
# process, including asyncio's/Textual's own internal scheduling, which
# hangs the event loop rather than just faking this module's clock.
from time import monotonic as _monotonic
from typing import TYPE_CHECKING

from agentwatch.alerts import _RANK
from agentwatch.detectors.base import warning_dedup_key  # noqa: F401 (re-export)
from agentwatch.llm import MAX_WARNINGS_TO_ASSESS, LlmUnavailableError, OllamaAnalyzer
from agentwatch.siem import SiemExportError, SiemLogger

if TYPE_CHECKING:
    from pathlib import Path

    from agentwatch.detectors.base import Warning
    from agentwatch.parser.models import ActionBuffer

# A local Ollama chat call per warning is a real HTTP round-trip (typically
# well over a second for a small model). Running that on the 1s
# health-refresh tick would hammer the daemon continuously for as long as
# a warning stays open, and would visibly stall the UI if it were ever run
# synchronously on the render path (it isn't -- see LiveLlmAssessor.run_batch,
# always invoked via asyncio.to_thread from a Textual worker). 30s is a
# materially coarser cadence than the 1s render tick while still refreshing
# several times over a typical multi-minute agent session.
LLM_ASSESSMENT_INTERVAL_SECONDS = 30.0


class LiveSiemExporter:
    """Appends only newly-seen warnings (by `warning_dedup_key`) to a SIEM
    JSON-lines log across repeated `export_new()` calls -- one export per
    distinct finding, plus one each time its severity rises above the highest
    already exported (like `Alerter`'s headless lines), not a re-dump on every
    tick. A finding that clears and comes back no worse is not exported again.
    One whose write failed doesn't count as exported: while it is still open,
    it is tried again, at its severity then (`export_new()` when the session
    is rescored, `retry()` on the ticks when it is not).

    One instance per agent being watched (a single `AgentWatchApp` owns
    one; a `MultiAgentWatchApp` owns one per tracked agent, so each
    agent's findings export independently under its own identity).
    """

    def __init__(
        self,
        path: "Path",
        *,
        agent_type: str | None = None,
        source_log: str | None = None,
    ) -> None:
        self._path = path
        self._agent_type = agent_type
        self._source_log = source_log
        self._logger: SiemLogger | None = None
        self._exported: dict[str, int] = {}  # key -> highest severity rank exported
        self._unwritten: list["Warning"] = []  # still to write, as last scored
        self._session_id: str | None = None
        self._error_notified = False

    def _to_write(self, warnings: list["Warning"]) -> list["Warning"]:
        return [
            w for w in warnings
            if _RANK[w.severity] > self._exported.get(warning_dedup_key(w), -1)
        ]

    def retry(self) -> None:
        """Try again what the last `export_new()` could not write (its error
        was already returned). Free when there is nothing."""
        if self._unwritten:
            self.export_new(self._unwritten, session_id=self._session_id)

    def export_new(
        self, warnings: list["Warning"], *, session_id: str | None = None
    ) -> str | None:
        """Append the warnings in *warnings* that are new or got worse.

        Returns an error message the FIRST time export fails (bad path,
        missing `siem` extra, ...) so the caller can surface exactly one
        notification; returns `None` on success and on every subsequent
        failure after the first (already surfaced -- must not spam a
        notification every tick for a persistently broken path).
        """
        new_warnings = self._unwritten = self._to_write(warnings)
        self._session_id = session_id
        if not new_warnings:
            return None
        failed: Exception | None = None
        try:
            if self._logger is None:
                self._logger = SiemLogger(
                    self._path,
                    agent_type=self._agent_type,
                    session_id=session_id,
                    source_log=self._source_log,
                    wait=False,
                )
            for w in new_warnings:
                error = self._logger.log_warning(w)
                if error is not None:  # not recorded: tried again next tick
                    failed = failed or error
                    if isinstance(error, OSError):
                        break  # the log is broken, so the rest would fail too
                    continue  # only this line (it can't be formatted)
                key = warning_dedup_key(w)
                self._exported[key] = max(_RANK[w.severity], self._exported.get(key, -1))
        except (SiemExportError, OSError) as exc:
            failed = exc
        self._unwritten = self._to_write(new_warnings) if failed else []
        if failed is None or self._error_notified:
            return None
        self._error_notified = True
        return getattr(failed, "strerror", None) or str(failed) or type(failed).__name__

    def close(self) -> None:
        if self._logger is not None:
            self._logger.close()


class LiveLlmAssessor:
    """Throttled, worker-friendly Tier-2 triage for one agent's warning
    stream, plus the session-level Tier-2 goal-alignment advisory
    (`llm.py`'s `assess_goal_alignment()`, Sprint 15).

    Split into a cheap render-tick half (`due()` / `new_warnings()` /
    `stamp()` for per-warning triage; `goal_alignment_due()` /
    `stamp_goal_alignment()` for the advisory -- both safe to call every 1s
    tick) and a blocking half (`run_batch()` / `run_goal_alignment()`, meant
    to be called via `asyncio.to_thread` from a Textual `run_worker` so the
    real Ollama HTTP round-trips never run on the render path).

    Per-warning triage and goal-alignment share one `OllamaAnalyzer`
    instance and one `_available`/`_unavailable_notified` pair -- both talk
    to the same local Ollama daemon, so establishing availability once and
    surfacing exactly one "Ollama unavailable" notification for the whole
    assessor (not one per feature) matches `cli.py`'s own precedent of
    reusing a single already-`check_available()`-gated analyzer across
    `_run_llm_assessment` and `_run_goal_alignment` instead of re-checking
    a second time.

    Goal alignment deliberately does NOT reuse `warning_dedup_key()` /
    `new_warnings()` / `_assessed_keys` -- that machinery exists because
    per-warning triage has multiple, individually-identified findings that
    can each go stale independently. Goal alignment is a single
    session-level judgment ("does the whole buffer still look aligned with
    the stated task") -- there is exactly one result at a time, not a set
    of them, so it needs its own throttle timer (`_last_goal_run`,
    `goal_alignment_due()`) and its own single cached result
    (`_goal_alignment_result`), not a dedup set. It reuses the *dispatch*
    mechanism (asyncio.to_thread from a run_worker, throttled at the same
    `LLM_ASSESSMENT_INTERVAL_SECONDS` cadence) but not the *dedup* one --
    forcing dedup-by-key onto a single-result advisory would be dead
    machinery, not reuse.
    """

    def __init__(self, model: str) -> None:
        self._model = model
        self._analyzer: OllamaAnalyzer | None = None
        self._available: bool | None = None
        self._assessed_keys: set[str] = set()
        self._assessments: dict[str, dict] = {}
        # Negative offset so the very first render tick after mount is
        # already eligible, instead of waiting a full interval before the
        # first Tier-2 attempt.
        self._last_run: float = -LLM_ASSESSMENT_INTERVAL_SECONDS
        self._unavailable_notified = False
        self._running = False

        # Goal-alignment advisory state -- independent throttle clock and
        # in-flight flag from per-warning triage above (see class
        # docstring): a slow triage batch must not block the next
        # goal-alignment tick from becoming due, and vice versa.
        self._last_goal_run: float = -LLM_ASSESSMENT_INTERVAL_SECONDS
        self._goal_running = False
        # The single cached advisory (`GoalAlignmentAssessment.to_dict()`),
        # re-shown on every render between dispatches. `None` covers both
        # "never run yet" and "last run found no stated task" -- both
        # render as "show nothing", which is the documented, honest
        # behavior (see `stamp_goal_alignment()`).
        self._goal_alignment_result: dict | None = None

    def due(self, now: float | None = None) -> bool:
        """Whether a new assessment batch should be dispatched now.

        `False` once Ollama has been confirmed unavailable (no point
        retrying every interval and re-hammering a daemon that isn't
        there) or while a previous batch is still in flight (throttle is
        about dispatch cadence, not about racing two batches at once)."""
        if self._available is False or self._running:
            return False
        now = _monotonic() if now is None else now
        return (now - self._last_run) >= LLM_ASSESSMENT_INTERVAL_SECONDS

    def new_warnings(self, warnings: list["Warning"]) -> list["Warning"]:
        """Warnings from *warnings* not yet assessed (by dedup key)."""
        return [w for w in warnings if warning_dedup_key(w) not in self._assessed_keys]

    def mark_run(self, now: float | None = None) -> None:
        """Record that a batch was just dispatched, resetting the throttle
        window. Called at dispatch time (not completion time) so a slow
        batch doesn't cause back-to-back dispatches once it finishes."""
        self._last_run = _monotonic() if now is None else now

    def stamp(self, warnings: list["Warning"]) -> None:
        """Attach any previously-cached assessment back onto this tick's
        freshly-constructed `Warning` objects (which don't persist
        identity across ticks) so an already-assessed finding keeps
        showing its Tier-2 verdict on every subsequent render."""
        for w in warnings:
            cached = self._assessments.get(warning_dedup_key(w))
            if cached is not None:
                w.details["llm_assessment"] = cached

    def _ensure_analyzer(self) -> str | None:
        """Establish `self._analyzer`/`self._available` once, shared by
        `run_batch()` and `run_goal_alignment()` (both talk to the same
        local Ollama daemon -- see class docstring on why they share one
        analyzer/availability pair instead of each re-checking).

        Returns an unavailable-error message the FIRST time Ollama can't be
        reached (so the caller can surface exactly one notification for the
        whole assessor, not one per feature), `None` otherwise -- including
        on every later call after already-notified, so an Ollama-down
        daemon doesn't spam a notification every 30s from either feature.
        Callers must only treat a non-`None` return as "surface this," and
        must still check `self._available` before doing assessment work
        (a `None` return doesn't by itself mean "available," it can also
        mean "already established, or already notified").
        """
        if self._analyzer is not None:
            return None
        try:
            analyzer = OllamaAnalyzer(model=self._model)
            analyzer.check_available()
        except LlmUnavailableError as exc:
            self._available = False
            if self._unavailable_notified:
                return None
            self._unavailable_notified = True
            return str(exc)
        self._analyzer = analyzer
        self._available = True
        return None

    def run_batch(self, warnings: list["Warning"]) -> str | None:
        """Blocking -- call via `asyncio.to_thread`, never directly on the
        event loop / render path.

        Establishes Ollama availability once (cached thereafter) and
        assesses up to `MAX_WARNINGS_TO_ASSESS` of *warnings*. Returns an
        unavailable-error message the FIRST time Ollama can't be reached
        (so the caller can surface exactly one notification), `None`
        otherwise -- including on every later call after already-notified,
        so an Ollama-down daemon doesn't spam a notification every 30s.
        """
        self._running = True
        try:
            error = self._ensure_analyzer()
            if self._available is False:
                return error
            assert self._analyzer is not None

            assessed = 0
            for w in warnings:
                if assessed >= MAX_WARNINGS_TO_ASSESS:
                    break
                key = warning_dedup_key(w)
                if key in self._assessed_keys:
                    continue
                try:
                    assessment = self._analyzer.assess_warning(w)
                except Exception:
                    continue
                self._assessments[key] = assessment.to_dict()
                self._assessed_keys.add(key)
                assessed += 1
            return None
        finally:
            self._running = False

    def goal_alignment_due(self, now: float | None = None) -> bool:
        """Whether a new goal-alignment assessment should be dispatched
        now. Independent throttle window from `due()`'s per-warning triage
        cadence (see class docstring) -- a session-level goal-alignment
        check is one result, not a set of per-warning ones competing for
        the same dispatch slot, so it gets its own clock. Same
        False-when-unavailable/in-flight rules as `due()`, reusing the
        shared `_available` gate rather than re-checking it."""
        if self._available is False or self._goal_running:
            return False
        now = _monotonic() if now is None else now
        return (now - self._last_goal_run) >= LLM_ASSESSMENT_INTERVAL_SECONDS

    def mark_goal_run(self, now: float | None = None) -> None:
        """Record that a goal-alignment batch was just dispatched,
        resetting its throttle window. Mirrors `mark_run()`'s
        dispatch-time-not-completion-time timing for the same reason."""
        self._last_goal_run = _monotonic() if now is None else now

    def stamp_goal_alignment(self) -> dict | None:
        """The cached goal-alignment advisory (`GoalAlignmentAssessment.
        to_dict()`), if any, for this tick's render.

        Unlike per-warning `stamp()`, there's nothing to "re-attach" onto a
        fresh object -- goal alignment isn't a `Warning`, it's a single
        session-level judgment -- so the caller just reads this back
        directly every tick between dispatches. Returns `None` both when no
        assessment has completed yet and when the last one found no stated
        task to compare against (`assess_goal_alignment()`'s own honest
        "nothing to assess" case) -- both render as "show nothing," per
        this feature's documented silence-is-honest behavior.
        """
        return self._goal_alignment_result

    def run_goal_alignment(self, buffer: "ActionBuffer") -> str | None:
        """Blocking -- call via `asyncio.to_thread`, never directly on the
        event loop / render path.

        Establishes Ollama availability once (shared with `run_batch()` via
        `_ensure_analyzer()`) and runs exactly one `assess_goal_alignment()`
        call against *buffer*, caching the result for `stamp_goal_
        alignment()`. Returns an unavailable-error message the FIRST time
        Ollama can't be reached, `None` otherwise -- same one-notification
        contract as `run_batch()`, and shared state means if triage already
        surfaced the unavailable notification, this won't surface a second
        one for the same daemon-down condition.

        A failed or "nothing to assess" call leaves/sets `_goal_alignment_
        result` to `None` rather than raising -- advisory-only, never
        allowed to be more disruptive than a per-warning triage failure.
        """
        self._goal_running = True
        try:
            error = self._ensure_analyzer()
            if self._available is False:
                return error
            assert self._analyzer is not None

            try:
                assessment = self._analyzer.assess_goal_alignment(buffer)
            except Exception:
                return None
            self._goal_alignment_result = assessment.to_dict() if assessment is not None else None
            return None
        finally:
            self._goal_running = False
