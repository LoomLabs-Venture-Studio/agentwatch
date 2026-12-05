"""Corpus sizes and timing helpers shared by the Sprint 49 regex tests.

Sizes (Sprint 49 Wave B, CI time):

* FULL (AGENTWATCH_FULL_SIZE=1, or AGENTWATCH_SLOW_TESTS=1): the full-size
  corpora and every timing input at full size. CI sets it in the `full-size`
  job (.github/workflows/verify-deploy.yml), which runs every file that reads
  it. Test-only: nothing in agentwatch reads it.
* Default (both matrix legs, and a local run): the same tests on a reduced size.
  Every hand-written, adversarial and boundary case is kept; only the random
  (fuzzed / sampled) part shrinks, and timing inputs are screened at a smaller
  size, the worst of them timed at full size (see `slow_inputs`).
* SLOW (AGENTWATCH_SLOW_TESTS=1): the larger local-only runs some files have
  (minutes each).

Timing: per-pattern probes measure CPU time of this thread
(time.thread_time: neither other processes on a loaded runner nor other
threads of the test process count), best of three runs when the first one
is over the budget.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable

SLOW = os.environ.get("AGENTWATCH_SLOW_TESTS") == "1"
FULL = SLOW or os.environ.get("AGENTWATCH_FULL_SIZE") == "1"

MB = 1_000_000


def cpu(fn: Callable[[], object]) -> float:
    """CPU seconds this thread spent in fn()."""
    start = time.thread_time()
    fn()
    return time.thread_time() - start


def best_cpu(fn: Callable[[], object], budget: float, runs: int = 3) -> float:
    """CPU time of fn(): one run, or the best of *runs* when the first is over
    *budget* (a cold cache or a frequency dip only adds time). Re-running a
    run already within the budget could not change the verdict."""
    t = cpu(fn)
    for _ in range(runs - 1):
        if t <= budget:
            break
        t = min(t, cpu(fn))
    return t


# Screening (default size): every input at 1/16 of its size (64K for 1 MB)
# and at 1/64; then at full size the TOP slowest per pattern, and every input
# whose time grew more than GROWTH x from 1/64 to 1/16 (4x the input: about
# 4x when linear, 16x when quadratic). Both rules are relative, so a slower
# machine does not time more inputs. FULL: every input at full size.
TOP = 2
GROWTH = 6.0
_MIN_S = 0.002  # below this a growth ratio is timer noise


def slow_inputs(
    cases: Iterable[tuple[str, object, Callable[[int], str], Callable[[str], object]]],
    budget: float,
    size: int = MB,
) -> list[tuple[str, str, float]]:
    """(group, label, seconds) of the cases over *budget* at *size* chars.

    cases: (group, label, make(size) -> text, call(text)); a group is one
    pattern (TOP is per group). Texts are built outside the timed part.
    """
    cases = list(cases)
    slow = []
    if FULL:
        chosen = cases
    else:
        big, small = size // 16, size // 64
        by_group: dict[str, list] = {}
        for case in cases:
            group, _, make, call = case
            t_big = cpu(lambda call=call, text=make(big): call(text))
            t_small = cpu(lambda call=call, text=make(small): call(text))
            grows = t_big > _MIN_S and t_big > GROWTH * max(t_small, _MIN_S / 4)
            by_group.setdefault(group, []).append((t_big, grows, case))
        chosen = []
        for rows in by_group.values():
            rows.sort(key=lambda r: -r[0])
            chosen += [case for i, (_, grows, case) in enumerate(rows) if i < TOP or grows]
    for group, label, make, call in chosen:
        text = make(size)
        t = best_cpu(lambda call=call, text=text: call(text), budget)
        if t > budget:
            slow.append((group, label, round(t, 3)))
    return slow
