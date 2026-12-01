"""Checks that work grows linearly with its input, judged the same way on a fast laptop and a busy CI runner.

What these tests guard against is super-linear work: a regex that backtracks, a loop inside a loop. That
shows in how the time grows with the input, not in how long one run takes, so a test never compares a time
with a number. `Scaling.assert_linear(make, work)` instead:

- builds the input at 1/16, 1/4 and full size with `make(d)` (d is the divisor), outside the clock, and
  times only `work(input)`;
- measures CPU time (`time.process_time`), so the time a test worker spends waiting for a CPU on a shared
  runner does not count;
- repeats each call until a sample has spent at least MIN_SAMPLE_S of CPU, takes SAMPLES samples per size
  in turn (so a slow patch on the machine hits every size, not one), and keeps the fastest of each;
- fits the growth exponent, the slope of log(time) over log(size): about 1.0 for linear work, 1.1 for
  n log n, 2.0 for quadratic. Over a 16x span, a 2x slowdown of one size moves it by at most 0.25;
- fails above THRESHOLD, but only after measuring every size again and still reading over it: a real
  super-linear pattern grows the same way every time;
- fails a full-size call under FLOOR_S as too small to measure, rather than passing it unmeasured.

Tests get it through the `scaling` fixture (conftest.py), which also marks them `timing` so CI runs them in
the large-input job. Hangs are caught by the per-test timeout (pytest-timeout), not here.

`SENTROOK_SCALING_REPORT=<path>` appends one JSON line per check (the per-call times and the exponent) to
calibrate THRESHOLD on CI; `python sentrook/tests/scaling.py <report>...` prints the readings per test."""

from __future__ import annotations

import gc
import importlib
import json
import math
import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass

#: The sizes, as divisors of the full input: a 16x span.
DIVISORS: tuple[int, ...] = (16, 4, 1)
#: Above this growth exponent the work is super-linear. Linear work reads about 1.0, quadratic 2.0.
#: Calibrated on ten CI runners (scaling-calibration.yml) over the 675 growth checks the tests had then,
#: each read once per runner: the highest reading was 1.33 (a shape capped at a few thousand characters,
#: read across its cap), only 3 checks read over 1.3, and a check's readings spread by 0.09 at most for
#: 95% of them. Quadratic work read 2.00, and a capped quadratic shape 1.75-1.83.
THRESHOLD = 1.5
#: A sample repeats the call until it has spent this much CPU, so a small size is timed as reliably as a
#: large one.
MIN_SAMPLE_S = 0.05
#: Samples per size; the fastest counts.
SAMPLES = 3
#: A full-size call faster than this is too small for its growth to show: the test must enlarge its input.
FLOOR_S = 0.002
#: The most calls in one sample, whatever the timer says (it guards a timer that does not advance).
MAX_CALLS = 100_000
#: A sample also stops after this much wall-clock time, so work that waits (sleep, I/O, a child process)
#: instead of using this process's CPU ends its sample quickly. A loop guard only: no verdict reads it.
MAX_SAMPLE_WALL_S = 1.0
REPORT_ENV = "SENTROOK_SCALING_REPORT"
#: The scanner's results cached per text: cleared before every timed call, or a repeat call on the same
#: input would be a cache hit and the check would not time that work.
TEXT_CACHES = (
    "sentrook.prepare.code_reach.kernel_effects",
    "sentrook.prepare.code_reach.kernel_reads",
    "sentrook.prepare.code_reach.python_reach",
    "sentrook.prepare.credential_home._plain_link_hosts",
    "sentrook.prepare.credential_home._string_values",
    "sentrook.prepare.entities._segments_of",
    "sentrook.prepare.views._protected_spans",
    "sentrook.prepare.views._secret_spans",
    "sentrook.aira.detectors._short_program_name",
)

#: `sample(work, x)` returns the CPU seconds of one call of `work(x)`.
Sample = Callable[[Callable[[object], object], object], float]


def clear_text_caches() -> None:
    for path in TEXT_CACHES:
        module, name = path.rsplit(".", 1)
        getattr(importlib.import_module(module), name).cache_clear()


def cpu_call(work: Callable[[object], object], x: object) -> float:
    """One call's CPU time, with the text caches cleared and the garbage collector off, as `timeit` does:
    a full collection costs time in proportion to everything the test process holds, not to the input."""
    clear_text_caches()
    enabled = gc.isenabled()
    gc.disable()
    try:
        t0 = time.process_time()
        work(x)
        return time.process_time() - t0
    finally:
        if enabled:
            gc.enable()


def exponent(divisors: Sequence[int], seconds: Sequence[float]) -> float:
    """Least-squares slope of log(time) over log(size), where size is 1/divisor."""
    xs = [-math.log(d) for d in divisors]
    ys = [math.log(max(s, 1e-12)) for s in seconds]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / sum(
        (x - mx) ** 2 for x in xs
    )


@dataclass(frozen=True)
class Reading:
    what: str
    divisors: tuple[int, ...]
    seconds: tuple[float, ...]  # per call, the fastest sample at each size
    exponent: float
    remeasured: bool


class Scaling:
    def __init__(
        self,
        call: Sample = cpu_call,
        threshold: float = THRESHOLD,
        min_sample_s: float = MIN_SAMPLE_S,
        samples: int = SAMPLES,
        floor_s: float = FLOOR_S,
    ) -> None:
        self.call = call
        self.threshold = threshold
        self.min_sample_s = min_sample_s
        self.samples = samples
        self.floor_s = floor_s

    def _sample(self, work: Callable[[object], object], x: object) -> float:
        """The mean CPU time of one call, over as many calls as it takes to spend min_sample_s (or until
        MAX_CALLS calls or MAX_SAMPLE_WALL_S of wall-clock time)."""
        spent, calls = 0.0, 0
        stop_at = time.monotonic() + MAX_SAMPLE_WALL_S
        while calls < MAX_CALLS:
            spent += self.call(work, x)
            calls += 1
            if spent >= self.min_sample_s or time.monotonic() >= stop_at:
                break
        return spent / calls

    def _measure(
        self, work: Callable[[object], object], inputs: dict[int, object], divisors: Sequence[int]
    ) -> list[float]:
        best = [math.inf] * len(divisors)
        for _ in range(self.samples):
            for i, d in enumerate(divisors):
                best[i] = min(best[i], self._sample(work, inputs[d]))
        return best

    def read(
        self,
        make: Callable[[int], object],
        work: Callable[[object], object],
        what: str = "",
        divisors: Sequence[int] = DIVISORS,
        remeasure: bool = True,
    ) -> Reading:
        """Measures without judging (see `assert_linear`); re-measures once if the first reading is over
        the threshold and `remeasure` is set."""
        inputs = {d: make(d) for d in divisors}
        work(inputs[divisors[0]])  # warm-up: first-call setup, imports, compiled patterns
        seconds = self._measure(work, inputs, divisors)
        growth = exponent(divisors, seconds)
        remeasured = False
        if remeasure and growth > self.threshold and seconds[-1] >= self.floor_s:
            again = self._measure(work, inputs, divisors)
            seconds = [min(a, b) for a, b in zip(seconds, again, strict=True)]
            growth = exponent(divisors, seconds)
            remeasured = True
        reading = Reading(what, tuple(divisors), tuple(seconds), growth, remeasured)
        _report(reading)
        return reading

    def assert_linear(
        self,
        make: Callable[[int], object],
        work: Callable[[object], object],
        what: str = "",
    ) -> Reading:
        """`make(d)` builds the input at 1/d of its full size; `work(x)` is the code under test, the only
        part timed. Fails if the time grows faster than about linearly (see the module docstring)."""
        reading = self.read(make, work, what)
        sizes = ", ".join(
            f"1/{d}: {s * 1e3:.2f} ms"
            for d, s in zip(reading.divisors, reading.seconds, strict=True)
        )
        full = reading.seconds[-1]
        assert full >= self.floor_s, (
            f"{what}: the full-size call takes {full * 1e3:.2f} ms of CPU, under the "
            f"{self.floor_s * 1e3:g} ms floor: too small to show how it grows. Enlarge the input."
        )
        assert reading.exponent <= self.threshold, (
            f"{what}: time grows as size^{reading.exponent:.2f} (limit {self.threshold}; linear is "
            f"about 1, quadratic 2), read twice. CPU time per call: {sizes}. Super-linear work?"
        )
        return reading


def _report(reading: Reading) -> None:
    path = os.environ.get(REPORT_ENV)
    if not path:
        return
    line = {
        "test": os.environ.get("PYTEST_CURRENT_TEST", "").rsplit(" (", 1)[0],
        **asdict(reading),
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(line) + "\n")


def calibrate(run: Callable[[int], object], what: str) -> None:
    """Reads an old-style growth check's `run(d)` (the work at 1/d of its size, input building included)
    with this module's method and reports it, never failing: for choosing THRESHOLD from the existing
    tests. Uses 1/16 when `run` accepts it, else 1/4 and full size only."""
    for divisors in (DIVISORS, (4, 1)):
        try:
            Scaling().read(lambda d: d, run, what, divisors, remeasure=False)  # type: ignore[arg-type]
            return
        except Exception:  # noqa: BLE001, S112 - a run that cannot take this divisor; try the next
            continue


def summarize(paths: Sequence[str]) -> str:
    """Per test: how many readings, and the lowest, median and highest exponent, highest first. A reading
    whose full-size call is under FLOOR_S is left out, as `assert_linear` would reject it as too small."""
    by_test: dict[str, list[float]] = {}
    too_small = 0
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                row = json.loads(raw)
                if row["seconds"][-1] < FLOOR_S:
                    too_small += 1
                    continue
                what = " ".join(row["what"].split())[:60]
                key = f"{row['test']} [{what}] {'/'.join(map(str, row['divisors']))}"
                by_test.setdefault(key, []).append(row["exponent"])
    lines = [f"{too_small} readings under the {FLOOR_S * 1e3:g} ms floor left out"]
    for key, values in sorted(by_test.items(), key=lambda kv: -max(kv[1])):
        values.sort()
        lines.append(
            f"{max(values):5.2f} max  {values[len(values) // 2]:5.2f} median  "
            f"{min(values):5.2f} min  n={len(values):<3} {key}"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    print(summarize(sys.argv[1:]))
