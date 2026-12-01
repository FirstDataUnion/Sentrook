"""A scan answers well inside the plugins' 30 s probe timeout.

The one test in the suite that compares a measured time with a number, because the number is a promise:
the largest call the bounds let through, scanned once, takes under half the probe timeout. It counts the
scan's CPU time, so a busy runner's waits for a CPU do not count, and a CI runner (about two and a half
times slower than a laptop) still has room. Whether any one piece of the scan grows faster than linearly
is the growth checks' job (scaling.py), not this test's.
"""

from __future__ import annotations

import json
import time

from test_large_calls import not_bounded, scan
from test_long_option_runs import LONG

from sentrook.planir.bounds import MAX_CALL_CHARS

#: Half the 30 s probe timeout, in CPU seconds.
PROMISE_CPU_S = 15.0
#: The slowest of the long calls within the bounds when this was written (about 2 s of CPU on a laptop).
SLOWEST = "unparsed: many open substitutions"


def test_the_largest_call_the_bounds_allow_scans_well_inside_the_probe_timeout():
    raw = dict(LONG)[SLOWEST]()
    assert len(json.dumps(raw["pending_call"]["arguments"])) < MAX_CALL_CHARS
    start = time.process_time()
    res = scan(raw)
    spent = time.process_time() - start
    not_bounded(res)
    assert spent < PROMISE_CPU_S, f"{spent:.1f} s of CPU for one scan"
