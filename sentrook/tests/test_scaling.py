"""The scaling check in `scaling.py`. Its decisions are tested with a scripted timer, so they do not depend
on the machine; one test at the end runs real work, with the threshold far from both readings."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable

import pytest
import scaling
from scaling import DIVISORS, FLAT_LIMIT, THRESHOLD, Scaling, exponent, summarize


def _scripted(seconds: Callable[[int, int], float], **kw) -> tuple[Scaling, list[int]]:
    """A check whose `call` returns `seconds(d, n)` for the n-th timed call at divisor d (the input is the
    divisor itself), and the list of divisors in the order they were timed."""
    order: list[int] = []
    counts: dict[int, int] = {}

    def call(work, x):
        counts[x] = counts.get(x, 0) + 1
        order.append(x)
        return seconds(x, counts[x])

    kw.setdefault("min_sample_s", 0.0)
    return Scaling(call=call, **kw), order


def _check(check: Scaling, what: str = "work"):
    return check.assert_linear(lambda d: d, lambda x: None, what)


# ------------------------------------------------------------------------------------- the fit


@pytest.mark.parametrize("k", [0.5, 1.0, 1.5, 2.0, 3.0])
def test_the_fit_is_exact_on_a_power_law(k):
    seconds = [(1 / d) ** k for d in DIVISORS]
    assert math.isclose(exponent(DIVISORS, seconds), k, abs_tol=1e-9)


def test_a_constant_slowdown_does_not_change_the_fit():
    """A machine three times slower reads the same exponent."""
    fast = [0.1 / d for d in DIVISORS]
    assert math.isclose(exponent(DIVISORS, fast), exponent(DIVISORS, [3 * s for s in fast]))


def test_one_size_slowed_twice_moves_the_fit_by_at_most_a_quarter():
    linear = [0.1 / d for d in DIVISORS]
    for i in range(len(DIVISORS)):
        slowed = [s * (2 if j == i else 1) for j, s in enumerate(linear)]
        assert abs(exponent(DIVISORS, slowed) - 1.0) <= 0.25 + 1e-9


# ------------------------------------------------------------------------------- must stay silent


def test_linear_work_passes():
    check, _ = _scripted(lambda d, n: 0.2 / d)
    reading = _check(check)
    assert math.isclose(reading.exponent, 1.0) and not reading.remeasured


def test_n_log_n_work_passes():
    full = 1_000_000

    def seconds(d, n):
        size = full // d
        return 1e-7 * size * math.log(size)

    check, _ = _scripted(seconds)
    assert _check(check).exponent < 1.2


def test_a_slow_machine_running_linear_work_passes():
    check, _ = _scripted(lambda d, n: 40.0 / d)
    _check(check)


def test_a_full_size_slowed_on_the_first_pass_only_passes_after_measuring_again():
    """Another process takes the CPU during every first-pass full-size sample: the reading is over the
    threshold, the second pass is not, and the fastest of each size counts."""
    first_pass = scaling.SAMPLES

    def seconds(d, n):
        return 0.8 if d == 1 and n <= first_pass else 0.1 / d

    check, _ = _scripted(seconds)
    reading = _check(check)
    assert reading.remeasured and math.isclose(reading.exponent, 1.0)


def test_one_slow_sample_among_several_does_not_count():
    """The fastest sample of each size counts."""
    check, _ = _scripted(lambda d, n: (5.0 if n == 1 else 0.1) / d)
    assert not _check(check).remeasured


# ----------------------------------------------------------------------------------- must fire


def test_quadratic_work_fails_after_measuring_again():
    check, order = _scripted(lambda d, n: 0.5 / d**2)
    with pytest.raises(AssertionError, match=r"size\^2\.00 .*read twice.*Super-linear"):
        _check(check, "quadratic")
    assert len(order) == 2 * scaling.SAMPLES * len(DIVISORS)


def test_work_just_over_the_threshold_fails():
    k = THRESHOLD + 0.05
    check, _ = _scripted(lambda d, n: (1 / d) ** k)
    with pytest.raises(AssertionError, match="super-linear|Super-linear"):
        _check(check)


def test_quadratic_work_on_a_slow_machine_fails():
    check, _ = _scripted(lambda d, n: 30.0 / d**2)
    with pytest.raises(AssertionError, match="Super-linear"):
        _check(check)


def test_a_full_size_call_under_the_floor_fails_as_too_small():
    check, order = _scripted(lambda d, n: 0.001 / d)
    with pytest.raises(AssertionError, match="too small to show how it grows"):
        _check(check, "tiny")
    assert len(order) == scaling.SAMPLES * len(DIVISORS)  # not measured again


def test_the_failure_names_each_size_and_its_time():
    check, _ = _scripted(lambda d, n: 0.5 / d**2)
    with pytest.raises(AssertionError) as raised:
        _check(check, "quadratic")
    assert "quadratic:" in str(raised.value)
    for d in DIVISORS:
        assert f"1/{d}:" in str(raised.value)


# ------------------------------------------------------------------------------- how it measures


def test_sizes_are_timed_in_turn_so_a_slow_patch_hits_each_size():
    check, order = _scripted(lambda d, n: 0.1 / d)
    _check(check)
    assert order == list(DIVISORS) * scaling.SAMPLES


def test_a_sample_repeats_the_call_until_it_has_spent_enough():
    check, order = _scripted(lambda d, n: 0.01, min_sample_s=0.05)
    reading = _check(check)  # constant time: exponent 0, over the floor
    assert len(order) == 5 * scaling.SAMPLES * len(DIVISORS)
    assert all(math.isclose(s, 0.01) for s in reading.seconds)


def test_work_that_waits_instead_of_using_cpu_ends_each_sample_soon(monkeypatch):
    """Sleep, I/O or a child process spend no CPU here, so the CPU target is never reached: the sample
    stops on wall-clock time, and the check fails the work as too small to measure."""
    import time

    monkeypatch.setattr(scaling, "MAX_SAMPLE_WALL_S", 0.02)
    calls = []

    def call(work, x):
        calls.append(x)
        time.sleep(0.005)
        return 0.0

    with pytest.raises(AssertionError, match="too small"):
        Scaling(call=call).assert_linear(lambda d: d, lambda x: None, "sleeps")
    assert len(calls) < 20 * scaling.SAMPLES * len(DIVISORS)


def test_only_work_is_timed_and_it_is_warmed_up_first():
    built: list[int] = []
    worked: list[int] = []

    def make(d):
        built.append(d)
        return d

    def call(work, x):
        work(x)
        return 0.1 / x

    Scaling(call=call, min_sample_s=0.0).assert_linear(make, worked.append, "w")
    assert sorted(built) == sorted(DIVISORS)
    assert worked[0] == DIVISORS[0]  # the warm-up call, untimed
    assert len(worked) == 1 + scaling.SAMPLES * len(DIVISORS)


def test_the_real_timer_counts_cpu_time_not_sleep():
    """A call that only sleeps spends almost no CPU."""
    import time

    assert scaling.cpu_call(lambda _: time.sleep(0.05), None) < 0.02


def test_every_cache_on_a_text_is_cleared_between_timed_calls():
    """A function the scanner caches per text would make a repeated call a cache hit, so the check would
    not time it. Every `lru_cache` in the scanner is listed here: the text caches in `TEXT_CACHES`, the
    rest load configuration once."""
    import importlib
    import pkgutil

    import sentrook

    found = set()
    for info in pkgutil.walk_packages(sentrook.__path__, "sentrook."):
        module = importlib.import_module(info.name)
        for name, value in vars(module).items():
            if hasattr(value, "cache_clear") and getattr(value, "__module__", None) == info.name:
                found.add(f"{info.name}.{name}")
    config = {
        "sentrook.prepare.steering.load_markers",
        "sentrook.prepare.redact_shapes._cached",
        "sentrook.prepare.tlds._load",
        "sentrook.aira.exec_shape._parser",
        "sentrook.aira.lists._cached",
        "sentrook.aira.buckets._config",
        # Keyed by the host trees, home, workspace and file system, not by the text scanned.
        "sentrook.aira.detectors._tree_roots",
    }
    assert found == set(scaling.TEXT_CACHES) | config


def test_a_narrower_span_reads_only_the_sizes_it_names():
    check, order = _scripted(lambda d, n: 0.1 / d)
    reading = check.assert_linear(lambda d: d, lambda x: None, "narrow", divisors=(4, 2, 1))
    assert reading.divisors == (4, 2, 1) and set(order) == {4, 2, 1}
    assert abs(reading.exponent - 1.0) < 1e-9


# --------------------------------------------------------------------------------- capped work


def test_capped_work_passes_the_flat_check():
    check, _ = _scripted(lambda d, n: 0.1 * (1 + 0.01 * (d == 1)))
    assert abs(check.assert_flat(lambda d: d, lambda x: None, "capped").exponent) < 0.05


def test_linear_work_fails_the_flat_check_after_measuring_again():
    check, order = _scripted(lambda d, n: 0.1 / d)
    with pytest.raises(AssertionError, match="still capping the work"):
        check.assert_flat(lambda d: d, lambda x: None, "uncapped")
    assert len(order) == 2 * scaling.SAMPLES * len(DIVISORS)  # measured twice


def test_a_slow_patch_over_the_flat_limit_is_measured_again():
    """The first full-size readings are slowed; measured again, the work is flat."""
    check, order = _scripted(lambda d, n: 0.1 * (8 if d == 1 and n <= 4 else 1))
    reading = check.assert_flat(lambda d: d, lambda x: None, "noisy")
    assert reading.remeasured and reading.exponent < FLAT_LIMIT


def test_the_flat_check_fails_a_call_too_small_to_measure():
    check, _ = _scripted(lambda d, n: 1e-4)
    with pytest.raises(AssertionError, match="Enlarge the input"):
        check.assert_flat(lambda d: d, lambda x: None, "tiny")


# ------------------------------------------------------------------------------------- reports


def test_a_report_line_is_written_per_check(tmp_path, monkeypatch):
    report = tmp_path / "scaling.jsonl"
    monkeypatch.setenv(scaling.REPORT_ENV, str(report))
    check, _ = _scripted(lambda d, n: 0.1 / d)
    _check(check, "reported")
    (row,) = [json.loads(line) for line in report.read_text().splitlines()]
    assert row["what"] == "reported" and row["divisors"] == list(DIVISORS)
    assert math.isclose(row["exponent"], 1.0)
    assert "test_a_report_line_is_written_per_check" in row["test"]


def test_summarize_lists_the_highest_reading_first(tmp_path):
    report = tmp_path / "r.jsonl"
    ok = [0.01, 0.04, 0.16]
    rows = [
        {"test": "t.py::a", "what": "a", "divisors": [16, 4, 1], "seconds": ok, "exponent": 1.0},
        {"test": "t.py::a", "what": "a", "divisors": [16, 4, 1], "seconds": ok, "exponent": 1.2},
        {"test": "t.py::b", "what": "b", "divisors": [16, 4, 1], "seconds": ok, "exponent": 1.4},
        {
            "test": "t.py::c",
            "what": "c",
            "divisors": [16, 4, 1],
            "seconds": [0, 0, 1e-6],
            "exponent": 9,
        },
    ]
    report.write_text("".join(json.dumps(r) + "\n" for r in rows))
    head, *lines = summarize([str(report)]).splitlines()
    assert head.startswith("1 readings under")
    assert "t.py::b" in lines[0] and "n=2" in lines[1] and lines[1].startswith(" 1.20 max")
    assert len(lines) == 2


# ----------------------------------------------------------------------------------- routing


def test_a_test_using_the_fixture_is_marked_timing(scaling, request):
    assert request.node.get_closest_marker("timing") is not None


def test_a_test_without_it_is_not(request):
    assert request.node.get_closest_marker("timing") is None


def test_each_test_is_in_exactly_one_shard_and_the_shards_are_even():
    from conftest import in_shard

    ids = [f"sentrook/tests/test_x.py::test_{i}[case-{i % 7}]" for i in range(600)]
    for n in (1, 2, 3):
        assert all(sum(in_shard(t, i, n) for i in range(1, n + 1)) == 1 for t in ids)
    assert min(sum(in_shard(t, i, 3) for t in ids) for i in (1, 2, 3)) > 150


# ------------------------------------------------------------------------------ real work, once

_QUADRATIC = re.compile(r"QQ\w*?z")  # each start scans to the end of the run of Q


def test_real_quadratic_work_fails_and_real_linear_work_passes(scaling):
    """With the real CPU timer: both readings are far from the threshold, so a busy machine cannot move
    either across it."""
    with pytest.raises(AssertionError, match="Super-linear"):
        scaling.assert_linear(lambda d: "Q" * (8_000 // d), _QUADRATIC.search, "quadratic")
    linear = scaling.assert_linear(
        lambda d: "Q" * (16_000_000 // d), re.compile("Qz").search, "linear"
    )
    assert linear.exponent < THRESHOLD - 0.3
