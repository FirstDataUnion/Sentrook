"""No test compares a measured time with a number: that measures the machine, and fails on a slow CI runner.
A test that guards against super-linear work uses the `scaling` fixture (scaling.py); a hang is the
per-test timeout's job.

The tests written before that rule are counted per file in BASELINE. A file over its count fails (a new
time assert, or a new call of the old wall-clock helpers); a file under it fails too, until its count here
is lowered, so the list only shrinks."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCANNED = (
    ROOT / "sentrook" / "tests",
    ROOT / "integrations" / "hermes" / "plugin" / "tests",
    ROOT / "integrations" / "openclaw" / "plugin",
)
#: The helpers themselves, and this file.
SKIPPED = {
    "linear_time.py",
    "test_linear_time.py",
    "scaling.py",
    "test_scaling.py",
    Path(__file__).name,
}

_TIMER = (
    r"(?:perf_counter|perf_counter_ns|monotonic|monotonic_ns|process_time|performance\.now|Date\.now|"
    r"hrtime\.bigint)\(\)"
)
_NAME = r"(?:\w*elapsed\w*|\w*spent\w*|took\w*|duration\w*|per_call_\w+)"
_SHORT = r"(?:dt|ms|secs?|seconds)"
#: Only a line that asserts counts: a deadline in a polling loop (`while monotonic() - t0 < 5`) is not a
#: time assert.
_ASSERTS = re.compile(r"\bassert|\bexpect\(")

PATTERNS = {
    # A timer read minus a start, compared or handed to a comparing assert:
    # `perf_counter() - t0 < 2.0`, `(monotonic() - t0) < 2`, `assertLess(perf_counter() - t0, 2)`,
    # `expect(performance.now() - t0).toBeLessThan(2000)`.
    "time delta compared": re.compile(
        _TIMER + r"\s*-\s*[\w.\[\]]+\s*(?:\)\s*)?(?:<|>|,|\.toBe(?:Less|Greater)Than)"
    ),
    # A measured time held in a variable, compared: `assert spent < 1.0`, `assert 2.0 > elapsed`,
    # `assertLess(elapsed, 2)`, `expect(took).toBeLessThan(5)`, `assert dt < 1`, `assert.ok(ms < 2000)`.
    "measured time compared": re.compile(
        rf"\b{_NAME}(?:\[\d+\])?\s*[<>]"
        rf"|[<>]=?\s*{_NAME}\b"
        rf"|\bassert(?:Less|Greater)\w*\(\s*{_NAME}\b"
        rf"|\bexpect\(\s*{_NAME}\s*\)\s*\.toBe(?:Less|Greater)Than"
        rf"|\b{_SHORT}\s*<=?\s*\d"
        rf"|\d\s*>=?\s*{_SHORT}\b"
    ),
    # The old wall-clock growth helpers, Python and the OpenClaw plugin's copies.
    "old growth helper": re.compile(
        r"(?<![.\w])(?:assert_linear|assert_fast_or_linear|scan_fast|_floor_linear|assertLinear)\("
    ),
}
#: The old helpers count wherever they are called; the comparisons only on a line that asserts.
_ANY_LINE = {"old growth helper"}

BASELINE: dict[str, int] = {
    "integrations/hermes/plugin/tests/test_grants.py": 1,
    "integrations/hermes/plugin/tests/test_hold.py": 1,
    "integrations/hermes/plugin/tests/test_redact_cues.py": 1,
    "integrations/hermes/plugin/tests/test_redact_quoted.py": 1,
    "integrations/hermes/plugin/tests/test_redact_trailing.py": 1,
    "integrations/hermes/plugin/tests/test_redact_value_boundaries.py": 2,
    "integrations/hermes/plugin/tests/test_units.py": 1,
    "integrations/openclaw/plugin/backgroundSave.test.ts": 1,
    "integrations/openclaw/plugin/grants.test.ts": 3,
    "integrations/openclaw/plugin/redact.test.ts": 7,
    "sentrook/tests/test_aira_exec_shape.py": 1,
    "sentrook/tests/test_approval_file_writes_unparsed.py": 5,
    "sentrook/tests/test_approval_loosening.py": 1,
    "sentrook/tests/test_approval_loosening_probes.py": 4,
    "sentrook/tests/test_code_kernel_processes.py": 1,
    "sentrook/tests/test_code_literal_urls.py": 2,
    "sentrook/tests/test_code_local_doc_writes.py": 3,
    "sentrook/tests/test_code_url_prefix.py": 4,
    "sentrook/tests/test_grants.py": 1,
    "sentrook/tests/test_guardrail_unparsed.py": 1,
    "sentrook/tests/test_key_home_read.py": 2,
    "sentrook/tests/test_large_calls.py": 17,
    "sentrook/tests/test_long_option_runs.py": 7,
    "sentrook/tests/test_output_only_read.py": 2,
    "sentrook/tests/test_prepare.py": 1,
    "sentrook/tests/test_prepare_long_option_runs.py": 2,
    "sentrook/tests/test_redact.py": 5,
    "sentrook/tests/test_redact_shapes.py": 2,
    "sentrook/tests/test_secret_like.py": 1,
    "sentrook/tests/test_self_edit_save.py": 3,
    "sentrook/tests/test_slow_shapes.py": 4,
}


def _test_files():
    for top in SCANNED:
        for path in sorted(top.rglob("*")):
            if "node_modules" in path.parts or path.name in SKIPPED or not path.is_file():
                continue
            if path.suffix == ".py" or path.name.endswith(".test.ts"):
                yield path


def find(text: str) -> list[tuple[int, str]]:
    """(line number, kind) of each time assert in `text`, one per line."""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        asserts = bool(_ASSERTS.search(line))
        for kind, pattern in PATTERNS.items():
            if (asserts or kind in _ANY_LINE) and pattern.search(line):
                hits.append((number, kind))
                break
    return hits


def check(counts: dict[str, list[tuple[int, str]]], baseline: dict[str, int]) -> None:
    over = {
        f: [f"line {n}: {k}" for n, k in hits]
        for f, hits in counts.items()
        if len(hits) > baseline.get(f, 0)
    }
    assert not over, (
        "A test compares a measured time with a number, or calls an old wall-clock helper. Use the "
        f"`scaling` fixture (sentrook/tests/scaling.py) instead: {over}"
    )
    under = {
        f: (n, len(counts.get(f, []))) for f, n in baseline.items() if len(counts.get(f, [])) < n
    }
    assert not under, (
        f"Fewer time asserts than BASELINE says; lower these counts (was, now): {under}"
    )


def test_no_new_time_asserts_and_the_baseline_only_shrinks():
    counts: dict[str, list[tuple[int, str]]] = {}
    for path in _test_files():
        hits = find(path.read_text(encoding="utf-8"))
        if hits:
            counts[path.relative_to(ROOT).as_posix()] = hits
    check(counts, BASELINE)


def test_a_new_assert_in_a_listed_or_new_file_fails_and_a_removed_one_asks_for_a_lower_count():
    hit = [(3, "time delta compared")]
    check({"a.py": hit}, {"a.py": 1})
    with pytest.raises(AssertionError, match=r"Use the `scaling` fixture.*a\.py.*line 3"):
        check({"a.py": hit * 2}, {"a.py": 1})
    with pytest.raises(AssertionError, match="new.py"):
        check({"new.py": hit}, {})
    with pytest.raises(AssertionError, match=r"lower these counts.*'a\.py': \(2, 1\)"):
        check({"a.py": hit}, {"a.py": 2})


def test_the_patterns_catch_each_shape():
    must_fire = [
        "assert time.perf_counter() - t0 < 2.0",
        "assert time.monotonic() - start < limit",
        "assert.ok(performance.now() - t0 < 2000, 'linear');",
        "assert spent < 0.3 + FAST / 2",
        "assert result == 'quiet' and spent < 1.0",
        "assert per_call_us < 3000",
        "assert elapsed <= 5",
        "assert_fast_or_linear(spent, 2.0, run, what)",
        "    assert_linear(lambda d: run(d), 'x', bound=2.0)",
        "const [, full] = assertLinear((d) => work(d), 'x');",
        "res = scan_fast(build, 'what')",
        "assert (time.perf_counter() - t0) < 2.0",
        "assert elapsed_ms < 100",
        "dt = time.perf_counter() - t0; assert dt < 1",
        "assert elapsed < LIMIT",
        "assert 2.0 > elapsed",
        "self.assertLess(elapsed, 2.0)",
        "self.assertLess(time.monotonic() - t0, 2.0)",
        "assert.ok(ms < 2000);",
        "expect(performance.now() - t0).toBeLessThan(2000);",
        "expect(took).toBeLessThan(5000);",
    ]
    for line in must_fire:
        assert find(line) == [(1, find(line)[0][1])], line


def test_the_patterns_leave_the_rest_alone():
    must_stay_silent = [
        "deadline = time.monotonic() + 5",
        "while time.monotonic() < deadline:",
        "spent[0] += time.perf_counter() - start",
        "scaling.assert_linear(make, work, 'redaction')",
        "reading = self.assert_linear(make, work)",
        "assert len(spent) < 3 and took_over",
        "assert duration_label == 'slow'",
        "if elapsed_ms_text:",
        "while time.monotonic() - start < 5:",
        "if (performance.now() - t0 > 100) break;",
        "assert len(items) < 3",
        "assert durations == sorted(durations)",
    ]
    for line in must_stay_silent:
        assert not find(line), line
