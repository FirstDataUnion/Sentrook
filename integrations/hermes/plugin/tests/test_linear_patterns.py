"""Patterns rewritten to match in linear time give the same answers as the forms they replace, checked against those
forms on random inputs built from the characters that matter, and take linear time on the input that was slow. The
OpenClaw plugin has the same patterns (its `linearPatterns.test.ts`), where a static check also covers them."""

from __future__ import annotations

import random
import re

from plugin import redact
from plugin.redact import Redactor


def _texts(seed: int, parts: list[str], n: int = 4000, most: int = 10) -> list[str]:
    rng = random.Random(seed)
    return ["".join(rng.choice(parts) for _ in range(rng.randint(0, most))) for _ in range(n)]


def test_not_secret_key_answers_as_the_single_regex_with_the_run_on_words_did():
    pattern = redact._NOT_SECRET_KEY.pattern
    head = "(?:^|[_.-])(?:"
    assert pattern.count(head) == 1
    # Read in ASCII, as the OpenClaw plugin reads it: `ſ`, `é` and `٣` are not word characters, and `ſpan` is not `span`.
    reference = re.compile(
        pattern.replace(head, head + r"trace\w*|span\w*|request\w*|thread\w*|"), re.ASCII
    )
    parts = [
        "span",
        "SPAN",
        "Trace",
        "request",
        "thread",
        "ſpan",
        "_",
        "_",
        "-",
        ".",
        "id",
        "ID",
        "0",
        "x",
        "é",
    ]
    keys = _texts(20261201, [*parts, "\n", " ", "\0", "ts", "parent", "key", "٣"]) + [
        "",
        "span",
        "_span",
        "a.trace_x",
        "x_span\n",
        "x_span\n\n",
    ]
    yes = 0
    for key in keys:
        assert redact._not_secret_key(key) == bool(reference.search(key)), repr(key)
        yes += redact._not_secret_key(key)
    assert yes > 500, f"only {yes} keys were not secret: the inputs do not exercise the words"


def test_not_secret_key_takes_linear_time_on_a_long_run_of_run_on_words(scaling):
    # A run that stops short of the end (the slow case of the single regex), and one that reaches it, so every `_` in
    # it is a place a word could start.
    for unit, tail in (("_SPAN0", "\0"), ("_x", "")):
        scaling.assert_linear(
            lambda d, u=unit, t=tail: "6" + u * (200_000 // len(u) // d) + t,
            redact._not_secret_key,
            f"{unit} run",
        )


def test_key_line_breaks_remove_what_the_regex_matched_from_inside_a_run_did():
    for s in _texts(20261202, ["\\", "\\", "\\", "r", "n", "t", " ", "\n", "x"], most=14):
        assert redact._KEY_LINE_BREAKS.sub("", s) == re.sub(r"\\+[rnt]|\s+", "", s), repr(s)


def test_key_line_breaks_take_linear_time_on_a_long_run_of_backslashes(scaling):
    scaling.assert_linear(
        lambda d: "\\" * (400_000 // d) + "x",
        lambda v: redact._KEY_LINE_BREAKS.sub("", v),
        "backslash run",
    )


def test_a_cue_with_a_long_run_of_blanks_after_its_connector_takes_linear_time(scaling):
    r = Redactor("standard", "test-salt")
    for blank in ("\t", " "):
        scaling.assert_linear(
            lambda d, b=blank: "my pin to " + b * (100_000 // d) + "C\n",
            r.string,
            f"my pin to + {blank!r} run",
        )


def test_a_cue_with_a_phrase_still_finds_its_value():
    r = Redactor("standard", "test-salt")
    code = "48" + "21"
    assert code not in r.string(f"my pin for the side door is {code}")
    assert code not in r.string(f"my pin for  the side door: {code}")
