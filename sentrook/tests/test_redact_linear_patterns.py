"""The second redaction pass's copies of two plugin rules rewritten to match in linear time: the not-secret key check
and the connector phrase of a code or PIN cue. They give the same answers as the forms they replace (checked on random
inputs built from the characters that matter), take linear time on the input that was slow, and stay the Hermes
plugin's, character for character."""

from __future__ import annotations

import inspect
import random
import re

from test_redact import _plugin_module

from sentrook.prepare import redact
from sentrook.prepare.redact import redact_text


def test_the_rewritten_rules_are_the_plugins_rules():
    plugin = _plugin_module()
    assert redact._NOT_SECRET_KEY_RUN_ON.pattern == plugin._NOT_SECRET_KEY_RUN_ON.pattern
    assert redact._CUE_CONNECTOR == plugin._CUE_CONNECTOR
    assert inspect.getsource(redact._not_secret_key) == inspect.getsource(plugin._not_secret_key)


def test_not_secret_key_answers_as_the_single_regex_with_the_run_on_words_did():
    pattern = redact._NOT_SECRET_KEY.pattern
    head = "(?:^|[_.-])(?:"
    assert pattern.count(head) == 1
    # Read in ASCII, as the plugins read it: `ſ`, `é` and `٣` are not word characters, and `ſpan` is not `span`.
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
        "0",
        "x",
        "é",
        "٣",
    ]
    rng = random.Random(20261201)
    keys = [
        "".join(
            rng.choice([*parts, "\n", " ", "\0", "ts", "parent"]) for _ in range(rng.randint(0, 10))
        )
        for _ in range(4000)
    ] + ["", "span", "x_span\n", "x_span\n\n"]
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


def test_a_cue_with_a_long_run_of_blanks_after_its_connector_takes_linear_time(scaling):
    for blank in ("\t", " "):
        scaling.assert_linear(
            lambda d, b=blank: "my pin to " + b * (100_000 // d) + "C\n",
            redact_text,
            f"my pin to + {blank!r} run",
        )


def test_a_cue_with_a_phrase_still_finds_its_value():
    code = "48" + "21"
    assert code not in redact_text(f"my pin for the side door is {code}")[0]
    assert code not in redact_text(f"my pin for  the side door: {code}")[0]
