"""A value nested deeper than the redactor first walks is still redacted, or replaced, never sent as it is."""

import json
from pathlib import Path

from plugin import redact
from plugin.redact import Redactor

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "redact-deep" / "cases.json").read_text()
)
# Secret-looking values, built at run time.
GH = "ghp_" + "a" * 36
PW = "Xk29fQ" + "v7Lm2Pq8"


def fill(v):
    if isinstance(v, str):
        return v.replace("{gh}", GH).replace("{pw}", PW)
    if isinstance(v, list):
        return [fill(x) for x in v]
    if isinstance(v, dict):
        return {k: fill(x) for k, x in v.items()}
    return v


def nest(depth, leaf):
    value = leaf
    for _ in range(depth):
        value = {"a": value}
    return value


def at(value, steps):
    for _ in range(steps):
        value = value["a"]
    return value


def run(case, r=None):
    r = r or Redactor("standard", FIXTURE["salt"])
    out = r.value(nest(case["depth"], fill(case["leaf"])))
    return at(out, case["read"])


def test_the_fixtures_limits_are_the_plugins():
    assert redact.MAX_WALK_DEPTH == FIXTURE["max_depth"]
    assert redact.EXTRA_DEPTH == FIXTURE["extra_depth"]
    assert redact.TOO_DEEP == FIXTURE["too_deep"]


def test_deep_golden():
    for case in FIXTURE["cases"]:
        assert run(case) == case["expect"], case["name"]


def test_no_secret_past_the_limit_is_sent_as_it_is():
    for case in FIXTURE["cases"]:
        text = json.dumps(run(case))
        assert GH not in text and PW not in text, case["name"]


def test_a_self_referencing_value_past_the_limit_is_marked():
    loop: dict = {"note": GH}
    loop["self"] = loop
    out = at(Redactor("standard", "s").value(nest(40, loop)), 33)
    assert out == FIXTURE["too_deep"]


def test_redaction_off_passes_values_through():
    value = nest(40, {"note": GH})
    assert Redactor("off", "s").value(value) == value
    loop: dict = {"note": GH}
    loop["self"] = loop
    # Stops at the walk's depth, as before.
    assert Redactor("off", "s").value(nest(2000, loop)) is not None


def test_a_deep_value_is_redacted_in_linear_time(scaling):
    def make(d):
        return nest(40, {"items": [{"note": f"deploy {i} with {GH}"} for i in range(8_000 // d)]})

    scaling.assert_linear(make, Redactor("standard", "s").value, "redacting a deep value")
