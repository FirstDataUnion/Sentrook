"""Stripping a check the owner sends: the shared goldens, and what must never reach one."""

import json
from pathlib import Path

import pytest

from plugin import strip

FIXTURE = Path(__file__).resolve().parents[3] / "fixtures" / "feedback" / "strip" / "cases.json"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def built(c: dict) -> str:
    case = strip.case_of(json.loads(json.dumps(c["scan"])), c["resolution"])
    for d in c["drops"]:
        assert strip.drop(case, d), d
    return strip.text(case)


@pytest.mark.parametrize("c", CASES, ids=[c["name"] for c in CASES])
def test_the_check_matches_the_shared_golden(c):
    assert built(c) == c["expected"]


@pytest.mark.parametrize("c", CASES, ids=[c["name"] for c in CASES])
def test_must_stay_silent_planted_people_addresses_and_content_are_gone(c):
    out = built(c)
    for m in c["must_not_contain"]:
        assert m not in out, m
    for m in c["must_contain"]:
        assert m in out, m


def test_the_same_person_keeps_one_placeholder():
    [c] = [c for c in CASES if c["name"] == "planted"]
    out = json.loads(built(c))
    assert out["call"]["arguments"]["cc"] == ["person-A"]
    assert out["scan"]["entities"]["E2"]["display"] == "person-A"
    assert "person-A" in out["scan"]["reasons"][0]["text"]
    assert out["call"]["arguments"]["to"] == "email-A@example.org"
    assert {"field": "request.text", "why": "health"} in out["removed"]


def test_drop_refuses_fields_that_must_stay_or_do_not_exist():
    case = strip.case_of(CASES[0]["scan"], None)
    for bad in ("format", "removed", "nope", "call.nope.x", "history.9", ""):
        assert strip.drop(case, bad) is False, bad
    assert strip.drop(case, "call.arguments") is True
    assert "arguments" not in case["call"]


def test_numbers_print_alike_on_both_plugins():
    assert strip._num(58.0) == 58 and isinstance(strip._num(58.0), int)
    assert strip._num(0.12345) == 0.123
    assert (
        strip._num(True) is None and strip._num(float("nan")) is None and strip._num(2**60) is None
    )


def test_a_lone_surrogate_becomes_the_replacement_character_as_on_openclaw():
    scan = json.loads(json.dumps(CASES[0]["scan"]))
    scan["planir"]["request"]["text"] = "a\ud800b"
    assert json.loads(strip.text(strip.case_of(scan, None)))["request"]["text"] == "a\ufffdb"
