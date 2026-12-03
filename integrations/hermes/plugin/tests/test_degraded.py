"""A degraded scan (`status: degraded`: one of the scanner's checks failed or timed out, a lookup fell back, content
was dropped or the session state was lost) is shown to the owner as weaker protection: on the review card, in the
block text, and in `why` and `history`. An allowed call is not interrupted for it. The texts are shared with the
OpenClaw plugin's tests (`integrations/fixtures/degraded`)."""

import json
from pathlib import Path

import pytest

from plugin import card, decision, history

from .test_hold import _cron, held_call_harness, send, turn

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "degraded" / "cases.json").read_text(
        encoding="utf-8"
    )
)
LINE = FIXTURE["line"]


def test_the_texts_match_the_shared_cases():
    assert decision.DEGRADED_LINE == LINE
    assert history.HISTORY_NOTE == FIXTURE["history_note"]


def _opts(case, host):
    keys = ("hint", "remember") if host == "openclaw" else ("hint", "remember", "session", "always")
    return {k: case[k] for k in keys if k in case}


def _cards(case):
    resp, tool, why_id = case["response"], case["tool"], case["why_id"]
    return (
        card.hermes_message(resp, tool, why_id=why_id, **_opts(case, "hermes")),
        card.openclaw_card(resp, tool, why_id=why_id, **_opts(case, "openclaw")),
    )


@pytest.mark.parametrize("case", FIXTURE["cards"], ids=[c["name"] for c in FIXTURE["cards"]])
def test_the_review_card_is_the_agreed_text(case):
    msg, oc = _cards(case)
    assert msg == case["hermes"]
    assert oc == case["openclaw"]


@pytest.mark.parametrize("case", FIXTURE["cards"], ids=[c["name"] for c in FIXTURE["cards"]])
def test_a_degraded_card_keeps_the_line_and_fits_the_host(case):
    """Must fire on a degraded scan, and stay silent on any other, whatever else gives way to fit the budget."""
    msg, oc = _cards(case)
    shown = case["response"].get("status") == "degraded"
    assert (LINE in msg.split("\n")) is shown
    assert (LINE in oc["description"].split("\n")) is shown
    assert card.measure("hermes", msg) <= card.HOSTS["hermes"]["budget"]
    assert card.measure("openclaw", oc["description"]) <= card.HOSTS["openclaw"]["budget"]
    if shown and case["why_id"]:
        assert msg.split("\n")[-2:] == [LINE, f"Details: /sentrook why {case['why_id'][:8]}"]


_ANSWERS = [
    {"hint": hint, "remember": remember, "session": session, "always": always, "relaxed": relaxed}
    for hint in (None, {"kind": "destination", "pattern": "paste.example.net"})
    for remember in (False, True)
    for session in (None, "parties", "exact")
    for always in (False, True)
    for relaxed in (False, True)
]


@pytest.mark.parametrize("case", FIXTURE["cards"], ids=[c["name"] for c in FIXTURE["cards"]])
def test_no_answer_line_pushes_the_degraded_line_off_the_card(case):
    """Must fire: whatever the card has to say about the answers, a degraded card keeps the line whole."""
    if case["response"].get("status") != "degraded":
        return
    for opts in _ANSWERS:
        msg = card.hermes_message(case["response"], case["tool"], why_id=case["why_id"], **opts)
        oc = card.openclaw_card(
            case["response"],
            case["tool"],
            why_id=case["why_id"],
            **{k: opts[k] for k in ("hint", "remember", "relaxed")},
        )
        assert LINE in msg.split("\n"), opts
        assert LINE in oc["description"].split("\n"), opts
        assert card.measure("hermes", msg) <= card.HOSTS["hermes"]["budget"], opts


@pytest.mark.parametrize("case", FIXTURE["blocks"], ids=[c["name"] for c in FIXTURE["blocks"]])
def test_the_block_text_is_the_agreed_text(case):
    assert decision.block_reason(case["response"]) == case["text"]


def test_history_marks_a_degraded_scan_and_explains_the_mark():
    log = FIXTURE["log"]
    newest_first = [(scan, None) for scan in reversed(log)]
    assert (
        history.format_history(newest_first, "/sentrook why") == FIXTURE["history"]["newest_first"]
    )
    # Must stay silent: with no degraded scan in the table there is no mark and no note.
    ok_only = history.format_history([(log[0], None)], "/sentrook why")
    assert ok_only == FIXTURE["history"]["ok_only"]
    assert FIXTURE["history_note"] not in ok_only


@pytest.mark.parametrize("scan", FIXTURE["log"], ids=[s["request_id"][:8] for s in FIXTURE["log"]])
def test_why_says_when_protection_was_weaker(scan):
    text = history.format_why(scan, None)
    assert text == FIXTURE["why"][scan["request_id"]]
    assert (LINE in text.split("\n")) is (scan["response"]["status"] == "degraded")


# ---- through the plugin ----------------------------------------------------------------------------------

CHAT = {"session_id": "chat-1", "task_id": "chat-1"}


def test_a_degraded_review_tells_the_owner_protection_was_weaker(harness, monkeypatch):
    h = held_call_harness(harness, monkeypatch)
    h.reply = {"risk": 62, "enforced": None, "status": "degraded"}
    turn(h, platform="telegram", sid=CHAT)
    out, rec = send(h, sid=CHAT)
    assert out["action"] == "approve"
    assert LINE in out["message"].split("\n")
    assert rec["response"]["status"] == "degraded"
    h.reply = {"risk": 62, "enforced": None, "status": "ok"}
    out, _ = send(h, cid="c2", sid=CHAT)
    assert out["action"] == "approve"
    assert LINE not in out["message"]


def test_a_degraded_block_tells_the_agent_and_why_tells_the_owner(harness, monkeypatch):
    """Must fire: the block text ends with the line, and the logged scan keeps the status `why` reads."""
    h = held_call_harness(harness, monkeypatch)
    h.reply = {"risk": 95, "enforced": "block", "status": "degraded"}
    out, rec = _cron(h)
    assert out["action"] == "block"
    assert out["message"].endswith(" " + LINE)
    assert rec["response"]["status"] == "degraded"
    assert LINE in history.format_why(rec, None).split("\n")


def test_an_ok_block_says_nothing_about_weaker_protection(harness, monkeypatch):
    h = held_call_harness(harness, monkeypatch)
    h.reply = {"risk": 95, "enforced": "block", "status": "ok"}
    out, _ = _cron(h)
    assert out["action"] == "block"
    assert LINE not in out["message"]


def test_an_allowed_degraded_call_is_not_interrupted(harness, monkeypatch):
    """Must stay silent: a degraded scan that allows the call shows nothing at the time and sends no notice."""
    h = held_call_harness(harness, monkeypatch)
    h.reply = {"risk": 5, "enforced": None, "status": "degraded"}
    out, rec = _cron(h)
    assert out is None
    assert rec["decision"] == "allowed"
    assert h.sent == []
