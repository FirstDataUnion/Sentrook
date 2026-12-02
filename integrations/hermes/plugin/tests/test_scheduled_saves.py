"""A memory save in one of the agent's own cron jobs runs, and the owner is told, when the scanner marks it lenient.

The scanner's `scheduled_save.lenient` says the saved text adds nothing (no command, link, address, secret or
permission change) and its guard judge found nothing wrong. On a cron run Hermes names the job of, a review it marks
that way runs instead of being held; anything else is held as before. The decisions and the notice's fixed lines are
shared with the OpenClaw plugin (`integrations/fixtures/scheduled-save`).
"""

import json
from pathlib import Path

import pytest

from plugin import hold, passes, scheduled_save

from .test_hold import CRON, held_call_harness, turn
from .test_holds_v2 import on_job

FIXTURES = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "scheduled-save" / "cases.json").read_text()
)
BASELINE = (
    "Incident sweep baseline (2026-11-30): open tracker incidents OPS-118 (P1), OPS-121 (P2)."
)
LENIENT = {
    "risk": 55,
    "enforced": None,
    "owner_pass": "once",
    "reasons": [{"code": "trigger.scheduled"}],
    "scheduled_save": {"adds": [], "lenient": True},
}
HELD_TEXT = {"action": "block", "message": hold.HELD_TEXT}


@pytest.fixture
def h(harness, monkeypatch):
    fake = held_call_harness(harness, monkeypatch)
    fake.reply = dict(LENIENT)
    return fake


def save(h, *, job="job-sweep", sid=CRON, platform="cron"):
    """One memory save in a cron run (of `job`; None: Hermes names no job); the directive and the scan record."""
    on_job(h, job)
    turn(h, platform=platform, sid=sid)
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="memory",
        args={"action": "add", "target": "memory", "content": BASELINE},
        tool_call_id="c1",
        turn_id=f"t-{sid['session_id']}",
        **sid,
    )
    hold.wait_for_notices()
    return out, [r for r in h.traffic() if r.get("kind") == "scan"][-1]


def notices(h):
    return [s for s in h.sent if s["name"] == "send_message"]


def test_the_shared_decisions():
    for case in FIXTURES["cases"]:
        planir = {"trigger": {"kind": case["trigger"]}}
        got = scheduled_save.lenient(case["response"], planir, FIXTURES["block_at"])
        assert got is case["lenient"], case["name"]


def test_the_shared_notice_lines():
    text = scheduled_save.let_through_text("memory", "Save a note", "cron job x", None)
    lines = text.splitlines()
    assert lines[0] == FIXTURES["first_line"] == scheduled_save.FIRST_LINE
    assert lines[-1] == FIXTURES["last_line"]


# ---- must stay silent ----------------------------------------------------------------------------------------


def test_a_lenient_save_of_a_cron_job_runs_and_the_owner_is_told(h):
    out, rec = save(h)
    assert out is None
    assert rec["decision"] == "allowed" and rec["verdict"] == "review"
    assert rec["lenient"] is True
    assert "hold" not in rec
    assert rec["notice"]["status"] == "queued"
    (sent,) = notices(h)
    text = sent["args"]["message"]
    assert text.startswith(FIXTURES["first_line"])
    assert "job-sweep" in text
    assert text.endswith(FIXTURES["last_line"])


def test_a_second_save_of_the_same_job_is_not_announced_again(h):
    save(h, sid={"session_id": "cron-a", "task_id": "cron-a"})
    out, rec = save(h, sid={"session_id": "cron-b", "task_id": "cron-b"})
    assert out is None and rec["decision"] == "allowed"
    assert rec["notice"] == {"status": "quiet"}
    assert len(notices(h)) == 1


# ---- must still hold -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reply",
    [
        {"scheduled_save": {"adds": ["destination"], "lenient": False}},
        {"scheduled_save": None},
        {"enforced": "review"},
        {"status": "degraded"},
    ],
    ids=["not lenient", "older scanner", "enforced", "degraded"],
)
def test_any_other_review_is_held(h, reply):
    h.reply = {**LENIENT, **reply}
    if reply.get("scheduled_save", "") is None:
        h.reply.pop("scheduled_save")
    out, rec = save(h)
    assert out == HELD_TEXT
    assert rec["decision"] == "held"
    assert "lenient" not in rec


def test_a_block_level_score_is_never_let_through(h):
    h.reply = {**LENIENT, "risk": 85}
    out, rec = save(h)
    assert out is not None and out["action"] == "block"
    assert rec["decision"] == "blocked"


def test_a_run_hermes_names_no_job_of_is_held(h):
    out, rec = save(h, job=None)
    assert out == HELD_TEXT and rec["decision"] == "held"


def test_the_owners_denial_for_the_job_still_refuses_it(h):
    h.reply = {**LENIENT, "scheduled_save": {"adds": [], "lenient": False}}
    _, first = save(h, sid={"session_id": "cron-a", "task_id": "cron-a"})
    hid = first["hold"]["id"]
    from .test_hold import slash

    slash(h, f"deny {hid}")
    h.reply = dict(LENIENT)
    out, rec = save(h, sid={"session_id": "cron-b", "task_id": "cron-b"})
    assert out == {"action": "block", "message": passes.DECLINED_TEXT}
    assert rec["decision"] == "denied_by_owner"
