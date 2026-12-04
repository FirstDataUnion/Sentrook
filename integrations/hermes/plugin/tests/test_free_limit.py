"""The scanner's free daily limit on checks with the AI model: the owner's notice (once per UTC day), the why line,
the status line and the kept count. The texts are shared with the OpenClaw plugin's tests
(`integrations/fixtures/free-limit`)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import plugin
from plugin import free_limit
from plugin.decision import DEGRADED_LINE

from .test_hold import _cron, held_call_harness, slash

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "free-limit" / "cases.json").read_text(
        encoding="utf-8"
    )
)
OVER = {
    "off": "limit_reached",
    "scans_today": 300,
    "daily_limit": 300,
    "resets_at": "2026-12-04T00:00:00Z",
}
UNDER = {"off": None, "scans_today": 12, "daily_limit": 300, "resets_at": "2026-12-04T00:00:00Z"}
PAID = {"off": None, "unlimited": True, "resets_at": "2026-12-04T00:00:00Z"}


def _resp(block):
    return {"response_version": "2.0", "status": "degraded", "ai_model": block}


def _now(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


# ---- the shared texts ------------------------------------------------------------------------------------


def test_the_notice_matches_the_shared_text():
    assert free_limit.NOTICE == FIXTURE["notice"]
    usage = free_limit.usage_of(_resp(OVER))
    assert free_limit.notice_text(usage) == FIXTURE["notice"].replace("{limit}", "300")


@pytest.mark.parametrize("case", FIXTURE["why"], ids=lambda c: c["name"])
def test_why_line(case):
    resp = {} if case["response"] is None else _resp(case["response"])
    assert free_limit.why_line(resp) == case["why_line"]


@pytest.mark.parametrize("case", FIXTURE["status"], ids=lambda c: c["name"])
def test_status_line(case):
    assert free_limit.status_line(case["kept"], _now(case["now"])) == case["line"]


@pytest.mark.parametrize(
    "bad",
    [
        {**UNDER, "scans_today": -1},
        {**UNDER, "scans_today": 1.5},
        {**UNDER, "scans_today": True},
        {**UNDER, "daily_limit": 0},
        {**UNDER, "resets_at": "tomorrow"},
        "limit_reached",
        [OVER],
        {**PAID, "unlimited": "true"},
        {**PAID, "unlimited": 1},
        {"off": None, "unlimited": True},
    ],
)
def test_a_malformed_block_is_neither_kept_nor_shown(bad):
    assert free_limit.usage_of(_resp(bad)) is None


# ---- the kept count --------------------------------------------------------------------------------------


def test_the_count_is_kept_and_the_owner_is_told_once_per_utc_day(tmp_path):
    assert free_limit.load(tmp_path) is None
    assert free_limit.keep(tmp_path, _resp(UNDER)) is False
    assert free_limit.load(tmp_path) == UNDER
    assert free_limit.keep(tmp_path, _resp(OVER)) is True
    assert free_limit.keep(tmp_path, _resp(OVER)) is False
    assert free_limit.load(tmp_path) == OVER
    nxt = {**OVER, "resets_at": "2026-12-05T00:00:00Z"}
    assert free_limit.keep(tmp_path, _resp(nxt)) is True
    free_limit.release(tmp_path, nxt["resets_at"])
    assert free_limit.keep(tmp_path, _resp(nxt)) is True
    # nowhere to tell: the count is kept, the notice waits for a target
    later = {**OVER, "resets_at": "2026-12-06T00:00:00Z"}
    assert free_limit.keep(tmp_path, _resp(later), can_tell=False) is False
    assert free_limit.keep(tmp_path, _resp(later)) is True
    kept = json.loads((tmp_path / free_limit.FILE).read_text())
    assert sorted(kept) == ["told_until", "usage", "version"]


def test_a_paid_member_is_kept_as_unlimited_and_never_told(tmp_path):
    assert free_limit.usage_of(_resp(PAID)) == PAID
    assert free_limit.keep(tmp_path, _resp(OVER)) is True
    assert free_limit.keep(tmp_path, _resp(PAID)) is False
    assert free_limit.load(tmp_path) == PAID
    assert free_limit.keep(tmp_path, _resp({**PAID, "off": "no_key"})) is False
    # back on the free tier: the next count replaces it
    assert free_limit.keep(tmp_path, _resp(UNDER)) is False
    assert free_limit.load(tmp_path) == UNDER


def test_a_response_without_a_count_keeps_nothing(tmp_path):
    assert free_limit.keep(tmp_path, _resp({"off": "no_key"})) is False
    assert free_limit.keep(tmp_path, {"response_version": "2.0"}) is False
    assert free_limit.load(tmp_path) is None


def test_an_unreadable_file_starts_afresh(tmp_path):
    (tmp_path / free_limit.FILE).write_text("{not json")
    assert free_limit.load(tmp_path) is None
    assert free_limit.keep(tmp_path, _resp(OVER)) is True


# ---- end to end ------------------------------------------------------------------------------------------


@pytest.fixture
def h(harness, monkeypatch):
    return held_call_harness(harness, monkeypatch)


def _block(off, scans):
    tomorrow = (datetime.now(UTC) + timedelta(days=1)).date()
    return {
        "off": off,
        "scans_today": scans,
        "daily_limit": 300,
        "resets_at": f"{tomorrow.isoformat()}T00:00:00Z",
    }


def test_over_the_limit_the_owner_is_told_once_a_day_and_why_and_status_say_so(h, monkeypatch):
    assert "\nAI checks today: none yet\n" in slash(h, "status")
    h.reply = {"risk": 12, "enforced": None, "status": "ok", "ai_model": _block(None, 299)}
    out, rec = _cron(h)
    assert "notice" not in rec and h.sent == []
    assert "\nAI checks today: 299 of 300 (resets 00:00 UTC)\n" in slash(h, "status")

    h.reply = {
        "risk": 12,
        "enforced": None,
        "status": "degraded",
        "ai_model": _block("limit_reached", 300),
    }
    out, rec = _cron(h, sid="cron-2")
    assert out is None or out.get("action") != "block", (
        "a scan over the limit decides from its score"
    )
    assert rec["notice"] == {"status": "queued", "target": "discord"}
    assert [s["args"]["message"] for s in h.sent] == [FIXTURE["notice"].replace("{limit}", "300")]
    _cron(h, sid="cron-3")
    monkeypatch.setattr(plugin, "_store", None)  # a restart: only the state folder is left
    monkeypatch.setattr(plugin, "_traffic", None)
    _cron(h, sid="cron-4")
    assert len(h.sent) == 1
    status = slash(h, "status")
    assert "\nAI checks today: 300 of 300, limit reached: rules only until 00:00 UTC\n" in status

    why = slash(h, f"why {rec['request_id']}")
    assert (
        f"\n{DEGRADED_LINE}\nAI model: off, the free daily limit of 300 checks is used up "
        "(resets 00:00 UTC)\n" in why
    ), why


def test_a_scan_under_the_limit_or_without_a_count_sends_no_notice(h):
    h.reply = {"risk": 12, "enforced": None, "status": "ok"}
    assert "notice" not in _cron(h)[1]
    h.reply = {"risk": 12, "enforced": None, "status": "degraded", "ai_model": {"off": "no_key"}}
    assert "notice" not in _cron(h, sid="cron-2")[1]
    assert h.sent == []
