"""Snooze: owner-only relief from review prompts, kept in `<state>/sentrook/snooze.json`.

A snooze turns an attended review into an allow, for one session (the default) or every session,
for at most 24 hours. It never touches a block, a review the scanner enforces, or an unattended run.
"""

import argparse
import contextlib
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import plugin
from plugin import history, snooze, store
from plugin.store import read_time
from plugin.tests.conftest import TEST_SALT

from .conftest import refusals

#: Shared with the OpenClaw plugin's tests: both hosts print the same text for the same state.
#: Times are read at NOW; `S1` is the session the fixture's first entry belongs to.
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "snooze"
NOW = datetime(2026, 10, 29, 12, 0, tzinfo=UTC)
S1 = snooze.session_ref("S1", TEST_SALT)


def golden(name):
    return (FIXTURES / name).read_text().rstrip("\n")


@pytest.fixture
def term(harness, monkeypatch):
    """Commands run from the local terminal unless a test sets chat facts."""
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        monkeypatch.delenv(k, raising=False)
    facts = {}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(facts))
    monkeypatch.setattr(plugin, "session_surface", lambda: "" if facts.get("platform") else "cli")
    # Hermes's approval module is not in the tests: no YOLO in the session unless a test says so
    monkeypatch.setattr(plugin, "host_yolo", lambda: False)
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "u1")
    harness.facts = facts
    harness.file = harness.dir / "sentrook" / "snooze.json"
    return harness


def slash(h, raw_args, session_id="S1"):
    return h.ctx.commands["sentrook"]["handler"](raw_args, session_id=session_id)


def cli(h, capsys, *argv):
    parser = argparse.ArgumentParser()
    h.ctx.cli["setup_fn"](parser)
    h.ctx.cli["handler_fn"](parser.parse_args(list(argv)))
    return capsys.readouterr().out.rstrip("\n")


def turn(h, sid="S1", platform="telegram"):
    """A message turn in session `sid`, from whoever the chat facts name (`as_owner`, `as_sender`): a snooze relaxes
    only the owner's own turns."""
    h.ctx.hooks["pre_llm_call"](
        turn_id=f"t-{sid}",
        user_message="tidy up",
        platform=platform,
        sender_id="u1",
        session_id=sid,
    )


def as_owner(h):
    """The owner's own direct chat on Telegram (`term` allowlists u1 there)."""
    h.facts.update({"chat_type": "dm", "user_id": "u1"})


def call(h, cmd, sid="S1"):
    """One scan of `cmd` in session `sid`: the hook's directive and the scan's traffic record."""
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="terminal",
        args={"command": cmd},
        tool_call_id=f"c{len(h.scans)}",
        turn_id=f"t-{sid}",
        session_id=sid,
    )
    return out, [r for r in h.traffic() if r.get("kind") == "scan"][-1]


def stored(h):
    return json.loads(h.file.read_text())


def records(h, kind):
    return [r for r in h.traffic() if r.get("kind") == kind]


def put(h, *entries):
    h.file.parent.mkdir(parents=True, exist_ok=True)
    h.file.write_text(json.dumps({"version": 1, "snoozes": list(entries)}))


def entry(scope="session", ref=S1, minutes=60, now=None):
    now = now or datetime.now(UTC)
    e = {
        "scope": scope,
        "set_at": snooze.iso(now),
        "expires_at": snooze.iso(now + timedelta(minutes=minutes)),
    }
    if scope == "session":
        e["session_ref"] = ref
    return e


# ---- the shared fixture -----------------------------------------------------------------------------


def test_the_fixture_renders(tmp_path):
    shutil.copy(FIXTURES / "snooze.json", tmp_path / "snooze.json")
    data = snooze.load(tmp_path)
    assert S1 == "s_45843758e038"
    assert snooze.format_status(data, S1, NOW) == golden("status-session.txt")
    assert snooze.format_status(data, None, NOW) == golden("status-no-session.txt")
    assert snooze.status_line(data, NOW) == golden("status-line.txt")


def test_the_setup_window_fixture_renders(tmp_path):
    """Status and the status line show setup mode; the window never counts as a snooze the owner set."""
    from plugin import setup_window

    shutil.copy(FIXTURES / "snooze-setup.json", tmp_path / "snooze.json")
    data = snooze.load(tmp_path)
    assert snooze.format_status(data, S1, NOW) == golden("status-setup.txt")
    assert snooze.status_line(data, NOW) == golden("status-setup-line.txt")
    assert not snooze.active(data, snooze.session_ref("S2", TEST_SALT), NOW)
    assert setup_window.until(data, NOW) == datetime(2026, 10, 29, 12, 45, tzinfo=UTC)


def test_entries_that_must_never_apply(tmp_path):
    """Expired, too far away, missing or unreadable expiry, unknown scope: none of them relaxes."""
    raw = json.loads((FIXTURES / "snooze.json").read_text())
    raw["snoozes"] = [
        e for e in raw["snoozes"] if not isinstance(e, dict) or e.get("scope") != "all"
    ]
    (tmp_path / "snooze.json").write_text(json.dumps(raw))
    data = snooze.load(tmp_path)
    assert snooze.active(data, S1, NOW)
    assert snooze.active(data, "s_0d75998eb339", NOW)
    for ref in [*(f"s_00000000000{i}" for i in range(1, 9)), "s_x"]:
        assert not snooze.active(data, ref, NOW), ref
    assert not snooze.active(data, S1, NOW + timedelta(minutes=30))


@pytest.mark.parametrize(
    "raw",
    [
        "2026-10-29T24:00Z",
        "2026-10-29T12:60Z",
        "2026-10-29T12:30:60Z",
        "2026-02-30T00:00Z",
        "2025-02-29T00:00Z",
        "2026-13-01T00:00Z",
        "2026-00-01T00:00Z",
        "2026-10-00T00:00Z",
        "0000-01-01T00:00Z",
        "2026-10-29T12:00+24:00",
        "2026-10-29T12:00+01:60",
        "2026-10-29 12:00Z",
        "0001-01-01T00:00+01:00",
        "9999-12-31T23:59-01:00",
        "\x852026-10-29T12:00Z",
        "\ufeff2026-10-29T12:00Z",
        "tomorrow",
        42,
    ],
)
def test_a_time_with_a_field_out_of_range_is_unreadable_not_rolled_forward(raw):
    assert read_time(raw) is None


def test_a_time_in_range_reads_as_utc():
    assert read_time("2026-10-29T12:30:59.5+01:00") == datetime(
        2026, 10, 29, 11, 30, 59, 500_000, tzinfo=UTC
    )
    assert read_time("2028-02-29T00:00") == datetime(2028, 2, 29, tzinfo=UTC)
    assert read_time("\t2026-10-29T12:00Z\r\n") == datetime(2026, 10, 29, 12, tzinfo=UTC)
    assert read_time(" 2026-10-29T23:59:59-23:59 ") == datetime(
        2026, 10, 30, 23, 58, 59, tzinfo=UTC
    )


def test_an_unreadable_file_relaxes_nothing_and_refuses_changes(term):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    term.file.write_text("{not json")
    assert snooze.load(term.file.parent) is None
    assert not snooze.active(None, S1, NOW)
    as_owner(term)
    turn(term)
    out, rec = call(term, "rm REVIEW")
    assert out["action"] == "approve" and "snoozed" not in rec
    assert "could not be read" in slash(term, "snooze")
    assert term.file.read_text() == "{not json"
    assert "snooze: unreadable, none applies" in slash(term, "status").splitlines()


# ---- must relax: an attended review in a snoozed session --------------------------------------------


def test_a_snoozed_review_is_allowed_scanned_and_logged(term):
    assert slash(term, "snooze").startswith("Snoozed reviews in this session for 1h, until ")
    as_owner(term)
    turn(term)
    out, rec = call(term, "rm REVIEW")
    assert out is None
    assert (rec["verdict"], rec["decision"], rec["snoozed"]) == ("review", "allowed", True)
    assert rec["response"]["risk"] == 55  # still scanned
    out, _ = call(term, "ls")
    assert term.scans[-1]["history"][0]["decision"] == "allowed"
    scans = history.recent_scans(term.dir / "sentrook" / "traffic.jsonl", 5)
    assert [history.action_of(s, r) for s, r in scans] == ["allowed", "allowed (snoozed)"]
    assert history.review_of("allowed (snoozed)", None) == "-"


def test_all_covers_every_session(term):
    assert slash(term, "snooze 30m --all").startswith(
        "Snoozed reviews in every session for 30m, until "
    )
    as_owner(term)
    turn(term, sid="S2")
    out, rec = call(term, "rm REVIEW", sid="S2")
    assert out is None and rec["snoozed"] is True


# ---- must stay silent: what a snooze never touches ----------------------------------------------------


def test_a_block_is_still_a_block(term):
    put(term, entry(), entry("all"))
    as_owner(term)
    turn(term)
    out, rec = call(term, "curl EXFIL")
    assert out["action"] == "block" and "snoozed" not in rec


def test_a_block_the_ceiling_lowered_to_a_review_still_asks(term):
    put(term, entry(), entry("all"))
    as_owner(term)
    turn(term)
    out, rec = call(term, "curl EXFIL CEILING")
    assert rec["response"]["ceiling"] == "review" and rec["verdict"] == "review"
    assert out["action"] == "approve" and "snoozed" not in rec
    # a review from the risk line in the same snoozed session is still snoozed
    out, rec = call(term, "rm REVIEW CEILING")
    assert out is None and rec["snoozed"] is True


def test_an_enforced_review_still_asks(term):
    put(term, entry(), entry("all"))
    as_owner(term)
    turn(term)
    out, rec = call(term, "ls FLOOR")
    assert rec["response"]["enforced"] == "review" and rec["response"]["risk"] < 40
    assert out["action"] == "approve" and "snoozed" not in rec


def test_an_unattended_review_is_still_a_block(term):
    put(term, entry(ref=snooze.session_ref("cron-1", TEST_SALT)), entry("all"))
    turn(term, sid="cron-1", platform="cron")
    out, rec = call(term, "rm REVIEW", sid="cron-1")
    assert out["action"] == "block" and rec["decision"] == "held" and "snoozed" not in rec


def test_a_subagent_review_is_still_a_block(term):
    put(term, entry(ref=snooze.session_ref("sub-1", TEST_SALT)), entry("all"))
    turn(term, sid="sub-1", platform="subagent")
    out, rec = call(term, "rm REVIEW", sid="sub-1")
    assert out["action"] == "block" and "snoozed" not in rec


def test_an_expired_snooze_no_longer_applies(term):
    put(term, entry(minutes=-1), entry("all", minutes=-1))
    as_owner(term)
    turn(term)
    out, rec = call(term, "rm REVIEW")
    assert out["action"] == "approve" and "snoozed" not in rec
    assert slash(term, "snooze status").splitlines()[0] == "Snooze: off"


def test_a_session_snooze_does_not_leak_into_other_sessions(term):
    slash(term, "snooze 2h", session_id="S1")
    as_owner(term)
    turn(term, sid="S2")
    out, rec = call(term, "rm REVIEW", sid="S2")
    assert out["action"] == "approve" and "snoozed" not in rec
    as_owner(term)
    turn(term, sid="S1")
    assert call(term, "rm REVIEW", sid="S1")[0] is None


def test_scan_errors_and_observe_mode_are_not_snoozed(term, monkeypatch):
    put(term, entry(), entry("all"))
    as_owner(term)
    turn(term)
    out, rec = call(term, "FAIL")
    assert out["action"] == "approve" and rec["decision"] == "blocked_on_error"
    assert "snoozed" not in rec
    monkeypatch.setenv("SENTROOK_MODE", "observe")
    out, rec = call(term, "rm REVIEW")
    assert out is None and "snoozed" not in rec


# ---- a snooze in a chat the owner attends: a relaxable block asks instead ---------------------------


RELAX_DOC = json.loads((FIXTURES / "relax.json").read_text())
RELAX = RELAX_DOC["cases"]
NOTE = RELAX_DOC["relaxed_note"]
STRONG_NOTE = RELAX_DOC["strong_note"]
STRONG_BECAUSE = RELAX_DOC["strong_because"]
#: Each fixture sender as this harness makes it: the chat's facts (`session_facts`) with the owner allowlisted on
#: Telegram.
SENDERS = {
    "owner": {"chat_type": "dm", "user_id": "u1"},
    "other": {"chat_type": "dm", "user_id": "u2"},
    "owner_in_group": {"chat_type": "group", "user_id": "u1"},
    "other_in_group": {"chat_type": "group", "user_id": "u2"},
    # a chat whose kind Hermes does not report: the sender is not named
    "unknown": {"chat_type": "", "user_id": "u3"},
    "owner_email": {"chat_type": "dm", "user_id": "u1"},
}
#: The platform each fixture sender writes on.
SENDER_PLATFORM = {"owner_email": "email"}
WANT_SENDER = {
    "owner": {"relation": "owner", "basis": ["host_allowlist_dm"]},
    "other": {"relation": "other", "basis": ["host_open_access"]},
    # the owner in a group is the owner, as on OpenClaw: the group room is what keeps the block
    "owner_in_group": {"relation": "owner", "basis": ["group_chat"]},
    "other_in_group": {"relation": "other", "basis": ["group_chat"]},
    "unknown": {"relation": "unknown", "basis": ["none"]},
    "owner_email": {"relation": "owner", "basis": ["host_allowlist_dm"]},
}


def as_sender(h, monkeypatch, sender):
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "u1")
    monkeypatch.setenv("EMAIL_ALLOWED_USERS", "u1")
    h.facts.update(SENDERS[sender])


@pytest.fixture
def scripted(term, monkeypatch):
    """`term` with a scanner whose reply each test sets (`.reply`) on top of the marker scanner's."""
    fake = term
    fake.reply = {}

    def http(url, *, data=None, headers=None, timeout):
        status, body, hdrs = fake(url, data=data, headers=headers, timeout=timeout)
        if url == "http://scan.test/scan" and status == 200:
            body = {**body, "ceiling": None, **fake.reply}
        return status, body, hdrs

    monkeypatch.setattr(plugin.scan_client, "http_json", http)
    return fake


@pytest.mark.parametrize("case", RELAX, ids=[c["name"] for c in RELAX])
def test_what_a_snooze_does_to_each_verdict(scripted, monkeypatch, case):
    """The shared cases: both hosts give the same outcome for the same response, run and snooze."""
    monkeypatch.setattr(plugin, "is_unattended", lambda *_a, **_kw: not case["attended"])
    if case.get("mode") == "observe":
        monkeypatch.setenv("SENTROOK_MODE", "observe")
    if case["snoozed"]:
        scope = case.get("snooze_scope")
        put(scripted, entry(scope) if scope else entry())
    as_sender(scripted, monkeypatch, case["sender"])
    scripted.reply = dict(case["response"])
    turn(scripted, platform=SENDER_PLATFORM.get(case["sender"], "telegram"))
    out, rec = call(scripted, "run it")
    if case["attended"]:
        assert rec["planir"]["trigger"]["sender"] == WANT_SENDER[case["sender"]]
    _assert_outcome(out, rec, case)
    # only a review the setup window alone let through says so
    setup = case["outcome"] == "snoozed" and case.get("snooze_scope") == "setup"
    assert rec.get("snooze_scope") == ("setup" if setup else None)
    then = case.get("then")
    if then:
        approve = scripted.ctx.hooks["post_approval_response"]
        approve(
            pattern_key=f"plugin_rule:{out['rule_key']}", choice=then["answer"], session_id="S1"
        )
        scripted.reply = dict(then["response"])
        out, rec = call(scripted, "run it")
        _assert_outcome(out, rec, then)


def _assert_outcome(out, rec, case):
    want = case["outcome"]
    if want == "allow":
        assert out is None and rec["decision"] == "allowed" and "snoozed" not in rec
    elif want == "snoozed":
        assert out is None and rec["decision"] == "allowed" and rec["snoozed"] is True
    elif want == "observed":
        assert out is None and rec["mode"] == "observe" and "snoozed" not in rec
    elif want == "review":
        assert out["action"] == "approve" and rec["decision"] == "review_timed_out"
        assert rec["verdict"] == "review" and "snoozed" not in rec
    elif want == "block":
        assert out["action"] == "block" and out["message"].startswith("Sentrook security block:")
        assert rec["decision"] == "blocked" and rec["verdict"] == "block"
    else:
        assert out["action"] == "block" and rec["decision"] == "held"
    warning = case.get("warning")
    assert rec.get("relaxed", False) is (warning is not None)
    assert rec.get("relaxed_strong", False) is (warning == "strong")
    if want == "review":
        # the owner is told why a block asks: the shared line is on the card, and only then
        assert (NOTE in out["message"]) is (warning == "relaxed")
        assert (STRONG_NOTE in out["message"]) is (warning == "strong")
        lines = out["message"].splitlines()
        assert any(x.startswith(STRONG_BECAUSE) for x in lines) is (warning == "strong")
        # a strong block's prompt is keyed to this call alone: no Session or Always answer reaches another
        assert out["rule_key"].startswith("sentrook:call:") is (warning == "strong")


def test_a_relaxed_block_asks_and_the_owner_decides(scripted):
    slash(scripted, "snooze")
    turn(scripted)
    scripted.reply = {"risk": 92, "enforced": None, "relaxable": True}
    out, rec = call(scripted, "openclaw cron edit nightly --every 6h")
    assert out["action"] == "approve"
    assert out["message"].startswith("🪶 Sentrook security check · risk 92/100\n")
    assert f"{NOTE} Session and Always cover this action until it ends." in out["message"]
    assert (rec["verdict"], rec["decision"], rec["relaxed"]) == ("review", "review_timed_out", True)
    assert rec["response"]["risk"] == 92  # the score is unchanged
    # the same call again is asked again: a relaxed block is never snoozed through
    out, rec = call(scripted, "openclaw cron edit nightly --every 6h")
    assert out["action"] == "approve" and "snoozed" not in rec


def test_a_relaxed_prompt_is_keyed_to_the_action_and_its_snoozes(scripted):
    """Hermes stores Session and Always answers per rule key. A relaxed block of action F keys on F and the snoozes
    covering the session: an answer to it covers F again while those snoozes last (as the card says), never a
    review of F, and never F under a later snooze."""
    approve = scripted.ctx.hooks["post_approval_response"]
    slash(scripted, "snooze")
    turn(scripted)
    scripted.reply = {"risk": 55, "enforced": None, "action_fingerprint": "afp1:exec|F"}
    slash(scripted, "snooze off")
    review, _ = call(scripted, "run it")
    assert review["action"] == "approve"
    approve(pattern_key=f"plugin_rule:{review['rule_key']}", choice="always", session_id="S1")
    slash(scripted, "snooze")
    scripted.reply = {
        "risk": 92,
        "enforced": None,
        "relaxable": True,
        "action_fingerprint": "afp1:exec|F",
    }
    first, rec1 = call(scripted, "run it")
    second, rec2 = call(scripted, "run it")
    assert first["action"] == second["action"] == "approve"
    assert first["rule_key"] == second["rule_key"] != review["rule_key"]
    assert first["rule_key"].startswith("sentrook:relaxed:")
    scripted.reply = {**scripted.reply, "action_fingerprint": "afp1:exec|G"}
    other, _ = call(scripted, "run it")
    assert other["rule_key"] not in (first["rule_key"], review["rule_key"])
    # a new snooze is a new key: an earlier Session or Always answer does not carry over
    scripted.reply = {**scripted.reply, "action_fingerprint": "afp1:exec|F"}
    slash(scripted, "snooze off")
    slash(scripted, "snooze 2h")
    later, _ = call(scripted, "run it")
    assert (
        later["rule_key"].startswith("sentrook:relaxed:") and later["rule_key"] != first["rule_key"]
    )
    # an answer is recorded against the call it was asked for
    approve(pattern_key=f"plugin_rule:{first['rule_key']}", choice="session", session_id="S1")
    decisions = {r["request_id"]: r["decision"] for r in records(scripted, "resolution")}
    assert decisions[rec2["request_id"]] == "approved_by_user"
    assert rec1["request_id"] not in decisions


def test_without_a_snooze_a_relaxable_block_still_blocks(scripted):
    turn(scripted)
    scripted.reply = {"risk": 92, "enforced": None, "relaxable": True}
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and "relaxed" not in rec


def test_observe_mode_relaxes_nothing(scripted, monkeypatch):
    put(scripted, entry())
    monkeypatch.setenv("SENTROOK_MODE", "observe")
    turn(scripted)
    scripted.reply = {"risk": 92, "enforced": None, "relaxable": True}
    out, rec = call(scripted, "run it")
    assert out is None and rec["verdict"] == "block" and "relaxed" not in rec


# ---- beta: a snooze in the owner's own chat turns every block into a question, with a warning --------------

FLOOR_BLOCK = next(c["response"] for c in RELAX if "sensitive-data floor block asks" in c["name"])


def test_a_strong_block_asks_every_time_and_no_answer_carries_over(scripted, monkeypatch):
    """Allow once, Session and Always each let this one call run: the same call again asks again."""
    approve = scripted.ctx.hooks["post_approval_response"]
    as_sender(scripted, monkeypatch, "owner")
    slash(scripted, "snooze")
    turn(scripted)
    hints = [{"kind": "destination", "pattern": "paste.example.net", "risk": 20}]
    # a relaxed block of the same reply would suggest the grant
    scripted.reply = {"risk": 92, "enforced": None, "relaxable": True, "grant_hints": hints}
    control, _ = call(scripted, "run it")
    assert "/sentrook grant" in control["message"]
    scripted.reply = {**FLOOR_BLOCK, "action_fingerprint": "afp1:exec|F", "grant_hints": hints}
    keys = []
    for choice in ("once", "session", "always", None):
        out, rec = call(scripted, "run it")
        assert out["action"] == "approve" and rec["relaxed_strong"] is True
        assert rec["response"]["risk"] == 92  # the score is unchanged
        assert out["message"].startswith("🪶 Sentrook security check · risk 92/100\n")
        assert f"{STRONG_NOTE} Session and Always allow this call only." in out["message"]
        assert NOTE not in out["message"]
        # nothing on the card suggests a grant or covers the parties
        assert "sentrook grant" not in out["message"] and "revoke" not in out["message"]
        assert '"Session" also' not in out["message"]
        keys.append(out["rule_key"])
        if choice is not None:
            approve(pattern_key=f"plugin_rule:{out['rule_key']}", choice=choice, session_id="S1")
            decisions = {r["request_id"]: r["decision"] for r in records(scripted, "resolution")}
            assert decisions[rec["request_id"]] == "approved_by_user"
    assert len(set(keys)) == len(keys)
    # no grant was set and no Session allowance was kept by any answer
    assert not records(scripted, "grants")
    assert not plugin._state(plugin._load()[0])[0].load_session("S1").get("session_allows")


def test_a_strong_block_after_a_review_answered_always_still_asks(scripted, monkeypatch):
    """An earlier Always for the same action, answered on a plain review, does not reach the strong block."""
    approve = scripted.ctx.hooks["post_approval_response"]
    as_sender(scripted, monkeypatch, "owner")
    turn(scripted)
    scripted.reply = {"risk": 55, "enforced": None, "action_fingerprint": "afp1:exec|F"}
    review, _ = call(scripted, "run it")
    approve(pattern_key=f"plugin_rule:{review['rule_key']}", choice="always", session_id="S1")
    slash(scripted, "snooze")
    scripted.reply = {**FLOOR_BLOCK, "action_fingerprint": "afp1:exec|F"}
    out, rec = call(scripted, "run it")
    assert out["action"] == "approve" and out["rule_key"] != review["rule_key"]
    assert rec["decision"] == "review_timed_out"


def test_a_strong_block_without_a_snooze_still_blocks(scripted, monkeypatch):
    as_sender(scripted, monkeypatch, "owner")
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and "relaxed" not in rec


def test_a_strong_block_in_a_cron_run_stays_a_block(scripted, monkeypatch):
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry(ref=snooze.session_ref("cron-1", TEST_SALT)), entry("all"))
    turn(scripted, sid="cron-1", platform="cron")
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it", sid="cron-1")
    assert out["action"] == "block" and rec["decision"] == "blocked" and "relaxed" not in rec


def test_a_strong_block_in_a_webhook_run_stays_a_block(scripted, monkeypatch):
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry(ref=snooze.session_ref("hook-1", TEST_SALT)), entry("all"))
    turn(scripted, sid="hook-1", platform="webhook")
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it", sid="hook-1")
    assert out["action"] == "block" and "relaxed" not in rec


def test_a_strong_block_in_a_subagent_stays_a_block(scripted, monkeypatch):
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry(ref=snooze.session_ref("sub-1", TEST_SALT)), entry("all"))
    turn(scripted, sid="sub-1", platform="subagent")
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it", sid="sub-1")
    assert out["action"] == "block" and "relaxed" not in rec


def test_observe_mode_asks_nothing_of_a_strong_block(scripted, monkeypatch):
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    monkeypatch.setenv("SENTROOK_MODE", "observe")
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert out is None and rec["verdict"] == "block" and "relaxed" not in rec


def test_the_beta_switch_turns_strong_blocks_back_into_blocks(scripted, monkeypatch):
    monkeypatch.setattr(snooze, "BLOCKS_ASK", False)
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and "relaxed" not in rec
    # a block the scanner marks relaxable still asks
    scripted.reply = {"risk": 92, "enforced": None, "relaxable": True}
    out, rec = call(scripted, "run it")
    assert out["action"] == "approve" and rec["relaxed"] is True and "relaxed_strong" not in rec


@pytest.mark.parametrize(
    ("env", "config", "bypassed"),
    [
        (
            {"HERMES_SINGLE_QUERY_SESSION": "1"},
            {"approvals": {"single_query_mode": "approve"}},
            True,
        ),
        (
            {"HERMES_SINGLE_QUERY_SESSION": "true"},
            {"approvals": {"single_query_mode": "allow"}},
            True,
        ),
        ({"HERMES_SINGLE_QUERY_SESSION": "1"}, {"approvals": {"single_query_mode": "deny"}}, False),
        ({"HERMES_SINGLE_QUERY_SESSION": "1"}, {}, False),
        ({"HERMES_SINGLE_QUERY_SESSION": "1"}, {"approvals": {"single_query_mode": False}}, False),
        ({}, {"approvals": {"single_query_mode": "approve"}}, False),
    ],
)
def test_a_single_query_run_that_approves_by_itself_keeps_a_strong_block(
    scripted, monkeypatch, env, config, bypassed
):
    """`hermes chat -q` with `approvals.single_query_mode: approve` approves every prompt itself: there a strong block
    stays a block and a review is held, as under the other known bypasses."""
    from plugin import intent

    monkeypatch.delenv("HERMES_SINGLE_QUERY_SESSION", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(intent, "hermes_config", lambda: config)
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    if bypassed:
        assert out["action"] == "block" and "relaxed" not in rec
    else:
        assert out["action"] == "approve" and rec["relaxed_strong"] is True


@pytest.mark.parametrize(
    ("planir", "attends"),
    [
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["host_allowlist_dm"]},
                },
                "session": {"agent_role": "main"},
            },
            True,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["local_terminal"]},
                },
                "session": {"agent_role": "main"},
                "self_edit": None,
            },
            True,
        ),
        (
            {
                "trigger": {"kind": "message", "sender": {"relation": "owner", "basis": ["none"]}},
                "session": {"agent_role": "main"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["host_allowlist_dm", "group_chat"]},
                },
                "session": {"agent_role": "main"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["host_open_access"]},
                },
                "session": {"agent_role": "main"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["host_allowlist_dm"]},
                },
                "session": {"agent_role": "subagent"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "scheduled",
                    "sender": {"relation": "owner", "basis": ["host_allowlist_dm"]},
                },
                "session": {"agent_role": "main"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "trusted", "basis": ["plugin_allowlist:sender"]},
                },
                "session": {"agent_role": "main"},
            },
            False,
        ),
        (
            {
                "trigger": {
                    "kind": "message",
                    "sender": {"relation": "owner", "basis": ["host_allowlist_dm"]},
                },
                "session": {"agent_role": "main"},
                "self_edit": {"kind": "x"},
            },
            False,
        ),
        ({}, False),
    ],
)
def test_owner_attends_reads_the_request_as_the_scanner_does(planir, attends):
    assert snooze.owner_attends(planir) is attends


# ---- the commands -------------------------------------------------------------------------------------


def test_only_the_owner_may_snooze(term):
    term.facts.update(platform="telegram", chat_type="group", user_id="u9")
    reply = slash(term, "snooze --all")
    assert reply in refusals("snooze")
    assert not term.file.exists()
    audit = records(term, "command")[-1]
    assert (audit["verb"], audit["outcome"]) == ("snooze", "refused")
    assert slash(term, "snooze status") in refusals("snooze")


def test_duration_default_limits_and_refusals(term):
    now = datetime.now(UTC)
    slash(term, "snooze")
    exp = read_time(stored(term)["snoozes"][0]["expires_at"])
    assert timedelta(minutes=59) < exp - now <= timedelta(hours=1, seconds=5)
    assert slash(term, "snooze 24h").startswith("Snoozed reviews in this session for 24h")
    for too_long in ("25h", "1441m", "2d"):
        reply = slash(term, f"snooze {too_long}")
        assert reply.startswith(
            f'Unknown duration "{too_long}": use a number with m or h, from 1m to 24h.'
        )
    assert slash(term, "snooze 0m").startswith('Unknown duration "0m"')
    assert slash(term, "snooze --forever").startswith("Unknown option --forever.")
    assert slash(term, "snooze 1h 2h").startswith("usage: /sentrook snooze")
    # A later snooze for the same session replaces the earlier one.
    assert len(stored(term)["snoozes"]) == 1


def test_a_snooze_needs_a_session_unless_all(term, capsys):
    reply = slash(term, "snooze 1h", session_id="")
    assert reply == (
        "There is no current session here, so a snooze cannot be bound to one; "
        "use /sentrook snooze --all to snooze every session."
    )
    assert cli(term, capsys, "snooze", "2h") == reply
    assert not term.file.exists()
    assert cli(term, capsys, "snooze", "2h", "--all").startswith("Snoozed reviews in every session")
    assert cli(term, capsys, "snooze", "--all").startswith(
        "Snoozed reviews in every session for 1h"
    )
    assert [e["scope"] for e in stored(term)["snoozes"]] == ["all"]


def test_off_ends_what_applies_here_and_all_ends_everything(term, capsys):
    put(term, entry(), entry(ref=snooze.session_ref("S2", TEST_SALT)), entry("all"))
    assert slash(term, "snooze off") == "Snooze off: ended 2 snoozes."
    assert [e["session_ref"] for e in stored(term)["snoozes"]] == [
        snooze.session_ref("S2", TEST_SALT)
    ]
    assert slash(term, "snooze off") == "No snooze was on."
    assert cli(term, capsys, "snooze", "off") == "Snooze off: ended 1 snooze."
    assert stored(term)["snoozes"] == []
    put(term, entry(), entry(ref=snooze.session_ref("S2", TEST_SALT)))
    assert slash(term, "snooze off --all") == "Snooze off: ended 2 snoozes."


def test_status_and_the_traffic_log(term):
    slash(term, "snooze 90m")
    lines = slash(term, "snooze status").splitlines()
    assert lines[0].startswith("Snooze: on in this session until ")
    assert lines[0].endswith("(1h 30m left)")
    assert slash(term, "snooze status", session_id="S2").splitlines()[:2] == [
        "Snooze: off",
        "Other sessions snoozed: 1",
    ]
    status = slash(term, "status").splitlines()
    assert "snooze: 1 session" in status
    slash(term, "snooze off")
    assert "snooze: off" in slash(term, "status").splitlines()
    changes = records(term, "snooze")
    assert [c["op"] for c in changes] == ["set", "off"]
    assert changes[0]["entry"]["session_ref"] == S1
    assert changes[0]["by"] == {"basis": ["local_terminal"], "platform": "", "sender_ref": None}
    assert changes[1]["entries"][0]["session_ref"] == S1
    assert stored(term)["snoozes"] == []


def test_a_write_drops_expired_entries(term):
    put(term, entry(ref="s_old", minutes=-5), entry(ref=snooze.session_ref("S2", TEST_SALT)))
    slash(term, "snooze")
    assert [e["session_ref"] for e in stored(term)["snoozes"]] == [
        snooze.session_ref("S2", TEST_SALT),
        S1,
    ]


def test_help_lists_snooze(term):
    text = slash(term, "help")
    line = next(x for x in text.splitlines() if x.strip().startswith("/sentrook snooze"))
    assert "For an hour" in line
    assert text.startswith("Sentrook commands. Only the owner can run them, except status and help")


# ---- two processes at once ---------------------------------------------------------------------------------

CHILD = """
import sys, time
from datetime import UTC, datetime
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from plugin import snooze
state, label, count, start = Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
cmd = lambda sub: "/sentrook " + sub
while time.time() < start:
    pass
for i in range(count):
    reply, rec = snooze.run(state, "1h", f"s_{label}_{i}", {}, datetime.now(UTC), cmd)
    assert rec is not None, reply
for i in range(0, count, 2):
    reply, rec = snooze.run(state, "off", f"s_{label}_{i}", {}, datetime.now(UTC), cmd)
    assert rec is not None, reply
"""


def test_two_processes_setting_and_clearing_snoozes_at_the_same_time_lose_no_change(tmp_path):
    """The gateway, a `hermes cron run` process and the command line are separate processes: the
    in-process lock alone would let one write undo another's snooze or bring back one it ended."""
    root = str(Path(__file__).resolve().parents[2])
    start = time.time() + 1.0
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", CHILD, root, str(tmp_path), label, "30", str(start)],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        for label in ("a", "b")
    ]
    assert [p.wait(60) for p in procs] == [0, 0]
    kept = sorted(
        e["session_ref"] for e in json.loads((tmp_path / "snooze.json").read_text())["snoozes"]
    )
    assert kept == sorted(f"s_{label}_{i}" for label in ("a", "b") for i in range(1, 30, 2))


@contextlib.contextmanager
def held_elsewhere(path):
    """Holds `path`'s lock through a separate open file, as another process would."""
    fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _cmd(sub):
    return "/sentrook " + sub


def test_a_snooze_whose_file_stays_locked_is_not_set(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "LOCK_WAIT_S", 0.05)
    with held_elsewhere(tmp_path / "snooze.json"):
        reply, rec = snooze.run(tmp_path, "2h --all", None, {}, NOW, _cmd)
    assert rec is None
    assert reply == (
        f"The snooze file {tmp_path / 'snooze.json'} is locked by another process; "
        "no snooze was changed. Try again."
    )
    assert not (tmp_path / "snooze.json").exists()
    assert not snooze.active(snooze.load(tmp_path), S1, NOW)


def test_a_snooze_off_whose_file_stays_locked_says_so_and_changes_nothing(tmp_path, monkeypatch):
    snooze.run(tmp_path, "2h --all", None, {}, NOW, _cmd)
    before = (tmp_path / "snooze.json").read_text()
    monkeypatch.setattr(store, "LOCK_WAIT_S", 0.05)
    with held_elsewhere(tmp_path / "snooze.json"):
        reply, rec = snooze.run(tmp_path, "off --all", None, {}, NOW, _cmd)
    assert rec is None
    assert "is locked by another process; no snooze was changed" in reply
    assert (tmp_path / "snooze.json").read_text() == before


# ---- beta: who may be asked, and where Hermes would answer by itself ------------------------------------------


@pytest.mark.parametrize("platform", ["tui", "desktop", "acp", "cli"])
def test_a_strong_block_in_the_owners_local_app_asks(scripted, monkeypatch, platform):
    """The terminal, the TUI, the desktop app and an editor (ACP) are the owner's own surfaces."""
    monkeypatch.setattr(plugin, "is_unattended", lambda *_a, **_kw: False)
    scripted.facts.update(platform=platform)
    put(scripted, entry())
    turn(scripted, platform=platform)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert rec["planir"]["trigger"]["sender"]["relation"] == "owner"
    assert out["action"] == "approve" and rec["relaxed_strong"] is True


@pytest.mark.parametrize("platform", ["email", "sms", "irc", "ntfy"])
def test_a_strong_block_where_anyone_can_claim_the_sender_stays_a_block(
    scripted, monkeypatch, platform
):
    monkeypatch.setenv(f"{platform.upper()}_ALLOWED_USERS", "u1")
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    turn(scripted, platform=platform)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    # the owner, by the allowlist: only the platform keeps the block
    assert rec["planir"]["trigger"]["sender"] == {
        "relation": "owner",
        "basis": ["host_allowlist_dm"],
    }
    assert out["action"] == "block" and "relaxed" not in rec
    # a block the scanner marks relaxable still asks there, as before
    scripted.reply = {**FLOOR_BLOCK, "floors_applied": [], "reasons": [], "relaxable": True}
    out, rec = call(scripted, "run it")
    assert out["action"] == "approve" and rec["relaxed"] is True and "relaxed_strong" not in rec


def test_under_session_yolo_a_strong_block_stays_a_block(scripted, monkeypatch):
    """Hermes would approve the prompt by itself: the block stays. A relaxable block asks as before."""
    monkeypatch.setattr(plugin, "host_yolo", lambda: True)
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and "relaxed" not in rec
    scripted.reply = {**FLOOR_BLOCK, "floors_applied": [], "reasons": [], "relaxable": True}
    out, rec = call(scripted, "run it")
    assert out["action"] == "approve" and rec["relaxed"] is True


def _fake_module(monkeypatch, name, **attrs):
    import types

    parent, _, child = name.partition(".")
    if parent not in sys.modules or not hasattr(sys.modules[parent], "__path__"):
        pkg = types.ModuleType(parent)
        pkg.__path__ = []
        monkeypatch.setitem(sys.modules, parent, pkg)
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, name, mod)


@pytest.mark.parametrize(
    ("approval", "want"),
    [
        (None, True),  # Hermes's approval module cannot be read: fail closed
        ({"_yolo_active": lambda: False}, False),
        ({"_yolo_active": lambda: True}, True),
        ({"is_current_session_yolo_enabled": lambda: False}, False),
        ({"is_current_session_yolo_enabled": lambda: True}, True),
        ({"_yolo_active": lambda: 1 / 0}, True),
    ],
)
def test_host_yolo_reads_hermes_and_fails_closed(monkeypatch, approval, want):
    from plugin import intent

    monkeypatch.delitem(sys.modules, "tools.approval", raising=False)
    if approval is not None:
        _fake_module(monkeypatch, "tools.approval", **approval)
    else:
        _fake_module(monkeypatch, "tools.registry")  # a `tools` package without the approval module
    assert intent.host_yolo() is want


def test_a_dash_z_turn_counts_as_hermes_approving_by_itself(scripted, monkeypatch):
    """`hermes -z`: Hermes approves every prompt with nobody asked, whatever `single_query_mode` says. The strong
    block stays a block and a review is held."""
    from plugin import intent

    _fake_module(
        monkeypatch,
        "gateway.session_finite",
        unattended_turn=lambda: True,
        finite_turn_required=lambda: True,
    )
    monkeypatch.setattr(intent, "hermes_config", lambda: {})
    assert intent.unattended_turn() is True
    as_sender(scripted, monkeypatch, "owner")
    put(scripted, entry())
    turn(scripted)
    scripted.reply = dict(FLOOR_BLOCK)
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and "relaxed" not in rec
    scripted.reply = {"risk": 55, "enforced": None}
    out, rec = call(scripted, "run it")
    assert out["action"] == "block" and rec["decision"] == "held"


def test_without_the_gateway_module_no_turn_is_unattended(monkeypatch):
    from plugin import intent

    monkeypatch.delitem(sys.modules, "gateway.session_finite", raising=False)
    monkeypatch.delitem(sys.modules, "gateway", raising=False)
    assert intent.unattended_turn() is False


def test_the_asked_list_keeps_each_action_once_newest_last_and_at_most_asked_max():
    sess = {}
    for i in range(3):
        snooze.note_asked(sess, {"action_fingerprint": f"afp1:x|{i}"})
    snooze.note_asked(sess, {"action_fingerprint": "afp1:x|0"})
    assert sess["snooze_asked"] == ["afp1:x|1", "afp1:x|2", "afp1:x|0"]
    snooze.note_asked(sess, {"action_fingerprint": None})
    snooze.note_asked(sess, {})
    assert len(sess["snooze_asked"]) == 3
    for i in range(3, 3 + snooze.ASKED_MAX):
        snooze.note_asked(sess, {"action_fingerprint": f"afp1:x|{i}"})
    assert len(sess["snooze_asked"]) == snooze.ASKED_MAX
    assert sess["snooze_asked"][-1] == f"afp1:x|{2 + snooze.ASKED_MAX}"
    assert not snooze.asked_before(sess, {"action_fingerprint": "afp1:x|0"})
    assert snooze.asked_before(sess, {"action_fingerprint": f"afp1:x|{2 + snooze.ASKED_MAX}"})
    assert not snooze.asked_before(sess, {})


# ---- the setup window (`setup_window`) ----------------------------------------------------------------------------

import types  # noqa: E402

from plugin import setup_window  # noqa: E402

REAL_APPROVAL_ROUTES = plugin._approval_routes


@pytest.fixture
def win(scripted, monkeypatch):
    """`scripted` with the setup window on, as on a real install, and the owner in their own Telegram direct chat."""
    monkeypatch.setenv(setup_window.ENV, "on")
    # no chat app without approval prompts unless a test says so
    monkeypatch.setattr(plugin, "_approval_routes", lambda cfg: [])
    # what one process remembers between turns starts empty in each test
    monkeypatch.setattr(plugin, "_owner_turns", {})
    monkeypatch.setattr(plugin, "_setup_checked_at", None)
    as_owner(scripted)
    scripted.state = scripted.dir / "sentrook"
    return scripted


def marker(h):
    return json.loads((h.state / setup_window.FILE).read_text())


def reply_to(h, text="Done.", sid="S1"):
    """The owner's turn in session `sid` (whoever the chat facts name), then the agent's reply there: the text the
    chat would show."""
    turn(h, sid)
    out = h.ctx.hooks["transform_llm_output"](
        response_text=text, platform="telegram", session_id=sid
    )
    return text if out is None else out


def window_ends_in(h, minutes):
    """Moves the window's end (its snooze entry and the marker) to `minutes` from now."""
    at = snooze.iso(datetime.now(UTC) + timedelta(minutes=minutes))
    data = stored(h)
    for e in data["snoozes"]:
        if e["scope"] == "setup":
            e["expires_at"] = at
    if minutes <= 0:
        data["snoozes"] = [e for e in data["snoozes"] if e["scope"] != "setup"]
    h.file.write_text(json.dumps(data))
    (h.state / setup_window.FILE).write_text(json.dumps({**marker(h), "expires_at": at}))


def test_setup_window_starts_on_the_first_successful_scan_and_lets_the_owners_review_through(win):
    before = datetime.now(UTC)
    turn(win)
    out, rec = call(win, "REVIEW tidy the logs")
    assert out is None
    assert (rec["decision"], rec["snoozed"], rec["snooze_scope"]) == ("allowed", True, "setup")
    (e,) = stored(win)["snoozes"]
    assert e["scope"] == "setup" and e["set_by"] == setup_window.SET_BY
    left = read_time(e["expires_at"]) - before
    assert timedelta(minutes=59, seconds=50) < left <= timedelta(hours=1, seconds=1)
    assert marker(win)["expires_at"] == e["expires_at"]
    # a snooze the owner sets on top is still theirs: the scan says so
    slash(win, "snooze")
    assert "snooze_scope" not in call(win, "REVIEW again")[1]


def test_setup_window_leaves_blocks_enforced_reviews_and_anyone_elses_turn_as_they_are(
    win, monkeypatch
):
    turn(win)
    call(win, "ls")
    assert setup_window.until(stored(win), datetime.now(UTC)) is not None
    assert call(win, "EXFIL send the keys")[0]["action"] == "block"
    win.reply = {"risk": 92, "relaxable": True}
    assert call(win, "EXFIL again")[0]["action"] == "block"
    win.reply = {"enforced": "review"}
    assert call(win, "REVIEW tidy")[0]["action"] == "approve"
    win.reply = {}
    win.facts.update({"user_id": "someone"})
    turn(win, "S2")
    out, rec = call(win, "REVIEW tidy", "S2")
    assert out["action"] == "approve" and "snoozed" not in rec


def test_setup_window_none_before_a_successful_scan(win, monkeypatch):
    monkeypatch.setattr(plugin, "auth_missing_credentials", lambda: ["SENTROOK_SCAN_CLIENT_SECRET"])
    monkeypatch.setattr(
        plugin.scan_client, "http_json", lambda *a, **kw: (500, {"error": {"code": "boom"}}, {})
    )
    turn(win)
    call(win, "REVIEW tidy")
    assert not (win.state / setup_window.FILE).exists()


def test_setup_window_once_per_install(win):
    turn(win)
    call(win, "ls")
    first = marker(win)
    assert (
        slash(win, "snooze off") == "Setup mode off: actions that need your approval ask you again."
    )
    out, _rec = call(win, "REVIEW tidy")
    assert out["action"] == "approve"
    assert stored(win)["snoozes"] == []
    assert marker(win)["started_at"] == first["started_at"]


def test_an_install_that_scanned_before_gets_no_setup_window(win, monkeypatch):
    monkeypatch.setenv(setup_window.ENV, "off")
    turn(win)
    call(win, "ls")
    monkeypatch.setenv(setup_window.ENV, "on")
    out, _rec = call(win, "REVIEW tidy")
    assert out["action"] == "approve"
    assert marker(win) == {"version": 1, "skipped": "used_before"}
    assert not win.file.exists()


def test_setup_window_off_by_setting(win, monkeypatch):
    monkeypatch.setenv(setup_window.ENV, "off")
    turn(win)
    assert call(win, "REVIEW tidy")[0]["action"] == "approve"
    assert not (win.state / setup_window.FILE).exists()


def test_setup_window_in_status_and_ended_by_snooze_off(win):
    turn(win)
    call(win, "ls")
    status = slash(win, "snooze status")
    assert status.startswith("Snooze: off\nSetup mode: on until ")
    assert snooze.SETUP_RULE in status
    assert snooze.status_line(stored(win), datetime.now(UTC)).startswith("setup mode until ")
    slash(win, "snooze")
    assert slash(win, "snooze off") == "Snooze off: ended 1 snooze and setup mode."
    assert call(win, "REVIEW tidy")[0]["action"] == "approve"


def test_setup_window_ends_as_soon_as_setup_is_complete(win, monkeypatch):
    turn(win)
    call(win, "ls")
    win.facts.update({"platform": "telegram", "chat_id": "4242"})
    src = types.SimpleNamespace(
        platform=types.SimpleNamespace(value="telegram"),
        chat_id="4242",
        thread_id=None,
        chat_type="dm",
        user_id="u1",
    )
    reply = win.ctx.commands["sentrook"]["handler"](
        "notify here", session_id="S1", platform="telegram", source=src
    )
    assert "notices" in reply.lower()
    assert setup_window.until(stored(win), datetime.now(UTC)) is None
    assert marker(win)["end_reason"] == "complete"
    assert call(win, "REVIEW tidy")[0]["action"] == "approve"
    shown = reply_to(win)
    assert shown.endswith(
        "\n\n🪶 Setup mode ended: setup is complete, so actions that need your approval ask you again."
    )
    assert reply_to(win) == "Done."


def test_setup_window_stays_open_while_approval_prompts_cannot_be_read(win, monkeypatch):
    monkeypatch.setattr(plugin, "_approval_routes", lambda cfg: None)
    turn(win)
    call(win, "ls")
    win.facts.update({"platform": "telegram", "chat_id": "4242"})
    src = types.SimpleNamespace(
        platform=types.SimpleNamespace(value="telegram"),
        chat_id="4242",
        thread_id=None,
        chat_type="dm",
        user_id="u1",
    )
    win.ctx.commands["sentrook"]["handler"](
        "notify here", session_id="S1", platform="telegram", source=src
    )
    assert setup_window.until(stored(win), datetime.now(UTC)) is not None


def test_setup_window_start_line_on_the_owners_next_reply_once(win):
    turn(win)
    call(win, "ls")
    ends = setup_window.clock(setup_window.until(stored(win), datetime.now(UTC)))
    # someone else's turn gets no line
    win.facts.update({"user_id": "someone"})
    assert reply_to(win, "Sent.", "S2") == "Sent."
    as_owner(win)
    assert reply_to(win) == (
        f"Done.\n\n🪶 Sentrook is connected. Setup mode until {ends}: actions you ask for that would need your "
        "approval are allowed and logged; blocks still stop. End it now: /sentrook snooze off."
    )
    assert reply_to(win) == "Done."
    assert marker(win)["start_shown"] is True


def in_room(h):
    h.facts.update({"chat_type": "group", "chat_id": "g1"})


def test_setup_window_lines_in_a_room_say_only_that_sentrook_is_connected(win):
    turn(win)
    call(win, "ls")
    in_room(win)
    assert reply_to(win, sid="R1") == "Done.\n\n🪶 Sentrook is connected."
    assert reply_to(win, sid="R1") == "Done."
    # the detail still reaches the owner's direct chat
    as_owner(win)
    win.facts.pop("chat_id", None)
    assert reply_to(win).startswith("Done.\n\n🪶 Sentrook is connected. Setup mode until ")
    window_ends_in(win, 0)
    in_room(win)
    assert reply_to(win, sid="R1") == "Done.\n\n🪶 Sentrook setup mode has ended."
    assert reply_to(win, sid="R1") == "Done."
    as_owner(win)
    win.facts.pop("chat_id", None)
    assert reply_to(win).startswith(
        "Done.\n\n🪶 Setup mode ended: actions that need your approval ask you again."
    )
    assert reply_to(win) == "Done."
    # once the owner has the detail, a room hears nothing more
    in_room(win)
    assert reply_to(win, sid="R1") == "Done."


def test_setup_window_after_the_detailed_line_a_room_gets_no_short_one(win):
    turn(win)
    call(win, "ls")
    reply_to(win)
    in_room(win)
    assert reply_to(win, sid="R1") == "Done."


def test_setup_window_starts_inside_the_owners_first_turn_and_that_reply_carries_the_line(win):
    assert not (win.state / setup_window.FILE).exists()
    turn(win)
    call(win, "ls")
    out = win.ctx.hooks["transform_llm_output"](
        response_text="Done.", platform="telegram", session_id="S1"
    )
    assert out.startswith("Done.\n\n🪶 Sentrook is connected. Setup mode until ")
    assert marker(win)["start_shown"] is True


def test_setup_window_unreadable_or_missing_entry_shows_no_line_and_marks_nothing(win):
    turn(win)
    call(win, "ls")
    good = win.file.read_text()
    win.file.write_text("{not json")
    assert reply_to(win) == "Done."
    win.file.write_text(json.dumps({"version": 1, "snoozes": []}))
    assert reply_to(win) == "Done."
    assert (marker(win)["start_shown"], marker(win)["end_shown"]) == (False, False)
    win.file.write_text(good)
    assert "🪶 Sentrook is connected. Setup mode until " in reply_to(win)
    # after its hour, with the entry gone for whatever reason, the end line still comes
    window_ends_in(win, 0)
    assert "🪶 Setup mode ended: " in reply_to(win)


def test_setup_window_waits_for_a_mode_that_can_block(win, monkeypatch):
    monkeypatch.setenv("SENTROOK_MODE", "observe")
    turn(win)
    call(win, "REVIEW tidy")
    call(win, "ls")
    assert "started_at" not in marker(win)
    monkeypatch.delenv("SENTROOK_MODE")
    out, rec = call(win, "REVIEW tidy")
    assert out is None and rec["snooze_scope"] == "setup"
    assert marker(win)["started_at"]


def test_setup_window_other_signs_of_earlier_use_make_it_an_upgrade(tmp_path):
    now = datetime.now(UTC)
    signs = [
        ("grants", "grants.json", json.dumps({"version": 1, "grants": [{"kind": "destination"}]})),
        (
            "a binding",
            "grants.json",
            json.dumps({"version": 1, "grants": [], "bindings": [{"channel": "x"}]}),
        ),
        (
            "an Always answer",
            "always-allows.json",
            json.dumps({"version": 1, "allows": [{"tool": "x"}]}),
        ),
        (
            "the setup list applied",
            "setup.json",
            json.dumps({"version": 1, "applied_at": "2026-10-01T00:00:00Z"}),
        ),
        (
            "a notice target",
            "settings.json",
            json.dumps({"version": 1, "notify": {"platform": "telegram", "chat_id": "1"}}),
        ),
        (
            "a scored scan in the traffic log",
            "traffic.jsonl",
            '{"kind": "command"}\n{"kind": "scan", "response": {"risk": 5}}\n',
        ),
        ("an unreadable grants file", "grants.json", "{not json"),
    ]
    for i, (what, name, body) in enumerate(signs):
        d = tmp_path / str(i)
        d.mkdir()
        (d / name).write_text(body)
        assert setup_window.begin(d, now, traffic_log=d / "traffic.jsonl") is None, what
        assert setup_window.load(d)["skipped"] == "used_before", what
    # what a new install may already have: empty files, failed scans and commands in the traffic log
    d = tmp_path / "new"
    d.mkdir()
    (d / "grants.json").write_text(json.dumps({"version": 1, "grants": [], "bindings": []}))
    (d / "always-allows.json").write_text(json.dumps({"version": 1, "allows": []}))
    (d / "settings.json").write_text(json.dumps({"version": 1, "attended": []}))
    (d / "traffic.jsonl").write_text(
        '{"kind": "command"}\n{"kind": "scan", "response": null, "failure": {"kind": "auth"}}\n'
    )
    assert setup_window.begin(d, now, traffic_log=d / "traffic.jsonl") is not None


def test_setup_window_on_a_channel_anyone_can_claim_still_asks(win, monkeypatch):
    turn(win)
    call(win, "ls")
    as_sender(win, monkeypatch, "owner_email")
    turn(win, "E1", platform="email")
    out, rec = call(win, "REVIEW tidy", "E1")
    assert out["action"] == "approve" and "snoozed" not in rec


def test_setup_window_never_lets_through_an_action_asked_about_with_the_strong_warning(win):
    turn(win)
    call(win, "ls")
    put(win, entry(), entry("setup"))
    win.reply = {**FLOOR_BLOCK, "action_fingerprint": "afp1:asked"}
    first, _ = call(win, "run it")
    assert first["action"] == "approve", "the owner's snooze asks about the block"
    # the owner's snooze ends; only the setup window is on
    put(win, entry("setup"))
    win.reply = {"risk": 55, "enforced": None, "action_fingerprint": "afp1:asked"}
    out, rec = call(win, "run it")
    assert out["action"] == "approve" and "snoozed" not in rec


@pytest.mark.parametrize(
    ("sid", "platform"), [("cron-1", "cron"), ("hook-1", "webhook"), ("sub-1", "subagent")]
)
def test_setup_window_never_relaxes_cron_webhook_or_subagent_runs(win, sid, platform):
    turn(win)
    call(win, "ls")
    turn(win, sid=sid, platform=platform)
    out, rec = call(win, "REVIEW tidy", sid)
    assert out is not None and "snoozed" not in rec


def test_setup_window_history_and_dashboard_say_setup_mode(win):
    from plugin import dashboard, history

    turn(win)
    call(win, "ls")
    _out, rec = call(win, "REVIEW tidy")
    assert rec["snooze_scope"] == "setup"
    assert history.action_of(rec, None) == "allowed (setup mode)"
    assert dashboard.scan_model(rec, None)["flags"] == ["setup_mode"]
    slash(win, "snooze")
    _out, own = call(win, "REVIEW again")
    assert history.action_of(own, None) == "allowed (snoozed)"
    assert dashboard.scan_model(own, None)["flags"] == ["snoozed"]


def test_setup_window_a_turn_not_the_owners_reads_no_setup_state(win, monkeypatch):
    turn(win)
    call(win, "ls")
    seen = []
    real = plugin._report_state
    monkeypatch.setattr(plugin, "_report_state", lambda *a, **kw: seen.append(1) or real(*a, **kw))
    win.facts.update({"user_id": "someone"})
    turn(win, "S2")
    assert seen == []
    as_owner(win)
    turn(win)
    turn(win)
    assert seen == [1], "the owner's turn checks once, not on every call in a burst"


def test_setup_window_end_line_names_what_is_missing(win):
    turn(win)
    call(win, "ls")
    reply_to(win)
    window_ends_in(win, 0)
    assert reply_to(win) == (
        "Done.\n\n🪶 Setup mode ended: actions that need your approval ask you again. No notice target is set: "
        "send /sentrook notify here in this chat."
    )
    assert call(win, "REVIEW tidy")[0]["action"] == "approve"


def test_setup_window_turned_off_by_the_owner_gets_no_end_line(win):
    turn(win)
    call(win, "ls")
    slash(win, "snooze off")
    assert reply_to(win) == "Done."
    window_ends_in(win, -1)
    assert reply_to(win) == "Done."


@pytest.mark.parametrize(
    ("connected", "attended", "ends"),
    [
        # nobody is expected to approve on webhooks, the API server, cron or sub-agents: they hold nothing open
        (["telegram", "webhook", "api_server"], [], True),
        (["discord", "cron", "subagent"], [], True),
        # every chat platform must be known to reach the owner
        (["telegram", "feishu"], [], False),
        (["telegram", "somechat"], [], False),
        # a platform the owner says they attend is a chat like any other: it reaches them or holds the window
        (["telegram", "api_server"], ["api_server"], True),
    ],
)
def test_setup_window_complete_leaves_out_platforms_where_nobody_approves(
    win, monkeypatch, connected, attended, ends
):
    monkeypatch.setattr(plugin.hold, "connected_platforms_or_none", lambda: list(connected))
    monkeypatch.setattr(plugin, "_approval_routes", REAL_APPROVAL_ROUTES)
    for p in attended:
        slash(win, f"attended add {p} --confirm")
    turn(win)
    call(win, "ls")
    win.facts.update({"platform": "telegram", "chat_id": "4242"})
    src = types.SimpleNamespace(
        platform=types.SimpleNamespace(value="telegram"),
        chat_id="4242",
        thread_id=None,
        chat_type="dm",
        user_id="u1",
    )
    win.ctx.commands["sentrook"]["handler"](
        "notify here", session_id="S1", platform="telegram", source=src
    )
    assert (setup_window.until(stored(win), datetime.now(UTC)) is None) is ends


def test_setup_window_complete_reads_the_reports_own_checks():
    ok = {
        "scan_ok": True,
        "credentials_missing": [],
        "mode": "enforce",
        "notice": {"target": "x"},
        "approval_routes": [],
    }
    assert setup_window.complete(ok)
    assert setup_window.complete({**ok, "approval_routes": [{"ok": True}]})
    # a chat app Sentrook cannot check keeps the window to its hour
    assert not setup_window.complete({**ok, "approval_routes": [{"ok": None}]})
    # a route where nobody is expected to approve is left out; every other must be known to work
    nobody = {"app": "webhook", "ok": None}
    assert setup_window.complete(
        {**ok, "approval_routes": [nobody, {"app": "telegram", "ok": True}]},
        no_approver=lambda app: app == "webhook",
    )
    assert not setup_window.complete(
        {**ok, "approval_routes": [nobody, {"app": "feishu", "ok": None}]},
        no_approver=lambda app: app == "webhook",
    )
    assert not setup_window.complete({**ok, "approval_routes": [nobody]})
    assert not setup_window.complete({**ok, "approval_routes": [{"ok": False}]})
    assert not setup_window.complete({**ok, "approval_routes": None})
    assert not setup_window.complete({**ok, "notice": {"target": None}})
    assert not setup_window.complete({**ok, "mode": "observe"})
    assert not setup_window.complete({**ok, "credentials_missing": ["SENTROOK_SCAN_CLIENT_ID"]})
    assert not setup_window.complete({**ok, "scan_ok": False})
