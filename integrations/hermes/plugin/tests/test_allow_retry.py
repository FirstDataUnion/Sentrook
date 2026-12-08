"""`allow` on a call held in a session with no cron job or source tells the agent there it may retry.

Such a hold offers `allow` alone, a one-use pass bound to the exact call. The hold keeps the Hermes session key of the
session it was held in, and `allow` asks Hermes to post a note into that session (`PluginContext.inject_message`), so
the agent retries the call and the pass lets it through once. Where Hermes does not take the note (the session has
ended, or the owner has not let Sentrook post into sessions) or the answer comes from the command line, only the pass
is set and the reply says the agent was not told. Holds on a cron job or with a source post nothing. The note's text is
shared with the OpenClaw plugin (`integrations/fixtures/hold/cases.json`, `retry`).
"""

import argparse
import json
import types

import pytest

import plugin
from plugin import hold

from .test_hold import FIXTURES, held_call_harness, holds, slash, turn

KEY = "agent:main:telegram:dm:4242"
SID = {"session_id": "s-retry", "task_id": "s-retry"}
#: The scanner lets the owner pass the call once.
ONCE = {"risk": 47, "enforced": None, "owner_pass": "once"}
HELD = {"action": "block", "message": FIXTURES["held_text"]}
RETRY = FIXTURES["retry"]


@pytest.fixture
def h(harness, monkeypatch):
    """The held-call harness with no cron job, Hermes's session facts naming the session `KEY`, and an
    `inject_message` that records each note (`.notes`) and takes it unless a test sets `.takes`."""
    fake = held_call_harness(harness, monkeypatch)
    fake.reply = dict(ONCE)
    fake.ctx.current_cron_execution = lambda: None
    fake.facts = {"key": KEY}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(fake.facts))
    fake.notes = []
    fake.takes = True

    def inject_message(content, role="user", *, session_key=None, origin=None):
        fake.notes.append(
            {"content": content, "role": role, "session_key": session_key, "origin": origin}
        )
        if isinstance(fake.takes, Exception):
            raise fake.takes
        return fake.takes

    fake.ctx.inject_message = inject_message
    return fake


def call(h, sid=SID):
    """The same send each time, from session `sid`: the directive and the scan record."""
    turn(h, sid=sid)
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="send_message",
        args={
            "action": "send",
            "target": "discord:#ops-reports",
            "message": "Daily brief: 3 closed",
        },
        tool_call_id="c1",
        turn_id=f"t-{sid['session_id']}",
        **sid,
    )
    hold.wait_for_notices()
    return out, [r for r in h.traffic() if r.get("kind") == "scan"][-1]


def records(h, kind):
    return [r for r in h.traffic() if r.get("kind") == kind]


def cli(h, capsys, *argv):
    parser = argparse.ArgumentParser()
    h.ctx.cli["setup_fn"](parser)
    h.ctx.cli["handler_fn"](parser.parse_args(list(argv)))
    return capsys.readouterr().out.rstrip("\n")


# ---- must fire ----------------------------------------------------------------------------------------------------


def test_allow_posts_the_note_into_the_held_session_and_the_retry_goes_through_once(h):
    out, rec = call(h)
    assert out == HELD
    hid = rec["hold"]["id"]
    assert rec["hold"]["offers"] == ["allow"]
    [kept] = holds(h)
    assert kept["session_key"] == KEY

    reply = slash(h, f"allow {hid}")

    [note] = h.notes
    assert note["session_key"] == KEY and note["role"] == "user" and note["origin"] is None
    assert note["content"] == hold.retry_note_text(kept)
    assert note["content"].startswith(
        "Sentrook: the owner allowed the send_message call that was held earlier"
    )
    assert reply.startswith(
        "The next identical call from an unattended run may go through once, until "
    )
    assert (
        "Sentrook asked Hermes to tell the agent in the session the call was held in that it may retry"
        in reply
    )
    [posted] = records(h, "retry_note")
    assert (posted["hold_id"], posted["outcome"]) == (hid, "posted") and posted["pass_id"] in reply
    # The agent retries: the pass lets the identical call through once, and only once.
    out, rec = call(h)
    assert out is None and rec["decision"] == "allowed_by_pass"
    out, rec = call(h)
    assert out == HELD and rec["decision"] == "held"


def test_the_note_names_the_call_as_the_shared_fixture_says():
    assert hold.RETRY_NOTE == RETRY["note"]
    for case in RETRY["cases"]:
        assert (
            hold.retry_note_text({"tool": case["tool"], "description": case["description"]})
            == case["note"]
        )


# ---- must stay silent ---------------------------------------------------------------------------------------------


def test_when_hermes_does_not_take_the_note_only_the_pass_is_set_and_the_reply_says_why(h):
    h.takes = False
    _out, rec = call(h)
    reply = slash(h, f"allow {rec['hold']['id']}")
    assert len(h.notes) == 1
    assert reply.startswith(
        "The next identical call from an unattended run may go through once, until "
    )
    assert (
        "Hermes did not take Sentrook's note for the session the call was held in, so the agent was not told"
        in reply
    )
    assert "plugins.entries.sentrook.allow_gateway_injection: true" in reply
    assert [r["outcome"] for r in records(h, "retry_note")] == ["refused"]
    out, rec = call(h)
    assert out is None and rec["decision"] == "allowed_by_pass"


def test_a_failing_inject_message_still_leaves_the_pass(h):
    h.takes = RuntimeError("gateway gone")
    _out, rec = call(h)
    reply = slash(h, f"allow {rec['hold']['id']}")
    assert "so the agent was not told" in reply
    assert [r["outcome"] for r in records(h, "retry_note")] == ["refused"]
    assert call(h)[0] is None


def test_a_hermes_without_inject_message_says_the_agent_was_not_told(h):
    del h.ctx.inject_message
    _out, rec = call(h)
    reply = slash(h, f"allow {rec['hold']['id']}")
    assert "so the agent was not told" in reply
    assert call(h)[0] is None


def test_the_command_line_cannot_post_the_note(h, capsys):
    """`hermes sentrook allow` runs in its own process, where Hermes has no session to post into."""
    _out, rec = call(h)
    reply = cli(h, capsys, "allow", rec["hold"]["id"])
    assert h.notes == []
    assert "not from the command line, so the agent was not told" in reply
    assert [r["outcome"] for r in records(h, "retry_note")] == ["no_route"]
    assert call(h)[0] is None


def test_a_chat_that_started_a_new_conversation_gets_no_note(h):
    """Hermes's session key names the chat: after /new or a reset it runs another session, which never saw the call."""
    _out, rec = call(h)
    hid = rec["hold"]["id"]
    turn(h, sid={"session_id": "s-fresh", "task_id": "s-fresh"})
    reply = slash(h, f"allow {hid}")
    assert h.notes == []
    assert (
        "has started a new conversation since, which never saw the call, so Sentrook posted no note"
        in reply
    )
    assert [r["outcome"] for r in records(h, "retry_note")] == ["moved"]


def test_a_sub_agents_turn_does_not_move_the_chat_on(h):
    """A delegated child's turn carries its parent's session key; it is not a new conversation of the chat."""
    _out, rec = call(h)
    h.ctx.hooks["pre_llm_call"](
        turn_id="t-child",
        user_message="Summarise the brief.",
        platform="subagent",
        sender_id="u1",
        session_id="s-child",
        task_id="s-child",
        parent_session_id=SID["session_id"],
    )
    slash(h, f"allow {rec['hold']['id']}")
    assert [n["session_key"] for n in h.notes] == [KEY]


def test_the_session_key_file_keeps_no_raw_key(h):
    call(h)
    files = list((h.dir / "sentrook" / "session-keys").iterdir())
    assert len(files) == 1 and KEY not in files[0].name
    assert json.loads(files[0].read_text()) == {"sid": SID["session_id"]}


def test_a_hold_with_no_session_key_answers_as_before(h):
    """Held outside a Hermes session (or kept by an earlier version of the plugin): nothing to post into."""
    h.facts = {}
    _out, rec = call(h)
    assert "session_key" not in holds(h)[0]
    reply = slash(h, f"allow {rec['hold']['id']}")
    assert h.notes == [] and records(h, "retry_note") == []
    assert reply.startswith(
        "The next identical call from an unattended run may go through once, until "
    )


def test_a_cron_jobs_hold_keeps_no_session_key_and_posts_no_note(h):
    run = types.SimpleNamespace(job_id="job-j", job_name="job-j name")
    h.ctx.current_cron_execution = lambda: run
    _out, rec = call(h, sid={"session_id": "cron-1", "task_id": "cron-1"})
    assert "session_key" not in holds(h)[0]
    reply = slash(h, f"allow {rec['hold']['id']}")
    assert reply.startswith("Job job-j may make this call once")
    assert h.notes == [] and records(h, "retry_note") == []


def test_a_hold_with_a_source_keeps_no_session_key(tmp_path):
    """A hold bound to a source (a sub-agent's parent session, a webhook route) is answered for that source."""
    (tmp_path / "salt").write_text("s")
    log = []
    hid, _repeat = hold.create(
        tmp_path,
        request_id="r1",
        session_ref="sref",
        tool="send_message",
        where="webhook run",
        hint=None,
        notice={},
        now=hold.datetime.now(hold.UTC),
        record=log.append,
        sid="s1",
        source={"kind": "webhook", "ref": "src-1", "name": "alerts"},
        match={"key": "m"},
        level="once",
        offers=["allow", "deny"],
        session_key=KEY,
    )
    stored = json.loads((tmp_path / "holds.json").read_text())["holds"]
    assert [h["id"] for h in stored] == [hid] and "session_key" not in stored[0]


def test_a_sub_agents_call_and_the_background_review_keep_no_session_key(h):
    assert plugin._retry_key({"subagent": False}) == KEY
    for built in ({"subagent": True}, {"loop_save": True}, {"background_run": True}):
        assert plugin._retry_key(built) == ""


def test_the_session_key_is_never_recorded_or_shown(h):
    _out, rec = call(h)
    hid = rec["hold"]["id"]
    why = slash(h, f"why {hid}")
    status = slash(h, "status")
    slash(h, f"allow {hid}")
    call(h)
    assert KEY not in why and KEY not in status
    assert KEY not in (h.dir / "sentrook" / "traffic.jsonl").read_text()
