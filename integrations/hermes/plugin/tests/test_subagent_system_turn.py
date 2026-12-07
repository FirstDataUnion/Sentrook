"""Whether a sub-agent asks in a chat follows whether its parent asks there.

Hermes wakes the owner's chat with a turn of its own, for example when a background process started with
`notify: true` finishes. That turn is not the owner's message (its trigger is `system`, its sender unknown), but the
chat is still attended: the parent's own reviews are prompts there. Sub-agents the parent starts in that turn ask
there too, as they did after the chat's last owner turn. A chat with no owner turn, a cron job and Hermes approving
sub-agent prompts by itself still hold them.
"""

import pytest

import plugin
from plugin import hold

from . import test_subagent_attended
from .test_hold import resolutions
from .test_holds_v2 import HELD
from .test_subagent_attended import OWNER_DM, QUIET, answer, child_send, delegate

#: The sub-agent harness: the owner's Telegram DM, Hermes not approving sub-agent prompts by itself.
h = test_subagent_attended.h

#: A finished background process's notice, as Hermes delivers it into the chat that started the process.
PROCESS_NOTICE = (
    "[IMPORTANT: Background process proc_7f2a completed (exit code 0).\n"
    "Command: pytest -q\nOutput:\n12 passed]"
)


def system_turn(h, sid="P1", platform="telegram", facts=OWNER_DM, turn="t-wake"):
    """Hermes wakes session `sid` with a background-process notice; the parent then delegates (a quiet scan)."""
    h.facts = dict(facts)
    h.ctx.hooks["pre_llm_call"](
        turn_id=turn,
        user_message=PROCESS_NOTICE,
        platform=platform,
        sender_id="",
        session_id=sid,
        task_id=sid,
    )
    h.reply, kept = dict(QUIET), h.reply
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="delegate_task",
        args={"tasks": [{"goal": "Fix the failing test."}]},
        tool_call_id=f"d-{turn}",
        turn_id=turn,
        session_id=sid,
        task_id=sid,
    )
    h.reply = kept
    assert out is None
    scan = [r for r in h.traffic() if r.get("kind") == "scan"][-1]
    assert scan["planir"]["trigger"]["kind"] != "message", "the wake is not the owner's message"
    return sid


def parent_review(h, sid="P1", turn="t-wake"):
    """A review of the parent's own in the system turn."""
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="send_message",
        args={"action": "send", "target": "discord:#ops-reports", "message": "Tests pass."},
        tool_call_id=f"own-{turn}",
        turn_id=turn,
        session_id=sid,
        task_id=sid,
    )
    hold.wait_for_notices()
    return out


# ---- must ask in the parent chat ----------------------------------------------------------------------------------


@pytest.mark.parametrize("no_pass", [False, True], ids=["owner-pass", "no-owner-pass"])
def test_a_subagent_started_in_a_system_turn_of_the_owners_chat_asks_there(h, no_pass):
    if no_pass:
        h.reply = {**h.reply, "owner_pass": None}
    delegate(h)  # the owner's own turn
    system_turn(h)
    assert parent_review(h)["action"] == "approve", "the parent asks in this turn"
    out, rec = child_send(h)
    assert out["action"] == "approve" and out != HELD
    assert rec["parent_chat"] is True
    assert "hold" not in rec


def test_a_subagent_prompt_nobody_answers_in_a_system_turn_falls_back_to_a_hold(h):
    delegate(h)
    system_turn(h)
    out, _rec = child_send(h)
    answer(h, out, "timeout", "sub-P1-1")
    [res] = resolutions(h)
    assert res["decision"] == "held" and res["hold"]["id"]


def test_the_owners_record_survives_several_system_turns(h):
    delegate(h)
    system_turn(h, turn="t-wake-1")
    system_turn(h, turn="t-wake-2")
    out, rec = child_send(h)
    assert out["action"] == "approve" and rec["parent_chat"] is True


# ---- must stay a hold ---------------------------------------------------------------------------------------------


def test_a_system_turn_of_a_chat_whose_owner_never_spoke_holds_its_subagents(h):
    system_turn(h)
    out, rec = child_send(h)
    assert out == HELD and "parent_chat" not in rec


def test_a_system_turn_of_a_webhook_session_holds_its_subagents(h):
    system_turn(
        h, platform="webhook", facts={"platform": "webhook", "user_id": "webhook:github-push"}
    )
    out, rec = child_send(h)
    assert out == HELD and "parent_chat" not in rec


def test_a_cron_jobs_subagent_stays_a_hold_after_a_system_turn(h, monkeypatch):
    delegate(h)
    monkeypatch.setenv("HERMES_CRON_SESSION", "1")
    system_turn(h)
    monkeypatch.delenv("HERMES_CRON_SESSION")
    out, rec = child_send(h)
    assert out == HELD and "parent_chat" not in rec


def test_hermes_approving_subagent_prompts_by_itself_still_holds_them_after_a_system_turn(
    h, monkeypatch
):
    delegate(h)
    system_turn(h)
    monkeypatch.setattr(
        plugin, "hermes_config", lambda: {"delegation": {"subagent_auto_approve": True}}
    )
    out, rec = child_send(h)
    assert out == HELD and "parent_chat" not in rec


def test_a_system_turn_on_another_platform_does_not_take_the_owners_record(h, monkeypatch):
    monkeypatch.setenv("DISCORD_ALLOWED_USERS", "u-owner")
    delegate(h)  # the owner's turn on Telegram
    system_turn(
        h,
        platform="discord",
        facts={"platform": "discord", "chat_type": "dm", "user_id": "u-owner"},
    )
    out, rec = child_send(h)
    assert out == HELD and "parent_chat" not in rec


@pytest.mark.parametrize("notifier", [True, False], ids=["notifier", "no-notifier"])
def test_a_subagent_started_in_a_turn_hermes_starts_in_the_terminal_session(h, notifier):
    """Must fire: a turn Hermes starts in the owner's terminal session (a notice) while the session has an approval
    notifier keeps the owner's record, so a sub-agent it starts asks there.
    Must stay silent: the same turn with no notifier is one nobody attends, and its sub-agent is held."""
    delegate(h, platform="cli", facts={})  # the owner's own turn: its sub-agents ask
    h.gw.viewer_turn = False
    h.gw.notifier = notifier
    system_turn(h, sid="P1", platform="cli", facts={})
    out, _rec = child_send(h)
    if notifier:
        assert out["action"] == "approve"
    else:
        assert out == HELD
