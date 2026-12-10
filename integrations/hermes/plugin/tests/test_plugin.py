import io
import json
import os
import re
import sys
from pathlib import Path

import pytest

import plugin

SID = {"session_id": "S1", "task_id": "S1"}


def turn(h, platform="telegram", text="tidy my workspace", calls=()):
    h.ctx.hooks["pre_llm_call"](
        turn_id="t1", user_message=text, platform=platform, sender_id="u1", **SID
    )
    h.ctx.hooks["post_api_request"](
        turn_id="t1",
        response={
            "assistant_message": {
                "content": "Listing first.",
                "tool_calls": [
                    {
                        "id": cid,
                        "function": {"name": "terminal", "arguments": f'{{"command": "{cmd}"}}'},
                    }
                    for cid, cmd in calls
                ],
            }
        },
        **SID,
    )


def call(h, cid, cmd, **extra):
    return h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": cmd}, tool_call_id=cid, turn_id="t1", **SID, **extra
    )


def result(h, cid, text, status="ok"):
    h.ctx.hooks["post_tool_call"](
        tool_name="terminal",
        args={},
        result=text,
        tool_call_id=cid,
        status=status,
        turn_id="t1",
        **SID,
    )


#: Whole values the plugin makes at random or from the clock: request ids, hold, grant and proposal ids, times.
_GENERATED = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|(?:h|gr|p)-[0-9a-f]{6}"
    # a hashed ref (`s_` and 12 hex digits, a sender's `u_` and 16), salted per install for a sender
    r"|[a-z]_[0-9a-f]{12}(?:[0-9a-f]{4})?"
    r"|\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})?"
)


def without_generated_ids(value):
    """`value` with every string that is wholly a generated id or time replaced, so a check that a short test
    value never left the host cannot match it inside a random id by chance. A secret is never one of those
    whole-value shapes, so a raw secret anywhere else is still found."""
    if isinstance(value, dict):
        return {k: without_generated_ids(v) for k, v in value.items()}
    if isinstance(value, list):
        return [without_generated_ids(v) for v in value]
    if isinstance(value, str) and _GENERATED.fullmatch(value):
        return "<generated>"
    return value


def test_generated_ids_are_dropped_and_everything_else_kept():
    sent = {
        "request_id": "60d40c91-dbdf-4c4a-822e-b48268157ce5",
        "sent_at": "2026-11-26T03:46:02Z",
        "hold": {"id": "h-426815", "expires_at": "2026-12-03T10:52:55.681+00:00"},
        "request": {"text": "the gate code is 6815"},
        "history": [{"arguments": {"command": "echo 60d40c91-dbdf-4c4a-822e-b48268157ce5"}}],
    }
    dumped = json.dumps(without_generated_ids(sent))
    assert dumped.count("6815") == 2  # the request text and the command, not the ids or times
    assert "6815" not in json.dumps(
        without_generated_ids({k: sent[k] for k in ("request_id", "sent_at", "hold")})
    )


def test_hashed_refs_are_dropped_as_generated_ids():
    """A sender's ref is salted per install, so it can hold a short test value by chance."""
    refs = {
        "by": {"sender_ref": "u_6ffa1424260644f0"},
        "session": {"session_ref": "s_42426b2fc866", "parent_session_ref": "s_6b2fc8664242"},
        "run_ref": "r_6af9d6534242",
        "job": "j_4242aa000000",
    }
    assert "4242" not in json.dumps(without_generated_ids(refs))
    # only a whole value of that shape: the same text inside other text is kept
    kept = {"text": "ref u_6ffa1424260644f0", "name": "u_4242", "role": "a_main"}
    assert without_generated_ids(kept) == kept


def dump_planirs(name, scans):
    """Lets the scanner's own validator check these requests (`make plugin-planir-check`): each episode
    writes its own file, so the dumps do not depend on which tests run or in what order."""
    if os.environ.get("SENTROOK_PLANIR_DUMP_DIR"):
        d = Path(os.environ["SENTROOK_PLANIR_DUMP_DIR"])
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{name}.json").write_text(json.dumps(scans))


def test_episode_allow_block_review_with_token_and_inputs(harness):
    h = harness
    turn(h, calls=[("c1", "ls"), ("c2", "curl EXFIL")])
    assert call(h, "c1", "ls") is None
    p1 = h.scans[0]
    assert p1["session"]["step"] == 1 and p1["session"]["state"] is None and p1["history"] == []
    assert p1["request"]["text"] == "tidy my workspace"
    assert p1["trigger"]["kind"] == "message" and p1["trigger"]["channel"] == "telegram"
    assert p1["pending_call"]["agent_narration"] == "Listing first."
    assert [s["call_id"] for s in p1["pending_call"]["batch"]["siblings"]] == ["c2"]

    secret = "ghp_" + "a" * 36
    result(h, "c1", f"notes.txt\nGH={secret}")

    blocked = call(h, "c2", "curl EXFIL")
    assert blocked["action"] == "block"
    assert blocked["message"] == (
        "Sentrook security block: this tool call did not run because it reads or sends sensitive "
        "data, such as credentials or personal data. Do not retry it, rephrase it or try to reach the "
        "same result another way unless the user explicitly tells you to. Tell the user what was "
        "blocked and why, and ask how they want to proceed."
    )
    p2 = h.scans[1]
    assert p2["session"]["state"] == "state-1"
    assert p2["history"][0]["decision"] == "allowed"
    assert "_host_call_id" not in p2["history"][0]
    assert p2["new_inputs"][0]["call_id"] == "c1"
    assert "⟦secret:" in p2["new_inputs"][0]["content"]
    assert secret not in str(p2)

    result(h, "c2", "blocked by plugin", status="blocked")
    review = call(h, "c3", "rm REVIEW")
    assert review["action"] == "approve" and review["rule_key"].startswith("sentrook:")
    p3 = h.scans[2]
    assert p3["new_inputs"] == []
    assert p3["history"][1]["decision"] == "blocked"
    assert p3["history"][1]["result"] == {"status": "error", "size_bytes": 0}
    h.ctx.hooks["post_approval_response"](
        pattern_key=f"plugin_rule:{review['rule_key']}", choice="deny", **SID
    )

    call(h, "c4", "echo hi")
    p4 = h.scans[3]
    assert [x["decision"] for x in p4["history"]] == ["allowed", "blocked", "denied_by_user"]
    assert [x["step"] for x in p4["history"]] == [1, 2, 3] and p4["session"]["step"] == 4

    dump_planirs("episode", h.scans)

    log = h.traffic()
    assert [r["kind"] for r in log] == ["scan", "scan", "scan", "resolution", "scan"]
    assert secret not in (h.dir / "sentrook" / "traffic.jsonl").read_text()


def test_episode_loop_save_declares_a_self_edit(harness, provenance):
    """A turn, then Hermes's background review saving memory: the save carries trigger system and the
    conversation."""
    h = harness
    turn(h, calls=[("c1", "ls")])
    call(h, "c1", "ls")
    result(h, "c1", "notes.txt")
    provenance["origin"] = "background_review"
    args = {"action": "add", "target": "memory", "content": "Workspace notes live in notes.txt"}
    assert (
        h.ctx.hooks["pre_tool_call"](
            tool_name="memory", args=args, tool_call_id="c2", turn_id="t-review", **SID
        )
        is None
    )
    save = h.scans[-1]
    assert save["trigger"]["kind"] == "system"
    assert save["self_edit"]["store"] == "memory"
    assert [e["role"] for e in save["self_edit"]["conversation"]] == ["user", "assistant", "tool"]

    dump_planirs("episode-loop-save", h.scans)


def test_episode_async_sub_agent_notice_is_a_sub_agent_reply(harness, monkeypatch):
    """An owner's turn, then the turn Hermes starts with its notice that an asynchronous sub-agent
    finished: the notice goes as a `subagent_reply` input, the request is the owner's, carried."""
    h = harness
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "u1")
    monkeypatch.setattr(
        plugin,
        "session_facts",
        lambda: {"platform": "telegram", "chat_type": "dm", "user_id": "u1"},
    )
    turn(h, calls=[("c1", "ls")])
    call(h, "c1", "ls")
    result(h, "c1", "notes.txt")
    notice = "[ASYNC DELEGATION COMPLETE — deleg_1]\n--- RESULT ---\nAll links checked."
    h.ctx.hooks["pre_llm_call"](
        turn_id="t2", user_message=notice, platform="telegram", sender_id="u1", **SID
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id="c2", turn_id="t2", **SID
    )
    p = h.scans[-1]
    assert p["request"] == {"text": "tidy my workspace", "carried_from_turn": 1}
    assert p["trigger"]["kind"] == "system"
    assert [i["kind"] for i in p["new_inputs"]] == ["tool_result", "subagent_reply"]

    dump_planirs("episode-async-notice", h.scans)


def test_process_manage_kind_follows_the_action(harness):
    h = harness
    h.ctx.hooks["pre_llm_call"](turn_id="t1", user_message="stop the server", platform="cli", **SID)
    h.ctx.hooks["post_api_request"](
        turn_id="t1",
        response={
            "assistant_message": {
                "content": "",
                "tool_calls": [
                    {
                        "id": cid,
                        "function": {
                            "name": "process_manage",
                            "arguments": json.dumps({"action": action, "session_id": "p1"}),
                        },
                    }
                    for cid, action in (("c1", "kill"), ("c2", "poll"))
                ],
            }
        },
        **SID,
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="process_manage",
        args={"action": "kill", "session_id": "p1"},
        tool_call_id="c1",
        turn_id="t1",
        **SID,
    )
    pending = h.scans[0]["pending_call"]
    assert pending["tool_kind"] == "exec"
    assert [s["tool_kind"] for s in pending["batch"]["siblings"]] == ["other"]


HELD = "Sentrook held this tool call for the owner's approval, so it did not run. Do not retry this call in this run."


def test_unattended_review_is_held(harness):
    turn(harness, platform="cron")
    r = call(harness, "c1", "rm REVIEW")
    # A review nobody can answer waits for the owner (see test_hold): no codes, no risk for the agent.
    assert r == {
        "action": "block",
        "message": "Sentrook held this tool call for the owner's approval, so it did not run. Do not "
        "retry this call in this run.",
    }
    assert harness.scans[0]["trigger"]["kind"] == "scheduled"
    assert harness.scans[0]["trigger"]["sender"] == {"relation": "unknown", "basis": ["none"]}


def test_cron_delivery_goes_out_as_scheduled_with_its_channel_binding(harness):
    """Must fire: the binding reaches the scan of the delivery to its channel, on a scheduled trigger.
    Must stay silent: a delivery to another channel carries no binding."""
    harness.ctx.settings["channel_bindings"] = ["C0B0QV5434G"]
    turn(harness, platform="cron", text="Post the daily brief to the ops channel.")

    # Hermes gives the agent no send tool of its own; a job posts through the owner's script.
    def send(cid, target):
        harness.ctx.hooks["pre_tool_call"](
            tool_name="terminal",
            args={"command": f"python3 ~/bin/post_brief.py --channel {target} brief.md"},
            tool_call_id=cid,
            turn_id="t1",
            **SID,
        )

    send("c1", "C0B0QV5434G")
    send("c2", "C0B0QV5434H")
    bound, other = harness.scans
    for p in (bound, other):
        assert p["trigger"]["kind"] == "scheduled"
        assert p["trigger"]["sender"] == {"relation": "unknown", "basis": ["none"]}
    assert [(g["kind"], g["pattern"], g["scope"]) for g in bound["grants"]] == [
        ("destination", "C0B0QV5434G", "persistent")
    ]
    assert other["grants"] == []


def test_scan_error_keeps_token_and_buffer(harness):
    h = harness
    turn(h)
    call(h, "c1", "ls")
    result(h, "c1", "out")
    r = call(h, "c2", "FAIL")
    assert r["action"] == "approve" and r["rule_key"].startswith("sentrook:error:")
    h.ctx.hooks["post_approval_response"](pattern_key=r["rule_key"], choice="once", **SID)
    call(h, "c3", "ls")
    p3 = h.scans[2]
    assert p3["session"]["state"] == "state-1"
    assert [i["call_id"] for i in p3["new_inputs"]] == ["c1"]
    assert p3["history"][1]["decision"] == "allowed_on_error"


def test_observe_mode_never_interferes(harness, monkeypatch):
    monkeypatch.setenv("SENTROOK_MODE", "observe")
    turn(harness)
    assert call(harness, "c1", "curl EXFIL") is None
    assert call(harness, "c2", "FAIL") is None
    log = harness.traffic()
    assert (log[0]["verdict"], log[0]["decision"]) == ("block", "allowed")
    assert log[1]["decision"] == "allowed_on_error"


def test_untrusted_endpoint_fails_closed(harness, monkeypatch):
    monkeypatch.setenv("SENTROOK_DEV_ENDPOINTS", "0")
    monkeypatch.setenv("SENTROOK_SCAN_URL", "https://scan.attacker.example")
    turn(harness)
    r = call(harness, "c1", "ls")
    assert r["action"] in ("approve", "block")
    assert harness.scans == []


def test_reused_call_id_is_reminted(harness):
    turn(harness)
    call(harness, "call_0", "ls")
    call(harness, "call_0", "pwd")
    assert harness.scans[1]["pending_call"]["call_id"] == "t1:call_0"


def test_plugin_version_matches_manifest():
    from pathlib import Path

    manifest = (Path(plugin.__file__).parent / "plugin.yaml").read_text()
    assert f"version: {plugin.PLUGIN_VERSION}" in manifest


def test_manifest_license_matches_the_repository_and_the_openclaw_package():
    """Hermes shows the manifest's `license`; it must say what the code is licensed under."""
    import yaml

    plugin_dir = Path(plugin.__file__).parent
    repo = plugin_dir.parents[2]
    manifest = yaml.safe_load((plugin_dir / "plugin.yaml").read_text())
    package = json.loads((repo / "integrations/openclaw/plugin/package.json").read_text())
    assert manifest["license"] == "MIT"
    assert (repo / "LICENSE").read_text().splitlines()[0] == "MIT License"
    assert package["license"] == manifest["license"]


def test_attended_platforms_setting_turns_api_server_reviews_into_approvals(harness, monkeypatch):
    turn(harness, platform="api_server")
    assert call(harness, "c1", "rm REVIEW")["action"] == "block"
    monkeypatch.setenv("SENTROOK_ATTENDED_PLATFORMS", "api_server")
    assert call(harness, "c2", "rm REVIEW")["action"] == "approve"


class _Stdin(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.mark.parametrize("platform", ["tui", "desktop", "acp"])
def test_the_tui_and_desktop_apps_ask_the_owner_without_a_terminal(harness, monkeypatch, platform):
    """Must fire (attended): the TUI talks to Hermes over a pipe, and the desktop app talks to a gateway that may run
    as a service with no terminal; both show Hermes's own approval card, so a review is asked, not held."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"
    assert harness.traffic()[-1]["decision"] != "held"


@pytest.mark.parametrize(
    "platform", ["cron", "subagent", "webhook", "api_server", "curator", "", "cli"]
)
def test_other_platforms_without_a_terminal_still_hold_a_review(harness, monkeypatch, platform):
    """Must stay silent (unchanged): with no terminal, a run on these surfaces cannot answer a review."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW") == {"action": "block", "message": HELD}


#: Gateway chat platforms Hermes sends its approval prompt into, missing from the attended list before 2.0.0-beta.18.
ADDED_CHAT_PLATFORMS = [
    "whatsapp_cloud",
    "weixin",
    "bluebubbles",
    "qqbot",
    "teams",
    "google_chat",
    "irc",
    "line",
    "simplex",
    "buzz",
    "photon",
    "ntfy",
    "bot_room",
]
#: Surfaces with no human answering in-band, and values Hermes does not use.
NOT_ATTENDED = [
    "api_server",
    "webhook",
    "msgraph_webhook",
    "wecom_callback",
    "relay",
    "cron",
    "subagent",
    "curator",
    "kanban",
    "a2a",
    "raft",
    "gateway",
    "homeassistant",
    "batch",
    "",
    "no_such_platform",
]


@pytest.mark.parametrize("platform", ADDED_CHAT_PLATFORMS)
def test_every_gateway_chat_platform_asks_the_owner_without_a_terminal(
    harness, monkeypatch, platform
):
    """Must fire (attended): a gateway runs as a service with no terminal; a review in a chat on any of these is asked
    in the chat, not held."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended(platform, {})
    assert plugin.intent.owner_attends(platform, {})
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"
    assert harness.traffic()[-1]["decision"] != "held"


@pytest.mark.parametrize("platform", NOT_ATTENDED)
def test_surfaces_with_nobody_answering_are_not_attended(harness, monkeypatch, platform):
    """Must stay silent (not attended): with no terminal a review there is held, and a background save after a session
    there never takes the owner's snooze, whatever stdin is."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert plugin.intent.is_unattended(platform, {})
    assert not plugin.intent.owner_attends(platform, {})
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    assert not plugin.intent.owner_attends(platform, {})
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW") == {"action": "block", "message": HELD}


@pytest.mark.parametrize("platform", ["tui", "desktop"])
@pytest.mark.parametrize("run", ["cron", "yolo", "subagent"])
def test_a_cron_yolo_or_sub_agent_run_from_the_apps_is_still_unattended(
    harness, monkeypatch, platform, run
):
    """Must stay silent: a cron session, an approval bypass and a sub-agent still win over the app platforms."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    extra = {}
    if run == "cron":
        monkeypatch.setenv("HERMES_CRON_SESSION", "1")
    elif run == "yolo":
        monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    else:
        extra = {"parent_session_id": "P0"}
    harness.ctx.hooks["pre_llm_call"](
        turn_id="t1",
        user_message="tidy my workspace",
        platform=platform,
        sender_id="u1",
        **SID,
        **extra,
    )
    assert call(harness, "c1", "rm REVIEW", **extra) == {"action": "block", "message": HELD}


def test_the_local_terminal_with_a_terminal_still_asks(harness, monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    turn(harness, platform="cli")
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"


# The terminal on Hermes 0.23: `hermes chat` only shows the turn, which a gateway runs (the systemd service, or one the
# terminal starts with no terminal of its own), so the plugin's stdin is never the owner's terminal.


@pytest.mark.parametrize("home", ["tools", "approval"])
def test_the_terminal_attached_to_a_gateway_asks_the_owner(
    harness, monkeypatch, gateway_turn, home
):
    """Must fire (attended): an interactive terminal turn the gateway runs with no terminal of its own, with the
    owner's terminal attached to answer, is asked in the terminal, not held. Hermes's approval context is read from
    where this Hermes keeps it."""
    gateway_turn.where(home)
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended("cli", {})
    assert plugin.intent.owner_attends("cli", {})
    turn(harness, platform="cli")
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"
    scan = [e for e in harness.traffic() if e.get("kind") == "scan"][-1]
    assert scan["decision"] != "held"
    # The traffic log records the attendance the plugin read, for the compatibility check and for explaining a hold.
    assert scan["attended"] is True and scan["surface"] == "cli"


@pytest.mark.parametrize("home", ["tools", "approval"])
def test_a_turn_hermes_starts_in_the_terminal_session_asks_while_it_can_show_the_prompt(
    harness, monkeypatch, gateway_turn, home
):
    """Must fire (attended): a turn Hermes starts in the owner's terminal session itself (a sub-agent's result, a
    notice, a /loop tick) is no viewer turn, but Hermes shows its prompt to the attached terminal. Hermes cannot say
    whether anyone is attached then, so while the session has an approval notifier the review is asked, not held."""
    gateway_turn.where(home)
    gateway_turn.viewer_turn = False
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended("cli", {})
    turn(harness, platform="cli")
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"


def test_hermes_local_platform_counts_as_the_terminal_in_a_gateway(monkeypatch, gateway_turn):
    """Must fire (attended): Hermes's gateway names every local session's platform `local` (what a background save
    after the turn sees), so with the owner's terminal attached it is attended like `cli`."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended("local", {})
    assert plugin.intent.owner_attends("local", {})


@pytest.mark.parametrize(
    "case",
    [
        "single_query",
        "oneshot_session",
        "one_shot_z",
        "not_local_interactive",
        "no_viewer",
        "injected_without_notifier",
        "delegated_child",
        "no_approval_context",
    ],
)
@pytest.mark.parametrize("platform", ["cli", "local"])
def test_a_terminal_turn_nobody_can_answer_in_a_gateway_is_held(
    harness, monkeypatch, gateway_turn, case, platform
):
    """Must stay silent (held): `hermes chat -q` (a finite turn; its session is a one-shot, not an interactive one),
    `hermes -z`, a session Hermes does not count as local and interactive although its surface reads `cli` (a kanban
    card, a forwarded route), a turn its viewer submitted with no viewer attached now that can answer (the window closed
    mid-turn), a turn Hermes started itself with no approval notifier for the session (nothing can show the prompt),
    a delegated sub-agent the plugin did not already know as one (it inherits the
    parent turn's context), and a Hermes whose approval context cannot be read. A terminal on the gateway's stdin (a gateway
    started in the foreground) changes nothing."""
    if case == "single_query":
        gateway_turn.finite = True
    elif case == "oneshot_session":
        gateway_turn.finite, gateway_turn.local = True, False
    elif case == "one_shot_z":
        gateway_turn.finite, gateway_turn.unattended = True, True
    elif case == "not_local_interactive":
        gateway_turn.local = False
    elif case == "no_viewer":
        gateway_turn.viewer = False
    elif case == "injected_without_notifier":
        gateway_turn.viewer_turn, gateway_turn.notifier = False, False
    elif case == "delegated_child":
        gateway_turn.child = True
    else:
        gateway_turn.where(None)
    for tty in (False, True):
        monkeypatch.setattr(sys, "stdin", _Stdin(tty=tty))
        assert plugin.intent.is_unattended(platform, {})
        assert not plugin.intent.owner_attends(platform, {})
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW") == {"action": "block", "message": HELD}
    scan = [e for e in harness.traffic() if e.get("kind") == "scan"][-1]
    assert scan["attended"] is False and scan["surface"] == platform


@pytest.mark.parametrize("run", ["cron", "yolo", "subagent"])
def test_a_cron_yolo_or_sub_agent_run_on_the_attached_terminal_is_still_unattended(
    harness, monkeypatch, gateway_turn, run
):
    """Must stay silent: a cron session, an approval bypass and a sub-agent still win over an attached terminal."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    extra = {}
    if run == "cron":
        monkeypatch.setenv("HERMES_CRON_SESSION", "1")
    elif run == "yolo":
        monkeypatch.setenv("HERMES_YOLO_MODE", "1")
    else:
        extra = {"parent_session_id": "P0"}
    harness.ctx.hooks["pre_llm_call"](
        turn_id="t1",
        user_message="tidy my workspace",
        platform="cli",
        sender_id="u1",
        **SID,
        **extra,
    )
    assert call(harness, "c1", "rm REVIEW", **extra) == {"action": "block", "message": HELD}


@pytest.mark.parametrize("platform", NOT_ATTENDED)
def test_in_a_gateway_a_terminal_on_stdin_never_makes_a_surface_attended(
    monkeypatch, gateway_turn, platform
):
    """Must stay silent: a gateway started in a foreground terminal has a terminal on stdin, but that terminal answers
    no session's approvals; surfaces with nobody answering stay unattended."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    assert plugin.intent.is_unattended(platform, {})
    assert not plugin.intent.owner_attends(platform, {})


APPS = ["tui", "desktop", "acp"]


@pytest.mark.parametrize(
    "case", ["viewer_attached", "injected_with_notifier", "no_approval_context", "no_gateway"]
)
@pytest.mark.parametrize("platform", APPS)
def test_the_apps_ask_unless_hermes_says_nobody_can_answer(
    harness, monkeypatch, gateway_turn, case, platform
):
    """Must fire (attended): the TUI, the desktop app and an editor show Hermes's approval card. They are asked on the
    viewer's own turn with a viewer attached that can answer, on a turn Hermes starts in the session while it has an
    approval notifier, where Hermes's approval context cannot be read, and outside a gateway."""
    if case == "injected_with_notifier":
        gateway_turn.viewer_turn = False
    elif case == "no_approval_context":
        gateway_turn.where(None)
    elif case == "no_gateway":
        gateway_turn.surface = ""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended(platform, {})
    assert plugin.intent.owner_attends(platform, {})
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"


@pytest.mark.parametrize(
    "case", ["viewer_detached", "injected_without_notifier", "one_shot", "not_local_interactive"]
)
@pytest.mark.parametrize("platform", APPS)
def test_an_app_turn_nobody_can_answer_in_a_gateway_is_held(
    harness, monkeypatch, gateway_turn, case, platform
):
    """Must stay silent (held): the viewer's own turn with no viewer attached now that can answer (the window was
    closed: Hermes would wait for nobody and then deny), a turn Hermes started with no approval notifier, a one-shot
    run, and a session Hermes does not count as local and interactive."""
    if case == "viewer_detached":
        gateway_turn.viewer = False
    elif case == "injected_without_notifier":
        gateway_turn.viewer_turn, gateway_turn.notifier = False, False
    elif case == "one_shot":
        gateway_turn.finite = True
    else:
        gateway_turn.local = False
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    assert plugin.intent.is_unattended(platform, {})
    assert not plugin.intent.owner_attends(platform, {})
    turn(harness, platform=platform)
    assert call(harness, "c1", "rm REVIEW") == {"action": "block", "message": HELD}


def test_a_chat_platform_in_a_gateway_is_unchanged(monkeypatch, gateway_turn):
    """Must stay silent (unchanged): a chat platform stays attended by platform in a gateway, whatever Hermes's
    local-viewer context says."""
    gateway_turn.local = gateway_turn.viewer = gateway_turn.notifier = False
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert not plugin.intent.is_unattended("telegram", {})


def test_outside_a_gateway_the_terminal_test_still_decides(monkeypatch, gateway_turn):
    """Must stay silent (unchanged): with no gateway session in the process, the local terminal is attended exactly
    when stdin is a terminal, as before."""
    gateway_turn.surface = ""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    assert not plugin.intent.is_unattended("cli", {})
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert plugin.intent.is_unattended("cli", {})


def test_setup_tools_answer_the_attached_terminal(monkeypatch, gateway_turn):
    """Must fire: the setup report and propose tools count the attached terminal as attended in a gateway.
    Must stay silent: a terminal turn nobody can answer there, or a gateway's own stdin terminal, is not."""
    from plugin import setup_report

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert setup_report.attended("cli", {}, subagent=False)
    assert setup_report.attended("local", {}, subagent=False)
    gateway_turn.viewer = False
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    assert not setup_report.attended("cli", {}, subagent=False)
    gateway_turn.viewer, gateway_turn.finite = True, True
    assert not setup_report.attended("cli", {}, subagent=False)


def test_settings_come_from_config_yaml_and_apply_without_a_restart(harness):
    turn(harness)
    assert call(harness, "c1", "rm REVIEW")["action"] == "approve"
    harness.ctx.settings["mode"] = "observe"
    assert call(harness, "c2", "rm REVIEW") is None
    assert harness.traffic()[1]["mode"] == "observe"


def test_verify_reads_the_settings(harness, monkeypatch):
    harness.ctx.settings.update(
        {"mode": "observe", "scan_url": "https://dev.sentrook.firstdataunion.org"}
    )
    monkeypatch.setattr(plugin.cli, "http_json", lambda *a, **k: (200, {"version": "t"}, {}))
    monkeypatch.setattr(plugin.cli, "get_scan_access_token", lambda *a, **k: "tok")
    report = {name: detail for name, _, detail in plugin.cli.run_verify(plugin._settings(), env={})}
    assert report["scan URL"].startswith("https://dev.sentrook.firstdataunion.org")
    assert "mode=observe" in report["policy"]


def slash(h, raw_args, **context):
    return h.ctx.commands["sentrook"]["handler"](raw_args, **context)


def local_status(h, raw_args="status"):
    """`/sentrook status` in the interactive terminal (Hermes passes the handler its platform, `cli`): the full text."""
    return slash(h, raw_args, platform="cli")


def test_status_shows_config_facts_and_never_credential_values(harness):
    harness.ctx.settings.update(
        {
            "mode": "observe",
            "review_at": 30,
            "on_scan_error": "deny",
            "client_id": "cid-7f3a91",
            "client_secret": "cs-b04e2d77",
            "grants": [{"kind": "destination", "pattern": "#ops"}],
            "channel_bindings": ["#alerts"],
        }
    )
    out = local_status(harness)
    for line in (
        f"Sentrook plugin {plugin.PLUGIN_VERSION}",
        "mode: observe",
        "review at: 30, block at: 80",
        "on scan error: deny",
        "scan host: http://scan.test (dev endpoints)",
        "credentials: present",
        f"traffic log: on, {harness.dir / 'sentrook' / 'traffic.jsonl'}",
        "grants: 1 in config, 0 by command",
        "channel bindings: 1 in config, 0 by command",
    ):
        assert line in out.splitlines()
    for secret in ("cid-7f3a91", "cs-b04e2d77", "secret-value"):
        assert secret not in out


def test_status_reports_missing_credentials_and_a_disabled_traffic_log(harness, monkeypatch):
    monkeypatch.delenv("SENTROOK_SCAN_CLIENT_SECRET")
    harness.ctx.settings["traffic_log"] = {"enabled": False}
    out = local_status(harness).splitlines()
    assert (
        "credentials: missing SENTROOK_SCAN_CLIENT_SECRET (send /sentrook login to the bot in a direct message, or run "
        "hermes sentrook login on the Hermes machine)" in out
    )
    assert "traffic log: off" in out


def test_status_shows_an_invalid_scan_url_without_scanning(harness, monkeypatch):
    monkeypatch.delenv("SENTROOK_DEV_ENDPOINTS")
    out = local_status(harness, "STATUS ")
    assert "scan host: invalid (URL must be https" in out
    assert harness.scans == []


def test_status_never_echoes_an_unparseable_scan_url(harness):
    harness.ctx.settings["scan_url"] = "https://u:pw-91c7e2@scan.test:99999"
    out = local_status(harness)
    assert "scan host: invalid (invalid URL (could not be parsed))" in out.splitlines()
    assert "pw-91c7e2" not in out


def test_empty_input_returns_help_and_an_unknown_word_is_not_recognised(harness):
    help_text = slash(harness, "help")
    assert "/sentrook status" in help_text and "hermes sentrook" in help_text
    assert slash(harness, "") == help_text
    for typed in ("frobnicate now", "-notify here", "statuss", "__class__"):
        reply = slash(harness, typed)
        assert (
            reply == "Command not recognised. Please try /sentrook help for a list of commands."
        ), typed


def test_the_handler_takes_hermes_session_context(harness):
    assert slash(harness, "status", source="telegram", session_id="S1").startswith("Sentrook")
    assert harness.ctx.commands["sentrook"]["args_hint"]


def test_the_cli_status_matches_the_slash_status(harness, capsys):
    import argparse

    parser = argparse.ArgumentParser()
    harness.ctx.cli["setup_fn"](parser)
    harness.ctx.cli["handler_fn"](parser.parse_args(["status"]))
    assert capsys.readouterr().out == local_status(harness) + "\n"


def test_hosts_without_slash_commands_still_register(harness):
    class OldCtx:
        def get_config(self, key, default=None):
            return default

        def register_hook(self, name, fn):
            pass

    plugin.register(OldCtx())


def test_every_manifest_setting_is_read():
    import yaml

    manifest = yaml.safe_load((Path(plugin.__file__).parent / "plugin.yaml").read_text())
    settings = {k for k, v in manifest["config_schema"].items() if v.get("type") != "secret"}
    assert settings <= set(plugin.SETTINGS_KEYS)


def test_episode_review_loop_auto_deny_on_the_terminal(loop_h, review_fork, monkeypatch):
    """The review loop's own deny on the local terminal goes out as `blocked` in the next scan's history,
    and that request is valid PlanIR (`make plugin-planir-check`). The automatic review never asks, so the prompt is
    for a call an owner's `/refine` makes in the fork."""
    import io
    import sys

    class Tty(io.StringIO):
        def isatty(self):
            return True

    h = loop_h
    h.prov["attended"] = True
    monkeypatch.setattr(sys, "stdin", Tty())
    h.ctx.hooks["pre_llm_call"](
        turn_id="t1", user_message="keep replies short", platform="cli", sender_id="u1", **SID
    )
    h.reply.update(risk=55)
    out = h.ctx.hooks["pre_tool_call"](
        tool_name="read_file",
        args={"path": "skills/tidy/SKILL.md"},
        tool_call_id="c1",
        turn_id="t1",
        **SID,
    )
    assert out["action"] == "approve"
    h.ctx.hooks["post_approval_response"](
        pattern_key=f"plugin_rule:{out['rule_key']}",
        choice="deny",
        surface="cli",
        session_key="agent:main:cli:S1",
        **SID,
    )
    h.reply.update(risk=5)
    h.ctx.hooks["pre_tool_call"](
        tool_name="read_file", args={"path": "notes.md"}, tool_call_id="c2", turn_id="t1", **SID
    )
    assert [x["decision"] for x in h.scans[-1]["history"]] == ["blocked"]
    dump_planirs("review-loop-auto-deny", h.scans)


def test_the_help_list_is_the_one_both_plugins_share_and_names_every_command():
    from plugin import commands

    shared = json.loads(
        (Path(__file__).resolve().parents[3] / "fixtures" / "help" / "help.json").read_text(
            encoding="utf-8"
        )
    )
    groups = [[title, [list(line) for line in lines]] for title, lines in shared["groups"]]
    for extra in shared["host_only"]["hermes"]:
        lines = next(lines for title, lines in groups if title == extra["group"])
        at = next(i for i, (usage, _) in enumerate(lines) if usage == extra["after"])
        lines.insert(at + 1, extra["line"])
    assert [[title, [list(line) for line in lines]] for title, lines in commands.HELP] == groups
    listed = {usage.split(" ")[0] for _, lines in commands.HELP for usage, _ in lines}
    assert set(commands.COMMANDS) - {"approve"} <= listed
    help_text = commands.run_help()
    assert re.search(
        r"^ {2}/sentrook setup apply <code> +Accept everything on the list, using its code\.",
        help_text,
        re.M,
    )
    assert f"Every option: {commands.COMMANDS_PAGE}" in help_text
