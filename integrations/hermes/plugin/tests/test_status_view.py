"""Who sees the full `/sentrook status`.

Status stays open to anyone who can message the bot, but its full text describes the owner's machine (the traffic-log
path, the scan host) and names what the owner answers (held-call ids, the chat notices go to). Only the owner sees it:
in a direct message from a sender on Hermes's allowed users, or on the machine. Anyone else, and anyone in a group
chat or server channel (the owner included), gets the version, the mode and whether the scanner is set up.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest

import plugin

HOLD_ID = "h-0a1b2c"
ALLOW = {"TELEGRAM_ALLOWED_USERS": "424242"}


@pytest.fixture
def status(harness, monkeypatch):
    """`/sentrook status` as a chat with these session facts (or none: the terminal) sends it, with a call held three
    times and a notice target set."""
    for k, v in ALLOW.items():
        monkeypatch.setenv(k, v)
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM", "GATEWAY_ALLOWED_USERS"):
        monkeypatch.delenv(k, raising=False)
    harness.ctx.settings["owner_channel"] = "telegram"
    facts: dict[str, str] = {}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(facts))
    monkeypatch.setattr(plugin, "session_surface", lambda: "" if facts.get("platform") else "cli")
    state = harness.dir / "sentrook"
    state.mkdir(parents=True, exist_ok=True)
    soon = (datetime.now(UTC) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (state / "holds.json").write_text(
        json.dumps(
            {
                "version": 2,
                "holds": [
                    {
                        "v": 2,
                        "id": HOLD_ID,
                        "count": 3,
                        "held_at": "2026-11-20T09:00:00Z",
                        "expires_at": soon,
                    }
                ],
            }
        )
    )

    def run(**chat: str) -> str:
        facts.clear()
        facts.update(chat)
        return harness.ctx.commands["sentrook"]["handler"]("status")

    run.dir = harness.dir
    run.handler = harness.ctx.commands["sentrook"]["handler"]
    return run


def assert_short(out: str, home) -> None:
    assert str(home) not in out
    assert "traffic.jsonl" not in out
    assert HOLD_ID not in out
    assert "scan host:" not in out and "scan.test" not in out
    assert "Notices:" not in out and "held calls:" not in out
    assert "telegram home channel" not in out
    lines = out.splitlines()
    assert lines[0] == f"Sentrook plugin {plugin.PLUGIN_VERSION}"
    assert "mode: enforce" in lines
    assert "scanner: set up" in lines
    assert "hermes sentrook status" in out


def assert_full(out: str, home) -> None:
    lines = out.splitlines()
    assert "scan host: http://scan.test (dev endpoints)" in lines
    assert f"traffic log: on, {home / 'sentrook' / 'traffic.jsonl'}" in lines
    assert f"{HOLD_ID} held 3 times since" in out
    assert "Notices: the telegram home channel (owner_channel in config)." in out


# ---- must hide -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("chat_type", ["group", "channel", "thread"])
def test_status_from_someone_else_in_a_group_is_short(status, chat_type):
    out = status(platform="telegram", chat_type=chat_type, chat_id="-100123", user_id="777")
    assert_short(out, status.dir)


@pytest.mark.parametrize("chat_type", ["group", "channel"])
def test_status_from_the_owner_in_a_group_is_short_too(status, chat_type):
    out = status(platform="telegram", chat_type=chat_type, chat_id="-100123", user_id="424242")
    assert_short(out, status.dir)


def test_status_in_a_direct_message_from_someone_else_is_short(status):
    assert_short(
        status(platform="telegram", chat_type="dm", chat_id="777", user_id="777"), status.dir
    )


def test_status_with_an_unreadable_sender_is_short(status, monkeypatch):
    def boom():
        raise RuntimeError("no session")

    monkeypatch.setattr(plugin, "session_facts", boom)
    assert_short(status(), status.dir)


def test_status_never_writes_a_command_record(status, harness):
    status(platform="telegram", chat_type="group", chat_id="-100123", user_id="777")
    status(platform="telegram", chat_type="dm", chat_id="424242", user_id="424242")
    path = harness.dir / "sentrook" / "traffic.jsonl"
    records = [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []
    assert [r for r in records if r.get("kind") == "command"] == []


# ---- must keep -------------------------------------------------------------------------------------------------


def test_status_in_the_owners_direct_message_is_the_full_text(status):
    assert_full(
        status(platform="telegram", chat_type="dm", chat_id="424242", user_id="424242"), status.dir
    )


def test_status_on_the_terminal_is_the_full_text(status, harness, capsys):
    import argparse

    out = status()
    assert_full(out, status.dir)
    parser = argparse.ArgumentParser()
    harness.ctx.cli["setup_fn"](parser)
    harness.ctx.cli["handler_fn"](parser.parse_args(["status"]))
    assert capsys.readouterr().out == out + "\n"


def test_status_from_the_interactive_terminal_by_its_platform_is_the_full_text(status, monkeypatch):
    """Hermes reports no session surface when the interactive CLI runs the command in its own process; the handler is
    given its platform instead."""
    monkeypatch.setattr(plugin, "session_surface", lambda: "")
    out = status.handler("status", platform="cli")
    assert_full(out, status.dir)
    assert_short(status.handler("status", platform="telegram"), status.dir)
