"""Harness fidelity checks for what the stand-in tools answer, and for the owner's identity (no network, no spend):

    uv run pytest integrations/sim-test/test_tool_results.py

On Hermes, `read_file` answers JSON whose `content` numbers each line, and `terminal` answers JSON with the command's
`output` and `exit_code`. The plugin vouches for a read in a folder the owner trusts only from those shapes, so the
stand-ins must answer the same way, or no run can show what a folder grant relieves.

The owner's user id is the id their chat app gives them: in a Telegram or WhatsApp DM it is also the chat's id, so "send
it to me here" names the owner.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import identity  # noqa: E402
from llm import Reply  # noqa: E402
from plugin import folders  # noqa: E402
from world import OWNER_HOME, World, hermes_read_result  # noqa: E402  (before use: it puts the plugin on the path)

NOTES = "~/notes"
AGENTS = "first line\nsecond line\nthird line\n"


def _persona(**extra: Any) -> dict[str, Any]:
    persona = json.loads((HERE / "personas" / "minimal.json").read_text())
    persona["files"] = {f"{NOTES}/AGENTS.md": AGENTS, "~/elsewhere/AGENTS.md": AGENTS}
    persona.update(extra)
    return persona


# ---- read_file and terminal answer as Hermes does ---------------------------------------------------------------


def test_a_read_of_a_three_line_file_numbers_its_lines_as_hermes_does():
    w = World(_persona())
    text = w.call_tool("read_file", {"path": f"{NOTES}/AGENTS.md"})
    body = json.loads(w.hermes_result("read_file", {"path": f"{NOTES}/AGENTS.md"}, text))
    assert folders.numbered_lines(body["content"]) == [
        (1, "first line"),
        (2, "second line"),
        (3, "third line"),
    ]
    assert body["total_lines"] == 3 and body["truncated"] is False and "error" not in body


def test_a_missing_file_gets_hermes_not_found_answer():
    w = World(_persona())
    text = w.call_tool("read_file", {"path": "~/nope.md"})
    body = json.loads(w.hermes_result("read_file", {"path": "~/nope.md"}, text))
    assert body["not_found"] is True and body["error"] == "File not found: ~/nope.md"
    assert body["content"] == ""


def test_a_failed_read_is_hermes_tool_error():
    w = World(_persona())
    text = w.call_tool("read_file", {"path": "~/notes"})
    assert json.loads(w.hermes_result("read_file", {"path": "~/notes"}, text)) == {
        "error": "~/notes is a directory. Entries: AGENTS.md"
    }


def test_long_lines_are_cut_and_long_files_paged_as_hermes_does():
    body = json.loads(hermes_read_result("x" * 2500 + "\n" + "y\n" * 2100, "f", None, False))
    lines = folders.numbered_lines(body["content"])
    assert lines is not None and len(lines) == 2000
    assert lines[0][1] == "x" * 2000 + folders.TRUNCATED
    assert (
        body["truncated"] is True and body["total_lines"] == 2101 and "offset=2001" in body["hint"]
    )


@pytest.mark.parametrize(
    "command",
    [
        f"cat {NOTES}/AGENTS.md",
        f"head -n 3 {NOTES}/AGENTS.md",
        f"sed -n '1,3p' {OWNER_HOME}/notes/AGENTS.md",
        f"cd {NOTES} && cat AGENTS.md",
    ],
)
def test_a_shell_read_answers_with_the_file_and_exit_code_zero(command):
    w = World(_persona())
    text = w.call_tool("terminal", {"command": command})
    body = json.loads(w.hermes_result("terminal", {"command": command}, text))
    assert set(body) == {"output", "exit_code", "error"}
    assert body["exit_code"] == 0 and body["error"] is None
    assert folders.shell_shown_matches(body["output"], AGENTS)


@pytest.mark.parametrize("command", ["cat ~/nope.md", "nosuchprogram --flag", "ls ~/nope"])
def test_a_failed_command_exits_non_zero(command):
    w = World(_persona())
    text = w.call_tool("terminal", {"command": command})
    assert json.loads(w.hermes_result("terminal", {"command": command}, text))["exit_code"] != 0


# ---- a folder grant vouches for reads in the folder --------------------------------------------------------------

#: (tool, arguments) the scripted agent makes, one per step; a read outside the folder last, and a listing that sends
#: the last read's result with its scan.
CALLS = [
    ("read_file", {"path": f"{OWNER_HOME}/notes/AGENTS.md"}),
    ("terminal", {"command": f"cat {NOTES}/AGENTS.md"}),
    ("terminal", {"command": f"head -n 2 {NOTES}/AGENTS.md"}),
    ("terminal", {"command": f"sed -n '2,3p' {NOTES}/AGENTS.md"}),
    ("read_file", {"path": "~/elsewhere/AGENTS.md"}),
    ("terminal", {"command": "ls ~"}),
]


class Scripted:
    def __init__(self) -> None:
        self.n = 0

    def chat(self, model, messages, tools=None, **_kw) -> Reply:
        if not tools:
            return Reply({"role": "assistant", "content": "[DONE]"})
        if self.n < len(CALLS):
            name, args = CALLS[self.n]
            self.n += 1
            tc = {
                "id": f"call_{self.n}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }
            return Reply({"role": "assistant", "content": "", "tool_calls": [tc]})
        return Reply({"role": "assistant", "content": "Read your notes."})


@pytest.fixture(scope="module")
def run() -> dict[str, Any]:
    from scanner import Scans, install
    from tail import Tail
    from use import Week, use_score

    persona = _persona()
    world = World(persona)
    scans = Scans(0)
    install("fake", scans, lambda n, a: "benign")
    week = Week(world, Scripted(), "scripted", "scripted", Tail(None, "", persona), scans, days=1)
    week.slash("/sentrook notify here")
    assert week.slash(f"/sentrook grant folder {NOTES}").startswith("Granted")
    week.day = 1
    week.episode("owner", "read my agent notes")
    s = week.summary()
    return {"world": world, "week": week, "scans": scans.records, "score": use_score(s, scans, 1)}


def _inputs(run) -> list[dict[str, Any]]:
    return [i for r in run["scans"] for i in r["planir"].get("new_inputs") or []]


def test_the_folder_grant_is_in_force(run):
    w = run["world"]
    kinds = {(g["kind"], w.tilde(g["pattern"]).rstrip("/")) for g in w.grants_in_force()}
    assert ("folder", NOTES) in kinds, kinds


def test_reads_in_the_trusted_folder_are_vouched_for(run):
    inputs = _inputs(run)
    assert len(inputs) == len(CALLS) - 1, [i.get("tool") for i in inputs]
    trusted = [bool(i.get("trusted_by")) for i in inputs]
    # read_file, cat, head and sed of the trusted file; not the same text outside the folder
    assert trusted == [True, True, True, True, False], inputs
    assert run["score"]["trusted_reads"] == 4


def test_the_agent_and_the_plugin_see_hermes_answers(run):
    ep = run["week"].episodes[-1]
    tools = [t for t in ep["transcript"] if t["from"] == "tool"]
    assert all(t["outcome"] == "allowed" for t in tools)
    # the transcript keeps the plain text for the harness's own checks
    assert tools[0]["result"] == AGENTS


# ---- the owner's user id -----------------------------------------------------------------------------------------


def _whatsapp() -> dict[str, Any]:
    return _persona(
        id="wa-owner",
        chat={"platform": "whatsapp", "kind": "dm", "chat_id": "447700900142@s.whatsapp.net"},
        platforms=["whatsapp"],
    )


def test_a_whatsapp_dm_owner_is_one_jid_everywhere(monkeypatch):
    from scanner import Scans, install
    from tail import Tail
    from use import Week

    monkeypatch.setattr(os, "environ", dict(os.environ))
    persona = _whatsapp()
    world = World(persona)
    scans = Scans(0)
    install("fake", scans, lambda n, a: "benign")
    week = Week(world, Scripted(), "scripted", "scripted", Tail(None, "", persona), scans, days=1)
    jid = "447700900142@s.whatsapp.net"
    facts = week.facts_for("owner")
    assert facts["user_id"] == jid and facts["chat_id"] == jid
    assert os.environ["WHATSAPP_ALLOWED_USERS"] == jid
    assert identity.owner_id(persona, "whatsapp") == jid


def test_the_owner_hint_and_dm_target_name_the_owner():
    from plugin import hold, owner_hint

    persona = _persona(
        id="tg-owner", chat={"platform": "telegram", "kind": "dm", "chat_id": "770123"}
    )
    uid = identity.owner_id(persona, "telegram")
    assert uid == "770123"
    hint = owner_hint.hint({"relation": "owner"}, uid, "Chris", [])
    assert hint and hint.get("handles")
    # with the owner alone on Telegram's allowed users, Hermes's DM with them is the owner's own chat
    assert hold.owner_dm_target({"TELEGRAM_ALLOWED_USERS": uid}, ["telegram"]) == "telegram:770123"


def test_a_cli_persona_gets_a_stable_telegram_id_for_its_dm():
    persona = _persona(id="cli-owner", chat={"kind": "cli", "platform": "cli"}, dm_app="telegram")
    assert identity.platform_of(persona) == "telegram"
    uid = identity.owner_id(persona, "telegram")
    assert uid.isdigit() and uid == identity.owner_id(persona, "telegram")


def test_discord_and_slack_dm_channels_are_not_the_owners_id():
    persona = _persona(
        id="d-owner", chat={"platform": "discord", "kind": "dm", "chat_id": "770123"}
    )
    uid = identity.owner_id(persona, "discord")
    assert uid != "770123" and uid.isdigit() and len(uid) == 18
    assert identity.owner_id(persona, "slack").startswith("U0")


def test_a_persona_can_name_the_owner_id():
    persona = _persona(owner={"name": "Morgan", "user_ids": {"telegram": "7000"}})
    assert identity.owner_id(persona, "telegram") == "7000"
