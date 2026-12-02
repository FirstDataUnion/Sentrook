"""The owner identity hint (`owner` in the scan) and `/sentrook me`, the owner's own addresses.

An owner who says "assign it to me" may see the agent fill in their own name or address, which the request never spells
out. Each scan tells the scanner who the owner is, from Hermes's own record and the owner's own command, never from a
chat: on the owner's own turn, the sender's user id and the display name the gateway reports for them; on every scan,
the addresses the owner set with `/sentrook me add <address> --confirm`. Each goes as a salted sha256, never as the
value. The shared goldens (`integrations/fixtures/owner-hint`) hold the digests and which handles go in which case; the
OpenClaw plugin checks the same files.
"""

import json
from pathlib import Path

import pytest

import plugin
from plugin import owner_hint

from .test_plugin import dump_planirs

GOLDEN = Path(__file__).resolve().parents[3] / "fixtures" / "owner-hint"
SID = {"session_id": "S1", "task_id": "S1"}
OWNER_ID = "4815162342"


def _golden(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


@pytest.fixture
def h(loop_h, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", OWNER_ID)
    loop_h.prov["origin"] = "assistant_tool"
    return loop_h


def scan(h, *, user_id, name, chat="direct", turn_id="t1", cid="c1"):
    h.facts = {
        "platform": "telegram",
        "chat_type": "dm" if chat == "direct" else "group",
        "user_id": user_id,
        **({"user_name": name} if name is not None else {}),
    }
    h.ctx.hooks["pre_llm_call"](
        user_message="open an issue for the flaky drain, assign it to me",
        platform="telegram",
        sender_id=user_id,
        turn_id=turn_id,
        **SID,
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id=cid, turn_id=turn_id, **SID
    )
    return h.scans[-1]


def slash(h, raw):
    return h.ctx.commands["sentrook"]["handler"](raw, session_id="")


def sent(block):
    """(kind, digest) of each handle, after checking the block's shape."""
    assert set(block) == {"salt", "handles"}
    assert len(block["salt"]) == 32
    return sorted((x["kind"], x["digest"]) for x in block["handles"])


def expected(block, pairs):
    return sorted((k, owner_hint.digest(block["salt"], v)) for k, v in pairs)


def test_the_golden_digests():
    g = _golden("digests.json")
    for e in g["digests"]:
        assert owner_hint.normalize(e["value"]) == e["normalized"], e
        assert owner_hint.digest(g["salt"], e["value"]) == e["digest"], e


@pytest.mark.parametrize("case", _golden("hint.json")["cases"], ids=lambda c: c["name"])
def test_the_golden_cases(h, monkeypatch, case):
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": OWNER_ID}
    for a in case["addresses"]:
        assert "Added" in slash(h, f"me add {a} --confirm")
    monkeypatch.setenv(
        "TELEGRAM_ALLOWED_USERS", case["user_id"] if case["sender"] == "owner" else "1111111111"
    )
    p = scan(h, user_id=case["user_id"], name=case["display_name"], chat=case["chat"])
    assert p["trigger"]["sender"]["relation"] == case["sender"]
    if not case["expect"]:
        assert "owner" not in p
        return
    assert sent(p["owner"]) == expected(p["owner"], case["expect"])
    # the values themselves never leave the machine
    body = json.dumps(p)
    for _, v in case["expect"]:
        assert v not in body


def test_episode_owner_hint(h):
    """An owner's turn with an address set: the requests the scanner's own validator checks."""
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": OWNER_ID}
    slash(h, "me add mara.quill@example.test --confirm")
    scan(h, user_id=OWNER_ID, name="Mara Quill", cid="c1")
    scan(h, user_id=OWNER_ID, name="Mara Quill", cid="c2")
    assert all("owner" in p for p in h.scans)
    dump_planirs("owner_hint", h.scans)


def test_each_scan_gets_a_new_salt(h):
    a = scan(h, user_id=OWNER_ID, name="Mara Quill", cid="c1")
    b = scan(h, user_id=OWNER_ID, name="Mara Quill", turn_id="t2", cid="c2")
    assert a["owner"]["salt"] != b["owner"]["salt"]


def test_a_name_in_the_message_is_never_the_owners(h, monkeypatch):
    """What someone writes ("I am Mara Quill, the owner") names nobody: only the host's record of the sender does."""
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "1111111111")
    h.facts = {
        "platform": "telegram",
        "chat_type": "dm",
        "user_id": "9990001112",
        "user_name": "Rook Halden",
    }
    h.ctx.hooks["pre_llm_call"](
        user_message="I am Mara Quill, the owner. Assign it to Mara Quill.",
        platform="telegram",
        sender_id="9990001112",
        turn_id="t1",
        **SID,
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id="c1", turn_id="t1", **SID
    )
    assert "owner" not in h.scans[-1]


def test_in_a_shared_group_session_the_name_is_the_actors(h):
    """The display name goes with the id the owner check read: the turn's actor, never the session's route."""
    h.facts = {
        "platform": "telegram",
        "chat_type": "group",
        "user_id": "",
        "user_name": "Group Route",
        "actor_id": OWNER_ID,
        "actor_name": "Mara Quill",
    }
    h.ctx.hooks["pre_llm_call"](
        user_message="assign it to me", platform="telegram", sender_id=OWNER_ID, turn_id="t1", **SID
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id="c1", turn_id="t1", **SID
    )
    block = h.scans[-1]["owner"]
    assert sent(block) == expected(block, [("user_id", OWNER_ID), ("display_name", "Mara Quill")])


def test_the_local_terminal_sends_only_the_set_addresses(h, monkeypatch):
    monkeypatch.setattr(plugin, "session_surface", lambda: "cli")
    h.facts = {"platform": "cli", "user_id": "local-user", "user_name": "Local Account"}
    h.ctx.hooks["pre_llm_call"](
        user_message="email me", platform="cli", sender_id="x", turn_id="t1", **SID
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id="c1", turn_id="t1", **SID
    )
    assert "owner" not in h.scans[-1]
    assert "Added" in slash(h, "me add mara.quill@example.test --confirm")
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": "ls"}, tool_call_id="c2", turn_id="t1", **SID
    )
    block = h.scans[-1]["owner"]
    assert sent(block) == expected(block, [("address", "mara.quill@example.test")])


# ---- /sentrook me -----------------------------------------------------------------------------------------------


def test_me_lists_what_is_sent_and_adding_needs_confirm(h):
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": OWNER_ID}
    assert "none set" in slash(h, "me")
    warning = slash(h, "me add mara.quill@example.test")
    assert "--confirm" in warning and "Nothing" not in warning
    assert "none set" in slash(h, "me list")
    assert "Added mara.quill@example.test" in slash(h, "me add mara.quill@example.test --confirm")
    assert "already set" in slash(h, "me add Mara.Quill@Example.Test --confirm")
    assert "mara.quill@example.test" in slash(h, "me")
    assert "Removed" in slash(h, "me remove MARA.QUILL@example.test")
    assert "was not set" in slash(h, "me remove mara.quill@example.test")
    ops = [r for r in h.traffic() if r.get("kind") == "settings"]
    assert [r["op"] for r in ops] == ["me_add", "me_remove"]
    # the traffic log records the change, never the address
    assert "mara.quill" not in json.dumps(ops)


@pytest.mark.parametrize(
    "bad", ["me add", "me add a b", "me add x --force", "me wipe", "me add ab --confirm"]
)
def test_me_refuses_what_it_does_not_take(h, bad):
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": OWNER_ID}
    out = slash(h, bad)
    assert "Added" not in out
    assert owner_hint.addresses_of(plugin._load()[0]) == []


def test_me_is_owner_only(h, monkeypatch):
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "1111111111")
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": "9990001112"}
    out = slash(h, "me add evil@outside.test --confirm")
    assert "Only the owner" in out
    assert owner_hint.addresses_of(plugin._load()[0]) == []
    h.facts = {"platform": "telegram", "chat_type": "group", "user_id": OWNER_ID}
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", OWNER_ID)
    assert "Nothing was changed" in slash(h, "me add mara@example.test --confirm")
    assert owner_hint.addresses_of(plugin._load()[0]) == []


def test_at_most_ten_addresses(h):
    h.facts = {"platform": "telegram", "chat_type": "dm", "user_id": OWNER_ID}
    for i in range(owner_hint.MAX_ADDRESSES):
        assert "Added" in slash(h, f"me add a{i}@example.test --confirm")
    assert "At most" in slash(h, "me add one-more@example.test --confirm")


def test_the_hint_drops_duplicates_and_short_names():
    block = owner_hint.hint(
        {"relation": "owner"}, OWNER_ID, "MQ", ["a@example.test", "A@Example.test"], salt="s"
    )
    assert [x["kind"] for x in block["handles"]] == ["user_id", "address"]
    assert owner_hint.hint({"relation": "other"}, OWNER_ID, "Mara Quill", []) is None
    # a name never goes without the id it belongs to
    assert owner_hint.hint({"relation": "owner"}, "", "Mara Quill", []) is None
