"""Every id a scan request carries is an HMAC under the install's salt: no raw id, and none that can be
traced back by trying candidate ids."""

import json
from pathlib import Path

import plugin
from plugin.planir import id_hash, session_ref

GOLDEN = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "id-refs" / "cases.json").read_text()
)


def test_id_refs_golden():
    for c in GOLDEN["cases"]:
        assert c["prefix"] + id_hash(GOLDEN["salt"], c["id"]) == c["ref"], c["name"]
        assert c["prefix"] + id_hash(GOLDEN["other_salt"], c["id"]) == c["ref_other_salt"], c[
            "name"
        ]
        assert c["ref"] != c["ref_other_salt"]


def test_a_sessions_ref_depends_on_the_salt_and_keeps_its_form():
    key = "agent:main:telegram:direct:447700900123"
    assert session_ref(key, "salt-a") != session_ref(key, "salt-b")
    assert session_ref(key, "salt-a") == session_ref(key, "salt-a")
    assert len(session_ref(key, "salt-a")) == 14 and session_ref(key, "salt-a").startswith("s_")


SID = {"session_id": "sess-7731", "task_id": "sess-7731"}


def scan(h, cid="c1", cmd="ls"):
    h.ctx.hooks["pre_llm_call"](
        turn_id="turn-7731", user_message="tidy up", platform="telegram", sender_id="u1", **SID
    )
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal", args={"command": cmd}, tool_call_id=cid, turn_id="turn-7731", **SID
    )
    return h.scans[-1]


def test_a_request_carries_only_salted_refs(harness):
    sent = scan(harness)
    text = json.dumps(sent)
    for raw in ("sess-7731", "turn-7731"):
        assert raw not in text, raw
    salt = (harness.dir / "sentrook" / "salt").read_text().strip()
    assert sent["session"]["session_ref"] == session_ref("sess-7731", salt)
    assert sent["session"]["agent_ref"] == "a_" + id_hash(salt, "main")
    assert sent["run_ref"] == "r_" + id_hash(salt, "turn-7731")


def test_another_install_gives_the_same_session_other_refs(harness, tmp_path):
    first = scan(harness)
    salt_file = harness.dir / "sentrook" / "salt"
    salt_file.write_text("another-install")
    plugin._stores.clear()  # the plugin reads the salt afresh, as a new install would
    second = scan(harness, "c2")
    for key in ("session_ref", "agent_ref"):
        assert second["session"][key] != first["session"][key], key
    assert second["run_ref"] != first["run_ref"]


def test_a_session_keeps_its_refs_across_a_restart(harness):
    first = scan(harness)
    plugin.register(harness.ctx)  # Hermes starts again on the same home
    plugin._stores.clear()
    second = scan(harness, "c2", "ls -la")
    assert second["session"]["session_ref"] == first["session"]["session_ref"]
    assert second["session"]["agent_ref"] == first["session"]["agent_ref"]
    assert second["run_ref"] == first["run_ref"]
