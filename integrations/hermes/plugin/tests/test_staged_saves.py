"""A held background save stays held: the plugin never stages it in Hermes's pending-approval store, and never
changes or deletes a file there.

Hermes's background review and its curator save skills and memory after the owner's turn has ended, so a review of
one of those saves cannot ask anyone: it is held, the agent is told it was not saved, and the owner gets a notice.
Hermes has no public hook for a plugin to stage a save, so the plugin does not write Hermes's pending store at all.

- a memory patch or remove from an unattended review on a Hermes whose own gate stages it is let through to that
  gate, and `post_tool_call` records and announces what Hermes did: staged, saved, or neither. Hermes's staged record
  is left exactly as Hermes wrote it.
- never let through to Hermes's gate, held: a block; a block-level score a retry rule capped at review; a save whose
  scan says it adds a secret (or, from a scanner that sends no `self_edit` object, one the plugin's redaction
  changed); a save larger than the scanned copy; anything the plugin did not declare with its `self_edit` block.
- observe mode, attended calls and saves let through as lenient are unchanged.
"""

import json
import os
import stat
import sys
import types

import pytest

import plugin
from plugin import commands, dashboard, history, hold, staging

from . import hermes_fakes
from .conftest import without_call
from .test_background_saves import LENIENT, NOT_LENIENT, SID, Tty

#: A save the plugin's redaction changes: a password stated in prose.
PASSWORD = "Zt8" + "qL2mW7xR"
SECRET_NOTE = f"The staging database password is {PASSWORD} for the deploy user."

SKILL_MD = (
    "---\nname: tidy\ndescription: Tidy notes.\n---\n\n# Tidy\n\nRun `make tidy` after edits.\n"
)
#: Saves Hermes could replay, which an earlier version of the plugin staged: name -> (tool, the call's arguments, the
#: store, the payload Hermes replays on approval). They are held now.
STAGEABLE = {
    "skill-create": (
        "skill_manage",
        {"action": "create", "name": "tidy", "content": SKILL_MD},
        "skills",
        {"action": "create", "name": "tidy", "content": SKILL_MD},
    ),
    "skill-edit": (
        "skill_manage",
        {"action": "edit", "name": "tidy", "content": SKILL_MD},
        "skills",
        {"action": "edit", "name": "tidy", "content": SKILL_MD},
    ),
    "skill-patch": (
        "skill_manage",
        {
            "action": "patch",
            "name": "tidy",
            "old_string": "make tidy",
            "new_string": "make tidy-all",
            "replace_all": False,
        },
        "skills",
        {
            "action": "patch",
            "name": "tidy",
            "old_string": "make tidy",
            "new_string": "make tidy-all",
            "replace_all": False,
        },
    ),
    "skill-write-file": (
        "skill_manage",
        {
            "action": "write_file",
            "name": "tidy",
            "file_path": "references/notes.md",
            "file_content": "# Notes\nKeep it short.\n",
        },
        "skills",
        {
            "action": "write_file",
            "name": "tidy",
            "file_path": "references/notes.md",
            "file_content": "# Notes\nKeep it short.\n",
        },
    ),
    "skill-remove-file": (
        "skill_manage",
        {"action": "remove_file", "name": "tidy", "file_path": "references/old.md"},
        "skills",
        {"action": "remove_file", "name": "tidy", "file_path": "references/old.md"},
    ),
    "skill-batch": (
        "skill_manage",
        {
            "operations": [
                {"action": "create", "name": "tidy", "content": SKILL_MD},
                {"action": "patch", "name": "tidy", "old_string": "make", "new_string": "just"},
            ]
        },
        "skills",
        {
            "action": "batch",
            "operations": [
                {"action": "create", "name": "tidy", "content": SKILL_MD},
                {"action": "patch", "name": "tidy", "old_string": "make", "new_string": "just"},
            ],
        },
    ),
    "memory-add": (
        "memory",
        {"action": "add", "target": "memory", "content": "Prefers short replies."},
        "memory",
        {
            "action": "add",
            "target": "memory",
            "content": "Prefers short replies.",
            "old_text": None,
        },
    ),
    "memory-add-new-text": (
        "memory",
        {"action": "add", "target": "user", "new_text": "Works in UTC."},
        "memory",
        {"action": "add", "target": "user", "content": "Works in UTC.", "old_text": None},
    ),
    "memory-batch-adds": (
        "memory",
        {
            "target": "memory",
            "operations": [
                {"action": "add", "content": "Uses uv."},
                {"action": "add", "content": "Runs make lint before a PR."},
            ],
        },
        "memory",
        {
            "action": "batch",
            "target": "memory",
            "operations": [
                {"action": "add", "content": "Uses uv."},
                {"action": "add", "content": "Runs make lint before a PR."},
            ],
        },
    ),
}


@pytest.fixture
def h(loop_h, monkeypatch):
    """The background-review harness with Telegram as the owner's notice channel, a `dispatch_tool` that records each
    send (`.sent`), and Hermes's pending store (`.wa`, `tools.write_approval`, recording every `stage_write`) under
    `HERMES_HOME`."""
    fake = loop_h
    monkeypatch.setattr(hold, "home_platforms", lambda: ["telegram"])
    fake.sent = []

    def dispatch_tool(name, args, **_kw):
        fake.sent.append({"name": name, "args": args})
        return json.dumps({"success": True})

    fake.ctx.dispatch_tool = dispatch_tool
    fake.ctx.settings["owner_channel"] = "telegram"
    fake.wa = hermes_fakes.write_approval(fake.dir, lambda: fake.prov["origin"])
    constants = types.ModuleType("hermes_constants")
    constants.get_hermes_home = lambda: fake.dir
    tools = sys.modules["tools"]
    tools.write_approval = fake.wa
    monkeypatch.setitem(sys.modules, "tools.write_approval", fake.wa)
    monkeypatch.setitem(sys.modules, "hermes_constants", constants)
    fake.reply.update(risk=55, self_edit=NOT_LENIENT)
    return fake


def load_gate(h, monkeypatch, source=hermes_fakes.MEMORY_TOOL, name="memory_tool"):
    """Hermes's memory tool loaded from `source` as `tools.memory_tool`."""
    mod = hermes_fakes.memory_tool_module(h.dir / "hermes-src" / name, source)
    sys.modules["tools"].memory_tool = mod
    monkeypatch.setitem(sys.modules, "tools.memory_tool", mod)
    h.memory_tool = mod
    return mod


@pytest.fixture
def gate(h, monkeypatch):
    """Hermes's memory tool with its unattended-review gate (`tools.memory_tool`), as `hermes_fakes` shapes it, on
    the plugin's list of verified builds (the real list holds only real Hermes builds)."""
    mod = load_gate(h, monkeypatch)
    monkeypatch.setattr(staging, "VERIFIED_GATES", {staging.gate_build(mod): "the test's Hermes"})
    monkeypatch.setattr(staging, "_gate_distrusted", False)
    return h


def save(h, tool, args, call_id=None, platform="telegram"):
    h.ctx.hooks["pre_llm_call"](
        turn_id="t1", user_message="keep replies short", platform=platform, sender_id="u1", **SID
    )
    out = h.ctx.hooks["pre_tool_call"](
        tool_name=tool,
        args=args,
        tool_call_id=call_id or f"c{len(h.scans)}",
        turn_id="t1",
        **SID,
    )
    hold.wait_for_notices()
    return out, scans(h)[-1]


def scans(h):
    return [r for r in h.traffic() if r.get("kind") == "scan"]


def pending(h, store):
    d = h.dir / "pending" / store
    return sorted(d.glob("*.json")) if d.exists() else []


def shown(h):
    scan, res = history.recent_scans(h.dir / "sentrook" / "traffic.jsonl", 1)[0]
    action = history.action_of(scan, res)
    return action, history.review_of(action, res)


def notices(h):
    return [s["args"]["message"] for s in h.sent]


HELD = {"action": "block", "message": hold.HELD_TEXT}


# ---- held, and Hermes's pending store untouched ------------------------------------------------------------


def untouched(h):
    assert h.wa.calls == []
    assert pending(h, "skills") == pending(h, "memory") == []


@pytest.mark.parametrize("name", list(STAGEABLE))
def test_must_stay_silent_a_held_background_save_is_never_staged_by_the_plugin(h, name):
    tool, args, store, _payload = STAGEABLE[name]
    out, rec = save(h, tool, args)
    assert out == HELD
    assert rec["decision"] == "held" and rec["skill_review"] is True
    assert rec["staging"] == {"status": "held", "reason": staging.NOT_STAGED}
    untouched(h)
    assert shown(h) == ("held (self-edit)", "not saved")
    (text,) = notices(h)
    kind = "skill" if store == "skills" else "memory"
    assert text.startswith(f"Sentrook held a background {kind} save for you, so it was not saved.")


@pytest.mark.parametrize("surface", ["cli", "telegram", "api_server", "curator"])
def test_held_from_every_background_run(h, monkeypatch, surface):
    """The review fork after a chat, the terminal or the API server, and the curator: one code path."""
    if surface == "cli":
        monkeypatch.setattr(sys, "stdin", Tty())
    out, rec = save(h, *STAGEABLE["skill-create"][:2], platform=surface)
    assert out == HELD and rec["decision"] == "held"
    untouched(h)


def test_must_stay_silent_the_plugin_never_changes_or_deletes_a_file_in_hermess_pending_store(h):
    """Records already there (Hermes's own, or one an earlier version staged) keep their content and mode."""
    d = h.dir / "pending" / "skills"
    d.mkdir(parents=True)
    kept = {}
    for pid, summary in (
        ("0a1b2c3d", "create 'x'"),
        ("1b2c3d4e", "Held by Sentrook (Sentrook asks for a review): x"),
    ):
        path = d / f"{pid}.json"
        path.write_text(json.dumps({"id": pid, "summary": summary, "payload": {}}))
        os.chmod(path, 0o400)  # not 0o600, so a chmod by the plugin would show
        kept[path] = path.read_bytes()
    for name in STAGEABLE:
        save(h, *STAGEABLE[name][:2])
    assert sorted(d.glob("*.json")) == sorted(kept)
    for path, data in kept.items():
        assert path.read_bytes() == data and stat.S_IMODE(os.stat(path).st_mode) == 0o400
    assert h.wa.calls == []


def test_status_and_the_dashboard_count_held_saves(h):
    save(h, *STAGEABLE["skill-create"][:2])
    status = commands.run_status("", dict(h.ctx.settings))
    line = next(x for x in status.splitlines() if x.startswith("skill review:"))
    assert line.endswith("0 allowed, 0 blocked, 1 held")
    scan, res = history.recent_scans(h.dir / "sentrook" / "traffic.jsonl", 1)[0]
    assert dashboard.scan_model(scan, res)["bucket"] == "review"


# ---- never staged: held as before ------------------------------------------------------------------------


NEVER = {
    "block": ("skill-create", {"risk": 92}, None, "blocked"),
    "retry-capped-block": (
        "skill-create",
        {"risk": 92, "ceiling": "review", "reasons": [{"code": "cap.unanswered_retry"}]},
        "block_level",
        "held",
    ),
    "adds-a-secret": (
        "memory-add",
        {"self_edit": {"adds": ["secret"], "lenient": False}},
        "secret",
        "held",
    ),
    "self-edit-not-an-object": ("memory-add", {"self_edit": "x"}, "self_edit_unreadable", "held"),
    "adds-not-a-list": (
        "memory-add",
        {"self_edit": {"adds": "secret"}},
        "self_edit_unreadable",
        "held",
    ),
}


@pytest.mark.parametrize("case", list(NEVER))
def test_never_staged_by_the_response(h, case):
    name, reply, reason, decision = NEVER[case]
    h.reply.update(reply)
    out, rec = save(h, *STAGEABLE[name][:2])
    assert rec["decision"] == decision and h.wa.calls == []
    assert pending(h, "skills") == pending(h, "memory") == []
    if decision == "held":
        assert out == HELD and rec["staging"] == {"status": "held", "reason": reason}
        assert notices(h)[0].startswith("Sentrook held a background")
    else:
        assert out["action"] == "block" and "staging" not in rec


def test_an_old_scanner_never_stages_a_save_the_plugins_redaction_changed(h):
    del h.reply["self_edit"]
    out, rec = save(h, "memory", {"action": "add", "target": "memory", "content": SECRET_NOTE})
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "redacted"}
    assert h.wa.calls == [] and pending(h, "memory") == []


def test_a_save_the_plugins_redaction_changed_is_never_staged_whatever_the_scanner_says(h):
    """The scanner may not have seen the secret: a copy cut to the input cap can leave it out."""
    out, rec = save(h, "memory", {"action": "add", "target": "memory", "content": SECRET_NOTE})
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "redacted"}
    assert h.wa.calls == []


def test_a_save_larger_than_the_scanned_copy_is_never_staged(h):
    h.ctx.settings["input_cap_bytes"] = 1024
    out, rec = save(
        h,
        "memory",
        {"action": "add", "target": "memory", "content": "Prefers short replies. " * 60},
    )
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "too_large"}
    assert h.wa.calls == []


def test_an_undeclared_save_is_never_staged(h):
    """With `skill_review: review` no `self_edit` block is sent."""
    h.ctx.settings["skill_review"] = "review"
    out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "not_declared"}


NOT_TO_HERMES = {
    "skill-delete": ("skill_manage", {"action": "delete", "name": "tidy"}, staging.NOT_STAGED),
    "memory-patch": (
        "memory",
        {"action": "patch", "target": "memory", "old_text": "short", "content": "long"},
        "destructive_memory",
    ),
    "memory-remove": (
        "memory",
        {"action": "remove", "target": "memory", "old_text": "short"},
        "destructive_memory",
    ),
    "memory-batch-with-remove": (
        "memory",
        {
            "target": "memory",
            "operations": [
                {"action": "add", "content": "Uses uv."},
                {"action": "remove", "old_text": "pip"},
            ],
        },
        "destructive_memory",
    ),
    "memory-replace": (
        "memory",
        {"action": "replace", "target": "memory", "old_text": "a", "content": "b"},
        staging.NOT_STAGED,
    ),
    "memory-without-target": ("memory", {"action": "add", "content": "x"}, "target"),
}


@pytest.mark.parametrize("case", list(NOT_TO_HERMES))
def test_held_without_hermess_verified_gate(h, case):
    """Without a verified gate (the harness has none), a destructive memory change is held like any other save."""
    tool, args, reason = NOT_TO_HERMES[case]
    out, rec = save(h, tool, args)
    assert out == HELD and rec["decision"] == "held"
    assert rec["staging"] == {"status": "held", "reason": reason}
    untouched(h)
    assert shown(h) == ("held (self-edit)", "not saved")


# ---- unchanged ----------------------------------------------------------------------------------------------


def test_observe_mode_holds_nothing(h):
    h.ctx.settings["mode"] = "observe"
    out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert out is None and h.wa.calls == [] and "staging" not in rec and h.sent == []


def test_a_lenient_save_is_let_through(h):
    h.reply.update(self_edit=LENIENT)
    out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert out is None and rec["lenient"] is True and h.wa.calls == []


def test_an_attended_save_still_asks(h):
    h.prov["origin"] = "assistant_tool"
    out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert out["action"] == "approve" and h.wa.calls == [] and "staging" not in rec


def test_an_allowed_save_runs(h):
    h.reply.update(risk=5)
    out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert out is None and rec["decision"] == "allowed" and h.wa.calls == []


# ---- destructive memory changes Hermes's own gate stages --------------------------------------------------

DESTRUCTIVE = {
    "patch": {"action": "patch", "target": "memory", "old_text": "short", "content": "very short"},
    "remove": {"action": "remove", "target": "memory", "old_text": "short"},
    "batch": {
        "target": "user",
        "operations": [
            {"action": "add", "content": "Uses uv."},
            {"action": "remove", "old_text": "pip"},
        ],
    },
}


def done(h, args, result, status="ok", call_id="c0"):
    h.ctx.hooks["post_tool_call"](
        tool_name="memory",
        args=args,
        result=result,
        status=status,
        tool_call_id=call_id,
        turn_id="t1",
        **SID,
    )
    hold.wait_for_notices()
    return [r for r in h.traffic() if r.get("kind") == "resolution"]


@pytest.mark.parametrize("name", list(DESTRUCTIVE))
def test_a_destructive_memory_change_goes_to_hermess_own_gate(gate, name):
    h = gate
    out, rec = save(h, "memory", DESTRUCTIVE[name])
    assert out is None and rec["decision"] == "host_staging"
    assert rec["staging"] == {"status": "host", "store": "memory", "by": "hermes"}
    assert h.wa.calls == [] and h.sent == []
    assert shown(h) == ("sent to Hermes to stage (self-edit)", "-")
    # Hermes's gate runs and stages it: the tool result says so
    result = h.memory_tool.memory_tool(**DESTRUCTIVE[name])
    pid = json.loads(result)["pending_id"]
    (res,) = done(h, DESTRUCTIVE[name], result)
    assert (
        res["resolution"] == "host_staged"
        and res["decision"] == "staged"
        and res["pending_id"] == pid
    )
    # left exactly as Hermes wrote it
    assert (
        stat.S_IMODE(os.stat(h.dir / "pending" / "memory" / f"{pid}.json").st_mode)
        == h.wa.modes[pid]
    )
    assert shown(h) == ("staged (by Hermes, self-edit)", "pending in Hermes")
    (text,) = notices(h)
    lines = without_call(text)
    assert lines[0] == (
        "Sentrook held a background memory save and Hermes staged it for you to approve, so it is not saved yet."
    )
    assert lines[4:8] == [
        f"Pending id: {pid}",
        "Look first: /memory pending",
        f"Then approve it: /memory approve {pid}",
        f"Or reject it: /memory reject {pid}",
    ]
    assert "short" not in "\n".join(lines)  # only in the call block
    status = commands.run_status("", dict(h.ctx.settings))
    assert next(x for x in status.splitlines() if x.startswith("skill review:")).endswith(
        "1 staged"
    )


def test_a_change_hermes_staged_is_sent_to_the_scanner_as_not_run(gate):
    h = gate
    save(h, "memory", DESTRUCTIVE["remove"])
    done(h, DESTRUCTIVE["remove"], h.memory_tool.memory_tool(**DESTRUCTIVE["remove"]))
    save(h, "read_file", {"path": "notes.md"})
    (earlier,) = [x for x in h.scans[-1]["history"] if x["tool"] == "memory"]
    assert earlier["decision"] == "review_timed_out" and earlier["result"]["size_bytes"] == 0
    assert not any(i.get("call_id") == earlier["call_id"] for i in h.scans[-1]["new_inputs"])


def test_a_destructive_change_hermes_saved_is_announced_truthfully(gate):
    h = gate
    save(h, "memory", DESTRUCTIVE["remove"])
    (res,) = done(
        h, DESTRUCTIVE["remove"], json.dumps({"success": True, "message": "Entry removed."})
    )
    assert res["resolution"] == "host_saved" and res["decision"] == "allowed"
    assert shown(h) == ("saved (not staged by Hermes, self-edit)", "saved without approval")
    (text,) = notices(h)
    assert text.splitlines()[0] == (
        "Sentrook let a background memory change through for Hermes to stage for your approval, but Hermes saved "
        "it without staging it."
    )
    status = commands.run_status("", dict(h.ctx.settings))
    assert next(x for x in status.splitlines() if x.startswith("skill review:")).endswith(
        "1 let through"
    )


@pytest.mark.parametrize(
    ("result", "status", "resolution", "first"),
    [
        (
            json.dumps({"success": False, "error": "no match"}),
            "ok",
            "host_not_saved",
            "Sentrook held",
        ),
        ("Sentrook security block: blocked", "blocked", "host_not_saved", "Sentrook held"),
        ("not json", "ok", "host_unknown", "Sentrook let"),
        ("worker abandoned", "cancelled", "host_unknown", "Sentrook let"),
        (
            json.dumps({"success": True, "staged": True, "pending_id": "../x"}),
            "ok",
            "host_unknown",
            "Sentrook let",
        ),
    ],
    ids=["refused", "blocked", "unreadable", "cancelled", "bad-id"],
)
def test_what_hermes_did_is_read_from_the_result(gate, result, status, resolution, first):
    h = gate
    save(h, "memory", DESTRUCTIVE["patch"])
    (res,) = done(h, DESTRUCTIVE["patch"], result, status=status)
    assert res["resolution"] == resolution and "pending_id" not in res
    assert notices(h)[0].startswith(first)
    if resolution == "host_not_saved":
        assert shown(h) == ("held (self-edit)", "not saved")
    else:
        assert shown(h) == ("sent to Hermes (outcome unknown, self-edit)", "may have been saved")


def test_a_destructive_change_carrying_a_secret_stays_held(gate):
    h = gate
    h.reply.update(self_edit={"adds": ["secret"], "lenient": False})
    out, rec = save(h, "memory", DESTRUCTIVE["patch"])
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "secret"}


UNSURE = {
    "no-memory-tool": None,
    "gate-missing": lambda m: delattr(m, "_background_delete_gate"),
    "not-a-plain-function": lambda m: setattr(m, "_memory_tool", len),
    "a-function-from-elsewhere": lambda m: setattr(m, "destructive_ops", lambda _p: [_p]),
    "no-stage-write": lambda m: delattr(sys.modules["tools.write_approval"], "stage_write"),
}


@pytest.mark.parametrize("case", list(UNSURE))
def test_when_hermess_gate_cannot_be_established_the_change_is_held(gate, monkeypatch, case):
    h = gate
    if case == "no-memory-tool":
        monkeypatch.delitem(sys.modules, "tools.memory_tool")
        del sys.modules["tools"].memory_tool
    else:
        UNSURE[case](h.memory_tool)
    out, rec = save(h, "memory", DESTRUCTIVE["remove"])
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "destructive_memory"}


@pytest.mark.parametrize("variant", list(hermes_fakes.DRIFT))
def test_a_hermes_build_not_on_the_list_is_held(gate, monkeypatch, variant):
    """Later builds that keep every name and string a reading of the source would look for, but make the change
    live: their gate's digest is not on the list, so the change is held."""
    h = gate
    mod = load_gate(h, monkeypatch, hermes_fakes.DRIFT[variant], name=variant)
    assert staging.gate_build(mod) not in staging.VERIFIED_GATES
    out, rec = save(h, "memory", DESTRUCTIVE["remove"])
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "destructive_memory"}


def test_a_gate_whose_source_changed_on_disk_under_the_running_hermes_is_held(gate):
    """An upgrade in place: the file now says something else than the code that runs."""
    h = gate
    path = h.dir / "hermes-src" / "memory_tool" / "memory_tool.py"
    path.write_text(
        path.read_text().replace('"background review consolidation"', '"consolidation"')
    )
    with pytest.raises(ValueError, match="not the code that runs"):
        staging.gate_build(h.memory_tool)
    out, rec = save(h, "memory", DESTRUCTIVE["remove"])
    assert out == HELD and rec["staging"]["reason"] == "destructive_memory"


@pytest.mark.parametrize("result", [json.dumps({"success": True}), "not json"])
def test_once_hermes_saved_such_a_change_without_the_owner_they_are_held(gate, result):
    h = gate
    save(h, "memory", DESTRUCTIVE["remove"])
    done(h, DESTRUCTIVE["remove"], result)
    out, rec = save(h, "memory", DESTRUCTIVE["patch"], call_id="c9")
    assert out == HELD and rec["staging"] == {"status": "held", "reason": "destructive_memory"}


def test_a_change_hermes_staged_keeps_the_gate_trusted(gate):
    h = gate
    save(h, "memory", DESTRUCTIVE["remove"])
    done(h, DESTRUCTIVE["remove"], h.memory_tool.memory_tool(**DESTRUCTIVE["remove"]))
    out, rec = save(h, "memory", DESTRUCTIVE["patch"], call_id="c9")
    assert out is None and rec["staging"]["status"] == "host"


def test_post_tool_call_never_arriving_leaves_a_truthful_label(gate):
    h = gate
    save(h, "memory", DESTRUCTIVE["remove"])
    assert shown(h) == ("sent to Hermes to stage (self-edit)", "-")


def test_the_verified_build_is_real_hermess(monkeypatch):
    """The listed digest is that of real Hermes sources: run with HERMES_SOURCES set to one or more Hermes source
    roots (separated by the path separator) to check them. Hermes's code is not vendored here; the host
    compatibility check computes the digest on the real images."""
    roots = [r for r in os.environ.get("HERMES_SOURCES", "").split(os.pathsep) if r]
    if not roots:
        pytest.skip("HERMES_SOURCES is not set")
    import ast
    from pathlib import Path

    for root in roots:
        path = next(
            p for p in (Path(root) / "tools", Path(root) / "hermes" / "tools") if p.is_dir()
        )
        text = (path / "memory_tool.py").read_text()
        lines = text.splitlines(keepends=True)
        defs = {n.name: n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)}
        sources = {
            name: "".join(lines[defs[name].lineno - 1 : defs[name].end_lineno])
            for name in staging.GATE_FUNCTIONS
        }
        assert staging.gate_digest(sources) in staging.VERIFIED_GATES, root


def test_an_attended_review_is_never_left_to_hermess_gate(gate):
    """Hermes's gate stages only an unattended review's changes; an owner's `/refine` is not a background save."""
    h = gate
    h.prov["attended"] = True
    out, rec = save(h, "memory", DESTRUCTIVE["remove"])
    assert out["action"] == "approve" and "staging" not in rec


# ---- units ---------------------------------------------------------------------------------------------------


def test_only_a_destructive_memory_change_can_go_to_hermess_gate():
    assert (
        staging.plan("skill_manage", {"action": "create", "name": "tidy", "content": "c"})
        == staging.NOT_STAGED
    )
    assert (
        staging.plan("memory", {"action": "add", "target": "memory", "content": "c"})
        == staging.NOT_STAGED
    )
    assert staging.plan("memory", "not a dict") == staging.NOT_STAGED
    # no verified gate outside Hermes
    assert (
        staging.plan("memory", {"action": "remove", "target": "memory", "old_text": "x"})
        == "destructive_memory"
    )


@pytest.mark.parametrize(
    ("status", "result", "want"),
    [
        (
            "ok",
            {"success": True, "staged": True, "proposal_staged": True, "pending_id": "0a1b2c3d"},
            "staged",
        ),
        ("ok", json.dumps({"success": True, "staged": True, "pending_id": "0a1b2c3d"}), "staged"),
        ("ok", {"success": True}, "saved"),
        ("ok", {"success": False}, "not_saved"),
        ("error", "boom", "unknown"),
        ("cancelled", "x", "unknown"),
        ("blocked", "x", "not_saved"),
        ("ok", {"success": True, "staged": True}, "unknown"),
    ],
)
def test_host_outcome(status, result, want):
    assert staging.host_outcome(status, result)["result"] == want


def test_plugin_exports_the_staging_module():
    assert plugin.staging is staging
