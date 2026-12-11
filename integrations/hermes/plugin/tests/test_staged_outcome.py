"""What became of a save an earlier version of the plugin staged in Hermes's pending store, as history, status and the
dashboard show it. The plugin no longer stages saves; these records stay in traffic logs from before.

The owner approves or rejects a staged save with Hermes's own commands (`/skills approve|reject`, `/memory
approve|reject`), which remove its record from Hermes's `pending/` folder; nothing tells the plugin. So whenever history,
status or the dashboard is read, each save the plugin staged is looked up through Hermes's public `get_pending`: while
its record is there it is
pending in Hermes. Once it is gone, a skill create is approved when the skill now exists and rejected when it does
not; anything else is resolved in Hermes (approve and reject cannot be told apart). Reading never changes Hermes's
pending store, and records Hermes staged itself are not looked at.
"""

import json

import pytest

from plugin import commands, dashboard, history

from .test_staged_saves import STAGEABLE, h, pending  # noqa: F401 - `h` is the fixture

LOG = "sentrook/traffic.jsonl"


def save(h, tool, args):  # noqa: F811
    """What an earlier version of the plugin left for a held save it staged: Hermes's pending record (through
    `stage_write`) and the scan's traffic record."""
    store = next(v[2] for v in STAGEABLE.values() if v[0] == tool and v[1] == args)
    payload = next(v[3] for v in STAGEABLE.values() if v[0] == tool and v[1] == args)
    record = h.wa.stage_write(
        store,
        payload,
        summary="Held by Sentrook (Sentrook asks for a review): x",
        origin="background_review",
    )
    creates = args.get("name") if args.get("action") == "create" else None
    if creates and (h.dir / "skills" / creates).exists():
        creates = None  # a skill already there says nothing about the owner's answer
    staging_rec = {
        "status": "staged",
        "store": store,
        "id": record["id"],
        "by": "sentrook",
        **({"creates": creates} if creates else {}),
    }
    traffic = h.dir / LOG
    traffic.parent.mkdir(parents=True, exist_ok=True)
    rec = {
        "kind": "scan",
        "request_id": f"r-{record['id']}",
        "tool": tool,
        "verdict": "review",
        "decision": "staged",
        "skill_review": True,
        "staging": staging_rec,
        "response": {"risk": 55},
    }
    with traffic.open("a") as f:
        f.write(json.dumps(rec) + "\n")
    return None, rec


def shown(h):  # noqa: F811
    """(action, review) of the newest scan, as history shows them."""
    scan, res = history.recent_scans(h.dir / LOG, 1)[0]
    action = history.action_of(scan, res)
    return action, history.review_of(action, res, scan)


def skill_line(h):  # noqa: F811
    status = commands.run_status("", dict(h.ctx.settings))
    return next(x for x in status.splitlines() if x.startswith("skill review:"))


def approve_skill(h, path, name="tidy"):  # noqa: F811
    """What Hermes's `/skills approve` leaves: the record gone and the skill written."""
    path.unlink()
    skill = h.dir / "skills" / name
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(STAGEABLE["skill-create"][1]["content"])


# ---- resolved ----------------------------------------------------------------------------------------------


def test_a_skill_create_approved_in_hermes_shows_approved_and_is_no_longer_staged(h):  # noqa: F811
    save(h, *STAGEABLE["skill-create"][:2])
    (path,) = pending(h, "skills")
    approve_skill(h, path)
    assert shown(h) == ("staged (self-edit)", "approved in Hermes")
    assert skill_line(h).endswith("0 allowed, 0 blocked, 1 resolved in Hermes")
    assert "approved in Hermes" in history.format_history(
        history.recent_scans(h.dir / LOG, 10), "/sentrook why"
    )
    scan, res = history.recent_scans(h.dir / LOG, 1)[0]
    assert dashboard.scan_model(scan, res)["review"] == "approved in Hermes"
    assert "review: approved in Hermes" in history.format_why(scan, res)


def test_a_skill_create_rejected_in_hermes_shows_rejected_and_is_no_longer_staged(h):  # noqa: F811
    save(h, *STAGEABLE["skill-create"][:2])
    (path,) = pending(h, "skills")
    path.unlink()  # `/skills reject`: the record gone, nothing written
    assert shown(h) == ("staged (self-edit)", "rejected in Hermes")
    assert skill_line(h).endswith("0 allowed, 0 blocked, 1 resolved in Hermes")


def test_a_create_of_a_skill_that_was_already_there_is_only_resolved(h):  # noqa: F811
    """Its being there after the record went says nothing about what the owner chose."""
    (h.dir / "skills" / "tidy").mkdir(parents=True)
    (h.dir / "skills" / "tidy" / "SKILL.md").write_text("old")
    _out, rec = save(h, *STAGEABLE["skill-create"][:2])
    assert "creates" not in rec["staging"]
    (path,) = pending(h, "skills")
    path.unlink()
    assert shown(h) == ("staged (self-edit)", "resolved in Hermes")


@pytest.mark.parametrize(
    "name", ["skill-edit", "skill-patch", "skill-batch", "memory-add", "memory-batch-adds"]
)
def test_any_other_save_whose_record_is_gone_is_resolved(h, name):  # noqa: F811
    """Approve and reject cannot be told apart: the skill was there before, or the plugin keeps no memory text."""
    tool, args, store, _ = STAGEABLE[name]
    save(h, tool, args)
    (path,) = pending(h, store)
    path.unlink()
    assert shown(h) == ("staged (self-edit)", "resolved in Hermes")
    assert "1 staged" not in skill_line(h)


def test_a_record_removed_by_hand_is_resolved_not_an_error(h):  # noqa: F811
    """Removed outside Hermes (or the whole store gone): resolved, and every reader still answers."""
    save(h, *STAGEABLE["memory-add"][:2])
    (path,) = pending(h, "memory")
    path.unlink()
    path.parent.rmdir()
    assert shown(h) == ("staged (self-edit)", "resolved in Hermes")
    assert skill_line(h).endswith("1 resolved in Hermes")
    assert commands.run_history("", dict(h.ctx.settings), None, {"basis": [], "platform": ""})


# ---- still pending -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["skill-create", "memory-add"])
def test_a_save_still_waiting_stays_pending(h, name):  # noqa: F811
    tool, args, *_ = STAGEABLE[name]
    save(h, tool, args)
    assert shown(h) == ("staged (self-edit)", "pending in Hermes")
    assert skill_line(h).endswith("0 allowed, 0 blocked, 1 staged")


def test_a_skill_that_already_existed_does_not_make_a_waiting_create_approved(h):  # noqa: F811
    save(h, *STAGEABLE["skill-create"][:2])
    (h.dir / "skills" / "tidy").mkdir(parents=True)
    (h.dir / "skills" / "tidy" / "SKILL.md").write_text("old")
    assert shown(h) == ("staged (self-edit)", "pending in Hermes")


def test_when_the_pending_store_cannot_be_read_the_save_stays_pending(h, monkeypatch):  # noqa: F811
    save(h, *STAGEABLE["skill-create"][:2])
    (path,) = pending(h, "skills")
    path.unlink()

    h.wa.fail = "list"
    assert shown(h) == ("staged (self-edit)", "pending in Hermes")
    assert skill_line(h).endswith("1 staged")


# ---- Hermes's own records ----------------------------------------------------------------------------------


def test_reading_never_changes_hermess_pending_store(h):  # noqa: F811
    """A record Hermes staged itself, and the plugin's own waiting one, are left exactly as they were."""
    own = h.wa.stage_write(
        "skills", {"action": "create", "name": "other"}, summary="mine", origin="x"
    )
    save(h, *STAGEABLE["skill-create"][:2])
    before = {p.name: p.read_bytes() for p in pending(h, "skills")}
    assert len(before) == 2 and f"{own['id']}.json" in before
    shown(h)
    skill_line(h)
    history.format_history(history.recent_scans(h.dir / LOG, 10), "/sentrook why")
    assert {p.name: p.read_bytes() for p in pending(h, "skills")} == before


def test_only_records_the_plugin_staged_are_looked_up(h, monkeypatch):  # noqa: F811
    """A scan the plugin did not stage (held, or left to Hermes's own gate) is never looked up in the store."""
    looked: list[str] = []
    real = h.wa.get_pending
    h.wa.get_pending = lambda store, pid: looked.append(pid) or real(store, pid)
    traffic = h.dir / LOG
    traffic.parent.mkdir(parents=True, exist_ok=True)
    with traffic.open("a") as f:
        for i, staging_rec in enumerate(
            (
                {"status": "staged", "store": "memory", "id": "0a1b2c3d", "by": "hermes"},
                {"status": "held", "reason": "secret"},
                "not a record",
            )
        ):
            f.write(
                json.dumps(
                    {
                        "kind": "scan",
                        "request_id": f"r{i}",
                        "verdict": "review",
                        "decision": "staged",
                        "skill_review": True,
                        "staging": staging_rec,
                        "response": {"risk": 55},
                    }
                )
                + "\n"
            )
    for scan, res in history.recent_scans(traffic, 10):
        action = history.action_of(scan, res)
        assert history.review_of(action, res, scan) == "pending in Hermes"
    assert looked == []
