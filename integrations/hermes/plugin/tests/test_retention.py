"""Local state retention: old state files, old conversation entries, expired grants and Always answers."""

import json
import os
import time
from datetime import datetime
from pathlib import Path

import pytest

import plugin
from plugin import always_allow, grants
from plugin import store as store_mod
from plugin.store import Store

GOLDEN = json.loads(
    (
        Path(__file__).resolve().parents[3] / "fixtures" / "local-retention" / "cases.json"
    ).read_text()
)
NOW = datetime.fromisoformat(GOLDEN["now"].replace("Z", "+00:00")).timestamp()
HOUR = 3600
DAY = 86_400
FOLDERS = GOLDEN["folders"]["hermes"]


def plant(path: Path, age_hours: float, now: float = NOW, body: str = "{}") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    t = now - age_hours * HOUR
    os.utime(path, (t, t))
    return path


def test_the_goldens_limits_are_the_plugins():
    assert store_mod.KEEP_DAYS == GOLDEN["keep_days"]
    assert store_mod.PRUNE_EVERY_S == GOLDEN["prune_every_s"]
    assert always_allow.MAX_AGE.total_seconds() == GOLDEN["always_days"] * DAY


def test_retention_golden_files(tmp_path):
    for folder in FOLDERS:
        for f in GOLDEN["files"]:
            plant(tmp_path / folder / f["name"], f["age_hours"])
    Store(tmp_path).prune(NOW, force=True)
    for folder in FOLDERS:
        for f in GOLDEN["files"]:
            assert (tmp_path / folder / f["name"]).exists() == f["kept"], f"{folder}/{f['name']}"


def test_retention_golden_grants_and_always_answers(tmp_path):
    (tmp_path / "grants.json").write_text(json.dumps(GOLDEN["grants"]["before"]))
    (tmp_path / "always-allows.json").write_text(json.dumps(GOLDEN["always_allows"]["before"]))
    Store(tmp_path).prune(NOW, force=True)
    assert json.loads((tmp_path / "grants.json").read_text()) == GOLDEN["grants"]["after"]
    assert (
        json.loads((tmp_path / "always-allows.json").read_text())
        == GOLDEN["always_allows"]["after"]
    )
    assert [e["id"] for e, _ in grants._file_grants(grants.load(tmp_path))] == [
        g["id"] for g in GOLDEN["grants"]["after"]["grants"]
    ]


def test_a_grants_file_with_nothing_expired_is_not_rewritten(tmp_path):
    text = json.dumps(GOLDEN["grants"]["after"], indent=1)
    path = plant(tmp_path / "grants.json", 10, body=text)
    before = path.stat().st_mtime
    Store(tmp_path).prune(NOW, force=True)
    assert path.read_text() == text and path.stat().st_mtime == before


def test_an_unreadable_grants_file_is_left_as_it_is(tmp_path):
    (tmp_path / "grants.json").write_text("{not json")
    Store(tmp_path).prune(NOW, force=True)
    assert (tmp_path / "grants.json").read_text() == "{not json"


def test_conversation_entries_older_than_7_days_are_dropped(tmp_path, monkeypatch):
    s = Store(tmp_path)
    now = time.time()
    path = tmp_path / "conversations" / "S1.json"
    entries = [
        {"role": "user", "turn": 1, "text": "eight days ago", "_at": now - 8 * DAY},
        {"role": "user", "turn": 2, "text": "six days ago", "_at": now - 6 * DAY},
    ]
    plant(path, 1, now, json.dumps({"version": 1, "entries": entries}))
    s.prune(now, force=True)
    assert [e["text"] for e in s.load_conversation("S1")] == ["six days ago"]
    # A write drops them too, and stamps the new entry.
    plant(path, 1, now, json.dumps({"version": 1, "entries": entries}))
    s.update_conversation("S1", lambda es: [*es, {"role": "user", "turn": 3, "text": "now"}])
    kept = s.load_conversation("S1")
    assert [e["text"] for e in kept] == ["six days ago", "now"]
    assert abs(kept[-1]["_at"] - time.time()) < 60


def test_conversation_entries_from_before_stamps_age_from_the_log(tmp_path):
    s = Store(tmp_path)
    now = time.time()
    body = json.dumps({"version": 1, "entries": [{"role": "user", "turn": 1, "text": "unstamped"}]})
    plant(tmp_path / "conversations" / "old.json", 6 * 24, now, body)
    s.prune(now, force=True)
    assert [e["text"] for e in s.load_conversation("old")] == ["unstamped"]
    s.prune(now + 2 * DAY, force=True)
    assert not (tmp_path / "conversations" / "old.json").exists()


def test_a_log_whose_entries_all_went_is_deleted(tmp_path):
    s = Store(tmp_path)
    now = time.time()
    entries = [{"role": "user", "turn": 1, "text": "old", "_at": now - 9 * DAY}]
    plant(
        tmp_path / "conversations" / "S2.json",
        1,
        now,
        json.dumps({"version": 1, "entries": entries}),
    )
    s.prune(now, force=True)
    assert not (tmp_path / "conversations" / "S2.json").exists()


def test_a_write_prunes_at_most_once_an_hour_and_keeps_what_it_wrote(tmp_path, monkeypatch):
    # A write reads the clock itself: hold it still, so the hour counts from a known time however slow
    # the run.
    now = time.time()
    clock = [now]
    monkeypatch.setattr(store_mod.time, "time", lambda: clock[0])
    s = Store(tmp_path)
    old = plant(tmp_path / "turns" / "old-1.json", 8 * 24, now)
    s.save_session("S1", s.load_session("S1"), 10)
    assert not old.exists() and (tmp_path / "sessions" / "S1.json").exists()
    later = plant(tmp_path / "sessions" / "old-2.json", 8 * 24, now)
    clock[0] = now + store_mod.PRUNE_EVERY_S - 1
    s.merge_turn("t1", {"user_message": "hi"})
    assert later.exists()  # within the hour: not pruned again
    clock[0] = now + store_mod.PRUNE_EVERY_S + 1
    s.merge_turn("t2", {"user_message": "again"})
    assert not later.exists()  # an hour on: the next write prunes
    assert (tmp_path / "turns" / "t1.json").exists() and (tmp_path / "turns" / "t2.json").exists()


def test_a_clock_that_steps_back_does_not_hold_the_next_prune_back(tmp_path):
    s = Store(tmp_path)
    back = NOW - 2 * HOUR
    s.prune(NOW)
    old = plant(tmp_path / "turns" / "old-1.json", 8 * 24, back)
    s.prune(NOW + 10 * 60)
    assert old.exists()  # forwards within the hour: not pruned again
    s.prune(back)
    assert not old.exists()  # the clock stepped back two hours: pruned
    later = plant(tmp_path / "turns" / "old-2.json", 8 * 24, back)
    s.prune(back + 10 * 60)
    assert later.exists()  # within the hour of the new time: not pruned again


@pytest.mark.parametrize("write", ["session", "turn", "conversation"])
def test_each_kind_of_write_prunes(tmp_path, write):
    s = Store(tmp_path)
    idle = plant(tmp_path / "sessions" / "idle.json", 8 * 24, time.time())
    if write == "session":
        s.save_session("S1", s.load_session("S1"), 10)
    elif write == "turn":
        s.merge_turn("t1", {"user_message": "hi"})
    else:
        s.update_conversation("S1", lambda es: [*es, {"role": "user", "turn": 1, "text": "hi"}])
    assert not idle.exists()


def test_startup_deletes_old_state_and_expired_grants(harness):
    state = harness.dir / "sentrook"
    now = time.time()
    for folder in FOLDERS:
        plant(state / folder / "old.json", 8 * 24, now)
        plant(state / folder / "recent.json", 6 * 24, now)
    data = {
        "version": 1,
        "grants": [
            {
                "id": "g-1",
                "kind": "destination",
                "pattern": "a.example.com",
                "scope": "persistent",
                "granted_at": "2026-01-01T00:00:00Z",
            },
            {
                "id": "g-2",
                "kind": "destination",
                "pattern": "b.example.com",
                "scope": "persistent",
                "granted_at": "2026-01-01T00:00:00Z",
                "expires_at": "2026-01-02T00:00:00Z",
            },
        ],
        "bindings": [],
    }
    (state / "grants.json").write_text(json.dumps(data))
    plugin.register(harness.ctx)  # Hermes starts again on the same home
    for folder in FOLDERS:
        assert not (state / folder / "old.json").exists(), folder
        assert (state / folder / "recent.json").exists(), folder
    assert [g["id"] for g in json.loads((state / "grants.json").read_text())["grants"]] == ["g-1"]
