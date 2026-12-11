"""One Hermes process serving several profiles: each turn is scoped to its profile's home (Hermes's context-local
`get_hermes_home`), and every file the plugin keeps lives under that home, so profiles never share grants, held
calls, logs or keys."""

from __future__ import annotations

import contextvars
import json
import os
import sys
import types
from pathlib import Path

import pytest

import plugin
from plugin.config import hermes_home, resolve_config, turn_home

#: The home Hermes binds to the current turn ("": the process's own).
TURN_HOME = contextvars.ContextVar("turn_home", default="")


@pytest.fixture
def hermes(monkeypatch, tmp_path):
    """A stand-in `hermes_constants` whose process home is `<tmp>/hermes` and whose turn home is `TURN_HOME`."""
    own = tmp_path / "hermes"
    mod = types.ModuleType("hermes_constants")
    mod.get_hermes_home = lambda: Path(TURN_HOME.get() or own)
    mod.get_process_hermes_home = lambda: own
    monkeypatch.setitem(sys.modules, "hermes_constants", mod)
    return own


class In:
    """Runs the body as a turn Hermes serves for the profile at `home`."""

    def __init__(self, home: Path) -> None:
        self.home = home

    def __enter__(self) -> None:
        self.token = TURN_HOME.set(str(self.home))

    def __exit__(self, *_exc: object) -> None:
        TURN_HOME.reset(self.token)


def test_must_fire_a_turn_for_another_profile_uses_that_profiles_home(hermes):
    work = hermes / "profiles" / "work"
    env = {"HERMES_HOME": str(hermes)}
    with In(work):
        assert turn_home() == work
        assert resolve_config({}, env).state_dir == work / "sentrook"
    assert turn_home() is None
    assert resolve_config({}, env).state_dir == hermes / "sentrook"


def test_must_stay_silent_a_turn_of_the_process_own_profile_reads_hermes_home(hermes):
    with In(hermes):
        assert turn_home() is None
        assert hermes_home({"HERMES_HOME": "/elsewhere"}) == Path("/elsewhere")


def test_a_pinned_state_dir_wins_over_the_turns_profile(hermes):
    with In(hermes / "profiles" / "work"):
        assert hermes_home({"HERMES_STATE_DIR": "/pinned", "HERMES_HOME": str(hermes)}) == Path(
            "/pinned"
        )


def test_outside_hermes_or_on_an_older_hermes_the_environment_decides(monkeypatch):
    monkeypatch.delitem(sys.modules, "hermes_constants", raising=False)
    assert turn_home() is None
    older = types.ModuleType("hermes_constants")
    older.get_hermes_home = lambda: Path("/srv/other")  # no get_process_hermes_home
    monkeypatch.setitem(sys.modules, "hermes_constants", older)
    assert turn_home() is None
    assert hermes_home({"HERMES_HOME": "/opt/data"}) == Path("/opt/data")


def test_hermes_failing_to_say_reads_as_the_process_home(monkeypatch):
    broken = types.ModuleType("hermes_constants")
    broken.get_process_hermes_home = lambda: Path("/srv/hermes")

    def fail():
        raise RuntimeError("no scope bound")

    broken.get_hermes_home = fail
    monkeypatch.setitem(sys.modules, "hermes_constants", broken)
    assert turn_home() is None


@pytest.fixture
def two_profiles(harness, monkeypatch):
    """The harness's `HERMES_HOME` as the process's own profile, and a second profile served by the same process."""
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(plugin, "session_facts", dict)
    monkeypatch.setattr(plugin, "session_surface", lambda: "cli")
    own = Path(os.environ["HERMES_HOME"])
    mod = types.ModuleType("hermes_constants")
    mod.get_hermes_home = lambda: Path(TURN_HOME.get() or own)
    mod.get_process_hermes_home = lambda: own
    monkeypatch.setitem(sys.modules, "hermes_constants", mod)
    return own, own / "profiles" / "work"


def _status_grants(harness) -> str:
    out = harness.ctx.commands["sentrook"]["handler"]("status", session_id="S1")
    return next(line for line in out.splitlines() if line.startswith("grants: "))


def test_must_stay_silent_a_grant_made_in_one_profile_is_not_seen_in_another(harness, two_profiles):
    own, work = two_profiles
    run = harness.ctx.commands["sentrook"]["handler"]
    with In(work):
        run("grant destination #ops --scope persistent", session_id="S1")
        assert _status_grants(harness) == "grants: 0 in config, 1 by command"
    assert _status_grants(harness) == "grants: 0 in config, 0 by command"
    assert (work / "sentrook" / "grants.json").exists()
    assert not (own / "sentrook" / "grants.json").exists()


def test_must_fire_each_profiles_scans_are_logged_in_its_own_folder(harness, two_profiles):
    own, work = two_profiles

    def scan(cid: str) -> None:
        harness.ctx.hooks["pre_tool_call"](
            tool_name="terminal",
            args={"command": "ls"},
            tool_call_id=cid,
            turn_id="t",
            session_id="S1",
        )

    with In(work):
        scan("c-work")
    scan("c-own")

    def scans(home: Path) -> int:
        log = home / "sentrook" / "traffic.jsonl"
        rows = [json.loads(x) for x in log.read_text().splitlines() if x.strip()]
        return sum(1 for r in rows if r.get("kind") == "scan")

    assert scans(work) == 1
    assert scans(own) == 1


def _outbox_scans(home: Path) -> int:
    box = home / "sentrook" / "feedback" / "outbox.json"
    if not box.exists():
        return 0
    days = json.loads(box.read_text())["days"]
    return sum(n for d in days.values() for n in d["scans"].values())


def test_must_stay_silent_a_record_in_one_profiles_log_is_never_counted_for_another(
    harness, two_profiles
):
    """Usage counts on in one profile and off in another: a record written to the second profile's log (as a notice
    thread of its turn does, after the first profile's turn ran) is never counted, or sent, for the first."""
    own, work = two_profiles
    run = harness.ctx.commands["sentrook"]["handler"]

    def scan(cid: str) -> None:
        harness.ctx.hooks["pre_tool_call"](
            tool_name="terminal",
            args={"command": "ls"},
            tool_call_id=cid,
            turn_id="t",
            session_id="S1",
        )

    with In(work):
        run("feedback on", session_id="S1")
    scan("c-own")
    with In(work):
        scan("c-work")
    counted = _outbox_scans(work)
    assert counted == 1
    plugin._traffics[own / "sentrook" / "traffic.jsonl"].write(
        {
            "kind": "scan",
            "request_id": "r-late",
            "decision": "allowed",
            "verdict": "allow",
            "mode": "enforce",
        }
    )
    assert _outbox_scans(work) == counted
    assert _outbox_scans(own) == 0
