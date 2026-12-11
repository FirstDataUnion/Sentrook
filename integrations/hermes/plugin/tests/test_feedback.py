"""Feedback mode: daily usage counts, the shared golden, and the outbox, upload, off and forget."""

import json
from datetime import UTC, datetime
from pathlib import Path

from plugin import feedback as fb
from plugin.traffic import TrafficLog

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = json.loads((ROOT / "fixtures" / "feedback" / "counts.json").read_text())
NAMES = fb.parse_names(GOLDEN["names"], GOLDEN["names_request"])


def at(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def replay(events: list) -> dict:
    box = fb.empty_outbox()
    for e in events:
        if "error" in e:
            fb.note_error(box, e["error"], at(e["at"]))
        else:
            fb.observe(box, e["record"], at(e["at"]))
    return box


def golden_body() -> dict:
    box = replay(GOLDEN["events"])
    ident = fb.Ident(**GOLDEN["ident"])
    profile = fb.profile_of(GOLDEN["inventory"], NAMES, ident)
    return fb.body(ident, box, at(GOLDEN["upload_at"]), GOLDEN["notice_target_set"], profile)


def test_golden_events_build_the_golden_body_byte_for_byte():
    assert fb.canonical(golden_body()) == fb.canonical(GOLDEN["expected"])


def test_must_stay_silent_nothing_from_the_call_in_the_body():
    text = fb.canonical(golden_body()).lower()
    for s in GOLDEN["absent"]:
        assert s.lower() not in text, s


def test_an_expired_hold_is_expired_never_deny():
    body = golden_body()
    held = [a for d in body["days"] for a in d["answers"] if a["band"] == "80+"]
    assert [a["answer"] for a in held] == ["expired"]
    assert body["days"][1]["health"]["holds_expired"] == 1


def test_a_tainted_review_is_marked():
    once = next(a for a in golden_body()["days"][0]["answers"] if a["answer"] == "once")
    assert once["tainted"] is True


def test_an_answer_with_no_counted_scan_is_not_counted():
    box = fb.empty_outbox()
    fb.observe(
        box,
        {"kind": "resolution", "request_id": "r-1", "resolution": "deny"},
        at("2026-12-01T10:00:00Z"),
    )
    assert box["days"] == {}
    fb.observe(
        box,
        {
            "kind": "scan",
            "request_id": "r-2",
            "decision": "review_timed_out",
            "verdict": "review",
            "response": {"risk": 50},
        },
        at("2026-12-01T10:00:00Z"),
    )
    fb.observe(
        box,
        {"kind": "resolution", "request_id": "r-2", "resolution": "deny"},
        at("2026-12-09T10:00:00Z"),
    )
    assert list(box["days"]) == []


def test_today_waits_until_the_day_is_over():
    box = fb.empty_outbox()
    rec = {"kind": "scan", "decision": "allowed", "verdict": "allow", "response": {"risk": 1}}
    fb.observe(box, rec, at("2026-12-03T09:00:00Z"))
    assert fb.completed_days(box, at("2026-12-03T23:59:00Z")) == []
    assert fb.completed_days(box, at("2026-12-04T00:00:01Z")) == ["2026-12-03"]


# ---- state and upload -------------------------------------------------------------------------------

SCAN = {
    "kind": "scan",
    "request_id": "r-1",
    "decision": "allowed",
    "verdict": "allow",
    "mode": "enforce",
    "response": {"risk": 3},
    "latency_ms": 80,
}


class Clock:
    def __init__(self) -> None:
        self.now = at("2026-12-01T09:00:00Z")

    def __call__(self) -> datetime:
        return self.now


class Calls(list):
    """The counts and forget requests; name lookups go to `names`."""

    def __init__(self) -> None:
        super().__init__()
        self.names: list[dict] = []


def make(tmp_path, status=lambda url: 204, names=lambda body: GOLDEN["names"], on=True):
    """A counter; turned on as the owner's `feedback on` does, unless `on` is False."""
    calls = Calls()
    clock = Clock()

    def post(url: str, data: bytes, headers: dict):
        call = {"url": url, "body": json.loads(data), "auth": headers.get("authorization")}
        (calls.names if url.endswith("/names") else calls).append(call)
        if url.endswith("/names"):
            answer = names(json.loads(data))
            return (200, answer) if answer is not None else (503, None)
        return status(url)

    f = fb.Feedback(
        tmp_path / "sentrook",
        host="hermes",
        plugin_version="9.9.9",
        scan_url=lambda: "https://scan.example.test",
        token=lambda: "tok",
        inventory=lambda: GOLDEN["inventory"],
        notice_target_set=lambda: True,
        post=post,
        now=clock,
    )
    if on:
        f.set_off(False)
    return f, calls, clock


def test_must_stay_silent_a_fresh_install_is_off_until_the_owner_turns_it_on(tmp_path):
    f, calls, clock = make(tmp_path, on=False)
    assert f.is_off() is True
    f.observe(SCAN)
    f.note_error("TimeoutError")
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    shown = f.show()
    assert calls == [] and calls.names == []
    assert f.outbox()["days"] == {}
    assert not (tmp_path / "sentrook" / "feedback" / "names.json").exists()
    assert "Feedback mode: off" in shown and "/sentrook feedback on" in shown


def test_must_stay_silent_an_install_from_before_opt_in_reads_as_off(tmp_path):
    """Earlier versions wrote `off: false` for every install that uploaded; that was never the owner's choice."""
    inst = tmp_path / "sentrook" / "feedback" / "install.json"
    inst.parent.mkdir(parents=True)
    inst.write_text(
        json.dumps({"install_id": "fi_" + "a" * 32, "off": False, "last_attempt": None})
    )
    f, calls, clock = make(tmp_path, on=False)
    assert f.is_off() is True
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    assert calls == []


def test_must_fire_on_is_kept_and_uploads_counts(tmp_path):
    f, calls, clock = make(tmp_path, on=False)
    assert "Feedback mode is on" in f.set_off(False)
    stored = json.loads((tmp_path / "sentrook" / "feedback" / "install.json").read_text())
    assert stored["on"] is True and "off" not in stored
    assert f.is_off() is False
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    assert len(calls) == 1
    assert calls[0]["url"] == "https://scan.example.test/feedback/v1/counts"
    assert calls[0]["auth"] == "Bearer tok"
    iid = calls[0]["body"]["install_id"]
    assert iid.startswith("fi_") and len(iid) == 35
    assert iid not in calls[0]["url"]
    assert calls[0]["body"]["days"][0]["scans"][0]["n"] == 1
    assert calls[0]["body"]["profile"] is not None
    clock.now = at("2026-12-02T20:00:00Z")
    f.upload()
    assert len(calls) == 1
    clock.now = at("2026-12-03T09:00:00Z")
    f.upload()
    assert len(calls) == 2
    assert calls[1]["body"]["profile"] is None
    assert calls[1]["body"]["install_id"] == iid


def test_must_stay_silent_with_feedback_off(tmp_path):
    f, calls, clock = make(tmp_path)
    f.set_off(True)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    assert calls == []
    assert "2026-12-01" not in f.outbox()["days"]
    assert "Feedback mode: off" in f.show()
    f.set_off(False)
    f.observe(SCAN)
    clock.now = at("2026-12-03T08:00:00Z")
    f.upload()
    assert len(calls) == 1


def test_must_fire_off_stops_the_next_upload(tmp_path):
    f, calls, clock = make(tmp_path)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.set_off(True)
    f.upload()
    assert calls == []


def test_must_fire_forget_empties_the_outbox_and_deletes_on_the_server(tmp_path):
    f, calls, clock = make(tmp_path)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    iid = calls[0]["body"]["install_id"]
    assert "Deleted the local outbox" in f.forget()
    assert calls[1]["url"] == "https://scan.example.test/feedback/v1/forget"
    assert calls[1]["body"] == {"install_id": iid}
    assert not (f.dir / "outbox.json").exists()
    assert f.install()["install_id"] is None
    assert f.install()["forget"] == []


def test_a_forget_the_server_did_not_get_is_sent_again(tmp_path):
    up = {"ok": False}
    f, calls, clock = make(tmp_path, status=lambda url: 204 if up["ok"] else 503)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    iid = calls[0]["body"]["install_id"]
    assert "sent again" in f.forget()
    assert f.install()["forget"] == [iid]
    up["ok"] = True
    f.observe(SCAN)
    clock.now = at("2026-12-03T09:00:00Z")
    f.upload()
    assert len([c for c in calls if c["url"].endswith("/forget")]) == 2
    assert f.install()["forget"] == []
    assert calls[-1]["url"].endswith("/counts")
    assert calls[-1]["body"]["install_id"] != iid


def test_show_prints_the_next_upload_exactly(tmp_path):
    f, _, clock = make(tmp_path)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    text = f.show()
    assert "Feedback mode: on" in text
    assert "exactly as it will be sent" in text
    assert fb.canonical({**f.pending(), "install_id": "(made at the first upload)"}) in text


def test_the_traffic_log_shows_every_record_to_the_counter_even_when_off(tmp_path):
    seen = []
    log = TrafficLog(
        tmp_path / "traffic.jsonl",
        1 << 20,
        False,
        now=lambda: datetime.now(UTC),
        on_record=lambda r, now: seen.append(r),
    )
    log.write({"kind": "scan", "decision": "allowed"})
    assert len(seen) == 1
    assert not (tmp_path / "traffic.jsonl").exists()


# ---- in the plugin ----------------------------------------------------------------------------------


def _counted_scans(home: Path) -> int:
    box = json.loads((home / "sentrook" / "feedback" / "outbox.json").read_text())
    return sum(n for d in box["days"].values() for n in d["scans"].values())


def test_must_fire_a_scan_in_the_plugin_is_counted_with_the_traffic_log_off(harness, monkeypatch):
    import plugin

    monkeypatch.setenv("SENTROOK_TRAFFIC_LOG_ENABLED", "false")
    monkeypatch.setattr(plugin, "_traffics", {})  # the log is built once per path, at startup
    fb.Feedback(
        harness.dir / "sentrook",
        host="hermes",
        plugin_version="9.9.9",
        scan_url=lambda: None,
        token=str,
        inventory=dict,
        notice_target_set=lambda: None,
    ).set_off(False)
    harness.ctx.hooks["pre_tool_call"](
        tool_name="terminal",
        args={"command": "ls"},
        tool_call_id="c0",
        turn_id="t",
        session_id="S1",
    )
    (log,) = plugin._traffics.values()
    assert log.enabled is False
    assert _counted_scans(harness.dir) == 1


def test_the_owner_turns_feedback_on_and_off_and_the_status_says_so(harness, monkeypatch):
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        monkeypatch.delenv(k, raising=False)
    import plugin

    monkeypatch.setattr(plugin, "session_facts", dict)
    monkeypatch.setattr(plugin, "session_surface", lambda: "cli")
    run = harness.ctx.commands["sentrook"]["handler"]
    assert "Feedback mode: off" in run("feedback show", session_id="S1")
    assert "feedback mode: off (usage counts are sent only after /sentrook feedback on)" in run(
        "status", session_id="S1"
    )
    assert "Feedback mode is on" in run("feedback on", session_id="S1")
    assert "Feedback mode: on" in run("feedback show", session_id="S1")
    assert "feedback mode: on" in run("status", session_id="S1")
    assert "Feedback mode is off" in run("feedback off", session_id="S1")
    assert "feedback mode: off" in run("status", session_id="S1")
    harness.ctx.hooks["pre_tool_call"](
        tool_name="terminal",
        args={"command": "ls"},
        tool_call_id="c0",
        turn_id="t",
        session_id="S1",
    )
    assert _counted_scans(harness.dir) == 0
    assert run("feedback nonsense", session_id="S1").startswith("usage: /sentrook feedback")


def test_the_inventory_reads_skills_cron_jobs_and_mcp_servers_from_the_hermes_home(tmp_path):
    from plugin import feedback_host
    from plugin.config import resolve_config

    (tmp_path / "skills" / "weather").mkdir(parents=True)
    (tmp_path / "skills" / "weather" / "SKILL.md").write_text("x")
    (tmp_path / "skills" / "research" / "my-private-notes").mkdir(parents=True)
    (tmp_path / "skills" / "research" / "my-private-notes" / "SKILL.md").write_text("x")
    (tmp_path / "cron").mkdir()
    (tmp_path / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"id": "a"}, {"id": "b", "enabled": False}]})
    )
    cfg = resolve_config({}, {"HERMES_HOME": str(tmp_path)})
    inv = feedback_host.inventory(
        cfg, tmp_path, {"mcp_servers": {"github": {}, "acme-internal": {}}}
    )
    assert inv["skills"] == ["my-private-notes", "weather"]
    assert inv["cron_jobs"] == 1
    assert inv["mcp_servers"] == ["acme-internal", "github"]
    p = fb.profile_of(inv, NAMES, fb.Ident(**GOLDEN["ident"]))
    assert p["mcp_servers"] == {"(custom)": 1, "github": 1}
    assert p["skills"] == {"(custom)": 1, "weather": 1}
    assert "my-private-notes" not in fb.canonical(p) and "acme-internal" not in fb.canonical(p)


def test_must_fire_a_forget_owed_is_sent_with_feedback_off_and_no_counts_go(tmp_path):
    up = {"ok": False}
    f, calls, clock = make(tmp_path, status=lambda url: 204 if up["ok"] else 503)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    iid = calls[0]["body"]["install_id"]
    f.set_off(True)
    assert "sent again" in f.forget()
    up["ok"] = True
    clock.now = at("2026-12-03T09:00:00Z")
    f.upload()
    assert calls[-1]["url"] == "https://scan.example.test/feedback/v1/forget"
    assert calls[-1]["body"] == {"install_id": iid}
    assert len([c for c in calls if c["url"].endswith("/counts")]) == 1
    assert f.install()["forget"] == []
    assert f.install()["install_id"] is None


def test_must_fire_a_forget_run_while_counts_are_on_the_way_deletes_them_again(tmp_path):
    calls: list[dict] = []
    other: list = []

    def post(url: str, data: bytes, headers: dict) -> int:
        if url.endswith("/names"):
            return 503
        calls.append({"url": url, "body": json.loads(data)})
        # The owner's forget, from another counter (a command), lands while the counts POST is in flight.
        if url.endswith("/counts") and other:
            other.pop().forget()
        return 204

    clock = Clock()
    opts = dict(
        host="hermes",
        plugin_version="9.9.9",
        scan_url=lambda: "https://scan.example.test",
        token=lambda: "tok",
        inventory=lambda: GOLDEN["inventory"],
        notice_target_set=lambda: True,
        post=post,
        now=clock,
    )
    f = fb.Feedback(tmp_path / "sentrook", **opts)
    other.append(fb.Feedback(tmp_path / "sentrook", **opts))
    f.set_off(False)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    iid = calls[0]["body"]["install_id"]
    forgets = [c for c in calls if c["url"].endswith("/forget")]
    assert len(forgets) == 2 and all(c["body"] == {"install_id": iid} for c in forgets)
    assert calls[-1]["url"].endswith("/forget")
    assert f.install()["forget"] == []


def test_a_subagent_review_that_became_a_hold_is_counted_by_the_holds_answer():
    box = fb.empty_outbox()
    t = at("2026-12-01T10:00:00Z")
    scan = {
        "kind": "scan",
        "request_id": "r-9",
        "decision": "review_timed_out",
        "verdict": "review",
    }
    fb.observe(box, {**scan, "response": {"risk": 50}}, t)
    held = {"kind": "resolution", "request_id": "r-9", "decision": "held"}
    fb.observe(box, {**held, "resolution": "timeout", "hold": {"id": "h-1"}}, t)
    assert box["days"]["2026-12-01"]["answers"] == {}
    fb.observe(
        box, {**held, "resolution": "hold_allowed", "hold_id": "h-1"}, at("2026-12-01T10:30:00Z")
    )
    rows = [json.loads(k) for k in box["days"]["2026-12-01"]["answers"]]
    assert [(r["answer"], r["tta"]) for r in rows] == [("once", "<1h")]


# ---- name lookup ------------------------------------------------------------------------------------


def test_the_name_hash_is_the_shared_one():
    for v in GOLDEN["name_hashes"]:
        assert fb.name_hash(v["kind"], v["name"]) == v["h"]


def test_must_stay_silent_the_lookup_sends_hash_prefixes_only(tmp_path):
    f, calls, clock = make(tmp_path)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    asked = calls.names
    assert len(asked) == 1
    assert asked[0]["body"] == {
        "format": fb.NAMES_FORMAT,
        "prefixes": GOLDEN["names_request"],
    }
    assert asked[0]["auth"] == "Bearer tok"
    sent = fb.canonical([c["body"] for c in calls]).lower()
    for s in ("feedback-marker", "github", "weather"):
        assert s not in json.dumps(asked[0]["body"]).lower()
    assert "feedback-marker" not in sent
    profile = next(c for c in calls if c["url"].endswith("/counts"))["body"]["profile"]
    assert profile["mcp_servers"] == GOLDEN["expected"]["profile"]["mcp_servers"]
    assert profile["skills"] == GOLDEN["expected"]["profile"]["skills"]


def test_answers_are_kept_a_week_then_asked_again(tmp_path):
    f, calls, clock = make(tmp_path)
    inv = GOLDEN["inventory"]
    f.names(inv, at("2026-12-01T09:00:00Z"))
    f.names(inv, at("2026-12-07T09:00:00Z"))
    assert len(calls.names) == 1
    f.names(inv, at("2026-12-08T10:00:00Z"))
    assert len(calls.names) == 2


def test_must_fire_a_failed_lookup_counts_every_name_as_custom(tmp_path):
    f, _calls, _clock = make(tmp_path, names=lambda body: None)
    names, complete = f.names(GOLDEN["inventory"])
    assert complete is False
    p = fb.profile_of(GOLDEN["inventory"], names, fb.Ident(**GOLDEN["ident"]))
    assert p["mcp_servers"] == {"(custom)": 3}
    assert p["skills"] == {"(custom)": 2}


def test_another_prefix_length_is_asked_once_more_with_the_servers_length(tmp_path):
    seen = []

    def names(body):
        seen.append(body["prefixes"])
        if len(body["prefixes"][0]) != 4:
            return {"format": fb.NAMES_FORMAT, "prefix_hex": 4, "entries": {}}
        gh = fb.name_hash("mcp_server", "github")
        return {
            "format": fb.NAMES_FORMAT,
            "prefix_hex": 4,
            "entries": {gh[:4]: [{"h": gh[:16], "nameable": True}]},
        }

    f, _calls, _clock = make(tmp_path, names=names)
    answer, complete = f.names(GOLDEN["inventory"])
    assert complete is True
    assert [len(p[0]) for p in seen] == [3, 4]
    assert fb.name_of("mcp_server", "GitHub", answer) == "github"
    assert fb.name_of("skill", "weather", answer) == "(custom)"


def test_must_stay_silent_no_lookup_with_feedback_off(tmp_path):
    f, calls, clock = make(tmp_path)
    f.set_off(True)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    f.show()
    f.upload()
    assert calls == [] and calls.names == []


def test_must_stay_silent_a_server_asking_for_long_prefixes_is_refused(tmp_path):
    seen = []

    def names(body):
        seen.append(body["prefixes"])
        return {"format": fb.NAMES_FORMAT, "prefix_hex": 16, "entries": {}}

    f, _calls, _clock = make(tmp_path, names=names)
    answer, complete = f.names(GOLDEN["inventory"])
    # Never asked again with longer prefixes, which would let the server confirm a guessed name.
    assert [len(p[0]) for p in seen] == [3]
    assert complete is False
    assert fb.name_of("mcp_server", "github", answer) == "(custom)"
    for bad in (5, 16, True, 3.5, "3", None, 0, float("nan"), float("inf")):
        assert fb.prefix_len(bad) is None
    assert fb.prefix_len(4) == 4 and fb.prefix_len(3.0) == 3


def test_a_cached_entry_that_does_not_fit_its_prefix_is_ignored(tmp_path):
    f, calls, _clock = make(tmp_path)
    now = at("2026-12-01T09:00:00Z")
    gh = fb.name_hash("mcp_server", "github")
    other = fb.name_hash("mcp_server", "something-else")
    path = tmp_path / "sentrook" / "feedback" / "names.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "prefix_hex": 3,
                "asked": {gh[:3]: "2026-12-01T08:00:00Z"},
                "entries": {
                    gh[:3]: [
                        {"h": other[:16], "nameable": True},
                        {"h": gh[:16], "nameable": "yes"},
                    ]
                },
            }
        )
    )
    answer, _ = f.names({"mcp_servers": ["github"], "skills": []}, now)
    assert calls.names == []
    assert fb.name_of("mcp_server", "github", answer) == "(custom)"
    assert answer.entries[gh[:3]] == []


def test_must_stay_silent_a_forget_during_a_lookup_leaves_no_answers(tmp_path):
    box = {}

    def names(body):
        box["f"].forget()
        return GOLDEN["names"]

    f, _calls, _clock = make(tmp_path, names=names)
    box["f"] = f
    answer, complete = f.names(GOLDEN["inventory"])
    assert not (tmp_path / "sentrook" / "feedback" / "names.json").exists()
    assert complete is False
    assert fb.name_of("mcp_server", "github", answer) == "(custom)"
    assert f.install()["generation"] == 1


def test_many_names_are_looked_up_in_batches(tmp_path):
    seen = []

    def names(body):
        seen.append(len(body["prefixes"]))
        return {"format": fb.NAMES_FORMAT, "prefix_hex": 3, "entries": {}}

    f, _calls, _clock = make(tmp_path, names=names)
    inv = {"mcp_servers": [f"server-{i}" for i in range(900)], "skills": []}
    want = len(fb.name_prefixes(inv, 3))
    _answer, complete = f.names(inv)
    assert want > fb.MAX_PREFIXES
    assert seen == [fb.MAX_PREFIXES, want - fb.MAX_PREFIXES]
    assert complete is True


def test_must_fire_show_says_when_the_lookup_failed_and_the_profile_is_sent_again(tmp_path):
    ok = {"on": False}

    def names(body):
        return GOLDEN["names"] if ok["on"] else None

    f, calls, clock = make(tmp_path, names=names)
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    assert "could not be looked up" in f.show()
    f.upload()
    assert calls[-1]["body"]["profile"]["mcp_servers"] == {"(custom)": 3}
    ok["on"] = True
    f.observe(SCAN)
    clock.now = at("2026-12-03T09:00:00Z")
    assert "could not be looked up" not in f.show()
    f.upload()
    profile = calls[-1]["body"]["profile"]
    assert profile is not None
    assert profile["mcp_servers"] == GOLDEN["expected"]["profile"]["mcp_servers"]


def test_must_fire_the_upload_thread_reads_the_host_as_the_turn_that_started_it(tmp_path):
    """On Hermes the turn's profile is context-local; the upload thread must see the same one, so the weekly profile
    lists that profile's skills and MCP servers, not the launch profile's."""
    import contextvars
    import threading

    profile = contextvars.ContextVar("profile", default="launch")
    seen: list[str] = []
    done = threading.Event()

    def inventory():
        seen.append(profile.get())
        done.set()
        return GOLDEN["inventory"]

    f, _calls, clock = make(tmp_path)
    f._inventory = inventory
    f.observe(SCAN)
    clock.now = at("2026-12-02T08:00:00Z")
    token = profile.set("work")
    try:
        f.maybe_upload()
    finally:
        profile.reset(token)
    assert done.wait(10)
    assert seen[0] == "work"


def test_must_stay_silent_counts_kept_before_the_owner_turned_it_on_are_never_sent(tmp_path):
    """An earlier version counted with feedback on by default; turning it on starts with an empty outbox."""
    f, calls, clock = make(tmp_path)
    f.observe(SCAN)
    assert f.outbox()["days"]
    # as an install from before opt-in looks: no `on`, counts in the outbox
    inst = tmp_path / "sentrook" / "feedback" / "install.json"
    inst.write_text(json.dumps({"install_id": None, "off": False}))
    assert f.is_off() is True
    f.set_off(False)
    assert f.outbox()["days"] == {}
    clock.now = at("2026-12-02T08:00:00Z")
    f.upload()
    assert calls == []
