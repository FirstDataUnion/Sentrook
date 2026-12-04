"""`/sentrook report`: one scan from the local traffic log, stripped on this machine, shown exactly as it would be
sent, and sent only with the code the owner was shown."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

import pytest

import plugin
from plugin import feedback, history, report, traffic

from .conftest import refusals

#: Shared with the OpenClaw plugin's tests: both hosts build the same check for the same log.
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "traffic-log" / "report"
#: The home folder's user name, reason details and failure details in the fixture: never in a check.
PRIVATE = ("PRIVATE-PATH-MARKER", "PLANIR-BODY-MARKER-detail", "PLANIR-BODY-MARKER-failure")
CASES = [
    ("traffic.jsonl", "aaaa1b2c"),
    ("traffic.jsonl", "bbbb1b2c"),
    ("traffic.jsonl", "cccc1b2c"),
    ("long.jsonl", "dddd1b2c"),
    ("long.jsonl", "eeee1b2c"),
    ("odd.jsonl", "odd"),
]


def golden(name):
    return (FIXTURES / name).read_text(encoding="utf-8").rstrip("\n")


def found(log_name, ref):
    return report.find(FIXTURES / log_name, history.parse_ref(ref))


@pytest.fixture
def log(harness, monkeypatch):
    """The report fixture log in place of this install's traffic log, run from the local terminal; uploads go to
    `log.sent` and answer `log.answer`."""
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        monkeypatch.delenv(k, raising=False)
    # The fixture logs were recorded on a fixed date; writing the audit record must not age them out.
    monkeypatch.setattr(traffic, "RETENTION_SECONDS", float("inf"))
    facts = {}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(facts))
    monkeypatch.setattr(plugin, "session_surface", lambda: "" if facts.get("platform") else "cli")
    path = harness.dir / "sentrook" / "traffic.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "traffic.jsonl", path)
    harness.facts = facts
    harness.log = path
    harness.sent = []
    harness.answer = (201, {"case_id": "cs_1"})

    def post(url, data, headers):
        harness.sent.append({"url": url, "body": json.loads(data)})
        return harness.answer

    monkeypatch.setattr(feedback, "_http_post", post)
    return harness


def slash(h, raw_args):
    return h.ctx.commands["sentrook"]["handler"](raw_args)


def cli(h, capsys, *argv):
    parser = argparse.ArgumentParser()
    h.ctx.cli["setup_fn"](parser)
    h.ctx.cli["handler_fn"](parser.parse_args(list(argv)))
    return capsys.readouterr().out.rstrip("\n")


def shown(out):
    """The check between the fences of a send screen, and the code to send it."""
    lines = out.split("\n")
    a = lines.index("```")
    b = lines.index("```", a + 1)
    code = out.rsplit(" send ", 1)[1].split("\n", 1)[0]
    return "\n".join(lines[a + 1 : b]), code


@pytest.mark.parametrize(("log_name", "ref"), CASES)
def test_the_fixture_checks_match_the_shared_goldens(log_name, ref):
    f = found(log_name, "last" if ref == "odd" else ref)
    text, missing = report.check_of(f)
    assert missing == []
    assert text == golden(f"case-{ref}.txt")
    assert not any(m in text for m in PRIVATE)


def test_must_fire_the_send_screen_shows_the_exact_bytes_and_the_consent(log):
    out = slash(log, "report aaaa1b2c")
    text, code = shown(out)
    assert text == golden("case-aaaa1b2c.txt")
    assert code == hashlib.sha256(text.encode()).hexdigest()[:8]
    assert report.CONSENT in out and report.INTRO in out
    assert "/sentrook report aaaa1b2c --drop <field>" in out
    assert log.sent == []
    assert slash(log, "report last") == slash(log, "report")
    assert shown(slash(log, "report"))[0] == golden("case-cccc1b2c.txt")


def test_must_fire_send_uploads_the_bytes_shown_with_the_consent(log):
    text, code = shown(slash(log, "report aaaa1b2c"))
    out = slash(log, f"report send {code}")
    assert out.startswith("Sent (case cs_1). FIDU keeps this check for up to 30 days")
    [sent] = log.sent
    assert sent["url"] == "http://scan.test/feedback/v1/cases"
    body = sent["body"]
    assert body["case"] == text
    assert body["format"] == "sentrook-feedback-case/1"
    assert body["consent"]["notice_version"] == report.NOTICE_VERSION
    assert body["install_id"].startswith("fi_")
    # Sent once: the same code again finds nothing waiting.
    assert slash(log, f"report send {code}").startswith(f"No check {code} is waiting")
    assert len(log.sent) == 1


def test_drop_removes_more_and_changes_the_code(log):
    text, code = shown(slash(log, "report aaaa1b2c"))
    out = slash(log, "report aaaa1b2c --drop call.arguments.command --drop scan.entities")
    dropped, code2 = shown(out)
    assert code2 != code
    case = json.loads(dropped)
    assert case["call"]["arguments"] == {} and "entities" not in case["scan"]
    assert {"field": "scan.entities", "why": "you"} in case["removed"]
    assert "--drop call.arguments.command --drop scan.entities --drop <field>" in out
    assert slash(log, "report aaaa1b2c --drop nope.field").startswith(
        "This check has no field nope.field"
    )
    slash(log, f"report send {code2}")
    assert log.sent[-1]["body"]["case"] == dropped


def test_a_failed_send_keeps_the_check_for_another_try(log):
    _, code = shown(slash(log, "report aaaa1b2c"))
    log.answer = (503, None)
    assert "Could not send the check (the service answered 503)" in slash(
        log, f"report send {code}"
    )
    log.answer = (201, {"case_id": "cs_2"})
    assert slash(log, f"report send {code}").startswith("Sent (case cs_2)")


def test_a_check_waits_seven_days_then_is_gone(log):
    fb = feedback.Feedback(
        log.dir / "sentrook",
        host="hermes",
        plugin_version="x",
        scan_url=lambda: None,
        token=lambda: "t",
        inventory=dict,
        notice_target_set=lambda: None,
    )
    t0 = feedback._parse_time("2026-12-01T00:00:00Z")
    code = fb.hold_case("{}", t0)
    assert fb.held_case(code, feedback._parse_time("2026-12-07T23:00:00Z")) == "{}"
    assert fb.held_case(code, feedback._parse_time("2026-12-08T00:00:01Z")) is None
    # A check shown and never sent goes with the daily upload tick, even if report is not run again.
    code = fb.hold_case('{"a": 1}', t0)
    fb.upload(feedback._parse_time("2026-12-08T00:00:01Z"))
    assert not (fb.dir / "cases" / f"{code}.json").exists()


def test_forget_deletes_checks_waiting_to_be_sent(log):
    _, code = shown(slash(log, "report aaaa1b2c"))
    assert slash(log, "feedback forget").startswith("Deleted the checks waiting to be sent.")
    assert slash(log, f"report send {code}").startswith(f"No check {code} is waiting")


def test_bad_arguments_and_unknown_ids(log):
    for bad in (
        "aaaa --bogus",
        "aaaa --full",
        "aaaa --github",
        "aaaa --save",
        "aaaa bbbb",
        "aaaa --drop",
        "aaaa --drop ../x/$y",
        "send",
        "send 12",
        "send ZZZZZZZZ",
        "send 0123abcd extra",
    ):
        assert slash(log, f"report {bad}") == plugin.commands.REPORT_USAGE, bad
    assert slash(log, "report ../../etc") == plugin.commands.REPORT_USAGE
    assert slash(log, "report abcdef12") == "No scan abcdef12 in the recent traffic log."
    assert slash(log, "report send 0123abcd").startswith("No check 0123abcd is waiting")
    log.log.unlink()
    assert slash(log, "report") == history.NO_SCANS
    log.ctx.settings["traffic_log"] = {"enabled": False}
    assert slash(log, "report").startswith(history.LOG_OFF)


def test_a_non_owner_is_refused(log, monkeypatch):
    monkeypatch.setenv("MATTERMOST_ALLOWED_USERS", "u1")
    log.facts.update({"platform": "mattermost", "chat_type": "group", "user_id": "u1"})
    assert slash(log, "report aaaa1b2c") in refusals("report")
    assert slash(log, "report send 0123abcd") in refusals("report")


def test_the_cli_form_matches_the_slash_form(log, capsys):
    assert cli(log, capsys, "report", "aaaa1b2c") == slash(log, "report aaaa1b2c")
    assert cli(log, capsys, "report", "aaaa1b2c", "--drop", "scan.entities") == slash(
        log, "report aaaa1b2c --drop scan.entities"
    )
    with pytest.raises(SystemExit):
        cli(log, capsys, "report", "--full")
    assert cli(log, capsys, "report") == slash(log, "report")


def test_a_malformed_record_still_makes_a_check(log):
    shutil.copy(FIXTURES / "odd.jsonl", log.log)
    assert shown(slash(log, "report"))[0] == golden("case-odd.txt")


def test_help_lists_report(log):
    assert "/sentrook report [request_id|last] [--drop <field>] | send <code>" in slash(log, "help")
