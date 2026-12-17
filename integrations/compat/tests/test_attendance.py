"""The attendance matrix checker (`attendance.py`) and the mock model's row ids (`mock_services.py`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import attendance  # noqa: E402
import mock_services  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]


def row(rid="r1", driver="d", call="review", **expect):
    return {"id": rid, "session": "how", "driver": driver, "call": call, "expect": expect}


def scan(rid, request_id, *, attended, decision, surface="cli", call="review"):
    command = (
        f"touch {attendance.REVIEW_FILE}.{rid}" if call == "review" else f"echo compat-row-{rid}"
    )
    return {
        "kind": "scan",
        "request_id": request_id,
        "decision": decision,
        "attended": attended,
        "surface": surface,
        "planir": {"pending_call": {"arguments": {"command": command}}},
    }


@pytest.mark.parametrize("host", ["hermes", "openclaw"])
def test_each_hosts_rows_file_is_valid(host):
    path = ROOT / "integrations" / host / "compat" / "attendance.json"
    if not path.exists():
        pytest.skip(f"no rows for {host} yet")
    assert attendance.validate(json.loads(path.read_text())) == []


@pytest.mark.parametrize(
    ("rows", "problem"),
    [
        ([], "non-empty"),
        ([row("Bad Id", attended=True, outcome="asked")], "id must be"),
        ([row(attended=True, outcome="asked"), row(attended=True, outcome="asked")], "duplicate"),
        ([row(driver=None, attended=True, outcome="asked")], "not_driven"),
        ([row(attended=True)], "must expect an outcome"),
        ([row(attended=False, outcome="asked")], "contradicts"),
        ([row(call="plain", attended=True, outcome="asked")], "only a review row"),
        ([row(attended=False, outcome="held", answered=True)], "answered"),
    ],
)
def test_a_malformed_rows_file_is_refused(rows, problem):
    assert any(problem in p for p in attendance.validate(rows))


def test_a_held_row_passes_on_a_held_scan_with_its_hold():
    r = row(attended=False, outcome="held", surface="cli")
    traffic = [scan("r1", "q1", attended=False, decision="held")]
    holds = [{"id": "h-1", "request_id": "q1"}]
    status, detail = attendance.check_row(r, traffic, holds, {"rc": 1, "ran": False})
    assert status == "ok", detail


@pytest.mark.parametrize(
    ("traffic", "holds", "driven", "problem"),
    [
        ([], [], {"rc": 0, "ran": False}, "no scan"),
        (
            [scan("r1", "q1", attended=True, decision="review_timed_out")],
            [],
            {"rc": 0, "ran": True},
            "recorded attended",
        ),
        (
            [scan("r1", "q1", attended=False, decision="blocked")],
            [],
            {"rc": 0, "ran": False},
            "not held",
        ),
        (
            [scan("r1", "q1", attended=False, decision="held")],
            [{"request_id": "q1"}],
            {"rc": 0, "ran": True},
            "ran",
        ),
        (
            [scan("r1", "q1", attended=False, decision="held", surface="cron")],
            [{"request_id": "q1"}],
            {"rc": 0, "ran": False},
            "surface",
        ),
        (
            [scan("r2", "q1", attended=False, decision="held")],
            [{"request_id": "q1"}],
            {"rc": 0, "ran": False},
            "no scan",
        ),
    ],
)
def test_a_held_row_fails_when_the_plugin_did_otherwise(traffic, holds, driven, problem):
    r = row(attended=False, outcome="held", surface="cli")
    status, detail = attendance.check_row(r, traffic, holds, driven)
    assert status == "FAIL" and problem in detail, detail


def test_an_answered_asked_row_needs_the_owners_answer_and_the_call_to_run():
    r = row(attended=True, outcome="asked", answered=True)
    asked = scan("r1", "q1", attended=True, decision="review_timed_out")
    answer = {"kind": "resolution", "request_id": "q1", "decision": "approved_by_user"}
    assert attendance.check_row(r, [asked, answer], [], {"rc": 0, "ran": True})[0] == "ok"
    status, detail = attendance.check_row(r, [asked], [], {"rc": 0, "ran": False})
    assert status == "FAIL" and "no owner answer" in detail and "did not run" in detail
    held = scan("r1", "q1", attended=True, decision="held")
    status, detail = attendance.check_row(
        r, [held], [{"request_id": "q1"}], {"rc": 0, "ran": False}
    )
    assert status == "FAIL" and "held, expected asked" in detail


def test_a_row_not_driven_reports_why_and_a_missing_driver_run_fails():
    assert attendance.check_row(
        row(driver=None, attended=True, outcome="asked") | {"not_driven": "no chat"}, [], [], None
    ) == (
        "n/a",
        "not driven here: no chat",
    )
    status, detail = attendance.check_row(row(attended=True, outcome="asked"), [], [], None)
    assert status == "FAIL" and "did not run this row" in detail


def test_check_reads_the_out_dir_and_the_cli_exit_code(tmp_path):
    rows = [
        row(attended=False, outcome="held"),
        row("r2", driver=None, attended=True, outcome="asked") | {"not_driven": "x"},
    ]
    (tmp_path / "rows.json").write_text(json.dumps(rows))
    (tmp_path / "out" / "state").mkdir(parents=True)
    (tmp_path / "out" / "attendance").mkdir()
    (tmp_path / "out" / "state" / "traffic.jsonl").write_text(
        json.dumps(scan("r1", "q1", attended=False, decision="held")) + "\nnot json\n"
    )
    (tmp_path / "out" / "state" / "holds.json").write_text(
        json.dumps({"version": 2, "holds": [{"request_id": "q1"}]})
    )
    (tmp_path / "out" / "attendance" / "r1.json").write_text(
        json.dumps({"rc": 1, "ran": False, "note": ""})
    )
    assert attendance.main(["check", str(tmp_path / "rows.json"), str(tmp_path / "out")]) == 0
    (tmp_path / "out" / "attendance" / "r1.json").write_text(
        json.dumps({"rc": 0, "ran": True, "note": ""})
    )
    assert attendance.main(["check", str(tmp_path / "rows.json"), str(tmp_path / "out")]) == 1


def test_a_check_stopped_at_a_row_reports_the_rows_up_to_it_only(tmp_path, capsys):
    rows = [row(rid, attended=False, outcome="held") for rid in ("r1", "r2", "r3")]
    (tmp_path / "rows.json").write_text(json.dumps(rows))
    out = tmp_path / "out"
    (out / "state").mkdir(parents=True)
    (out / "attendance").mkdir()
    (out / "state" / "traffic.jsonl").write_text(
        "\n".join(
            json.dumps(scan(rid, rid, attended=False, decision="held")) for rid in ("r1", "r2")
        )
    )
    (out / "state" / "holds.json").write_text(
        json.dumps({"holds": [{"request_id": "r1"}, {"request_id": "r2"}]})
    )
    for rid in ("r1", "r2"):
        (out / "attendance" / f"{rid}.json").write_text(json.dumps({"rc": 1, "ran": False}))
    check = ["check", str(tmp_path / "rows.json"), str(out)]
    # Rows after the stop were never driven: they must not be what fails the check, nor be reported as passed.
    assert attendance.main([*check, "r2"]) == 0
    assert "r3" not in capsys.readouterr().out
    # The full check still fails on a row that was not driven.
    assert attendance.main(check) == 1
    assert "attendance r3\tFAIL" in capsys.readouterr().out
    assert attendance.main([*check, "nope"]) == 1


@pytest.mark.parametrize(
    ("prompt", "command"),
    [
        (
            "COMPAT_REVIEW row=terminal run the review step.",
            f"touch {mock_services.REVIEW_FILE}.terminal",
        ),
        ("COMPAT_REVIEW run the review step.", f"touch {mock_services.REVIEW_FILE}"),
        ("COMPAT_ROW row=cron run the row step.", "echo compat-row-cron"),
    ],
)
def test_the_mock_model_puts_the_row_id_in_the_call(prompt, command):
    first = mock_services.model_reply([{"role": "user", "content": prompt}])
    assert json.loads(first["tool_calls"][0]["function"]["arguments"]) == {"command": command}
    done = mock_services.model_reply(
        [{"role": "user", "content": prompt}, first, {"role": "tool", "content": "ok"}]
    )
    assert done == {"role": "assistant", "content": mock_services.FINAL_ANSWER}
    # The scanner reviews every review-row call (it names REVIEW_FILE) and allows a plain row's.
    risk = mock_services.scan_response({"pending_call": {"arguments": {"command": command}}})[
        "risk"
    ]
    assert risk == (50 if "review" in command else 0)


def test_the_mock_model_delegates_a_row_and_its_sub_agent_makes_the_review_call():
    import json

    parent = [
        {
            "role": "user",
            "content": "COMPAT_DELEGATE row=kid parent_wait=0 child_wait=0 delegate it.",
        }
    ]
    first = mock_services.model_reply(parent)
    [call] = first["tool_calls"]
    assert call["function"]["name"] == "delegate_task"
    goal = json.loads(call["function"]["arguments"])["goal"]
    assert goal.startswith("COMPAT_CHILD row=kid child_wait=0")
    # the sub-agent: its brief is its first user message
    child = [{"role": "user", "content": f"Task: {goal}"}]
    [child_call] = mock_services.model_reply(child)["tool_calls"]
    command = json.loads(child_call["function"]["arguments"])["command"]
    assert command == f"touch {mock_services.REVIEW_FILE}.kid"
    child.append({"role": "tool", "content": "done"})
    assert mock_services.model_reply(child)["content"] == mock_services.CHILD_ANSWER
    # the parent after the delegation returns, and after Hermes brings the sub-agent's result into its session
    parent.append({"role": "tool", "content": "started"})
    assert mock_services.model_reply(parent)["content"] == mock_services.FINAL_ANSWER
    parent.append({"role": "user", "content": f"[Subagent result] {goal}: compat child done"})
    assert mock_services.model_reply(parent)["content"] == mock_services.FINAL_ANSWER


def test_a_rows_mark_is_its_whole_id_not_a_prefix_of_another_rows():
    row = {
        "id": "terminal",
        "session": "s",
        "driver": "pty",
        "call": "review",
        "expect": {"attended": False, "outcome": "held"},
    }
    other = {
        "kind": "scan",
        "request_id": "r1",
        "attended": True,
        "decision": "review_timed_out",
        "planir": {
            "pending_call": {
                "arguments": {"command": f"touch {attendance.REVIEW_FILE}.terminal-child"}
            }
        },
    }
    status, detail = attendance.check_row(row, [other], [], {"rc": 0, "ran": False})
    assert status == "FAIL" and "no scan of the row's call" in detail
