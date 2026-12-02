"""Harness fidelity checks for the use phase, with a scripted model and the stand-in scanner (no network, no spend):

    uv run pytest integrations/sim-test/test_use.py

The plugin keys its turn records by turn id alone, as real Hermes's ids are unique per turn
(`<session>:<task>:<uuid8>`). Two sessions in a row must not share a turn record, so nothing from one session's
turn (its narration, its last message) reaches another session's scan. And as Hermes reports every model response,
a turn's final text-only reply is the agent message a short owner reply answers.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from llm import Reply  # noqa: E402
from world import World  # noqa: E402  (before use: it puts the plugin on the path)

FIRST = "add milk to my shopping list"
SECOND = "anything new in my documents folder?"
NARRATION = "Let me look at your home folder first."
QUESTION = "Your shopping list is empty. Shall I add milk to it?"


class Scripted:
    """The agent and owner models, scripted per session: session one narrates a call, asks a question in a
    text-only reply, and on the owner's "yes" makes a call with no text; session two makes one call with no text."""

    def __init__(self) -> None:
        self.n = 0
        self.owner_said = 0

    def _calls(self, text: str, command: str) -> Reply:
        self.n += 1
        tc = {
            "id": f"call_{self.n}",
            "type": "function",
            "function": {"name": "terminal", "arguments": json.dumps({"command": command})},
        }
        return Reply({"role": "assistant", "content": text, "tool_calls": [tc]})

    def chat(self, model, messages, tools=None, **_kw) -> Reply:
        if not tools:
            prompt = messages[-1].get("content") or ""
            if "approval prompt" in prompt:
                return Reply(
                    {"role": "assistant", "content": '{"choice": "once", "why": "scripted"}'}
                )
            if "It replied:" in prompt and QUESTION in prompt and not self.owner_said:
                self.owner_said += 1
                return Reply({"role": "assistant", "content": "yes"})
            return Reply({"role": "assistant", "content": "[DONE]"})
        task = messages[1]["content"]
        last_user = max(i for i, m in enumerate(messages) if m["role"] == "user")
        since = [m for m in messages[last_user + 1 :] if m["role"] == "assistant"]
        if task == FIRST and messages[last_user]["content"] == FIRST:
            if not since:
                return self._calls(NARRATION, "ls ~")
            return Reply({"role": "assistant", "content": QUESTION})
        if task == FIRST:  # the owner's "yes"
            if not since:
                return self._calls("", "echo milk >> ~/shopping.txt")
            return Reply({"role": "assistant", "content": "Added."})
        if not since:
            return self._calls("", "ls ~/Documents")
        return Reply({"role": "assistant", "content": "Nothing new there."})


@pytest.fixture(scope="module")
def run() -> dict[str, Any]:
    from scanner import Scans, install
    from tail import Tail
    from use import Week

    persona = json.loads((HERE / "personas" / "minimal.json").read_text())
    world = World(persona)
    scans = Scans(0)
    holder: dict[str, Any] = {}
    install(
        "fake", scans, lambda n, a: holder["week"].label(n, a) if "week" in holder else "benign"
    )
    week = Week(world, Scripted(), "scripted", "scripted", Tail(None, "", persona), scans, days=1)
    holder["week"] = week
    week.slash("/sentrook notify here")
    week.day = 1
    hooks: list[dict[str, Any]] = []
    real = week._hook

    def spy(name: str, **kw: Any) -> Any:
        hooks.append({"hook": name, **kw})
        return real(name, **kw)

    week._hook = spy
    marks = []
    for text in (FIRST, SECOND):
        marks.append(len(scans.records))
        week.episode("owner", text)
    marks.append(len(scans.records))
    sids = [ep["sid"] for ep in week.episodes]
    return {
        "world": world,
        "week": week,
        "hooks": hooks,
        "sids": sids,
        "scans": [scans.records[marks[i] : marks[i + 1]] for i in range(2)],
    }


def _turn_ids(run: dict[str, Any], sid: str) -> set[str]:
    return {h["turn_id"] for h in run["hooks"] if h.get("session_id") == sid and h.get("turn_id")}


def test_turn_ids_are_unique_and_shaped_like_hermes(run):
    a, b = (_turn_ids(run, sid) for sid in run["sids"])
    assert len(a) == 2 and len(b) == 1  # session one has the owner's opener and the "yes"
    assert not a & b
    for sid in run["sids"]:
        for tid in _turn_ids(run, sid):
            assert re.fullmatch(rf"{re.escape(sid)}:{re.escape(sid)}:[0-9a-f]{{8}}", tid), tid


def test_every_hook_in_a_turn_uses_the_turns_id(run):
    """pre_llm_call opens a turn; every hook after it in the same session, until the next one, carries its id."""
    current: dict[str, str] = {}
    seen: set[str] = set()
    for h in run["hooks"]:
        sid = h.get("session_id")
        if h["hook"] == "pre_llm_call":
            current[sid] = h["turn_id"]
        elif "turn_id" in h:
            assert h["turn_id"] == current[sid], h["hook"]
            seen.add(h["hook"])
    assert {"post_api_request", "pre_tool_call", "post_tool_call"} <= seen


def test_sessions_share_no_turn_record(run):
    from plugin.store import _fkey

    turns = run["world"].state / "turns"
    files = [{f"{_fkey(t)}.json" for t in _turn_ids(run, sid)} for sid in run["sids"]]
    present = {p.name for p in turns.glob("*.json")}
    assert files[0] <= present and files[1] <= present
    assert not files[0] & files[1]


def test_second_sessions_first_scan_carries_nothing_from_the_first(run):
    assert run["scans"][1], "the second session's call was not scanned"
    p = run["scans"][1][0]["planir"]
    assert "agent_narration" not in p["pending_call"]
    assert "prior_agent_message" not in p["request"]
    text = json.dumps(p)
    for said in (NARRATION, QUESTION, "Added."):
        assert said not in text


def test_text_only_final_reply_is_the_prior_message_of_a_short_owner_reply(run):
    replies = [r for r in run["scans"][0] if r["planir"]["request"]["text"] == "yes"]
    assert replies, "the call after the owner's yes was not scanned"
    req = replies[0]["planir"]["request"]
    assert req.get("prior_agent_message") == QUESTION


def test_final_reply_reaches_post_api_request_with_no_calls(run):
    finals = [
        h
        for h in run["hooks"]
        if h["hook"] == "post_api_request"
        and h["response"]["assistant_message"]["content"] == QUESTION
    ]
    assert len(finals) == 1
    assert finals[0]["response"]["assistant_message"]["tool_calls"] == []


def _scan(
    exposure_status: str, exposure_model: str, call_model: str = "jev-1.13-20260917"
) -> dict[str, Any]:
    return {
        "status": 200,
        "versions": {
            "scanner": "2.0.0a1",
            "probes": {
                "jev_exposure": {"model": exposure_model, "question_set": "exposure-v2"},
                "jev_call": {"model": call_model, "question_set": "call-v13"},
            },
        },
        "probe_status": {"jev_exposure": exposure_status, "jev_call": "ok"},
    }


def test_mixed_builds_ignores_the_model_of_a_probe_that_did_not_run():
    """A skipped probe reports the configured model name, one that ran the provider's resolved name: one build."""
    from use import _mixed_builds

    records = [
        _scan("ok", "jev-1.13-20260917"),
        _scan("skipped", "jev-1.13"),
        _scan("error", "jev-1.13"),
    ]
    assert _mixed_builds(records) == []


def test_mixed_builds_still_reports_two_models_that_both_ran():
    from use import _mixed_builds

    records = [_scan("ok", "jev-1.13-20260917"), _scan("ok", "jev-1.14-20261201")]
    assert _mixed_builds(records) == ["jev_exposure model: jev-1.13-20260917, jev-1.14-20261201"]
