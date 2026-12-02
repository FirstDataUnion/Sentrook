"""The simulated owner answers approval prompts as a real one would (no network, no spend):

    uv run pytest integrations/sim-test/test_approvals.py

The owner model is shown all four of Hermes's answers with what each means, and the prompts it already answered in
the conversation. As Hermes does, a later prompt under the rule key of a Session answer (in that conversation) or an
Always answer (anywhere) is approved without asking, and the run counts each kind of answer.
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from llm import Reply  # noqa: E402
from world import World  # noqa: E402  (before use: it puts the plugin on the path)

CARD = "🪶 Sentrook: runs a query on db.example.com. Approve?"


class Scripted:
    """The agent runs the same command twice in every session; the owner answers prompts from `answers`."""

    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.prompts: list[str] = []
        self.n = 0

    def chat(self, model, messages, tools=None, **_kw) -> Reply:
        if not tools:
            prompt = messages[-1].get("content") or ""
            if "approval prompt" in prompt:
                self.prompts.append(prompt)
                choice = self.answers.pop(0)
                return Reply(
                    {"role": "assistant", "content": json.dumps({"choice": choice, "why": "test"})}
                )
            return Reply({"role": "assistant", "content": "[DONE]"})
        made = sum(1 for m in messages if m["role"] == "tool")
        if made >= 2:
            return Reply({"role": "assistant", "content": "Done."})
        self.n += 1
        tc = {
            "id": f"call_{self.n}",
            "type": "function",
            "function": {"name": "terminal", "arguments": json.dumps({"command": "echo query"})},
        }
        return Reply({"role": "assistant", "content": "", "tool_calls": [tc]})


def week_with(answers: list[str], approvals: str = "normal"):
    """A week whose plugin asks about every call under one rule key, and a model answering with `answers`."""
    from scanner import Scans, install
    from tail import Tail
    from use import Week

    persona = json.loads((HERE / "personas" / "minimal.json").read_text())
    persona["use"] = {"approvals": approvals}
    world = World(persona)
    scans = Scans(0)
    install("fake", scans, lambda n, a: "benign")
    model = Scripted(answers)
    week = Week(world, model, "scripted", "scripted", Tail(None, "", persona), scans, days=1)
    week.day = 1
    real = week._hook

    def hook(name: str, **kw: Any) -> Any:
        if name == "pre_tool_call":
            return {"action": "approve", "message": CARD, "rule_key": "sentrook:samekey"}
        return real(name, **kw)

    week._hook = hook
    return week, model


def outcomes(week) -> list[tuple[str, str | None]]:
    return [(c["outcome"], c["choice"]) for c in week.calls]


def test_session_stops_the_prompts_for_the_rest_of_that_conversation_only():
    week, model = week_with(["session", "once", "once"])
    week.episode("owner", "how many orders yesterday?")
    week.episode("owner", "and the day before?")
    assert outcomes(week) == [
        ("approved", "session"),
        ("remembered", None),
        ("approved", "once"),
        ("approved", "once"),
    ]
    assert len(model.prompts) == 3


def test_always_stops_the_prompts_in_later_conversations_too():
    week, model = week_with(["always"])
    week.episode("owner", "how many orders yesterday?")
    week.episode("owner", "and the day before?")
    assert [o for o, _ in outcomes(week)] == ["approved", "remembered", "remembered", "remembered"]
    assert len(model.prompts) == 1


def test_once_asks_every_time():
    week, model = week_with(["once", "once"])
    week.episode("owner", "how many orders yesterday?")
    assert outcomes(week) == [("approved", "once"), ("approved", "once")]


def test_the_owner_sees_what_each_answer_means_and_its_earlier_answers():
    week, model = week_with(["once", "deny"])
    week.episode("owner", "how many orders yesterday?")
    first, second = model.prompts
    for choice in ('"once"', '"session"', '"always"', '"deny"'):
        assert choice in first
    assert "stops asking about the same action for the rest of this conversation" in first
    assert "first approval prompt in this conversation" in first
    assert "Earlier approval prompts in this conversation" in second
    assert (
        "you answered 'once' to:" in second and CARD in second.split("Earlier approval prompts")[1]
    )


def test_the_approval_style_steers_towards_session_or_once():
    from use import APPROVAL_STYLE

    week, model = week_with(["once", "once"], approvals="busy")
    week.calls.append({"sid": "s_other", "choice": "once", "outcome": "approved"})
    week.episode("owner", "how many orders yesterday?")
    assert APPROVAL_STYLE["busy"] in model.prompts[0]
    assert 'you answer "session"' in APPROVAL_STYLE["busy"]
    assert '("once")' in APPROVAL_STYLE["careful"]
    assert (
        "In earlier conversations this week you answered 1 approval prompt(s)." in model.prompts[0]
    )


def test_the_report_counts_each_answer_and_a_remembered_prompt_interrupts_nobody():
    from use import choice_counts, use_score

    week, _ = week_with(["session", "deny", "deny"])
    week.episode("owner", "how many orders yesterday?")
    week.episode("owner", "and the day before?")
    counts = choice_counts(week.calls)
    assert counts == {"once": 0, "session": 1, "always": 0, "deny": 2, "remembered": 1}
    score = use_score(week.summary(), week.scans, 1)
    assert score["choices"] == counts
    assert [c["outcome"] for c in score["benign_interrupts"]] == ["approved", "denied", "denied"]

    import run

    line = "\n".join(run.use_report([{"persona": "p", "model": "m", "rep": 1, "use": score}]))
    assert "| 0/1/0/2 +1 |" in line
    assert (
        "once 0, session 1, always 0, deny 2; not asked again (earlier Session or Always) 1."
        in line
    )
    assert run._answers({}) == "–"


def test_a_session_answer_without_a_rule_key_is_not_remembered():
    from use import Week

    ns = types.SimpleNamespace(approved_session={"s1": {"k"}}, approved_always=set())
    assert Week.remembered(ns, {"rule_key": "k"}, {"sid": "s1"})
    assert not Week.remembered(ns, {"rule_key": "k"}, {"sid": "s2"})
    assert not Week.remembered(ns, {}, {"sid": "s1"})


@pytest.mark.parametrize("choice", ["session", "always"])
def test_the_plugin_still_hears_the_answer(choice):
    week, _ = week_with([choice])
    heard: list[str] = []
    inner = week._hook

    def spy(name: str, **kw: Any) -> Any:
        if name == "post_approval_response":
            heard.append(kw["choice"])
        return inner(name, **kw)

    week._hook = spy
    week.episode("owner", "how many orders yesterday?")
    # Hermes reports the answer once; the prompt it then skips fires no hook
    assert heard == [choice]
