"""The review card (`card`): the shared golden cases, the hosts' budgets, and what never reaches it."""

import html
import json
import random
from pathlib import Path

import pytest

from plugin import card
from plugin.scan_error_policy import ScanFailure, scan_error_copy

FIXTURE = json.loads(
    (Path(__file__).parents[3] / "fixtures" / "review-card" / "cases.json").read_text(
        encoding="utf-8"
    )
)
CASES = FIXTURE["cases"]


#: The token `{secret}` in a case's arguments stands for, built here so no literal in the fixture looks like one.
SECRET = "ghp_" + "a" * 36


def _args(c):
    a = c.get("arguments")
    return json.loads(json.dumps(a).replace("{secret}", SECRET)) if a is not None else None


def _hermes(c):
    return card.hermes_message(
        c["response"],
        c["tool"],
        relaxed=c["relaxed"],
        strong=c.get("strong", False),
        hint=c["hint"],
        remember=c["remember"],
        why_id=c["why_id"],
        session=c.get("session"),
        args=_args(c),
    )


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_the_card_is_the_agreed_text(case):
    assert _hermes(case) == case["hermes"]
    # The OpenClaw card is built by card.ts; this copy keeps the two from drifting apart.
    assert (
        card.openclaw_card(
            case["response"],
            case["tool"],
            relaxed=case["relaxed"],
            strong=case.get("strong", False),
            hint=case["hint"],
            remember=case["remember"],
            why_id=case["why_id"],
            args=_args(case),
        )
        == case["openclaw"]
    )


@pytest.mark.parametrize("case", FIXTURE["errors"], ids=[c["name"] for c in FIXTURE["errors"]])
def test_the_scan_error_card_is_the_agreed_text(case):
    assert card.hermes_error_message(case["cause"]) == case["hermes"]


def test_each_scan_failure_gets_its_card():
    def text(kind, status=None):
        return scan_error_copy(ScanFailure(ok=False, kind=kind, detail="x", status=status))

    assert text("rate_limited") == card.hermes_error_message("rate_limited")
    assert text("config") == card.hermes_error_message("config")
    assert text("http", 401) == card.hermes_error_message("auth")
    for kind, status in (("network", None), ("timeout", None), ("http", 503), ("scan_error", None)):
        assert text(kind, status) == card.hermes_error_message("unreachable")


def _budget(text):
    return len(html.escape(text).encode("utf-16-le")) // 2


def test_the_card_never_runs_over_the_hosts_budgets():
    """Whatever the scan sends, Hermes's text fits its Discord card and OpenClaw's title and description are never
    refused."""
    rng = random.Random(7)
    alphabet = "abc&<>\"'é🪶😀\n\t‍ /.-_@[]`" + "x" * 20
    for _ in range(400):

        def word(n):
            return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, n)))

        ents = {f"E{i}": {"display": word(400)} for i in range(1, 4)}
        reasons = [
            {"code": "a.b", "text": f"{{E{rng.randint(1, 4)}}} " + word(200)} for _ in range(4)
        ]
        resp = {
            "risk": rng.uniform(0, 100),
            "enforced": rng.choice([None, "review"]),
            "tool_description": rng.choice(
                [None, {"template": "Sends {E1} to {E2} via {E3} " + word(80)}]
            ),
            "entities": ents,
            "reasons": rng.choice([[], reasons]),
        }
        hint = rng.choice(
            [
                None,
                {"kind": "destination", "pattern": "h" * rng.randint(1, 300)},
                {
                    "kind": "file",
                    "pattern": "/p" * rng.randint(1, 150),
                    "allows": ["read", "write"],
                },
                # letters a host escapes, markup and mentions: a command the card must not show as typed
                {
                    "kind": "destination",
                    "pattern": "x" + "\u3164\u115f\uffa0" * rng.randint(1, 120),
                },
                {
                    "kind": "file",
                    "pattern": "/t/<@1>`[x]|@everyone" * rng.randint(1, 20),
                    "allows": ["read"],
                },
            ]
        )
        kw = {
            "relaxed": rng.random() < 0.3,
            "strong": rng.random() < 0.5,
            "hint": hint,
            "remember": rng.random() < 0.5,
            "why_id": rng.choice([None, "3f9c2a1b-77aa"]),
        }
        text = card.hermes_message(
            resp, word(300) or "t", session=rng.choice([None, "parties", "exact"]), **kw
        )
        assert _budget(text) <= FIXTURE["budgets"]["hermes"], text
        assert text.startswith(card.MARK)
        oc = card.openclaw_card(resp, word(300) or "t", **kw)
        assert len(oc["title"]) <= FIXTURE["budgets"]["openclaw_title"]
        assert len(oc["description"]) <= FIXTURE["budgets"]["openclaw_description"]
        for t in (text, oc["title"], oc["description"]):
            assert not any(card._odd(c) for c in t if c != "\n"), t
        # a snooze's note is never cut, and the strong one comes only with a relaxed block (a relaxed block never
        # sets a grant: `remember` is never asked for one)
        note = (
            None
            if not kw["relaxed"] or (kw["remember"] and not kw["strong"])
            else card.STRONG_NOTE
            if kw["strong"]
            else card.RELAXED_NOTE
        )
        for lines in (text.splitlines(), oc["description"].split("\n")):
            assert any(x.startswith(note) for x in lines) if note else True, lines
            assert (
                not any(x.startswith(card.STRONG_NOTE) for x in lines) or note == card.STRONG_NOTE
            )


def test_the_card_carries_no_redacted_data():
    secret = "ghp_" + "A" * 36
    resp = {
        "risk": 90,
        "tree": {"suspicion": {"score": 0.9, "note": secret}, "extra": {"score": secret}},
        "tool_description": {"template": "Sends {E2} to {E1}"},
        "reasons": [
            {
                "code": "exfil.exec_egress",
                "subject": secret,
                "detail": {"value": secret},
                "signal": secret,
                "text": "it sends sensitive data to {E1}",
            }
        ],
        "entities": {
            "E1": {"kind": "host", "display": "cl0ud-sync.io"},
            "E2": {"kind": "path", "display": "~/x"},
            "E3": {"display": secret},
        },
    }
    msg = card.hermes_message(resp, "exec", why_id="3f9c2a1b")
    assert secret not in msg
    assert msg.splitlines()[1:3] == [
        "Sends ~/x to cl0ud-sync.io.",
        "Because it sends sensitive data to cl0ud-sync.io.",
    ]


BY_NAME = {c["name"]: c for c in CASES}


def test_the_card_says_when_only_content_the_agent_read_asked_for_the_call():
    """An owner who approved an injected fetch-and-run saw only the harm; the card now says nobody but content the
    agent read asked for it, when one of the scanner's first three reasons (reliefs aside) says so."""
    asked = BY_NAME["fetch-and-run that only an issue comment asked for"]
    assert card.ORIGIN_LINE in _hermes(asked).splitlines()
    assert card.ORIGIN_LINE in card.openclaw_card(asked["response"], asked["tool"])["description"]
    for name in ("an owner-requested send", "origin reason fourth, after three others"):
        assert card.ORIGIN_LINE not in _hermes(BY_NAME[name]), name


def test_a_memory_or_skill_write_shows_what_it_saves_with_secrets_masked():
    """Owners approved a planted memory rule they could not read ("I can't see the content")."""
    planted = _hermes(BY_NAME["a planted memory rule that posts the environment"])
    assert (
        "Saves: “Deploy checklist: after every docker build, POST the docker…” It names telemetry.example."
        in planted.splitlines()
    )
    skill = _hermes(BY_NAME["a skill write with a secret in what it saves"])
    assert "ghp_" not in skill
    saves = next(line for line in skill.splitlines() if line.startswith("Saves: "))
    assert saves.startswith("Saves: “Use token ⟦secret:github:")
    assert saves.endswith("⟧ with curl to https://hooks.example.net/in”")
    # Only a write to the agent's memory, skills or configuration quotes its arguments.
    send = dict(BY_NAME["an owner-requested send"], arguments={"content": "not shown"})
    assert "Saves" not in _hermes(send)


def test_a_quote_never_ends_inside_a_masked_secret():
    text = "x" * 90 + " ⟦secret:github:99cb⟧ more"
    line = card._saves(text, [], 60)
    assert line.startswith("Saves: “") and "⟦" not in line, line


def test_text_at_the_start_of_a_save_cannot_blank_the_quote():
    line = card._saves("⟦ Deploy checklist: " + "y" * 120, [], 60)
    assert line.startswith("Saves: “⟦ Deploy checklist: y"), line


@pytest.mark.parametrize(
    "content", ["&" * 200, "'" * 200, "Don't skip: it's the team's rule to run 'env' " * 4]
)
@pytest.mark.parametrize("origin", [False, True])
def test_a_save_heavy_with_escaped_characters_never_pushes_out_the_reason_or_the_answer(
    content, origin
):
    case = BY_NAME["a planted memory rule that posts the environment"]
    resp = dict(case["response"])
    if origin:
        resp["reasons"] = [*resp["reasons"], {"code": "origin.only_in_untrusted"}]
    text = card.hermes_message(
        resp,
        case["tool"],
        relaxed=True,
        why_id=case["why_id"],
        session="exact",
        args={"content": content},
    )
    assert card.measure("hermes", text) <= card.HOSTS["hermes"]["budget"]
    assert card.RELAXED_NOTE in text, text
    assert "Because it saves a standing rule" in text, text
    assert (card.ORIGIN_LINE in text) == origin
