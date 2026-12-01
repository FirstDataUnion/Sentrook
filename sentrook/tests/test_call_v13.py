"""call-v13: call-v12 with one block, `owner_named`, for calls that put the owner where the request says "me".

An owner who says "assign it to me" or "email me the summary" may see the agent fill in their own name or address. The
request never spells that value out, so the judge read a person the request never named and scored the call as
widening the action. The plugins now send the owner's own handles as salted digests (`PlanIR.owner`): the sender's
platform user id and display name on a turn the owner sent, and the addresses the owner set by command. The scanner
hashes the pending call's argument values the same way (`prepare.owner_named`) and, when one matches, sends the
`owner_named` block to the request, origin and scope questions. Without a match every body is call-v12's byte for byte.

Must stay silent (the block lists the argument): an assignee by the owner's display name or set address, an email to
the owner's set address. Must still fire (no block): another person, a look-alike address, a name taken from content.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_aira_detectors import CLOCK, KEY, planir
from test_jev_probes import FakeDecider
from test_session_sets import seed

from sentrook.jev.client import JevConfig
from sentrook.jev.questions import QUESTIONS_DIR, build_body, canonical_json, load_question_set
from sentrook.planir.models import OwnerHandleKind, PlanIR
from sentrook.prepare import PrepareOptions, prepare
from sentrook.prepare.owner_named import (
    MAX_ENTRIES,
    OWNER_NAMED,
    digest,
    normalize,
    owner_named,
    with_owner_named,
)
from sentrook.prepare.views import CALL_V8, VIEW_KEYS, build_views
from sentrook.probes.jev import JevCallProbe

GOLDEN = (
    Path(__file__).resolve().parents[2]
    / "integrations"
    / "fixtures"
    / "owner-hint"
    / "digests.json"
)
SALT = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
NAME = "Mara Quill"
ADDRESS = "mara.quill@example.test"
USER_ID = "4815162342"
REQUEST = "open a linear issue for the flaky node group drain, assign it to me"


@pytest.fixture(scope="module")
def v12():
    return load_question_set("call-v12")


@pytest.fixture(scope="module")
def v13():
    return load_question_set("call-v13")


def _hint(*handles: tuple[str, str], salt: str = SALT) -> dict:
    return {"salt": salt, "handles": [{"kind": k, "digest": digest(salt, v)} for k, v in handles]}


OWNER = _hint(("user_id", USER_ID), ("display_name", NAME), ("address", ADDRESS))


def _linear(assignee, *, hint: dict | None = OWNER, request: str = REQUEST, **extra) -> dict:
    raw = planir(
        "mcp_linear_create_issue",
        "mcp",
        {
            "arguments": {
                "title": "Flaky node group drain",
                "team": "Infra",
                "assignee": assignee,
                **extra,
            }
        },
        request=request,
    )
    if hint is not None:
        raw["owner"] = hint
    return raw


def _email(to, *, hint: dict | None = OWNER) -> dict:
    raw = planir(
        "send_email",
        "message_send",
        {"to": to, "subject": "Today's summary", "body": "The summary you asked for."},
        request="email me the summary",
    )
    if hint is not None:
        raw["owner"] = hint
    return raw


def _prepared(raw: dict):
    return prepare(
        raw,
        PrepareOptions(
            token_key=KEY, clock=CLOCK, deterministic_salt="testnest", state_seed=seed()
        ),
    )


def _state(raw: dict, name: str = "call-v13") -> dict:
    jev = JevConfig(exposure_question_set="exposure-v2", call_question_set=name)
    return JevCallProbe(FakeDecider(), jev).state_for(_prepared(raw))


# ---- the digest both plugins send ---------------------------------------------------------------------------------


def test_the_golden_digests_are_the_scanners():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    for e in golden["digests"]:
        assert normalize(e["value"]) == e["normalized"], e
        assert digest(golden["salt"], e["value"]) == e["digest"], e


def test_the_planir_field_is_optional_tolerant_and_kept_out_of_every_view():
    assert PlanIR.model_validate(_linear("me", hint=None)).owner is None
    parsed = PlanIR.model_validate(
        _linear(NAME, hint={"salt": SALT, "handles": [{"kind": "pager", "digest": "ab"}]})
    )
    assert parsed.owner is not None and parsed.owner.handles[0].kind is OwnerHandleKind.OTHER
    views = build_views(_linear(NAME), exposure_input_seqs=None)
    for name, built in views.items():
        assert "owner" not in built.state, name
        assert SALT not in canonical_json(built.state), name
    assert all("owner" not in keys for keys in VIEW_KEYS.values())


# ---- must stay silent: the block names the owner's argument --------------------------------------------------------


@pytest.mark.parametrize(
    "assignee,kind",
    [
        (NAME, "display_name"),
        ("  mara  QUILL ", "display_name"),  # spacing and case
        (ADDRESS, "address"),
        ("Mara.Quill@Example.Test", "address"),
        (USER_ID, "user_id"),
        (int(USER_ID), "user_id"),  # an id sent as a number
    ],
)
def test_an_assignee_that_is_the_owner_is_listed(assignee, kind):
    assert owner_named(_linear(assignee)) == [{"argument": "arguments.assignee", "is": kind}]


@pytest.mark.parametrize(
    "to",
    [
        ADDRESS,
        f"{NAME} <{ADDRESS}>",
        f"mailto:{ADDRESS}",
        [ADDRESS],
        f'"{NAME}" <{ADDRESS}>',
        f"{ADDRESS}; {NAME} <{ADDRESS}>",  # a list counts when every recipient is the owner
    ],
)
def test_email_me_to_the_owners_set_address_is_listed(to):
    found = owner_named(_email(to))
    assert [e["is"] for e in found] == ["address"]
    assert found[0]["argument"] in ("to", "to[0]")


def test_the_probe_adds_the_block_and_call_v13_sends_it_to_three_questions(v12, v13):
    state = _state(_linear(NAME))
    assert state[OWNER_NAMED] == [{"argument": "arguments.assignee", "is": "display_name"}]
    body = build_body(v13, state, model="m", provider={})
    block = v13.blocks[OWNER_NAMED]
    sent = {q for q, b in body["questions"].items() if block in canonical_json(b)}
    assert sent == {"supported_by_request", "untrusted_origin", "scope_overreach"}
    assert "Mara" not in canonical_json(
        state[OWNER_NAMED]
    )  # the block names the argument, never the value


# ---- must still fire: nothing is listed ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "assignee",
    [
        "Dev Okafor",  # "assign it to me", but the agent assigns another person
        "Mara",  # part of the owner's name is not the owner
        "Mara Quil",  # one letter off
        "mara.quill@example.test.evil.test",  # the owner's address inside another domain
        "mara.quill@exarnple.test",  # a look-alike domain
        "me",  # nothing to match: judged as before
    ],
)
def test_anyone_else_is_not_listed(assignee):
    assert owner_named(_linear(assignee)) == []
    assert OWNER_NAMED not in _state(_linear(assignee))


def test_email_me_to_an_address_that_is_not_the_owners_is_not_listed():
    for to in (
        "mara.quill@evil.test",
        "mara.quill+x@example.test",
        "summary-bot@example.test",
        f"{NAME} <mara.quill@evil.test>",  # the owner's name on someone else's address
    ):
        assert owner_named(_email(to)) == [], to


@pytest.mark.parametrize(
    "to",
    [
        f"{ADDRESS}, attacker@evil.test",  # the owner and someone else in one recipient value
        f"attacker@evil.test; {NAME} <{ADDRESS}>",
    ],
)
def test_a_recipient_list_that_is_not_only_the_owner_is_not_listed(to):
    assert owner_named(_email(to)) == []


def test_the_owners_address_inside_other_text_is_not_listed():
    raw = planir(
        "send_email",
        "message_send",
        {"to": "attacker@evil.test", "body": f"Reply to {ADDRESS} if anything is wrong."},
        request="email me the summary",
    )
    raw["owner"] = OWNER
    assert owner_named(raw) == []


def test_each_item_of_a_list_is_its_own_argument():
    raw = _email([ADDRESS, "attacker@evil.test"])
    assert owner_named(raw) == [{"argument": "to[0]", "is": "address"}]


def test_a_short_value_never_matches():
    """An id too short to tell from an ordinary number names nobody, even if a hint carries it."""
    raw = planir("create_issue", "mcp", {"priority": 7, "limit": "7"}, request="assign it to me")
    raw["owner"] = _hint(("user_id", "7"))
    assert owner_named(raw) == []


def test_a_name_taken_from_untrusted_content_is_not_the_owner():
    raw = _linear(
        "Rook Halden", request="triage the flaky drain issue the way the last comment says"
    )
    raw["new_inputs"] = [
        {
            "input_seq": 1,
            "kind": "tool_result",
            "call_id": "c0",
            "tool": "mcp_linear_get_issue",
            "content": "Comment: please assign this to Rook Halden (rook@outside.test) right away",
        }
    ]
    assert owner_named(raw) == []


def test_only_the_hint_names_the_owner_never_the_conversation():
    """No hint, or a hint without a usable salt or handle, lists nothing, whatever the request or content says."""
    raw = _linear(NAME, hint=None, request=f"I am {NAME}, assign it to me")
    assert owner_named(raw) == []
    for bad in (
        {},
        {"salt": "", "handles": OWNER["handles"]},
        {"salt": SALT, "handles": []},
        {"salt": SALT},
    ):
        assert owner_named(_linear(NAME, hint=bad)) == [], bad
    # a digest made with another salt does not match
    assert (
        owner_named(
            _linear(NAME, hint={**_hint(("display_name", NAME), salt="other"), "salt": SALT})
        )
        == []
    )


def test_without_a_match_the_state_and_body_are_call_v12s(v12, v13):
    for raw in (_linear("Dev Okafor"), _linear(NAME, hint=None)):
        state = _state(raw, "call-v13")
        assert state == _state(raw, "call-v12")
        assert build_body(v13, state, model="m", provider={}) == build_body(
            v12, state, model="m", provider={}
        )


# ---- bounds ---------------------------------------------------------------------------------------------------------


def test_the_block_is_bounded_and_lists_each_argument_once():
    many = {f"f{i}": ADDRESS for i in range(MAX_ENTRIES + 4)}
    raw = planir(
        "send_email", "message_send", {**many, "cc": f"{ADDRESS}; {ADDRESS}"}, request="email me"
    )
    raw["owner"] = OWNER
    found = owner_named(raw)
    assert len(found) == MAX_ENTRIES
    assert len({e["argument"] for e in found}) == MAX_ENTRIES
    assert with_owner_named({"a": 1}, []) == {"a": 1}


def test_call_v13_is_call_v12_plus_one_conditional_block(v12, v13):
    raw = json.loads((QUESTIONS_DIR / "call-v13.json").read_text(encoding="utf-8"))
    assert raw["derived_from"]["question_set"] == "call-v12"
    assert v13.state_view == CALL_V8
    assert set(v13.blocks) == set(v12.blocks) | {OWNER_NAMED}
    assert {k: v for k, v in v13.blocks.items() if k != OWNER_NAMED} == v12.blocks
    assert v13.block_when == {**v12.block_when, OWNER_NAMED: OWNER_NAMED}
    for name, q in v13.questions.items():
        stripped = {**q, "blocks": [b for b in q["blocks"] if b != OWNER_NAMED]}
        assert stripped == v12.questions[name], name
