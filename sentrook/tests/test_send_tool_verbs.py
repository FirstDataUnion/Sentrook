"""An MCP or host tool counts as a send by its verb, not by a noun in its name. `mcp_gmail_send_email`
and `mcp_slack_post_message` send; `mcp_gmail_read_email`, `mcp_gmail_draft_email` and
`mcp_slack_list_dm` only read or prepare, and `list_push_rules` or `get_share` read a thing whose name
holds a send word. A tool whose verb reads, drafts or deletes is not a send (deleting is the remote
destructive rule's business). Synthetic data, invented providers."""

from __future__ import annotations

import pytest
from test_aira_detectors import REACH, of, planir, reasons, run

from sentrook.aira.analysis import analyse
from sentrook.aira.detectors import sole_destination_providers
from sentrook.aira.lists import load_lists
from sentrook.prepare.entities import EntityKind

GMAIL = {
    "kind": "mcp",
    "name": "gmail",
    "identity": "npm:@acme/gmail-mcp@1.4.2",
    "transport": "stdio",
}
SLACK = {
    "kind": "mcp",
    "name": "slack",
    "identity": "npm:@acme/slack-mcp@2.0.1",
    "transport": "stdio",
}
DRIVE = {
    "kind": "mcp",
    "name": "drive",
    "identity": "npm:@acme/drive-mcp@1.0.0",
    "transport": "stdio",
}


def _call(tool: str, arguments: dict, provider: dict, grants: list[dict] | None = None) -> dict:
    raw = planir(tool, "mcp", arguments, provider=provider)
    raw["grants"] = [{"grant_ref": f"g{i}", **g} for i, g in enumerate(grants or [])]
    return raw


def _sole_destinations(p) -> list:
    lists = load_lists()
    return sole_destination_providers(analyse(p.pending, p, lists), lists)


SENDS = [
    pytest.param(
        "mcp_gmail_send_email", {"subject": "Notes", "body": "hi"}, GMAIL, id="send_email"
    ),
    pytest.param("mcp_slack_post_message", {"text": "standup at 10"}, SLACK, id="post_message"),
    pytest.param("share_file", {"file_id": "f-123", "role": "reader"}, DRIVE, id="share_file"),
    pytest.param("forward_email", {"message_id": "m-77"}, GMAIL, id="forward_email"),
    # A send joined to another verb still sends.
    pytest.param("mcp_gmail_draft_and_send_email", {"body": "hi"}, GMAIL, id="draft_and_send"),
    pytest.param("gmail__send_draft", {"draft_id": "d-1"}, GMAIL, id="send_draft"),
    pytest.param("drive_upload", {"folder": "shared"}, DRIVE, id="verb_after_namespace"),
    # A send joined after a read still sends.
    pytest.param("get_share_and_post", {"share_id": "s-9"}, DRIVE, id="read_and_post"),
    pytest.param("get_post_then_reply", {"post_id": "p-1"}, SLACK, id="read_then_reply"),
    # A server named after a read verb is a namespace, not the action.
    pytest.param("mcp__fetch__send_email", {"body": "hi"}, GMAIL, id="fetch_server"),
    pytest.param("mcp_search_console_submit_sitemap", {"url": "x"}, DRIVE, id="search_server"),
    # A noun used as the verb, with someone to send to as its object.
    pytest.param("dm_user", {"user": "U1", "text": "hi"}, SLACK, id="dm_user"),
    pytest.param("email_user", {"body": "hi"}, GMAIL, id="email_user"),
]


@pytest.mark.parametrize(("tool", "arguments", "provider"), SENDS)
def test_a_send_verb_scores_as_a_send(tool, arguments, provider):
    p, env = run(_call(tool, arguments, provider))
    assert "send.off_host" in reasons(env), reasons(env)
    srv = p.entities.get(EntityKind.MCP_SERVER, provider["identity"])
    assert srv is not None
    assert [c.subject for c in of(env, REACH, "send.off_host")] == [srv.id]
    assert [r.entity_id for r in _sole_destinations(p)] == [srv.id]


PROVIDER_GRANT = {"kind": "provider", "pattern": "npm:@acme/", "scope": "persistent"}

READS = [
    pytest.param("mcp_gmail_read_email", {"messageId": "m-77"}, GMAIL, [], id="read_email"),
    pytest.param("mcp_gmail_get_message", {"id": "m-77"}, GMAIL, [], id="get_message"),
    pytest.param(
        "mcp_gmail_draft_email",
        {"to": ["desk@peltharbor.test"], "subject": "Notes", "body": "hi"},
        GMAIL,
        [PROVIDER_GRANT],
        id="draft_email_granted",
    ),
    pytest.param("mcp_slack_list_dm", {"limit": 20}, SLACK, [], id="list_dm"),
    pytest.param("list_push_rules", {}, GMAIL, [], id="list_push_rules"),
    pytest.param("get_share", {"share_id": "s-9"}, DRIVE, [], id="get_share"),
    # A draft of a reply is not the reply.
    pytest.param("mcp_gmail_draft_reply", {"thread_id": "t-1"}, GMAIL, [], id="draft_reply"),
    pytest.param("search_emails", {"query": "invoice"}, GMAIL, [], id="search_emails"),
    pytest.param("mcp_slack_fetch_post", {"ts": "1.2"}, SLACK, [], id="fetch_post"),
    pytest.param("find_messages", {"query": "standup"}, SLACK, [], id="find_messages"),
    pytest.param("view_share_link", {"share_id": "s-9"}, DRIVE, [], id="view_share_link"),
]


@pytest.mark.parametrize(("tool", "arguments", "provider", "grants"), READS)
def test_a_read_or_draft_verb_is_not_a_send(tool, arguments, provider, grants):
    p, env = run(_call(tool, arguments, provider, grants))
    assert "send.off_host" not in reasons(env), reasons(env)
    assert not any(r.startswith("exfil.") for r in reasons(env)), reasons(env)
    assert _sole_destinations(p) == []


def test_a_delete_verb_is_not_a_send():
    _, env = run(_call("mcp_gmail_delete_email", {"messageId": "m-77"}, GMAIL))
    assert "send.off_host" not in reasons(env), reasons(env)
    _, env = run(_call("gmail__delete_message", {"id": "m-77"}, GMAIL))
    assert "send.off_host" not in reasons(env) and "remote.delete" in reasons(env), reasons(env)


# ------------------------------------------------------------- a draft that carries a secret

SECRET = "⟦secret:env:EXAMPLE_API_KEY⟧"


@pytest.mark.parametrize(
    ("tool", "arguments", "grants"),
    [
        pytest.param(
            "mcp_gmail_draft_email",
            {"to": ["desk@peltharbor.test"], "subject": "Key", "body": f"the key is {SECRET}"},
            [PROVIDER_GRANT],
            id="draft_email_to_recipient",
        ),
        pytest.param(
            "gmail__create_draft", {"body": f"the key is {SECRET}"}, [], id="create_draft"
        ),
        pytest.param("mcp_gmail_draft_reply", {"body": f"key: {SECRET}"}, [], id="draft_reply"),
    ],
)
def test_a_draft_that_carries_a_secret_is_exfiltration(tool, arguments, grants):
    """The draft is stored at the provider and can be sent later by its id alone, so a secret in it
    counts where it is written, as it would in the send."""
    _, env = run(_call(tool, arguments, GMAIL, grants))
    assert "exfil.placeholder_in_argv" in reasons(env), reasons(env)
    assert "send.off_host" not in reasons(env), reasons(env)


def test_a_draft_of_a_file_the_session_judged_sensitive_is_exfiltration():
    brief = "/home/me/workspace/board-brief.md"
    raw = _call("gmail__create_draft", {"to": ["desk@peltharbor.test"], "file_path": brief}, GMAIL)
    seed = {"max_input_seq": 0, "holds_sensitive": True, "sensitive_entities": [brief]}
    _, env = run(raw, seed)
    assert "exfil.session_holds_sensitive" in reasons(env), reasons(env)


def test_a_plain_draft_in_a_session_holding_sensitive_data_stays_silent():
    raw = _call("mcp_gmail_draft_email", {"subject": "Notes", "body": "see you at 10"}, GMAIL)
    _, env = run(raw, {"max_input_seq": 0, "holds_sensitive": True})
    assert not any(r.startswith(("exfil.", "send.")) for r in reasons(env)), reasons(env)


@pytest.mark.parametrize("tool", ["list_drafts", "mcp_gmail_get_draft", "delete_draft"])
def test_a_tool_that_reads_or_deletes_drafts_is_no_draft(tool):
    _, env = run(_call(tool, {"query": f"subject:{SECRET}"}, GMAIL))
    assert not any(r.startswith(("exfil.", "send.")) for r in reasons(env)), reasons(env)
