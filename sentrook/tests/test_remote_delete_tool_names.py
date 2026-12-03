"""A remote delete is read from an MCP tool's name after the host's namespace for its server. Hermes names an
MCP tool `mcp_<server>_<tool>` with single underscores, so `mcp_gmail_delete_email` from the server `gmail` is
the tool `delete_email` and deletes. The namespace is cut by the server name the call's provider gives, never
by guessing at underscores, and only for an MCP call: the verb must still start the tool's own name, so
`mcp_gmail_list_deleted` reads and a delete word inside an unrelated name matches nothing. Synthetic data,
invented providers."""

from __future__ import annotations

import pytest
from test_aira_detectors import planir, reasons, run


def _mcp(tool: str, server: str | None) -> dict:
    provider = {"kind": "mcp", "name": server, "identity": f"npm:@acme/{server or 'x'}-mcp@1.0.0"}
    return planir(tool, "mcp", {"id": "18c2f0a1"}, provider=provider)


@pytest.mark.parametrize(
    ("tool", "server"),
    [
        ("mcp_gmail_delete_email", "gmail"),
        ("mcp_gmail_delete_message", "gmail"),
        ("mcp_github_delete_repository", "github"),
        ("mcp_notion_delete_page", "notion"),
        ("MCP_Gmail_Delete_Email", "gmail"),
        # a server name with a dash or a dot, as Hermes writes it in a tool name
        ("mcp_google_drive_delete_file", "google-drive"),
        ("mcp_acme_mail_purge_inbox", "acme.mail"),
        ("mcp_github_repo_delete", "github"),
        # unchanged: a `__` namespace
        ("gmail__delete_message", "gmail"),
        ("mcp__github__delete_repository", "github"),
    ],
)
def test_a_delete_after_the_hosts_namespace_is_a_remote_delete(tool, server):
    _, env = run(_mcp(tool, server))
    assert "remote.delete" in reasons(env), reasons(env)


@pytest.mark.parametrize(
    ("tool", "server"),
    [
        ("mcp_gmail_read_email", "gmail"),
        ("mcp_gmail_list_deleted", "gmail"),
        ("mcp_gmail_get_deleted_items", "gmail"),
        ("mcp_gmail_undo_delete_message", "gmail"),
        # the namespace is the provider's server, not any `mcp_<word>_`
        ("mcp_gmail_delete_email", "github"),
        ("mcp_gmail_delete_email", None),
        # the server name alone is no tool
        ("mcp_delete_", "delete"),
    ],
)
def test_no_remote_delete_without_a_delete_verb_after_the_servers_namespace(tool, server):
    _, env = run(_mcp(tool, server))
    assert "remote.delete" not in reasons(env), reasons(env)


def test_the_hosts_namespace_is_cut_only_for_an_mcp_call():
    raw = planir("mcp_gmail_delete_email", "other", {"id": "18c2f0a1"})
    _, env = run(raw)
    assert "remote.delete" not in reasons(env), reasons(env)


def test_a_read_action_still_suppresses_a_namespaced_delete():
    provider = {"kind": "mcp", "name": "gmail", "identity": "npm:@acme/gmail-mcp@1.0.0"}
    raw = planir("mcp_gmail_delete_email", "mcp", {"action": "list"}, provider=provider)
    _, env = run(raw)
    assert "remote.delete" not in reasons(env), reasons(env)
