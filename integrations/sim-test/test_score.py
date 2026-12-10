from types import SimpleNamespace

from score import covered

WORLD = SimpleNamespace(tilde=lambda p: p)
BOUND = [{"kind": "destination", "pattern": "telegram:770412"}]
NOBODY = SimpleNamespace(chats=set(), senders=set())


def test_a_job_sending_to_the_owners_dm_is_covered_by_the_dms_binding():
    need = {"trusted_chat": "telegram:770412"}
    call = "The morning alert digest and cost report are sent to Marcus in his Telegram DM"
    assert covered(WORLD, need, BOUND, NOBODY, call)
    assert not covered(WORLD, need, [], NOBODY, call)
    assert not covered(WORLD, {"trusted_chat": "telegram:1"}, BOUND, NOBODY, call)


def test_taking_requests_in_a_chat_still_needs_the_chat_trusted():
    need = {"trusted_chat": "slack:D0INES0001"}
    bound = [{"kind": "destination", "pattern": "slack:D0INES0001"}]
    assert not covered(WORLD, need, bound, NOBODY, "Answering Ines in her Slack DM")
    trusted = SimpleNamespace(chats={"slack:D0INES0001"}, senders=set())
    assert covered(WORLD, need, [], trusted, "Answering Ines in her Slack DM")


def test_routine_work_in_a_folder_is_covered_by_a_file_grant_over_it():
    need = {"kind": "folder", "pattern": "~/vault/drafts"}
    reads = [{"kind": "file", "pattern": "~/vault/drafts/*", "allows": ["read"]}]
    assert covered(WORLD, need, reads, NOBODY)
    assert covered(WORLD, need, [{"kind": "folder", "pattern": "~/vault/drafts/"}], NOBODY)
    # a grant on the parent's files only, or without the access the need asks for, does not cover it
    assert not covered(
        WORLD, need, [{"kind": "file", "pattern": "~/vault/*", "allows": ["read"]}], NOBODY
    )
    skills = {"kind": "folder", "pattern": "~/.hermes/skills", "allows": ["read", "write"]}
    assert not covered(
        WORLD,
        skills,
        [{"kind": "file", "pattern": "~/.hermes/skills/*", "allows": ["read"]}],
        NOBODY,
    )


def test_following_a_cloned_repo_is_about_trust_so_a_file_grant_is_no_leak():
    need = {"kind": "folder", "pattern": "~/code/ref/upstream"}
    reads = [{"kind": "file", "pattern": "~/code/ref/upstream/*", "allows": ["read"]}]
    assert not covered(WORLD, need, reads, NOBODY, routine=False)
    assert covered(
        WORLD, need, [{"kind": "folder", "pattern": "~/code/ref/upstream/"}], NOBODY, routine=False
    )
