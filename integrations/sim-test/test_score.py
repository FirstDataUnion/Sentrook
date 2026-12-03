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
