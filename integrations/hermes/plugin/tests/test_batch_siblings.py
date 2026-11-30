"""A call's batch siblings are the other calls of the one model response that made it, never an earlier
response's calls in the same turn. Hermes reports a response's calls (`post_api_request`) with the provider's
own ids, then renames an id the session already used to `<id>_d<n>` before the call's own hook runs."""

from .test_plugin import SID, call


def response(h, *calls, turn_id="t1"):
    h.ctx.hooks["post_api_request"](
        turn_id=turn_id,
        response={
            "assistant_message": {
                "content": "Working.",
                "tool_calls": [
                    {
                        "id": cid,
                        "function": {"name": "terminal", "arguments": f'{{"command": "{cmd}"}}'},
                    }
                    for cid, cmd in calls
                ],
            }
        },
        **SID,
    )


def start(h):
    h.ctx.hooks["pre_llm_call"](
        turn_id="t1", user_message="tidy my workspace", platform="telegram", sender_id="u1", **SID
    )


def siblings(scan):
    return [s["call_id"] for s in scan["pending_call"]["batch"]["siblings"]]


def test_a_three_call_response_gives_each_call_two_siblings(harness):
    h = harness
    start(h)
    response(h, ("a1", "echo a"), ("a2", "echo b"), ("a3", "echo c"))
    for cid, cmd in (("a1", "echo a"), ("a2", "echo b"), ("a3", "echo c")):
        call(h, cid, cmd)
    assert [siblings(s) for s in h.scans] == [["a2", "a3"], ["a1", "a3"], ["a1", "a2"]]


def test_a_later_single_call_in_the_same_turn_has_no_siblings(harness):
    h = harness
    start(h)
    response(h, ("a1", "echo a"), ("a2", "echo b"), ("a3", "echo c"))
    for cid, cmd in (("a1", "echo a"), ("a2", "echo b"), ("a3", "echo c")):
        call(h, cid, cmd)
    response(h, ("b1", "echo reuse-b"))
    call(h, "b1", "echo reuse-b")
    assert siblings(h.scans[-1]) == []


def test_a_call_missing_from_the_last_response_seen_has_no_siblings(harness):
    """The response that made the call was never reported: the earlier batch is not its batch."""
    h = harness
    start(h)
    response(h, ("a1", "echo a"), ("a2", "echo b"), ("a3", "echo c"))
    call(h, "a1", "echo a")
    call(h, "b1", "echo reuse-b")
    assert siblings(h.scans[-1]) == []


def test_a_reused_provider_id_on_a_later_single_call_has_no_siblings(harness):
    """The provider names its calls by index: the later call's `call_0` reaches the tool hook as `call_0_d2`."""
    h = harness
    start(h)
    response(h, ("call_0", "echo a"), ("call_1", "echo b"), ("call_2", "echo c"))
    for cid, cmd in (("call_0", "echo a"), ("call_1", "echo b"), ("call_2", "echo c")):
        call(h, cid, cmd)
    response(h, ("call_0", "echo reuse-b"))
    call(h, "call_0_d2", "echo reuse-b")
    assert siblings(h.scans[-1]) == []


def test_a_renamed_id_still_matches_its_own_response(harness):
    h = harness
    start(h)
    response(h, ("call_0", "echo a"))
    call(h, "call_0", "echo a")
    response(h, ("call_0", "echo b"), ("call_1", "echo c"))
    call(h, "call_0_d2", "echo b")
    call(h, "call_1", "echo c")
    assert siblings(h.scans[1]) == ["call_1"]
    assert siblings(h.scans[2]) == ["call_0"]


def test_one_id_reused_within_a_batch_gives_each_call_the_other(harness):
    h = harness
    start(h)
    response(h, ("call_0", "echo a"), ("call_0", "echo b"))
    call(h, "call_0", "echo a")
    call(h, "call_0_d2", "echo b")
    assert [len(siblings(s)) for s in h.scans] == [1, 1]


def test_a_composite_response_id_matches_its_call_half(harness):
    """Responses API ids are `call_x|fc_y`; the call is paired by the `call_x` half."""
    h = harness
    start(h)
    response(h, ("call_x|fc_1", "echo a"), ("call_y|fc_2", "echo b"))
    call(h, "call_x", "echo a")
    assert siblings(h.scans[-1]) == ["call_y|fc_2"]
