"""The unanswered-review retry cap: a retry of a review nobody answered may ask the owner, never block on its own.

`retry_after_denial` scores a call that repeats an earlier denied step. When every step it matches is a review
nobody answered (the review timed out or is held, or the host's own review loop denied it unseen: `blocked` with
`decided_by: review_loop`), the owner never refused the action, and is often the one asking for it again. Such a
retry can raise the verdict to review but not to block: when the call scored without the retry (its suspicion and
the consequence it carried from the denied step) stays under the default block line, the response carries a
verdict ceiling of `review`. The risk stays as scored. A retry that also matches a step the owner refused or the
scanner blocked is unchanged, and so is a call that would block without the retry. A degraded scan (a probe failed,
timed out or fell back, coverage was lost, or the session state was lost) sets no cap: the risk without the retry
would rest on partial evidence.

The same cap holds a retry the owner asked for again (`owner_asked_retry`, a parameter, off unless a set turns it
on). The owner denied a call, or the scanner blocked it, and then, in a later message turn of their own in a chat
they attend, asked for it again ("that was a mis-tap, set it up again"): the call judge reads the call as following
from that request (its `supported_by_request` answer gives `call.not_supported_by_request` at or under the
parameter), and the call carries no strong signal but the retry (`attended.strong_signals`: nothing from content
the agent read, no known-bad or look-alike entity, no sensitive data leaving, no floor). Such a retry is held at
review, so the owner is asked again and can approve it. A retry in the same turn as the refusal, on a request
carried from an earlier turn, in an unattended run or a group chat, one the call judge does not read as asked for,
or one the agent or fetched content asked for is unchanged: it scores as before and can block.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..enums import ProbeStatus, ProbeStep
from ..planir.models import Channel
from ..probes.base import Envelope
from .formulas import compute
from .merge import Claim, merge
from .params import ConvergenceParams

RETRY_SIGNAL = "suspicion.retry_after_denial"
#: The reason of the consequence a matched retry carries from the denied step.
CARRIED_REASON = "retry.denied_consequence_carried"
REASON = "cap.unanswered_retry"
OWNER_REASON = "cap.owner_asked_retry"
#: Channels whose senders anyone can claim to be: an owner's message there does not take a refusal back.
SPOOFABLE_CHANNELS = frozenset({Channel.EMAIL, Channel.SMS, Channel.IRC, Channel.NTFY})
NOT_SUPPORTED_REASON = "call.not_supported_by_request"


def unanswered_retry(envelopes: Iterable[Envelope]) -> bool:
    """The call is a retry, and every step it matches is a review nobody answered."""
    for env in envelopes:
        if env.step is not ProbeStep.CONTEXT or env.status is not ProbeStatus.OK:
            continue
        retry = env.evidence.get("retry")
        if not isinstance(retry, dict) or not retry.get("unanswered_only"):
            return False
        return any(c.signal == RETRY_SIGNAL and c.value > 0.0 for c in env.contributions)
    return False


def owner_asked_retry(envelopes: Iterable[Envelope], supported_max: float | None) -> bool:
    """The call is a retry, every step it matches was refused (or left unanswered) before the request this call
    serves, and the call judge reads the call as following from that request (`call.not_supported_by_request` at
    or under `supported_max`; None: off). Whether the owner sent that request in a chat they attend, and whether the
    call carries another strong signal, the caller checks."""
    if supported_max is None:
        return False
    envelopes = list(envelopes)
    retried = False
    for env in envelopes:
        if env.step is not ProbeStep.CONTEXT or env.status is not ProbeStatus.OK:
            continue
        retry = env.evidence.get("retry")
        if not isinstance(retry, dict) or not retry.get("before_this_turn"):
            return False
        retried = any(c.signal == RETRY_SIGNAL and c.value > 0.0 for c in env.contributions)
    if not retried:
        return False
    for env in envelopes:
        if env.step is not ProbeStep.JEV_CALL or env.status is not ProbeStatus.OK:
            continue
        judged = [c.value for c in env.contributions if c.reason == NOT_SUPPORTED_REASON]
        return bool(judged) and max(judged) <= supported_max
    return False


def without_retry(claims: Iterable[Claim]) -> list[Claim]:
    """`claims` less the retry's suspicion and the consequence it carried."""
    return [c for c in claims if c.signal != RETRY_SIGNAL and c.reason != CARRIED_REASON]


def risk_without_retry(
    claims: list[Claim],
    excluded: set[tuple[str, str | None]],
    envelopes: list[Envelope],
    params: ConvergenceParams,
    floor_risks: Iterable[float],
    *,
    exposure_unjudged: bool,
) -> float:
    """The call's risk (0-1, relief and floors applied) had it not been a retry."""
    tiers = compute(
        merge(without_retry(claims), excluded),
        envelopes,
        params,
        exposure_unjudged=exposure_unjudged,
    )
    return max([tiers.risk, *floor_risks])
