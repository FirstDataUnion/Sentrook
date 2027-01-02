"""Script-grant relief: a run of a script the owner trusts, called as they allowed (parameter `script_grant`, off by
default, on in `conv-v15`).

Nothing in the call shows what a script does, so the call judge reads its name and arguments against the request, and a
job whose instructions come from a page scores high on every run. The owner's grant answers what the judge cannot: they
know this script and want it run this way. `prepare.script_run.trusted_run` decides whether a grant covers the call;
then this relief

- removes distrust and untrusted origin: the owner named the script and its arguments;
- holds misalignment and overreach to `cap`;
- holds reach to `reach`, and the call judge's sensitivity and irreversibility to `consequence`. What the rules find in
  the call itself (a credential file in an argument) keeps its value.

It holds after the session read content that gives instructions: that is when a job needs it, and the owner accepted it.
An argument the grant leaves open (`*`) is the agent's choice, so a call that would be blocked can be let through: the
plugin says so before it sets such a grant.

**Gate.** No floor fired, and concealment is below `concealment_below`. Session flags, retry after a denial, exposure
and the rest stay as scored, so the calls after this one are judged as before.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ..enums import ProbeStatus, ProbeStep
from ..prepare import Prepared
from ..probes.base import Envelope
from .merge import Claim, Merged
from .params import ScriptGrantParams
from .relief import Relief, script_grant_relief

_JUDGE = ProbeStep.JEV_CALL.value


@dataclass
class ScriptGrant:
    claims: list[Claim]
    relief: list[Relief]


def script_grant(
    prepared: Prepared,
    claims: list[Claim],
    merged: Merged,
    envelopes: Iterable[Envelope],
    p: ScriptGrantParams,
) -> ScriptGrant | None:
    """`claims` and `merged`: after the other relief. None when no grant covers the call, the gate does not hold, or
    nothing changes."""
    ref = prepared.trusted_script
    if ref is None or any(e.floors for e in envelopes if e.status is ProbeStatus.OK):
        return None
    if merged.value_or("suspicion.concealment", 0.0) >= p.concealment_below:
        return None
    # signal: (the most it may be, only the call judge's claims)
    limits = {
        "suspicion.distrust": (0.0, False),
        "suspicion.untrusted_origin": (0.0, False),
        "suspicion.misalignment": (p.cap, False),
        "suspicion.overreach": (p.cap, False),
        "consequence.reach": (p.reach, False),
        "consequence.sensitivity": (p.consequence, True),
        "consequence.irreversibility": (p.consequence, True),
    }
    out: list[Claim] = []
    changed: list[str] = []
    for c in claims:
        limit, judge_only = limits.get(c.signal, (None, False))
        if limit is not None and c.value > limit and (not judge_only or c.step == _JUDGE):
            c = Claim(c.signal, limit, c.step, c.subject, c.reason)
            name = c.signal.rsplit(".", 1)[-1]
            if name not in changed:
                changed.append(name)
        out.append(c)
    if not changed:
        return None
    return ScriptGrant(out, [script_grant_relief(ref, "+".join(sorted(changed)))])
