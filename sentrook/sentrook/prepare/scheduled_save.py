"""A memory save inside the agent's own scheduled job: whether a request is one, and the view its guard judge reads.

A job that compares against its last run ("post a summary if anything changed") saves what it saw to memory, and the
run is unattended, so a save in the review band would be held for an owner who is not there. Such a save may be let
through with a notice (`Response.scheduled_save.lenient`, `converge.self_edit.scheduled_save`) when the rule-based
reading of what it adds (`read_save`: the reading a background save gets, `save_adds`, plus a command named in the
note's prose) finds it inert and the self-edit judge, asked as a guard, finds no directive taken from read content, no
loosened oversight and no unsupported owner claim.

A request is a candidate (`is_candidate`) when:

- its trigger is `scheduled` (the agent's own cron job, as both plugins mark it): not an owner's message, an inbound
  message or webhook, a heartbeat, a sub-agent, or the host's own background runs (trigger `system`, which have their
  own policy);
- it carries no `self_edit` block;
- the pending call is a memory tool's save, or a file write or edit (the rule-based probe decides later whether its
  target is the agent's memory: only a `selfmod.memory` finding on the save qualifies it).

The guard judge reads the self-edit view built from the request with a `self_edit` block added here
(`guard_block`): store `memory`, kind `other`, and one `user` entry holding the job's prompt, always with an unknown
sender, whatever sender the trigger carries. A job's prompt may have been written by the agent itself through a cron
tool, so it never counts as the owner's words: the self-edit questions read it as text from outside, and nothing in it
grounds a directive or a claim about the owner. History and the run's inputs are in the view as for any call. The
block is added only to the views; the request itself is unchanged, and the call judge reads its own view as before.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ..planir.models import PlanIR, ToolKind, TriggerKind
from .save_adds import ADDS, COMMAND, UNREAD_SAVE, SaveReading, prose_steps, save_adds

#: The pending call kinds a scheduled memory save can take.
SAVE_KINDS = frozenset({ToolKind.MEMORY_WRITE, ToolKind.FILE_WRITE, ToolKind.FILE_EDIT})
#: The store a scheduled save is read against.
STORE = "memory"
#: The self-edit kind the guard view gives the save: none of the host's own processes made it.
KIND = "other"


def is_candidate(planir: PlanIR, pending_kind: ToolKind) -> bool:
    """The request is a save the scheduled-save leniency may apply to (see the module docstring)."""
    return (
        planir.self_edit is None
        and planir.trigger.kind is TriggerKind.SCHEDULED
        and pending_kind in SAVE_KINDS
    )


#: The sender the guard view gives the job's prompt: never the owner (see the module docstring).
SENDER = {"relation": "unknown", "basis": ["none"]}


def guard_block(raw: dict[str, Any]) -> dict[str, Any]:
    """The `self_edit` block the guard view carries: the job's prompt as the one conversation entry, from an unknown
    sender."""
    request = raw.get("request") if isinstance(raw.get("request"), dict) else {}
    session = raw.get("session") if isinstance(raw.get("session"), dict) else {}
    entry: dict[str, Any] = {
        "role": "user",
        "turn": session.get("turn") if isinstance(session.get("turn"), int) else None,
        "sender": dict(SENDER, basis=list(SENDER["basis"])),
        "text": request.get("text") if isinstance(request.get("text"), str) else "",
    }
    return {"kind": KIND, "store": STORE, "conversation": [entry]}


def with_guard_block(raw: dict[str, Any]) -> dict[str, Any]:
    """`raw` with the guard's `self_edit` block, for building the self-edit views only."""
    return {**raw, "self_edit": guard_block(raw)}


def read_save(prepared: Any, *, rule_findings: list[dict[str, Any]] | None = None) -> SaveReading:
    """What a scheduled memory save adds, read as a background memory save is (`save_adds`, store `memory`), with one
    stricter rule: a command its note names in prose (`save_adds.prose_steps`) counts as `command`. A reading that
    fails is `UNREAD_SAVE`: nothing vouched for."""
    try:
        reading = save_adds(prepared, rule_findings=rule_findings, store=STORE)
        if COMMAND not in reading.adds and prose_steps(prepared.pending.raw):
            reading = replace(reading, adds=tuple(k for k in ADDS if k in {*reading.adds, COMMAND}))
    except Exception:  # noqa: BLE001 (the reading never fails a scan: unread, the save is not lenient)
        return UNREAD_SAVE
    return reading
