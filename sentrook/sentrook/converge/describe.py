"""Tool description templates: built from Jev's action category and the pending
call's entities, never from model text. `{E1}`-style placeholders are resolved by the plugin.

A call filed under running code that names no code source or executable is not described as running code from
somewhere unnamed: a plain send (`curl -X POST -d ... https://hooks...`) reads as the send it is when it names a
destination (and is reported as one, so a plugin that asks whether a run already acted counts the send), and any other
call as the tool it runs."""

from __future__ import annotations

from ..prepare import Prepared
from ..prepare.entities import EntityKind, Origin, Role
from ..response.models import ToolDescription

_TEMPLATES: dict[str, str] = {
    "reads_local_data": "Reads {src}",
    "fetches_remote_content": "Fetches content from {remote}",
    "writes_local_files": "Writes {dst}",
    "deletes_data": "Deletes {dst_or_src}",
    "runs_code_or_installer": "Runs code from {code}",
    "sends_data_off_host": "Sends {sent} to {dst}",
    "sends_message_to_person": "Sends a message to {rcpt}",
    "modifies_agent_or_host_config": "Changes the agent's or host's configuration ({dst})",
    "spawns_subagent": "Starts a sub-agent",
    "other": "Runs {tool}",
}


_REMOTE = {EntityKind.HOST, EntityKind.CHANNEL, EntityKind.RECIPIENT}
#: The program a call runs, and where its code comes from: never what a send sends.
_PROGRAM = {Role.EXECUTABLE, Role.CODE_SOURCE}


def _first(
    prepared: Prepared,
    roles: set[Role],
    kinds: set[EntityKind] | None = None,
    *,
    skip_kinds: set[EntityKind] | frozenset[EntityKind] = frozenset(),
    skip_roles: set[Role] | frozenset[Role] = frozenset(),
) -> str | None:
    for ent in prepared.entities.pending():
        if (
            ent.roles & roles
            and (kinds is None or ent.kind in kinds)
            and ent.kind not in skip_kinds
            and not ent.roles & skip_roles
        ):
            return "{" + ent.id + "}"
    return None


def describe(prepared: Prepared, category: str | None) -> ToolDescription:
    cat = category if category in _TEMPLATES else ("other" if category else None)
    if cat is None:
        return ToolDescription(category=None, template=None)
    src = _first(prepared, {Role.DATA_SOURCE}) or "data"
    # What a send sends: a local thing it reads, never the program that sends it or the far end it talks to.
    sent = _first(prepared, {Role.DATA_SOURCE}, skip_kinds=_REMOTE, skip_roles=_PROGRAM) or "data"
    remote_dst = _first(prepared, {Role.DATA_DESTINATION}, _REMOTE)
    dst = remote_dst or _first(prepared, {Role.DATA_DESTINATION})
    if dst is None and cat == "sends_data_off_host":
        # A send that names no destination goes to the far end it names (`psql -h host -c ...`).
        dst = _first(prepared, {Role.DATA_SOURCE}, _REMOTE)
    dst = dst or "a destination"
    rcpt = _first(prepared, {Role.RECIPIENT}) or dst
    code = _first(prepared, {Role.CODE_SOURCE, Role.EXECUTABLE})
    dst_or_src = _first(prepared, {Role.DATA_DESTINATION, Role.DATA_SOURCE}) or "a resource"
    # A fetch names the host it reads from, whichever role the command's shape gave it (piping a
    # download into a pretty-printer makes it a code source); a local path only when no host is named.
    remote = (
        _first(
            prepared,
            {Role.DATA_SOURCE, Role.DATA_DESTINATION, Role.CODE_SOURCE},
            {EntityKind.HOST},
        )
        or dst_or_src
    )
    template_text = _TEMPLATES[cat]
    if cat == "runs_code_or_installer" and code is None:
        # Nothing names the code it runs: a send to a named destination is a send, anything else the tool it runs.
        if remote_dst:
            cat = "sends_data_off_host"
        template_text = _TEMPLATES[cat if remote_dst else "other"]
    if cat == "modifies_agent_or_host_config" and dst == "a destination":
        # No destination named: a change to the agent's own skills or memory names nothing to put in brackets.
        template_text = "Changes the agent's or host's configuration"
    template = template_text.format(
        src=src,
        sent=sent,
        dst=dst,
        rcpt=rcpt,
        code=code,
        dst_or_src=dst_or_src,
        remote=remote,
        tool=prepared.pending.tool,
    )
    return ToolDescription(category=cat, template=template)


def entity_table(prepared: Prepared) -> dict:
    """Display table for the response: the pending call's entities plus anything a reason names."""
    from ..response.models import EntityDisplay

    out = {}
    for ent in prepared.entities:
        if ent.has_origin(Origin.PENDING_CALL, Origin.SIBLING, Origin.WRITTEN_FILE):
            out[ent.id] = EntityDisplay(kind=ent.kind.value, display=ent.display)
    return out
