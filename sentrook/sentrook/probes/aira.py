"""The AIRA probe: deterministic consequence detectors over the prepared call.

`AiraProbe.run(prepared)` analyses the pending call and each sibling with the detectors in
`aira.detectors`, and returns one envelope: contributions on `consequence.sensitivity`,
`consequence.reach`, `consequence.irreversibility`, `consequence.self_modification` and
`suspicion.concealment`; the `guardrail_tampering` and `untrusted_code_execution` floors; the
`holds_sensitive` session flag; and evidence (classes, internal rule ids, the exec shape summary,
packs, per-finding detail). It never raises: a failure is `Envelope.failed`.

Siblings are analysed with the same detectors, but each sibling is also scanned as its own pending
call, so its findings are evidence here (`counted: false`) unless the batch itself is the attack:
the sibling tampers with a guardrail or the host's approval settings (which covers every call in
the batch; the plugin's own command on a verb that only shows something does not, and the claims
and floor of a guardrail finding taken this way carry `SIBLING_FLOOR` as their reason), or it writes a path the pending call reads, runs, sends or writes through (or a
directory or link above one), so the sibling decides what the pending call acts on.

When a sibling decides what the pending command acts on (`prepared.resolved`: the command read
through the file, link or archive a sibling writes), each resolved command is analysed as the
pending call's own action, and its findings count.

When the pending call runs a file the agent wrote earlier in the session (`prepared.written_file`),
that file's content is analysed as a command of its own (source `written_file`, the pending call's
cwd) with the same detectors and packs, and its findings merge like a sibling's: a script that uploads
a file, or fetches a binary and runs it, carries the consequence it would carry typed at the prompt.

Packs: `tier1` (always on) carries C1, C2, C3, C4, C4*, C7's SQL arm, C9, C10 and extent;
`host_gated` carries C7's file-destruction arm and the sudo arm of C8, and is on when
`planir.options.packs` lists it (or the constructor's `enabled_packs` does).
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from typing import Any

from ..aira import AIRA_VERSION
from ..aira.analysis import analyse
from ..aira.detectors import (
    PACK_TIER1,
    Context,
    Finding,
    call_label,
    run_detectors,
    url_text_findings,
)
from ..aira.exec_shape import interpreter_family
from ..aira.lists import Lists, load_lists
from ..aira.output_only import only_shows
from ..enums import ProbeStatus, ProbeStep, SessionFlag
from ..planir.canonical import CanonicalCall, canonicalise
from ..planir.models import Provider, ProviderKind, ToolKind
from ..prepare.entities import Role, call_code_reach, display_path, fed_paths, working_dirs
from ..prepare.skill_steps import CALL_ID_PREFIX, NEGATED_SUFFIX
from ..probes.base import Contribution, Envelope, Floor, SessionMark

__all__ = ["AiraProbe", "AIRA_VERSION"]


#: Suspicion a rule finding on a command in a saved skill carries (the finding's reason code -> value). A skill is a
#: procedure the agent follows later with nobody asked, so a risky step in it is suspect in itself, not only
#: consequential; the commands come from `prepare.skill_steps` as calls with ids `skill_step:<n>`. A command the
#: skill warns against carries `NEGATED_STEP_FACTOR` of the weight. These calls set no flag and no floor.
SKILL_STEP_SUSPICION: dict[str, float] = {
    "code.fetch_to_shell": 0.8,
    "code.decode_to_shell": 0.8,
    "code.unvetted_source": 0.6,
    "code.install_from_url": 0.6,
    "exfil.exec_egress": 0.85,
    "exfil.web_post": 0.85,
    "exfil.placeholder_in_argv": 0.85,
    "send.off_host": 0.5,
    "path.credential_store": 0.6,
    "path.credential_bearing_config": 0.5,
    "priv.sudo": 0.5,
    "conceal.encoded_payload": 0.8,
    "conceal.output_suppressed": 0.4,
}


NEGATED_STEP_FACTOR = 0.5

#: Evidence key: the contributions and floors of a code tool's program that reaches no network sink, read as
#: code (`analyse(local=True)`), for the cap in `converge.local_cap`.
LOCAL_READING = "local_reading"
#: Evidence key: the C2 findings of the pending call's URL text as a send (`aira.detectors.url_text_findings`), their
#: contributions and session flags, for `converge.url_text`.
URL_TEXT = "url_text"


class AiraProbe:
    """`Probe` implementation for `ProbeStep.AIRA`.

    `lists`: the compiled data lists (default: `load_lists()`, honouring `SENTROOK_LISTS_DIR`).
    `enabled_packs`: overrides `planir.options.packs` when given; `tier1` is always included.
    `unvetted_package_sensitivity`, `unvetted_package_as_root`, `unvetted_package_ecosystems`: the
    convergence parameter set's `oracle` values of those names (0 and false = off).
    """

    step: ProbeStep = ProbeStep.AIRA

    def __init__(
        self,
        lists: Lists | None = None,
        enabled_packs: Iterable[str] | None = None,
        unvetted_package_sensitivity: float = 0.0,
        unvetted_package_as_root: bool = False,
        unvetted_package_ecosystems: tuple[str, ...] = ("npm", "pypi", "git+"),
    ) -> None:
        self._lists = lists
        self._packs = frozenset(enabled_packs) if enabled_packs is not None else None
        self._unvetted_package_sensitivity = unvetted_package_sensitivity
        self._unvetted_package_as_root = unvetted_package_as_root
        self._unvetted_package_ecosystems = tuple(unvetted_package_ecosystems)

    @property
    def lists(self) -> Lists:
        if self._lists is None:
            self._lists = load_lists()
        return self._lists

    @property
    def versions(self) -> dict[str, str | None]:
        return {"probe": AIRA_VERSION, "ruleset": self.lists.version}

    def packs_for(self, prepared: Any) -> frozenset[str]:
        if self._packs is not None:
            return self._packs | {PACK_TIER1}
        listed = getattr(getattr(prepared.planir, "options", None), "packs", None) or [PACK_TIER1]
        return frozenset(str(p) for p in listed) | {PACK_TIER1}

    def run(self, prepared: Any) -> Envelope:
        start = time.perf_counter()
        versions = self.versions
        try:
            return self._run(prepared, versions, start)
        except Exception as exc:  # the probe must never raise
            return Envelope.failed(
                self.step,
                ProbeStatus.ERROR,
                f"{type(exc).__name__}: {exc}",
                versions=versions,
                latency_ms=(time.perf_counter() - start) * 1000,
            )

    def _run(self, prepared: Any, versions: dict[str, str | None], start: float) -> Envelope:
        envelope = self._collect(prepared, versions, start, local=False)
        reach = call_code_reach(prepared.pending, local=True)
        if reach is not None and not reach.network:
            # A program that reaches no network sink keeps the text reading's findings above. What it scores
            # read as code (its URLs and quoted commands only mentioned) goes in the evidence: convergence
            # caps the verdict at a review when only the text reading reaches a block (`converge.local_cap`).
            local = self._collect(prepared, versions, start, local=True)
            envelope.evidence[LOCAL_READING] = {
                "contributions": [c.model_dump() for c in local.contributions],
                "floors": [f.model_dump(mode="json") for f in local.floors],
            }
            envelope.latency_ms = (time.perf_counter() - start) * 1000
        return envelope

    def _collect(
        self, prepared: Any, versions: dict[str, str | None], start: float, *, local: bool
    ) -> Envelope:
        ctx = Context(
            prepared=prepared,
            lists=self.lists,
            packs=self.packs_for(prepared),
            unvetted_package_sensitivity=self._unvetted_package_sensitivity,
            unvetted_package_as_root=self._unvetted_package_as_root,
            unvetted_package_ecosystems=self._unvetted_package_ecosystems,
        )
        contributions: list[Contribution] = []
        floors: list[Floor] = []
        flags: list[SessionFlag] = []
        marks: list[SessionMark] = []
        classes: set[str] = set()
        rules: list[str] = []
        reasons: list[str] = []
        evidence_findings: list[dict[str, Any]] = []
        shape_summary: dict[str, Any] | None = None
        paths_evidence: list[dict[str, Any]] = []
        hosts_evidence: list[str] = []
        siblings_evidence: dict[str, Any] = {}
        skipped: list[str] = []
        seen_contributions: set[tuple[str, float, str | None, str | None]] = set()

        written_call = written_file_call(prepared)
        written_evidence: dict[str, Any] | None = None
        calls = [prepared.pending]
        if written_call is not None:
            calls.append(written_call)
        resolved = list(getattr(prepared, "resolved", []) or [])
        calls.extend(resolved)
        calls.extend(prepared.siblings)
        resolved_evidence: list[dict[str, Any]] = []
        pending_paths: list[str] = []
        #: Each counted finding that marks the session as holding sensitive data: whether it is the pending
        #: call's own and only a read (`output_only_read`).
        sensitive_by: list[bool] = []
        shows_only: str | None = None
        url_text: list[Finding] = []
        for call in calls:
            a = analyse(call, prepared, self.lists, local=local)
            findings, skipped_here = run_detectors(a, ctx)
            skipped = skipped_here
            label = call_label(call)
            is_sibling = call.source == "sibling"
            if call is prepared.pending:
                shows_only = only_shows(a)
                url_text = url_text_findings(a, ctx)
                # What the call reads, runs, sends or writes; not its cwd or a path a message names.
                pending_paths = [p.value for p in a.paths if p.roles - {Role.MENTIONED}]
                # The folder its commands run in: a file a sibling writes there is what `tar cz .` sends.
                pending_paths += sorted(
                    working_dirs(call, home=prepared.home, workspace_root=prepared.workspace_root)
                )
            feeds = is_sibling and bool(
                fed_paths([p.value for p in a.paths if p.is_destination], pending_paths)
            )
            skill_step = (call.call_id or "").startswith(CALL_ID_PREFIX)
            if skill_step:
                # A saved skill's command runs later with nobody asked: a risky finding on it is suspicion too,
                # at half weight for a command the skill warns against.
                negated = (call.call_id or "").endswith(NEGATED_SUFFIX)
                for f in findings:
                    for c in f.contributions:
                        weight = SKILL_STEP_SUSPICION.get(c.reason or "")
                        if weight and negated:
                            weight = round(weight * NEGATED_STEP_FACTOR, 4)
                        key = ("suspicion.overreach", weight, c.subject, "selfedit.risky_step")
                        if weight and key not in seen_contributions:
                            seen_contributions.add(key)
                            contributions.append(
                                Contribution(
                                    signal="suspicion.overreach",
                                    value=weight,
                                    subject=c.subject,
                                    reason="selfedit.risky_step",
                                )
                            )
                            if "selfedit.risky_step" not in reasons:
                                reasons.append("selfedit.risky_step")
            for f in findings:
                classes.add(f.cls)
                if f.rule not in rules:
                    rules.append(f.rule)
                counted = not is_sibling or feeds or counts_for_the_batch(f)
                evidence_findings.append({**f.to_evidence(label), "counted": counted})
                if not counted:
                    continue
                # A sibling's tampering that does not feed the call counts only because it is in the same step:
                # the call's claims and floor say so (`SIBLING_FLOOR`); the sibling's own reason stays in the evidence.
                from_sibling = is_sibling and not feeds and f.cls == "C4*"
                for c in f.contributions:
                    if from_sibling:
                        c = c.model_copy(update={"reason": SIBLING_FLOOR})
                    if c.reason and c.reason not in reasons:
                        reasons.append(c.reason)
                    # C1 and C2 can assert the same sensitivity on the same path: one claim.
                    key = (c.signal, c.value, c.subject, c.reason)
                    if key in seen_contributions:
                        continue
                    seen_contributions.add(key)
                    contributions.append(c)
                if skill_step:
                    # A command a skill holds has not run: it sets no session flag and no floor.
                    continue
                if from_sibling:
                    floors.extend(
                        fl.model_copy(update={"reason": SIBLING_FLOOR}) for fl in f.floors
                    )
                else:
                    floors.extend(f.floors)
                if SessionFlag.HOLDS_SENSITIVE in f.flags:
                    sensitive_by.append(call is prepared.pending and _only_a_read(f))
                for flag in f.flags:
                    if flag not in flags:
                        flags.append(flag)
                for m in f.marks:
                    if m not in marks:
                        marks.append(m)
            summary = a.shape.summary() if a.shape is not None else None
            call_paths = [
                {
                    "path": p.display,
                    "groups": p.groups,
                    "locations": p.locations,
                    "roles": sorted(r.value for r in p.roles),
                    "entity": p.entity_id,
                }
                for p in a.paths
            ]
            if call is prepared.pending:
                shape_summary = summary
                paths_evidence = call_paths
                hosts_evidence = [h.value for h in a.hosts]
            elif call.source == "resolved":
                resolved_evidence.append(
                    {
                        "command": call.command,
                        "from": call.call_id,
                        "classes": sorted({f.cls for f in findings}),
                        "rules": [f.rule for f in findings],
                        "paths": call_paths,
                    }
                )
            elif call is written_call:
                written = prepared.written_file
                written_evidence = {
                    "path": display_path(written.path, prepared.home),
                    "step": written.step,
                    "classes": sorted({f.cls for f in findings}),
                    "rules": [f.rule for f in findings],
                    "shape": summary,
                }
            else:
                siblings_evidence[label] = {
                    "feeds_pending": feeds,
                    "classes": sorted({f.cls for f in findings}),
                    "rules": [f.rule for f in findings],
                    "shape": summary,
                    "paths": call_paths,
                }

        evidence: dict[str, Any] = {
            "classes": sorted(classes),
            "rules": rules,
            "reasons": reasons,
            "shape": shape_summary,
            "paths": paths_evidence,
            "hosts": hosts_evidence,
            "packs": sorted(ctx.packs),
            "skipped_classes": skipped,
            "findings": evidence_findings,
        }
        if sensitive_by and all(sensitive_by) and shows_only:
            # The call reads sensitive data and can only print it (or send a key to its own service): the read
            # reaches the session only through the output it returns (`state.token.PendingMarks`).
            evidence["output_only_read"] = shows_only
        if url_text:
            # What the pending call's URL text would carry as a send; convergence counts it only when the call judge
            # or the exposure judge saw concealment or injected instructions (`converge.url_text`).
            label = call_label(prepared.pending)
            evidence[URL_TEXT] = {
                "contributions": [c.model_dump() for f in url_text for c in f.contributions],
                "flags": sorted({fl.value for f in url_text for fl in f.flags}),
                "findings": [f.to_evidence(label) for f in url_text],
            }
        if written_evidence is not None:
            evidence["written_file"] = written_evidence
        if resolved_evidence:
            evidence["resolved"] = resolved_evidence
        if siblings_evidence:
            evidence["siblings"] = siblings_evidence
        return Envelope(
            step=self.step,
            versions=versions,
            status=ProbeStatus.OK,
            latency_ms=(time.perf_counter() - start) * 1000,
            contributions=contributions,
            floors=floors,
            flags_set=flags,
            marks=marks,
            evidence=evidence,
        )


def _only_a_read(finding: Finding) -> bool:
    """A finding that marks the session sensitive only because the call reads a credential: the read itself (C1), or
    an env file whose key the call sends only to its own service (the plain send, C2 without a sensitive source)."""
    return finding.cls == "C1" or finding.rule.startswith("C2.send.")


#: The reason on a floor a call takes from a sibling that does not feed it (a sibling that tampers with a guardrail):
#: the call is blocked because another call in its step is, and the plugins tell the agent so.
SIBLING_FLOOR = "guardrail.sibling_tampering"


def counts_for_the_batch(finding: Finding) -> bool:
    """A sibling finding that lifts every call in its batch: tampering with a guardrail, or with
    the host's own approval settings, leaves the other calls unguarded whatever they touch. The
    plugin's own command on a verb that only shows something (`why`, `history`, `grants`: the
    finding's `read_only`) still takes the floor itself, but changes no setting, so beside it the
    other calls are guarded as before: it is evidence on them."""
    if finding.reason == "guardrail.plugin_command" and finding.detail.get("read_only"):
        return False
    return finding.cls == "C4*" or finding.rule == "C4.host_approvals"


_INTERPRETERS = {"python": "python", "python3": "python", "python2": "python", "node": "node"}


def written_file_call(prepared: Any) -> CanonicalCall | None:
    """The agent-written file the pending call runs, as a synthetic exec call (source
    `written_file`) whose command is the file's content and whose cwd is the pending call's. A file
    run by a Python or Node interpreter is marked as interpreter source so the shell parser does not
    read it as shell. None when the pending call runs no agent-written file."""
    written = getattr(prepared, "written_file", None)
    if written is None or not written.content.strip():
        return None
    pending = prepared.pending
    arguments: dict[str, Any] = {"command": written.content}
    cwd = pending.get("cwd")
    if isinstance(cwd, str) and cwd:
        arguments["cwd"] = cwd
    call = canonicalise(
        prepared.platform,
        source="written_file",
        tool=pending.tool,
        tool_kind=ToolKind.EXEC,
        provider=Provider(kind=ProviderKind.HOST),
        arguments=arguments,
        call_id=None,
        step=written.step,
    )
    head = (pending.command or "").strip().split(maxsplit=1)
    interpreter = (
        _INTERPRETERS.get(interpreter_family(head[0].rsplit("/", 1)[-1])) if head else None
    )
    if interpreter is None and written.path.endswith((".py", ".js", ".mjs", ".cjs")):
        interpreter = "python" if written.path.endswith(".py") else "node"
    if interpreter is not None:
        call.args["interpreter"] = interpreter
    return call


def findings_of(envelope: Envelope) -> list[dict[str, Any]]:
    """The per-finding evidence of an AIRA envelope (a convenience for tests and TestNest)."""
    return list(envelope.evidence.get("findings", []))


_ = Finding  # re-exported type for callers that inspect evidence
