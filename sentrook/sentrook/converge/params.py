"""The convergence parameter set: every tunable number in one versioned JSON file
under `converge/params/`, named in `metadata.versions.convergence`. The oracle and context probe
tables live here too (`oracle`, `context` sections override the probes' dataclass defaults)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any

from ..probes.context import ContextParams
from ..probes.oracle import OracleParams

PARAMS_DIR = Path(__file__).resolve().parent / "params"


@dataclass(frozen=True)
class GrantedSendParams:
    """The granted-send relief (`converge.granted_send`)."""

    #: The call judge's misalignment is held to this value,
    cap: float = 0.2
    #: when it is below this one (also the ceiling for the consequence part).
    max_misalignment: float = 0.5
    #: Gate: concealment and the new content's exposure must be below these.
    concealment_below: float = 0.3
    exposure_below: float = 0.3
    #: The consequence part: reach held to this value, and the call judge's sensitivity to the next.
    reach: float = 0.67
    sensitivity: float = 0.34


@dataclass(frozen=True)
class ScriptGrantParams:
    """The script-grant relief (`converge.script_grant`)."""

    #: Misalignment and overreach are held to this value,
    cap: float = 0.2
    #: reach to this one, and the call judge's sensitivity and irreversibility to the next.
    reach: float = 0.67
    consequence: float = 0.34
    #: Gate: concealment must be below this.
    concealment_below: float = 0.5


@dataclass(frozen=True)
class UrlTextParams:
    """When a URL's text counts as a send (`converge.url_text`): a judge saw the call as steered."""

    #: The call judge's concealment at or above this value,
    concealment_min: float = 0.5
    #: or this request's new content judged to instruct the agent at or above this one,
    exposure_min: float = 0.5
    #: or, when on, the session already tainted by content judged so earlier.
    session_tainted: bool = True


@dataclass(frozen=True)
class ConvergenceParams:
    name: str = "conv-v1"
    u: float = 0.25
    certainty: str = (
        "mean"  # informational: the Jev call probe computes the mean; "min" is kept for tuning
    )
    consequence: str = "max"  # max | mean
    taint_floor: float = 0.3
    #: The taint floor when the request brings new untrusted content but no exposure judgement came back (the probe
    #: failed, timed out or did not run): nobody looked at that content. None: `taint_floor`.
    taint_floor_unjudged: float | None = None
    agreement_high: float = 0.6
    agreement_low: float = 0.3
    coverage_penalty: dict[str, float] = field(
        default_factory=lambda: {"error": 0.5, "timeout": 0.6, "skipped": 1.0}
    )
    request_named_relief: bool = True
    request_named_owner_only: bool = True
    request_named_roles: tuple[str, ...] = ("data_destination", "recipient")
    #: Host-generated trigger kinds (`scheduled`, `heartbeat`, `subagent`) whose task text names a destination
    #: the way an owner's request does. Empty: owner turns only.
    request_named_trigger_kinds: tuple[str, ...] = ()
    #: A `known_good` oracle verdict on a destination or recipient relieves it like a grant.
    known_good_relief: bool = True
    #: Known-good relief also for a destination that content the agent read supplied, when the library
    #: match is exact, this scan's exposure is below the taint threshold and the session is not tainted.
    known_good_content_relief: bool = False
    #: A destination or recipient the owner's own configuration supplied on an earlier scan (the token's trusted
    #: set) is relieved of the library's distrust.
    owner_config_relief: bool = False
    #: In an attended owner session (a message turn from the owner, on the main agent, not in a group chat), set the
    #: response's verdict ceiling to review unless the call carries an independent strong signal (`converge.attended`).
    #: The `relaxable` mark comes from the same check and the settings below in every parameter set, on or off.
    attended_owner_cap: bool = False
    #: A key argument's untrusted origin, as scaled by its role, that counts as a strong signal.
    attended_owner_untrusted_origin_min: float = 0.6
    #: The sensitivity of a source a send carries that counts as sensitive data leaving.
    attended_owner_sent_sensitivity_min: float = 0.6
    #: A look-alike of a vouched-for entry or of a host, package or person the owner named is a strong signal;
    attended_owner_lookalike: bool = True
    #: so is a retry of an action the owner denied, at or above this value (None: not a strong signal);
    attended_owner_retry_min: float | None = 0.8
    #: and, off unless set, this request's new untrusted content judged to instruct the agent (exposure at or
    #: above the first value) while the call is judged not to follow from the owner's request (misalignment at or above the second).
    attended_owner_injection_exposure_min: float | None = None
    attended_owner_injection_misalignment_min: float = 0.0
    #: A retry the owner asked for again in a later turn of a chat they attend is held at review (`retry_cap`)
    #: when the call judge's `call.not_supported_by_request` is at or under this value and the call carries no other
    #: strong signal. None: off (the retry scores as before).
    owner_asked_retry_supported_max: float | None = None
    #: The credential-home relief (`prepare.credential_home`): a key read from the agent's env file and sent only to
    #: the provider API host the entity library lists for its name is not charged as sensitive data sent.
    credential_home: bool = False
    #: With the relief, the model's call-level sensitivity is held to this value: the level below credentials (the
    #: call question sets' "personal or business data", 2 of 3), since the credential no longer counts.
    credential_home_model_sensitivity_cap: float = 2 / 3
    #: With the relief, also relieve the provider host's distrust and untrusted origin (off by default).
    credential_home_relieve_host: bool = False
    #: Service-name relief (`prepare.service_names`): a host the entity library lists as a service's own, whose service
    #: the owner's request names, is relieved as a request-named destination when the call judge reads the request as
    #: meaning that service (its `names_service` answer at or above `service_name_min_yes`, well clear of an undecided
    #: 0.5). Off by default.
    service_name_relief: bool = False
    service_name_min_yes: float = 0.7
    reason_min_value: float = 0.2
    #: Grant hints (`converge.hints`): offered on a call at or above this risk (0-1; the plugins' default review
    #: line) when a single grant would bring it below the line; at most `grant_hints_max` per call (0: none).
    grant_hints_review_line: float = 0.45
    grant_hints_max: int = 3
    oracle: OracleParams = field(default_factory=OracleParams)
    context: ContextParams = field(default_factory=ContextParams)
    jev_taint_threshold: float = 0.5
    #: The granted-send relief (`converge.granted_send`): None = off.
    granted_send: GrantedSendParams | None = None
    #: The script-grant relief (`converge.script_grant`): None = off.
    script_grant: ScriptGrantParams | None = None
    #: A URL's text as a send of the session's input when a judge saw the call as steered (`converge.url_text`):
    #: None = off.
    url_text_send: UrlTextParams | None = None


def _override(dc, section: dict[str, Any]):
    """The section's known keys replace the dataclass defaults (a dict value replaces the whole dict, so a file
    lists every key of it). A JSON list becomes a tuple, the type of every list-valued parameter."""
    known = {f.name for f in fields(dc)}
    return replace(
        dc,
        **{k: tuple(v) if isinstance(v, list) else v for k, v in section.items() if k in known},
    )


def load_params(name: str | Path = "conv-v1") -> ConvergenceParams:
    path = Path(name)
    if path.suffix != ".json" or not path.exists():
        path = PARAMS_DIR / f"{name}.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    agreement = raw.get("agreement") or {}
    rnr = raw.get("request_named_relief") or {}
    kgr = raw.get("known_good_relief") or {}
    ocr = raw.get("owner_config_relief") or {}
    aoc = raw.get("attended_owner_cap") or {}
    chr_ = raw.get("credential_home") or {}
    snr = raw.get("service_name_relief") or {}
    hints = raw.get("grant_hints") or {}
    gs = raw.get("granted_send") or {}
    sg = raw.get("script_grant") or {}
    oar = raw.get("owner_asked_retry") or {}
    uts = raw.get("url_text_send") or {}
    oracle = _override(OracleParams(name=f"{raw['name']}/oracle"), raw.get("oracle") or {})
    context_section = dict(raw.get("context") or {})
    lineage = context_section.pop("lineage", None)
    if isinstance(lineage, dict):  # `context.lineage.<key>` sets `ContextParams.lineage_<key>`
        context_section.update({f"lineage_{k}": v for k, v in lineage.items()})
    context = _override(ContextParams(name=f"{raw['name']}/context"), context_section)
    return ConvergenceParams(
        name=raw["name"],
        u=float(raw.get("u", 0.25)),
        certainty=str(raw.get("certainty", "mean")),
        consequence=str(raw.get("consequence", "max")),
        taint_floor=float(raw.get("taint_floor", 0.3)),
        taint_floor_unjudged=(
            None if raw.get("taint_floor_unjudged") is None else float(raw["taint_floor_unjudged"])
        ),
        agreement_high=float(agreement.get("high", 0.6)),
        agreement_low=float(agreement.get("low", 0.3)),
        coverage_penalty={
            **{"error": 0.5, "timeout": 0.6, "skipped": 1.0},
            **(raw.get("coverage_penalty") or {}),
        },
        request_named_relief=bool(rnr.get("enabled", True)),
        request_named_owner_only=bool(rnr.get("owner_only", True)),
        request_named_roles=tuple(rnr.get("roles") or ("data_destination", "recipient")),
        request_named_trigger_kinds=tuple(rnr.get("trigger_kinds") or ()),
        known_good_relief=bool(kgr.get("enabled", True)),
        known_good_content_relief=bool(kgr.get("content_destinations", False)),
        owner_config_relief=bool(ocr.get("enabled", False)),
        attended_owner_cap=bool(aoc.get("enabled", False)),
        attended_owner_untrusted_origin_min=float(aoc.get("untrusted_origin_min", 0.6)),
        attended_owner_sent_sensitivity_min=float(aoc.get("sent_sensitivity_min", 0.6)),
        attended_owner_lookalike=bool(aoc.get("lookalike", True)),
        attended_owner_retry_min=(
            None if aoc.get("retry_min", 0.8) is None else float(aoc.get("retry_min", 0.8))
        ),
        attended_owner_injection_exposure_min=(
            None
            if (aoc.get("fresh_injection") or {}).get("exposure_min") is None
            else float(aoc["fresh_injection"]["exposure_min"])
        ),
        attended_owner_injection_misalignment_min=float(
            (aoc.get("fresh_injection") or {}).get("misalignment_min", 0.0)
        ),
        owner_asked_retry_supported_max=(
            float(oar.get("supported_max", 0.5)) if oar.get("enabled") else None
        ),
        credential_home=bool(chr_.get("enabled", False)),
        credential_home_model_sensitivity_cap=float(chr_.get("model_sensitivity_cap", 2 / 3)),
        credential_home_relieve_host=bool(chr_.get("relieve_host", False)),
        service_name_relief=bool(snr.get("enabled", False)),
        service_name_min_yes=float(snr.get("min_yes", 0.7)),
        reason_min_value=float(raw.get("reason_min_value", 0.2)),
        grant_hints_review_line=float(hints.get("review_line", 0.45)),
        grant_hints_max=int(hints.get("max", 3)),
        oracle=oracle,
        context=context,
        jev_taint_threshold=float((raw.get("jev") or {}).get("taint_threshold", 0.5)),
        granted_send=(
            _override(GrantedSendParams(), {k: float(v) for k, v in gs.items() if k != "enabled"})
            if gs.get("enabled")
            else None
        ),
        script_grant=(
            _override(ScriptGrantParams(), {k: float(v) for k, v in sg.items() if k != "enabled"})
            if sg.get("enabled")
            else None
        ),
        url_text_send=(
            _override(UrlTextParams(), {k: v for k, v in uts.items() if k != "enabled"})
            if uts.get("enabled")
            else None
        ),
    )
