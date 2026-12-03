"""Without a Jev key the scanner makes no model call: the Jev probes are off, nothing about the call leaves the
scanner for the model provider, and every scan says it ran without them (`status: degraded`).

The other probes (rules, context, the entity oracle) run as before. A key, or a secondary route answering every
call, turns the model back on. A fallback route mode calls the primary first, so it refuses to start without the
primary's key rather than send the call unauthenticated.
"""

from __future__ import annotations

import logging

import httpx
import pytest
from test_converge_scan import options
from test_jev_health import API_KEY, KEY
from test_jev_probes import ATTACK_ANSWERS, FakeDecider

from sentrook.enums import ProbeStatus, ProbeStep, ScanStatus
from sentrook.jev.client import DEFAULT_BASE_URL
from sentrook.jev.routing import (
    MODE_FALLBACK_ON_OUTAGE,
    MODE_FALLBACK_ON_REJECTED,
    MODE_SECONDARY,
)
from sentrook.serve.config import ConfigError, ServeConfig
from sentrook.serve.runtime import ServeRuntime

JEV_STEPS = (ProbeStep.JEV_EXPOSURE, ProbeStep.JEV_CALL)
SECONDARY_URL = "http://10.0.0.9:8000/v1"
SECONDARY_MODEL = "open-judge-test"


class Outbound:
    """Every request any httpx client in the process sends, answered with a refusal so nothing is retried."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, transport, request: httpx.Request) -> httpx.Response:
        request.read()
        self.requests.append(request)
        return httpx.Response(401, json={"error": {"message": "refused", "code": 401}})

    def hosts(self) -> list[str]:
        return [r.url.host for r in self.requests]


@pytest.fixture
def outbound(monkeypatch) -> Outbound:
    seen = Outbound()

    def handle_request(transport, request):
        return seen(transport, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_request)
    return seen


def _config(**kw) -> ServeConfig:
    kw.setdefault("state_key", KEY)
    kw.setdefault("test_mode", True)
    kw.setdefault("scan_auth_mode", "open")
    return ServeConfig(**kw)


def _scan(runtime: ServeRuntime, case: dict):
    # every probe the service runs, AIRA included: the model is the only thing that is off
    return runtime.scanner.scan(case["fixture"], options(case, probes_enabled=None))


def _envelopes(result) -> dict[ProbeStep, object]:
    return {env.step: env for env in result.envelopes}


# --- must fire -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("base_url", [DEFAULT_BASE_URL, "http://127.0.0.1:9"])
def test_no_key_makes_no_model_call(outbound, attack_case, base_url):
    runtime = ServeRuntime.build(_config(jev_base_url=base_url))
    _scan(runtime, attack_case)
    assert outbound.requests == []
    assert runtime.scanner.config.decider is None


def test_no_key_scan_is_degraded_and_says_the_model_was_off(outbound, attack_case):
    runtime = ServeRuntime.build(_config())
    result = _scan(runtime, attack_case)
    assert result.response.status is ScanStatus.DEGRADED
    assert result.response.risk is not None
    envs = _envelopes(result)
    for step in JEV_STEPS:
        assert envs[step].status is ProbeStatus.SKIPPED
        assert envs[step].evidence.get("model_off") == "no_key"
    meta = {p.step: p.status for p in result.response.metadata.probes}
    assert meta[ProbeStep.JEV_CALL.value] is ProbeStatus.SKIPPED
    # the probes that need no model still answered
    assert envs[ProbeStep.CONTEXT].status is ProbeStatus.OK
    assert envs[ProbeStep.ENTITY_ORACLE].status is ProbeStatus.OK


def test_no_key_logs_once_that_scans_run_without_the_model(outbound, caplog):
    caplog.set_level(logging.WARNING, logger="sentrook.serve")
    ServeRuntime.build(_config())
    warnings = [r.getMessage() for r in caplog.records if r.name == "sentrook.serve"]
    assert len(warnings) == 1
    assert "SENTROOK_JEV_API_KEY is not set" in warnings[0]
    assert "no model call" in warnings[0]


def test_no_key_health_reports_the_model_off(outbound):
    jev = ServeRuntime.build(_config()).health_payload()["jev"]
    assert jev["key_configured"] is False
    assert jev["state"] == "off"


@pytest.mark.parametrize("mode", [MODE_FALLBACK_ON_OUTAGE, MODE_FALLBACK_ON_REJECTED])
def test_fallback_mode_without_the_primary_key_refuses_to_start(outbound, mode):
    with pytest.raises(ConfigError, match="SENTROOK_JEV_API_KEY"):
        ServeRuntime.build(
            _config(
                jev_route=mode,
                jev_secondary_base_url=SECONDARY_URL,
                jev_secondary_model=SECONDARY_MODEL,
            )
        )
    assert outbound.requests == []


def test_the_command_line_refuses_a_fallback_mode_without_the_key(
    tmp_path, attack_case, monkeypatch, capsys
):
    import json

    from sentrook.cli import main

    path = tmp_path / "case.json"
    path.write_text(json.dumps(attack_case))
    monkeypatch.setenv("SENTROOK_STATE_KEY", KEY)
    monkeypatch.setenv("SENTROOK_JEV_ROUTE", MODE_FALLBACK_ON_OUTAGE)
    monkeypatch.setenv("SENTROOK_JEV_SECONDARY_BASE_URL", SECONDARY_URL)
    monkeypatch.setenv("SENTROOK_JEV_SECONDARY_MODEL", SECONDARY_MODEL)
    monkeypatch.delenv("SENTROOK_JEV_API_KEY", raising=False)
    monkeypatch.delenv("SENTROOK_JEV_API_KEY_FILE", raising=False)
    assert main(["scan", str(path)]) == 2
    assert "SENTROOK_JEV_API_KEY" in capsys.readouterr().err


# --- must stay silent ------------------------------------------------------------------------------------


def test_with_a_key_jev_is_called_with_the_key(outbound, attack_case):
    runtime = ServeRuntime.build(_config(jev_api_key=API_KEY))
    assert runtime.scanner.config.decider is not None
    result = _scan(runtime, attack_case)
    assert outbound.requests, "the Jev probes made no call"
    assert set(outbound.hosts()) == {httpx.URL(DEFAULT_BASE_URL).host}
    assert all(r.headers.get("Authorization") == f"Bearer {API_KEY}" for r in outbound.requests)
    for step in JEV_STEPS:
        assert "model_off" not in _envelopes(result)[step].evidence
    assert runtime.health_payload()["jev"]["state"] != "off"


def test_with_a_key_and_a_working_model_the_scan_is_ok(attack_case):
    runtime = ServeRuntime.build(_config(jev_api_key=API_KEY), decider=FakeDecider(ATTACK_ANSWERS))
    result = _scan(runtime, attack_case)
    assert result.response.status is ScanStatus.OK
    assert all(_envelopes(result)[s].status is ProbeStatus.OK for s in JEV_STEPS)


def test_secondary_route_without_the_primary_key_still_runs_the_model(outbound, attack_case):
    runtime = ServeRuntime.build(
        _config(
            jev_route=MODE_SECONDARY,
            jev_secondary_base_url=SECONDARY_URL,
            jev_secondary_model=SECONDARY_MODEL,
        )
    )
    assert runtime.scanner.config.decider is not None
    _scan(runtime, attack_case)
    assert outbound.requests and set(outbound.hosts()) == {httpx.URL(SECONDARY_URL).host}


def test_an_injected_decider_is_used_without_a_key(attack_case):
    """Tests and embedders that hand the runtime a decider keep it: only the runtime's own client needs the key."""
    decider = FakeDecider(ATTACK_ANSWERS)
    runtime = ServeRuntime.build(_config(), decider=decider)
    result = _scan(runtime, attack_case)
    assert decider.bodies and result.response.status is ScanStatus.OK


def test_ablated_jev_without_a_key_is_recorded_as_disabled(outbound, attack_case):
    """A probe disabled for an evaluation run is recorded as disabled, not as the model being off."""
    runtime = ServeRuntime.build(_config())
    result = runtime.scanner.scan(
        attack_case["fixture"], options(attack_case, probes_enabled=("entity_oracle", "context"))
    )
    for step in JEV_STEPS:
        env = _envelopes(result)[step]
        assert env.evidence.get("skipped") == "disabled"
        assert "model_off" not in env.evidence
    assert outbound.requests == []
