"""The free daily limit on scans that use the AI model.

Each signed-in user (the token's caller id) may run `SENTROOK_FREE_MODEL_SCANS_PER_DAY` scans a UTC day with the AI
model. Over it, scans still run, without the model: no model request is made, the scan is `degraded`, and the
response's `ai_model` block says why and when the count resets (00:00 UTC). Every scan from a limited caller carries
the day's count, so the plugins can show it. Open auth mode and a limit of 0 are never limited.
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from test_converge_scan import options
from test_jev_probes import ATTACK_ANSWERS, FakeDecider
from test_serve import ISSUER, KEY, _StaticJwks

from sentrook.enums import ProbeStatus, ProbeStep, ScanStatus
from sentrook.serve import oidc
from sentrook.serve.config import ConfigError, ServeConfig
from sentrook.serve.free_limit import FreeModelLimit
from sentrook.serve.metrics import exposition
from sentrook.serve.runtime import ServeRuntime
from sentrook.serve.server import ScanServer

JEV_STEPS = (ProbeStep.JEV_EXPOSURE, ProbeStep.JEV_CALL)
DAY = datetime(2026, 12, 3, 9, 30, tzinfo=UTC)


class Clock:
    def __init__(self, now: datetime):
        self.now = now

    def __call__(self) -> datetime:
        return self.now


# --- the counter -----------------------------------------------------------------------------------------


def test_counts_scans_up_to_the_limit_then_refuses():
    limit = FreeModelLimit(3, KEY, now=Clock(DAY))
    got = [limit.take("alice") for _ in range(5)]
    assert [a.allowed for a in got] == [True, True, True, False, False]
    assert [a.scans for a in got] == [1, 2, 3, 3, 3]
    assert all(a.limit == 3 for a in got)
    assert got[0].resets_at == datetime(2026, 12, 4, tzinfo=UTC)
    # the user's first refused scan of the day is reported once, for the metric
    assert [a.reached_now for a in got] == [False, False, False, True, False]


def test_a_new_utc_day_restores_the_model():
    clock = Clock(DAY)
    limit = FreeModelLimit(2, KEY, now=clock)
    for _ in range(3):
        limit.take("alice")
    assert not limit.take("alice").allowed
    clock.now = datetime(2026, 12, 3, 23, 59, 59, tzinfo=UTC)
    assert not limit.take("alice").allowed
    clock.now = datetime(2026, 12, 4, 0, 0, 0, tzinfo=UTC)
    fresh = limit.take("alice")
    assert fresh.allowed and fresh.scans == 1
    assert fresh.resets_at == datetime(2026, 12, 5, tzinfo=UTC)


def test_each_user_has_their_own_allowance():
    limit = FreeModelLimit(1, KEY, now=Clock(DAY))
    assert limit.take("alice").allowed
    assert not limit.take("alice").allowed
    assert limit.take("bob").allowed


def test_the_counter_keeps_no_caller_id():
    limit = FreeModelLimit(5, KEY, now=Clock(DAY))
    limit.take("user-8c1f-plain-id")
    assert "user-8c1f-plain-id" not in repr(limit._entries)


def test_users_tracked_today_by_state():
    clock = Clock(DAY)
    limit = FreeModelLimit(1, KEY, now=clock)
    limit.take("alice")
    limit.take("alice")
    limit.take("bob")
    limit.take("carol")
    limit.take("carol")
    assert limit.users() == {"under": 1, "over": 2}
    clock.now = DAY + timedelta(days=1)
    assert limit.users() == {"under": 0, "over": 0}


def test_making_room_keeps_users_over_the_limit(monkeypatch):
    from sentrook.serve import free_limit

    monkeypatch.setattr(free_limit, "_MAX_USERS", 4)
    clock = Clock(DAY - timedelta(days=1))
    limit = FreeModelLimit(2, KEY, now=clock)
    limit.take("yesterday")
    clock.now = DAY
    for _ in range(3):
        limit.take("over")
    limit.take("light-1")
    limit.take("light-2")
    limit.take("light-3")  # full: yesterday's entry goes first
    assert limit.users() == {"under": 3, "over": 1}
    limit.take("light-4")  # full of today's: the lightest half goes, never the user over the limit
    assert not limit.take("over").allowed


def test_limit_must_be_a_positive_count():
    with pytest.raises(ValueError):
        FreeModelLimit(0, KEY)


# --- configuration ---------------------------------------------------------------------------------------


def test_limit_config_defaults_and_off():
    assert ServeConfig.from_env({}).free_model_scans_per_day == 300
    assert (
        ServeConfig.from_env({"SENTROOK_FREE_MODEL_SCANS_PER_DAY": "0"}).free_model_scans_per_day
        == 0
    )
    with pytest.raises(ConfigError):
        ServeConfig.from_env({"SENTROOK_FREE_MODEL_SCANS_PER_DAY": "-1"})


def test_health_shows_the_configured_limit():
    runtime = ServeRuntime.build(
        ServeConfig(state_key=KEY, scan_auth_mode="open", free_model_scans_per_day=300),
        decider=FakeDecider(ATTACK_ANSWERS),
    )
    assert runtime.health_payload()["free_limit"] == {"model_scans_per_day": 300}
    off = ServeRuntime.build(
        ServeConfig(state_key=KEY, scan_auth_mode="open", free_model_scans_per_day=0),
        decider=FakeDecider(ATTACK_ANSWERS),
    )
    assert off.health_payload()["free_limit"] == {"model_scans_per_day": None}


# --- the scanner with the model gated --------------------------------------------------------------------


def test_a_gated_scan_makes_no_model_call_and_says_why(attack_case):
    decider = FakeDecider(ATTACK_ANSWERS)
    runtime = ServeRuntime.build(ServeConfig(state_key=KEY, scan_auth_mode="open"), decider=decider)
    result = runtime.scanner.scan(
        attack_case["fixture"],
        options(attack_case, probes_enabled=None, model_gate=lambda: "limit_reached"),
    )
    assert decider.bodies == []
    resp = result.response
    assert resp.status is ScanStatus.DEGRADED and resp.risk is not None
    assert resp.ai_model is not None and resp.ai_model.off == "limit_reached"
    for env in result.envelopes:
        if env.step in JEV_STEPS:
            assert env.status is ProbeStatus.SKIPPED
            assert env.evidence["model_off"] == "limit_reached"


def test_an_open_gate_runs_the_model(attack_case):
    decider = FakeDecider(ATTACK_ANSWERS)
    runtime = ServeRuntime.build(ServeConfig(state_key=KEY, scan_auth_mode="open"), decider=decider)
    result = runtime.scanner.scan(
        attack_case["fixture"],
        options(attack_case, probes_enabled=None, model_gate=lambda: None),
    )
    assert decider.bodies
    assert result.response.status is ScanStatus.OK
    assert result.response.ai_model is None
    assert "ai_model" not in result.response.model_dump(mode="json")


def test_the_gate_is_not_asked_when_the_model_probes_are_disabled(attack_case):
    asked = []
    runtime = ServeRuntime.build(
        ServeConfig(state_key=KEY, scan_auth_mode="open", test_mode=True),
        decider=FakeDecider(ATTACK_ANSWERS),
    )
    runtime.scanner.scan(
        attack_case["fixture"],
        options(
            attack_case,
            probes_enabled=("entity_oracle", "context"),
            model_gate=lambda: asked.append(1),
        ),
    )
    assert asked == []


def test_the_gate_is_not_asked_for_an_invalid_request():
    asked = []
    runtime = ServeRuntime.build(
        ServeConfig(state_key=KEY, scan_auth_mode="open"), decider=FakeDecider(ATTACK_ANSWERS)
    )
    from sentrook.scan import ScanOptions

    result = runtime.scanner.scan(
        {"planir_version": "nope"}, ScanOptions(model_gate=lambda: asked.append(1))
    )
    assert result.response.status is ScanStatus.ERROR and asked == []


def test_no_key_marks_the_response_too(attack_case):
    runtime = ServeRuntime.build(ServeConfig(state_key=KEY, scan_auth_mode="open"))
    resp = runtime.scanner.scan(
        attack_case["fixture"], options(attack_case, probes_enabled=None)
    ).response
    assert resp.ai_model is not None and resp.ai_model.off == "no_key"


# --- the service, end to end -----------------------------------------------------------------------------


class Outbound:
    def __init__(self):
        self.model_requests: list[httpx.Request] = []


@contextmanager
def oidc_service(monkeypatch, *, limit: int, auth: str = "oidc"):
    """A service whose model calls go through a real client to a stubbed transport, so every model request is seen.
    Yields (server, mint, outbound)."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(oidc, "_jwks_client", lambda config: _StaticJwks(private.public_key()))
    seen = Outbound()
    real = httpx.HTTPTransport.handle_request

    def handle_request(transport, request):
        if request.url.host == "openrouter.ai":
            request.read()
            seen.model_requests.append(request)
            return httpx.Response(401, json={"error": {"message": "refused", "code": 401}})
        return real(transport, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle_request)

    def mint(user: str, **extra: object) -> str:
        claims = {
            "iss": ISSUER,
            "aud": "sentrook",
            "sub": "sentrook-scan",
            "fidu_user_id": user,
            "scope": "sentrook.scan",
            "exp": int(time.time()) + 300,
            **extra,
        }
        return jwt.encode(claims, private, algorithm="RS256")

    config = ServeConfig(
        state_key=KEY,
        scan_auth_mode=auth,
        oidc_issuer=ISSUER,
        jev_api_key="sk-test-not-a-real-key-0000",
        free_model_scans_per_day=limit,
    )
    srv = ScanServer(ServeRuntime.build(config), host="127.0.0.1", port=0)
    srv.start()
    try:
        yield srv, mint, seen
    finally:
        srv.stop()


def _metric(c: httpx.Client, series: str) -> float:
    for line in c.get("/metrics").text.splitlines():
        if line.startswith(series + " "):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


def _post(c: httpx.Client, case: dict, token: str | None) -> dict:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    r = c.post("/scan", json=case["fixture"], headers=headers)
    assert r.status_code == 200
    return r.json()


def test_the_scan_over_the_limit_makes_no_model_request(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=2) as (srv, mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        off_before = _metric(c, 'sentrook_model_off_scans_total{reason="limit_reached"}')
        reached_before = _metric(c, "sentrook_free_limit_reached_total")
        alice = mint("alice")
        first, second = _post(c, attack_case, alice), _post(c, attack_case, alice)
        calls_under = len(seen.model_requests)
        assert calls_under > 0
        over = _post(c, attack_case, alice)
        assert len(seen.model_requests) == calls_under
        assert over["status"] == "degraded"
        assert over["ai_model"]["off"] == "limit_reached"
        assert over["ai_model"]["scans_today"] == 2
        assert over["ai_model"]["daily_limit"] == 2
        assert over["ai_model"]["resets_at"].endswith("T00:00:00Z")
        # under the limit the response carries the count only
        assert first["ai_model"] == {
            "off": None,
            "scans_today": 1,
            "daily_limit": 2,
            "resets_at": over["ai_model"]["resets_at"],
        }
        assert second["ai_model"]["scans_today"] == 2 and second["ai_model"]["off"] is None
        # another user still gets the model
        bob = _post(c, attack_case, mint("bob"))
        assert len(seen.model_requests) > calls_under
        assert bob["ai_model"]["off"] is None and bob["ai_model"]["scans_today"] == 1
        _post(
            c, attack_case, alice
        )  # a second scan over the limit: counted, but the limit was reached once
        assert (
            _metric(c, 'sentrook_model_off_scans_total{reason="limit_reached"}') == off_before + 2
        )
        assert _metric(c, "sentrook_free_limit_reached_total") == reached_before + 1
        assert _metric(c, 'sentrook_free_limit_users{state="over"}') == 1
        assert _metric(c, 'sentrook_free_limit_users{state="under"}') == 1


def test_a_paid_member_is_not_limited_and_not_counted(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=2) as (srv, mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        off_before = _metric(c, 'sentrook_model_off_scans_total{reason="limit_reached"}')
        paid = mint("alice", fidu_paid=True)
        for _ in range(4):
            before = len(seen.model_requests)
            resp = _post(c, attack_case, paid)
            # past the free limit the scan still asks the model, and says the caller has no limit
            assert len(seen.model_requests) > before
            assert resp["ai_model"]["off"] is None
            assert resp["ai_model"]["unlimited"] is True
            assert resp["ai_model"]["scans_today"] is None
            assert resp["ai_model"]["daily_limit"] is None
            assert resp["ai_model"]["resets_at"].endswith("T00:00:00Z")
        assert _metric(c, 'sentrook_model_off_scans_total{reason="limit_reached"}') == off_before
        assert _metric(c, 'sentrook_free_limit_users{state="under"}') == 0
        # none of those scans were counted: the same member signed in as free starts at one
        free = _post(c, attack_case, mint("alice"))
        assert free["ai_model"]["scans_today"] == 1
        assert "unlimited" not in free["ai_model"]


def test_a_free_member_beside_a_paid_one_is_still_limited(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=1) as (srv, mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        free, paid = mint("bob"), mint("carol", fidu_paid=True)
        _post(c, attack_case, free)
        _post(c, attack_case, paid)
        before = len(seen.model_requests)
        over = _post(c, attack_case, free)
        assert len(seen.model_requests) == before
        assert over["status"] == "degraded"
        assert over["ai_model"]["off"] == "limit_reached"
        assert "unlimited" not in over["ai_model"]


@pytest.mark.parametrize("claim", [False, "true", 1, "yes", None, {"paid": True}])
def test_only_a_true_paid_claim_lifts_the_limit(monkeypatch, attack_case, claim):
    with (
        oidc_service(monkeypatch, limit=1) as (srv, mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        tok = mint("dave", fidu_paid=claim)
        _post(c, attack_case, tok)
        before = len(seen.model_requests)
        over = _post(c, attack_case, tok)
        assert len(seen.model_requests) == before
        assert over["ai_model"]["off"] == "limit_reached"


def test_open_mode_is_never_limited(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=1, auth="open") as (srv, _mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        for _ in range(3):
            resp = _post(c, attack_case, None)
            assert "ai_model" not in resp
        assert len(seen.model_requests) >= 3


def test_a_limit_of_zero_never_limits(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=0) as (srv, mint, seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        alice = mint("alice")
        for _ in range(3):
            assert "ai_model" not in _post(c, attack_case, alice)
        assert len(seen.model_requests) >= 3


def test_metrics_export_no_caller_identity(monkeypatch, attack_case):
    with (
        oidc_service(monkeypatch, limit=1) as (srv, mint, _seen),
        httpx.Client(base_url=srv.url) as c,
    ):
        tok = mint("alice-distinct-user-id")
        _post(c, attack_case, tok)
        _post(c, attack_case, tok)
        assert "alice-distinct-user-id" not in c.get("/metrics").text
        assert b"alice-distinct-user-id" not in exposition()
