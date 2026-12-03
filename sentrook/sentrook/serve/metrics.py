"""Prometheus metrics for the scan daemon. HTTP series reuse the FIDU gateway names so dashboards stay
consistent; business series are `sentrook_*`. No request content and no caller identity is exported."""

from __future__ import annotations

from typing import Any

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Gauge,
    Histogram,
    generate_latest,
)
from prometheus_client import Counter as PromCounter

from ..response.models import Response

CONTENT_TYPE = CONTENT_TYPE_LATEST
REGISTRY = CollectorRegistry(auto_describe=True)
# A Jev call may take 20 s; nginx gives a scan 35 s and the plugins 30 s.
_LATENCY_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 20, 25, 30, 35, 60)
_KNOWN_ENDPOINTS = frozenset({"/health", "/healthz", "/metrics", "/scan", "/testnest/scan"})

HTTP_REQUESTS = PromCounter(
    "http_requests_total",
    "Total number of HTTP requests",
    ["method", "endpoint", "status"],
    registry=REGISTRY,
)
HTTP_REQUEST_DURATION = Histogram(
    "http_request_duration_seconds",
    "HTTP request duration in seconds",
    ["method", "endpoint"],
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
SCAN_STATUS = PromCounter(
    "sentrook_scan_status_total", "Scan responses by status", ["status"], registry=REGISTRY
)
SCAN_ENFORCED = PromCounter(
    "sentrook_scan_enforced_total",
    "Scan responses with an enforced floor outcome",
    ["enforced"],
    registry=REGISTRY,
)
SCAN_RISK = Histogram(
    "sentrook_scan_risk",
    "Risk score distribution (0-100)",
    buckets=(5, 10, 20, 30, 40, 45, 50, 60, 70, 80, 90, 100),  # 45: the review line
    registry=REGISTRY,
)
PROBE_STATUS = PromCounter(
    "sentrook_probe_status_total", "Probe outcomes per scan", ["step", "status"], registry=REGISTRY
)
PROBE_LATENCY = Histogram(
    "sentrook_probe_latency_seconds",
    "Probe latency in seconds",
    ["step"],
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
JEV_FAILING = Gauge(
    "sentrook_jev_failing",
    "1 while Jev is failing as /healthz reports it (scans are degraded), else 0",
    registry=REGISTRY,
)
JEV_CONSECUTIVE_FAILURES = Gauge(
    "sentrook_jev_consecutive_failures",
    "Jev calls failed since the last success",
    registry=REGISTRY,
)
JEV_CALLS = PromCounter(
    "sentrook_jev_calls_total",
    "Jev calls by route (primary, secondary) and outcome: ok, provider_rejected (a 4xx other than 429: the key, "
    "credit or account was refused), rate_limited (429), outage (5xx, timeout, connection error), context_limit, "
    "invalid (not the typed answer asked for). One per call, after the route's own retries",
    ["route", "outcome"],
    registry=REGISTRY,
)
JEV_KEY_CONFIGURED = Gauge(
    "sentrook_jev_key_configured", "1 when a Jev API key is configured, else 0", registry=REGISTRY
)

MODEL_OFF_SCANS = PromCounter(
    "sentrook_model_off_scans_total",
    "Scans that ran without the AI model, so nothing was sent to the model provider, by reason: no_key (the "
    "service has no model key), limit_reached (the caller's free daily limit is used up)",
    ["reason"],
    registry=REGISTRY,
)
for _reason in ("no_key", "limit_reached"):
    MODEL_OFF_SCANS.labels(reason=_reason)
FREE_LIMIT_REACHED = PromCounter(
    "sentrook_free_limit_reached",
    "Users who used up their free daily limit of AI-model scans: one per user per UTC day, at their first scan over it",
    registry=REGISTRY,
)
FREE_LIMIT_USERS = Gauge(
    "sentrook_free_limit_users",
    "Users with AI-model scans this UTC day in this process, by state: over (a scan ran without the model because "
    "of the free daily limit) or under",
    ["state"],
    registry=REGISTRY,
)


def endpoint_label(path: str) -> str:
    return path if path in _KNOWN_ENDPOINTS else "other"


def record_http(method: str, endpoint: str, status: int, seconds: float) -> None:
    HTTP_REQUESTS.labels(method=method, endpoint=endpoint, status=str(status)).inc()
    HTTP_REQUEST_DURATION.labels(method=method, endpoint=endpoint).observe(max(0.0, seconds))


def record_scan(response: Response) -> None:
    SCAN_STATUS.labels(status=response.status.value).inc()
    if response.enforced is not None:
        SCAN_ENFORCED.labels(enforced=response.enforced.value).inc()
    if response.risk is not None:
        SCAN_RISK.observe(float(response.risk))
    if response.ai_model is not None and response.ai_model.off:
        MODEL_OFF_SCANS.labels(reason=response.ai_model.off).inc()
    for probe in response.metadata.probes:
        PROBE_STATUS.labels(step=probe.step, status=probe.status.value).inc()
        if probe.latency_ms is not None:
            PROBE_LATENCY.labels(step=probe.step).observe(probe.latency_ms / 1000.0)


def record_jev(snapshot: dict[str, Any], *, key_configured: bool) -> None:
    """Copy the Jev health snapshot into gauges; called on each scrape so they never go stale."""
    JEV_FAILING.set(1 if snapshot.get("state") == "failing" else 0)
    JEV_CONSECUTIVE_FAILURES.set(snapshot.get("consecutive_failures") or 0)
    JEV_KEY_CONFIGURED.set(1 if key_configured else 0)


def record_free_limit_reached() -> None:
    FREE_LIMIT_REACHED.inc()


def record_free_limit_users(users: dict[str, int] | None) -> None:
    """Copy the users tracked today into the gauge; called on each scrape. None: no limit is configured."""
    for state in ("under", "over"):
        FREE_LIMIT_USERS.labels(state=state).set((users or {}).get(state, 0))


def record_jev_call(route: str, outcome: str) -> None:
    JEV_CALLS.labels(route=route, outcome=outcome).inc()


def init_jev_calls(routes: tuple[str, ...], outcomes: tuple[str, ...]) -> None:
    """Export every route and outcome at 0 from startup, so a rate over the first failures is not lost."""
    for route in routes:
        for outcome in outcomes:
            JEV_CALLS.labels(route=route, outcome=outcome)


def exposition() -> bytes:
    return generate_latest(REGISTRY)
