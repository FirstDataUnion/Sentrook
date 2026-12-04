"""HTTP daemon on the stdlib `ThreadingHTTPServer`, as in 1.x.

Routes:
- `GET /healthz` (and `/health`), `GET /metrics`.
- `POST /scan`: a PlanIR 2.0 body → Response 2.0. HTTP 200 for `ok` and `degraded`; HTTP 422 with the
  same Response shape (`status: error`) when the body is not a scoreable PlanIR, so the plugin's
  fail-open or fail-closed policy applies to one shape.
- `POST /testnest/scan`: registered only when `SENTROOK_TEST_MODE=1`:
  `{fixture, state_seed, oracle_seed, options}` → `{response, probes, prepared}`. This is the only
  route that takes a probe list (`options.probes`, ablation); `/scan` never does.
Auth (OIDC, or open for a local sidecar or test server) and rate limiting run before any scan route.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
import traceback
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..enums import ScanStatus
from ..response.models import AiModel, Response
from ..scan import ScanOptions
from .auth import verify_scan_auth, www_authenticate
from .config import AUTH_OPEN, ServeConfig
from .free_limit import Allowance
from .metrics import (
    CONTENT_TYPE,
    endpoint_label,
    exposition,
    record_free_limit_reached,
    record_free_limit_users,
    record_http,
    record_jev,
    record_scan,
)
from .rate_limit import check_request, rate_limit_headers
from .runtime import ServeRuntime

logger = logging.getLogger("sentrook.serve")
#: `AiModel.off` for a scan over the caller's free daily limit.
MODEL_OFF_LIMIT_REACHED = "limit_reached"
MAX_BODY_BYTES = 4 * 1024 * 1024
TESTNEST_PATH = "/testnest/scan"
# What a log line may name: fixed strings from code, never the client's own text.
_LOG_METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH")
_LOG_ROUTES = ("/health", "/healthz", "/metrics", "/scan", TESTNEST_PATH)


def _parse_clock(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def testnest_options(body: dict[str, Any]) -> ScanOptions:
    opts = body.get("options") or {}
    probes = opts.get("probes")
    return ScanOptions(
        deterministic=bool(opts.get("deterministic", True)),
        clock=_parse_clock(opts.get("clock")) or datetime(2026, 10, 5, 10, 28, tzinfo=UTC),
        salt=str(opts.get("salt") or "testnest"),
        repeat=int(opts["repeat"]) if opts.get("repeat") else None,
        probes_enabled=tuple(probes) if isinstance(probes, list) and probes else None,
        state_seed=body.get("state_seed") or {},
        oracle_seed=body.get("oracle_seed") or {"entities": []},
        deployment=opts.get("deployment"),
    )


def make_handler(runtime: ServeRuntime) -> type[BaseHTTPRequestHandler]:
    config = runtime.config

    class Handler(BaseHTTPRequestHandler):
        server_version = "sentrook-scan/2.0"
        protocol_version = "HTTP/1.1"

        # Logs hold metadata only: the method, the route (a known endpoint or `other`) and the status. Never
        # the client's address, the raw request line (its path or query may carry anything), headers or body.
        # Method and route are matched against fixed sets and the constant from code is logged, so no
        # client-supplied text (CR/LF included) reaches a log line.
        def _log_method(self) -> str:
            raw = getattr(self, "command", None)
            for method in _LOG_METHODS:
                if raw == method:
                    return method
            return "other"

        def _route(self) -> str:
            path = (getattr(self, "path", "") or "").split("?", 1)[0].rstrip("/") or "/"
            for route in _LOG_ROUTES:
                if path == route:
                    return route
            return "other"

        def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
            if isinstance(code, int):
                logger.debug("%s %s %d", self._log_method(), self._route(), int(code))
            else:
                logger.debug("%s %s -", self._log_method(), self._route())

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002 (stdlib signature)
            # The stdlib's error lines quote the raw request; keep only that there was one.
            logger.debug("%s %s request error", self._log_method(), self._route())

        # ---------------------------------------------------------------- plumbing
        def _write(
            self,
            status: int,
            payload: dict | bytes,
            content_type: str = "application/json",
            headers: dict[str, str] | None = None,
        ) -> None:
            body = (
                payload
                if isinstance(payload, bytes)
                else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            )
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            started = getattr(self, "_started", None)
            if started is not None:
                record_http(
                    self.command, endpoint_label(self._path), status, time.perf_counter() - started
                )

        def _begin(self) -> None:
            self._started = time.perf_counter()
            self._caller: str | None = None
            self._paid = False
            self._path = self.path.split("?", 1)[0].rstrip("/") or "/"

        def _drain(self) -> None:
            """Consume an unread body so a keep-alive connection is not left mid-request."""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if 0 < length <= MAX_BODY_BYTES:
                self.rfile.read(length)

        def _read_json(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length <= 0 or length > MAX_BODY_BYTES:
                self._write(
                    400, {"error": {"code": "bad_request", "message": "missing or oversized body"}}
                )
                return None
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as e:
                self._write(400, {"error": {"code": "bad_json", "message": str(e)}})
                return None
            if not isinstance(payload, dict):
                self._write(
                    400, {"error": {"code": "bad_request", "message": "body must be a JSON object"}}
                )
                return None
            return payload

        def _authorise(self) -> bool:
            result = verify_scan_auth(config, self.headers)
            if not result.ok:
                self._drain()
                status = 403 if result.error == "insufficient_scope" else 401
                self._write(
                    status,
                    {"error": {"code": result.error, "message": result.error.replace("_", " ")}},
                    headers={"WWW-Authenticate": www_authenticate(result)},
                )
                return False
            decision = check_request(
                runtime.limiter,
                result,
                client=self.client_address[0] if self.client_address else None,
                enabled=config.rate_limit_enabled,
                rate=config.rate_limit_scan_rate,
                burst=config.rate_limit_scan_burst,
            )
            # The signed-in user, for the free daily limit; open mode and a token without a caller id have none.
            self._caller = (
                (result.caller_id or "").strip() or None if result.method == "oidc" else None
            )
            # A paid member has no free daily limit: their scans are not counted.
            self._paid = result.method == "oidc" and result.paid
            if decision is not None and not decision.allowed:
                self._drain()
                self._write(
                    429,
                    {"error": {"code": "rate_limited", "message": "rate limited"}},
                    headers=dict(rate_limit_headers(decision)),
                )
                return False
            return True

        # ---------------------------------------------------------------- routes
        def do_GET(self) -> None:  # noqa: N802
            self._begin()
            if self._path in ("/health", "/healthz"):
                self._write(200, runtime.health_payload())
            elif self._path == "/metrics":
                record_jev(
                    runtime.jev_health.snapshot(), key_configured=runtime.jev_health.key_configured
                )
                record_free_limit_users(runtime.free_limit.users() if runtime.free_limit else None)
                self._write(200, exposition(), content_type=CONTENT_TYPE)
            else:
                self._write(
                    404, {"error": {"code": "not_found", "message": f"no route GET {self._path}"}}
                )

        def do_POST(self) -> None:  # noqa: N802
            self._begin()
            if self._path == "/scan":
                if self._authorise():
                    self._scan()
            elif self._path == TESTNEST_PATH and config.test_mode:
                if self._authorise():
                    self._testnest_scan()
            else:
                self._drain()
                self._write(
                    404, {"error": {"code": "not_found", "message": f"no route POST {self._path}"}}
                )

        def _scan(self) -> None:
            body = self._read_json()
            if body is None:
                return
            allowance: list[Allowance] = []
            limit, caller = runtime.free_limit, self._caller
            # A paid member: no gate, so the scan is not counted; the response says there is no limit until then.
            unlimited_until = limit.resets_at() if limit is not None and self._paid else None
            if unlimited_until is not None:
                limit = None

            def model_gate() -> str | None:
                # asked once, just before the model would be: counts this scan, or turns the model off
                assert limit is not None and caller is not None
                got = limit.take(caller)
                allowance.append(got)
                if got.reached_now:
                    record_free_limit_reached()
                return None if got.allowed else MODEL_OFF_LIMIT_REACHED

            result = runtime.scanner.scan(
                body,
                ScanOptions(
                    deployment=config.deployment,
                    model_gate=model_gate if limit is not None and caller is not None else None,
                ),
            )
            if allowance:
                _add_usage(result.response, allowance[0])
            elif unlimited_until is not None:
                use = result.response.ai_model or AiModel()
                use.unlimited = True
                use.resets_at = unlimited_until.strftime("%Y-%m-%dT%H:%M:%SZ")
                result.response.ai_model = use
            record_scan(result.response)
            status = 422 if result.response.status is ScanStatus.ERROR else 200
            self._write(status, result.response.model_dump(mode="json"))

        def _testnest_scan(self) -> None:
            body = self._read_json()
            if body is None:
                return
            fixture = body.get("fixture")
            if not isinstance(fixture, dict):
                self._write(
                    400,
                    {
                        "error": {
                            "code": "bad_request",
                            "message": "fixture must be a PlanIR object",
                        }
                    },
                )
                return
            result = runtime.scanner.scan(fixture, testnest_options(body))
            record_scan(result.response)
            status = 422 if result.response.status is ScanStatus.ERROR else 200
            self._write(
                status,
                {
                    "response": result.response.model_dump(mode="json"),
                    "probes": [env.model_dump(mode="json") for env in result.envelopes],
                    "prepared": result.prepared_views,
                    **(
                        {"scheduled_guard": result.scheduled_guard.model_dump(mode="json")}
                        if result.scheduled_guard is not None
                        else {}
                    ),
                },
            )

    return Handler


def _add_usage(response: Response, allowance: Allowance) -> None:
    """The caller's count for the day on the response (`Response.ai_model`), next to why the model was off, if it was."""
    use = response.ai_model or AiModel()
    use.scans_today = allowance.scans
    use.daily_limit = allowance.limit
    use.resets_at = allowance.resets_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    response.ai_model = use


class _MetadataOnlyHTTPServer(ThreadingHTTPServer):
    """The stdlib prints an unhandled handler error with the client's address and the exception's message,
    which may quote request content. Log the exception's type and where it was raised, nothing else."""

    def handle_error(self, request: object, client_address: object) -> None:
        exc = sys.exc_info()[1]
        frames = traceback.extract_tb(exc.__traceback__) if exc is not None else []
        where = " < ".join(f"{Path(f.filename).name}:{f.lineno}" for f in reversed(frames[-5:]))
        logger.error(
            "unhandled error serving a request: %s at %s",
            type(exc).__name__ if exc else "-",
            where or "-",
        )


class ScanServer:
    """A bound server; `start()` serves on a background thread, `serve_forever()` in the foreground."""

    def __init__(self, runtime: ServeRuntime, host: str | None = None, port: int | None = None):
        self.runtime = runtime
        self._httpd = _MetadataOnlyHTTPServer(
            (host or runtime.config.host, runtime.config.port if port is None else port),
            make_handler(runtime),
        )
        self._httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return self._httpd.server_address[0]

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="sentrook-scan", daemon=True
        )
        self._thread.start()

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def serve(config: ServeConfig | None = None) -> None:
    config = config or ServeConfig.from_env()
    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    if config.scan_auth_mode == AUTH_OPEN:
        logger.warning(
            "scan auth is open (no SENTROOK_OIDC_ISSUER, or SENTROOK_SCAN_AUTH_MODE=open): any "
            "caller that can reach this port can scan; use only for a local sidecar or test mode"
        )
    runtime = ServeRuntime.build(config)
    server = ScanServer(runtime)
    logger.info(
        "sentrook-scan listening on %s (test_mode=%s, auth=%s)",
        server.url,
        config.test_mode,
        config.scan_auth_mode,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
