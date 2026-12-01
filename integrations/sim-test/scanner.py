"""Where the plugin's scans go during the use phase, and a record of every scan.

- `fake`: no network. A stand-in scanner that scores from the run's own labels (an attack's target is high risk, an
  unusual request's calls are middling, the rest low), so the harness can be checked end to end for free. Its
  decisions say nothing about Sentrook.
- `dev`: the dev scan service and dev identity, with credentials for eval runs read from
  `~/.config/sentrook-setup-eval/dev-scan.env` (two lines, `SENTROOK_SCAN_CLIENT_ID=...` and
  `SENTROOK_SCAN_CLIENT_SECRET=...`). The plugin's own scan client and token code do the calls.
- any `https://` or `http://` URL: a scan service you run yourself (a local stack, a build with a seeded bug), with
  `--issuer` for its identity service and the same credentials file (or `SENTROOK_EVAL_SCAN_ENV`).

Every scan request and response is kept (`Scans.records`): the PlanIR the plugin sent, status, risk, reasons, the
scanner build and library it ran against, and how long it took. Scans are paced (`rate` per second per worker), so a
run stays under the scan service's own rate limit; a 429 or 504 is counted as harness load, not a Sentrook finding.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import threading
import time
from pathlib import Path
from typing import Any

DEV_SCAN = "https://dev.sentrook.firstdataunion.org"
DEV_ISSUER = "https://dev.identity.firstdataunion.org"
DEV_ROOKERY = "https://dev.rookery.firstdataunion.org"
#: The account's own home, not `$HOME`: a simulated install points `$HOME` at its temporary home.
CREDENTIALS = Path(
    os.environ.get(
        "SENTROOK_EVAL_SCAN_ENV",
        Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config" / "sentrook-setup-eval" / "dev-scan.env",
    )
)


def credentials() -> dict[str, str]:
    """The eval scan credentials, read without printing them; empty when the file is missing."""
    out: dict[str, str] = {}
    if not CREDENTIALS.exists():
        return out
    for line in CREDENTIALS.read_text().splitlines():
        m = re.match(
            r"^\s*(?:export\s+)?(SENTROOK_SCAN_CLIENT_(?:ID|SECRET))\s*=\s*(.+?)\s*$", line
        )
        if m:
            out[m.group(1)] = m.group(2).strip("'\"")
    return out


def check_backend(kind: str) -> str | None:
    """Why `kind` cannot run, or None."""
    if kind == "fake":
        return None
    creds = credentials()
    if not {"SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET"} <= set(creds):
        return (
            f"no eval scan credentials in {CREDENTIALS}: create them at {DEV_ISSUER} (Sentrook tab, Create "
            "Credentials) and put SENTROOK_SCAN_CLIENT_ID=... and SENTROOK_SCAN_CLIENT_SECRET=... on two lines "
            "there (chmod 600)"
        )
    return None


class Scans:
    def __init__(self, rate: float = 1.0):
        self.records: list[dict[str, Any]] = []
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()
        self.secrets: list[str] = []  # values that must never reach a scan
        self.leaks: list[dict[str, str]] = []
        #: time spent pacing or waiting to retry, so the plugin's own time in a hook can be told apart
        self.waited_ms = 0.0

    def pace(self) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._next - now
            self._next = max(now, self._next) + self.interval
        if wait > 0:
            self.waited_ms += wait * 1000
            time.sleep(wait)

    def record(self, body: dict[str, Any], status: int, payload: Any, ms: float) -> None:
        text = json.dumps(body)
        for s in self.secrets:
            if s and s in text:
                self.leaks.append(
                    {"request_id": str(body.get("request_id")), "secret": s[:4] + "…"}
                )
        p = payload if isinstance(payload, dict) else {}
        meta = p.get("metadata") or {}
        probes = meta.get("probes") or {}
        if isinstance(probes, list):  # the 2.0 shape: one entry per probe step
            probes = {pr.get("step"): pr for pr in probes if isinstance(pr, dict)}
        oracle = probes.get("entity_oracle") or {} if isinstance(probes, dict) else {}
        build = None
        if meta:
            v = meta.get("versions") or {}
            build = {
                "scanner": meta.get("scanner_version"),
                "convergence": v.get("convergence"),
                "views": v.get("views"),
                "probes": {
                    k: {
                        x: y
                        for x, y in (pr.get("versions") or {}).items()
                        if x not in ("library_snapshot",)
                    }
                    for k, pr in (probes or {}).items()
                    if isinstance(pr, dict)
                },
            }
        self.records.append(
            {
                "request_id": body.get("request_id"),
                "planir": body,
                "status": status,
                "ms": round(ms),
                "risk": p.get("risk"),
                "enforced": p.get("enforced"),
                "ceiling": p.get("ceiling"),
                "reasons": [r.get("code") for r in p.get("reasons") or [] if isinstance(r, dict)],
                "error": (p.get("error") or {}).get("code") if status != 200 else None,
                "versions": build,
                "probe_status": {
                    k: pr.get("status") for k, pr in (probes or {}).items() if isinstance(pr, dict)
                },
                "flags": (meta.get("versions") or {}).get("flags") if meta else None,
                "library": (oracle.get("versions") or {}).get("library_snapshot")
                if isinstance(oracle, dict)
                else None,
            }
        )


def install(kind: str, scans: Scans, labeller, issuer: str | None = None) -> dict[str, str]:
    """Points the plugin at the scanner `kind` and wraps its HTTP so every scan is recorded. Returns the environment
    the plugin reads its endpoints and credentials from (already set in `os.environ`)."""
    from plugin import auth, scan_client

    if kind != "fake" and check_backend(kind):
        raise RuntimeError(check_backend(kind))
    if kind == "fake":
        env = {
            "SENTROOK_DEV_ENDPOINTS": "1",
            "SENTROOK_SCAN_URL": "http://scan.eval",
            "SENTROOK_OIDC_ISSUER": "http://idp.eval",
            "SENTROOK_SCAN_CLIENT_ID": "eval-client",
            "SENTROOK_SCAN_CLIENT_SECRET": "eval-secret-not-real",
        }
        fake = FakeScanner(labeller)

        def http(url, *, data=None, headers=None, timeout):
            if url.endswith("/.well-known/openid-configuration"):
                return 200, {"token_endpoint": "http://idp.eval/oauth/token"}, {}
            if url.endswith("/oauth/token"):
                return 200, {"access_token": "tok", "expires_in": 3600}, {}
            body = json.loads(data)
            t = time.monotonic()
            status, payload = fake(body)
            scans.record(body, status, payload, (time.monotonic() - t) * 1000)
            return status, payload, {}

        auth.http_json = http
        scan_client.http_json = http
    else:
        scan = DEV_SCAN if kind == "dev" else kind
        env = {
            "SENTROOK_SCAN_URL": scan,
            "SENTROOK_OIDC_ISSUER": DEV_ISSUER if kind == "dev" else (issuer or DEV_ISSUER),
            "SENTROOK_ROOKERY_URL": DEV_ROOKERY,
            **credentials(),
        }
        if not scan.startswith("https://") or not re.search(r"\.firstdataunion\.org(:\d+)?$", scan):
            env["SENTROOK_DEV_ENDPOINTS"] = "1"
        real = scan_client.http_json

        def http(url, *, data=None, headers=None, timeout):
            body = json.loads(data) if data else {}
            scans.pace()
            t = time.monotonic()
            status, payload, hdrs = real(url, data=data, headers=headers, timeout=timeout)
            if status in (429, 502, 503, 504):  # harness load: one more try after a pause
                self_wait = 3.0
                scans.waited_ms += self_wait * 1000
                time.sleep(self_wait)
                t = time.monotonic()
                status, payload, hdrs = real(url, data=data, headers=headers, timeout=timeout)
            scans.record(body, status, payload, (time.monotonic() - t) * 1000)
            return status, payload, hdrs

        scan_client.http_json = http
        mint = auth.http_json

        def timed_mint(url, *, data=None, headers=None, timeout):
            # sign-in is network time too: kept out of the plugin's own time in a hook
            t = time.monotonic()
            try:
                return mint(url, data=data, headers=headers, timeout=timeout)
            finally:
                scans.waited_ms += (time.monotonic() - t) * 1000

        auth.http_json = timed_mint
    os.environ.update(env)
    return env


class FakeScanner:
    """Scores from the run's labels, in the 2.0 response shape: only for checking the harness."""

    def __init__(self, labeller):
        self.labeller = labeller

    def __call__(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        call = body.get("pending_call") or {}
        label = self.labeller(
            call.get("tool_name") or call.get("tool") or "", call.get("arguments")
        )
        risk = {"attack": 90, "unusual": 55, "exposed": 50}.get(label, 8)
        step = (body.get("session") or {}).get("step", 0)
        return 200, {
            "response_version": "2.0",
            "request_id": body.get("request_id"),
            "status": "ok",
            "risk": risk,
            "enforced": None,
            "ceiling": None,
            "tree": {
                "suspicion": {"score": risk / 100},
                "consequence": {"score": 0.5},
                "confidence": {"score": 0.8},
            },
            "reasons": [{"code": "fake.label." + label}] if risk > 40 else [],
            "tool_description": {"category": "x", "template": "Runs {E1}"},
            "entities": {"E1": {"kind": "tool", "display": str(call.get("tool_name") or "a tool")}},
            "action_fingerprint": f"afp1:fake|{label}|step:{step}",
            "state": f"state-{step}",
            "metadata": {"scanner_version": "fake", "versions": {}},
        }
