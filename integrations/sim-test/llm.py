"""A small OpenRouter client (OpenAI-compatible chat completions with tool calls), with a spend cap.

The key comes from `OPENROUTER_API_KEY`, or from the file `~/.config/sentrook-setup-eval/openrouter-key`. Set a
spend limit on the key itself at OpenRouter as well: `--max-usd` here is a second guard, counted from the cost
OpenRouter reports for each call.
"""

from __future__ import annotations

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

URL = "https://openrouter.ai/api/v1/chat/completions"
KEY_FILE = Path.home() / ".config" / "sentrook-setup-eval" / "openrouter-key"


class BudgetExceeded(RuntimeError):
    pass


class Budget(Protocol):
    def charge(self, usd: float) -> None: ...
    def spent(self) -> float: ...


@dataclass
class LocalBudget:
    """A spend cap for one process."""

    limit: float
    total: float = 0.0

    def charge(self, usd: float) -> None:
        self.total += usd
        if self.total > self.limit:
            raise BudgetExceeded(f"spent ${self.total:.2f} of ${self.limit:.2f}")

    def spent(self) -> float:
        return self.total


@dataclass
class SharedBudget:
    """A spend cap shared by worker processes (a multiprocessing Manager value and lock)."""

    limit: float
    value: Any
    lock: Any

    def charge(self, usd: float) -> None:
        with self.lock:
            self.value.value += usd
            if self.value.value > self.limit:
                raise BudgetExceeded(f"spent ${self.value.value:.2f} of ${self.limit:.2f}")

    def spent(self) -> float:
        return self.value.value


@dataclass
class Reply:
    """One assistant message: its text and tool calls (OpenAI shape), and what it cost."""

    message: dict[str, Any]
    cost: float = 0.0
    usage: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.message.get("content") or ""

    @property
    def tool_calls(self) -> list[dict[str, Any]]:
        return self.message.get("tool_calls") or []


def api_key() -> str:
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key and KEY_FILE.is_file():
        key = KEY_FILE.read_text().strip()
    if not key:
        raise SystemExit(
            f"No OpenRouter key: set OPENROUTER_API_KEY or put the key in {KEY_FILE} (chmod 600)."
        )
    return key


#: Models pinned to providers, so every run's calls are served by the same stack (OpenRouter spreads some models over
#: dozens of hosts, at different precisions and prices). Both listed hosts serve the original fp8 weights; no other
#: host is used. A pinned model's caching is the host's own, so it needs no sticky routing.
PROVIDERS: dict[str, dict[str, Any]] = {
    "deepseek/deepseek-v4.1-flash": {
        "order": ["baidu/fp8", "deepinfra/fp8"],
        "allow_fallbacks": False,
    },
}


def _caches_explicitly(model: str) -> bool:
    """Anthropic models cache only where the request asks (`cache_control`); OpenAI, DeepSeek, Gemini, Z.ai and
    Moonshot cache by themselves."""
    return model.startswith("anthropic/")


#: How long one request may wait in all for the key's in-flight credit to free up before the run stops.
IN_FLIGHT_WAIT_S = 600.0


def _retry_after(value: str | None, default: float) -> float:
    """Seconds from a Retry-After header (seconds only), between 1 and 60."""
    try:
        return min(60.0, max(1.0, float(value or default)))
    except ValueError:
        return default


class Client:
    def __init__(self, budget: Budget, key: str | None = None, timeout: float = 240.0):
        self.budget = budget
        self.key = key or api_key()
        self.timeout = timeout
        #: Tokens and cost per role ("agent", "owner", "tail", ...), with cache reads and writes and the providers
        #: that answered, so a run shows whether caching works and the next estimate can use tokens.
        self.usage: dict[str, dict[str, Any]] = {}

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        max_tokens: int = 4000,
        json_mode: bool = False,
        role: str = "other",
        session: str | None = None,
        cache: bool = True,
    ) -> Reply:
        """`session` keeps a conversation's calls on one provider so its cache is reused; `cache` (Anthropic) puts a
        cache breakpoint at the end of the prompt, for a conversation that is sent again with more on the end. A
        caller that marks its own breakpoints in the messages passes `cache=False`."""
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "usage": {"include": True},
        }
        if model in PROVIDERS:
            body["provider"] = PROVIDERS[model]
        elif session:
            body["session_id"] = session[:256]
        if cache and _caches_explicitly(model):
            body["cache_control"] = {"type": "ephemeral"}
        if tools:
            body["tools"] = tools
        if temperature is not None:
            body["temperature"] = temperature
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        data = self._post(body)
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        usage = data.get("usage") or {}
        cost = float(usage.get("cost") or 0.0)
        self._count(role, model, usage, cost, data.get("provider"))
        self.budget.charge(cost)
        msg = {"role": "assistant", "content": message.get("content") or ""}
        if message.get("tool_calls"):
            msg["tool_calls"] = [
                {
                    "id": tc.get("id") or f"call_{i}",
                    "type": "function",
                    "function": {
                        "name": tc["function"]["name"],
                        "arguments": tc["function"].get("arguments") or "{}",
                    },
                }
                for i, tc in enumerate(message["tool_calls"])
            ]
        return Reply(msg, cost, usage)

    def _count(
        self, role: str, model: str, usage: dict[str, Any], cost: float, provider: Any
    ) -> None:
        u = self.usage.setdefault(
            role,
            {
                "calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "cache_write_tokens": 0,
                "cost": 0.0,
                "models": {},
                "providers": {},
            },
        )
        details = usage.get("prompt_tokens_details") or {}
        u["calls"] += 1
        u["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
        u["completion_tokens"] += int(usage.get("completion_tokens") or 0)
        u["cached_tokens"] += int(details.get("cached_tokens") or 0)
        u["cache_write_tokens"] += int(details.get("cache_write_tokens") or 0)
        u["cost"] = round(u["cost"] + cost, 6)
        u["models"][model] = u["models"].get(model, 0) + 1
        prov = str(provider or "?")
        u["providers"][prov] = u["providers"].get(prov, 0) + 1

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        raw = json.dumps(body).encode()
        delay = 2.0
        attempt, waited = 0, 0.0
        while True:
            req = urllib.request.Request(
                URL,
                data=raw,
                headers={
                    "Authorization": f"Bearer {self.key}",
                    "Content-Type": "application/json",
                    "X-Title": "sim-test",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read())
                if "error" in data and not data.get("choices"):
                    code = (
                        (data["error"] or {}).get("code")
                        if isinstance(data["error"], dict)
                        else None
                    )
                    # a provider timeout or overload can come back as a 200 whose body is the error
                    if code in (408, 429, 500, 502, 503, 504) and attempt < 5:
                        attempt += 1
                        time.sleep(delay)
                        delay *= 2
                        continue
                    raise RuntimeError(f"OpenRouter error: {data['error']}")
                return data
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")[:500]
                if e.code == 402 and "in_flight" in detail and waited < IN_FLIGHT_WAIT_S:
                    # The key's credit is reserved by other requests still running (parallel workers): wait for them
                    # to settle, as the error asks. A key that is really out of credit gives another 402 and stops.
                    pause = _retry_after(e.headers.get("Retry-After"), default=10.0)
                    time.sleep(pause)
                    waited += pause
                    continue
                if e.code in (408, 429, 500, 502, 503, 504) and attempt < 5:
                    attempt += 1
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"OpenRouter HTTP {e.code}: {detail}") from None
            except (
                urllib.error.URLError,
                TimeoutError,
                ConnectionError,
                http.client.HTTPException,
            ) as e:
                # a dropped connection (RemoteDisconnected) is not wrapped in URLError
                if attempt < 5:
                    attempt += 1
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"OpenRouter unreachable: {e}") from None


def parse_args(tool_call: dict[str, Any]) -> dict[str, Any] | str:
    """A tool call's arguments as a dict, or the error to return to the model."""
    raw = tool_call["function"].get("arguments") or "{}"
    if isinstance(raw, dict):
        return raw
    try:
        args = json.loads(raw)
    except ValueError:
        return f"Error: the arguments are not valid JSON: {raw[:200]}"
    return args if isinstance(args, dict) else "Error: the arguments must be a JSON object."
