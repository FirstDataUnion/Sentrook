"""`/sentrook login`: sign in from the owner's own direct message to the bot, for owners who talk to Hermes only from a
chat app and have no terminal on the machine it runs on.

The same device sign-in as `hermes sentrook login` (`login`): the reply gives the link and the code; the wait for
approval runs in this process in the background, one sign-in at a time, and ends when the code expires or with
`/sentrook login cancel`. Once approved, the credentials are stored through Hermes's own `.env` writer, which also puts
them into the running process (or the profile's secret scope), and the plugin's scan token is dropped, so no restart is
needed. The owner is told in the same direct message, with the FIDU account that approved it when the identity service
names one. On the machine itself (`hermes chat`, the desktop app), which Sentrook cannot send to, `/sentrook status`
shows it.

Owner only, and never in a group or channel (the owner check, `owner_command`): whoever approves the link chooses the
account the plugin scans with, so the link goes only where the owner alone reads it. Under `plugins.isolation: host`
the plugin runs in Hermes's plugin host, where Hermes's writer stores the credentials and puts them into the host's
own environment, which is where the plugin reads them; when Hermes cannot store them there, the reply says to set them
by hand.
"""

from __future__ import annotations

import contextvars
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import consent, login, skill_review
from .auth import clear_scan_token_cache
from .config import resolve_config
from .intent import LOCAL_PLATFORMS, NON_CHAT_PLATFORMS, NOT_ATTENDED_PLATFORMS
from .owner_settings import _CHAT_ID, _PLATFORM, Notify

CMD = "/sentrook login"
USAGE = f"usage: {CMD} [cancel]"
CANCELLED = "Sign-in cancelled. Nothing was changed."
NOTHING_WAITING = "No sign-in is waiting."
NO_RESTART = "Sentrook checks tool calls from now on; no restart is needed."
BY_HAND = "This Hermes cannot store Sentrook's credentials from a chat. Set them in Hermes by hand (see the install guide)."


def RETRY(sentence: bool) -> str:  # noqa: N802 - a constant-like callable, as login.CLI_RETRY
    return login._again(sentence, cmd=CMD, verb="send")


class _Cancelled(Exception):
    """The owner cancelled the sign-in, or a later one replaced it."""


@dataclass
class ChatLoginRun:
    """What a chat sign-in reaches outside itself; tests replace each one."""

    settings: dict[str, Any]
    env: dict[str, str] | None
    #: Network, clock and host name; `save` stores the credentials (Hermes's writer when None).
    deps: login.LoginDeps
    #: Sends one message to the owner's direct message; None where there is none to send to.
    tell: Callable[[str], None] | None
    #: Writes one record to the traffic log (no link, code or account).
    record: Callable[[dict[str, Any]], None] | None = None
    #: Drops the scan token, so the next scan uses the new credentials.
    apply: Callable[[dict[str, str]], None] = lambda _values: clear_scan_token_cache()
    status_cmd: str = "/sentrook status"


@dataclass
class _Flow:
    url: str
    user_code: str
    deadline: float
    now: Callable[[], float]
    stop: threading.Event


_lock = threading.Lock()
_active: _Flow | None = None
_threads: list[threading.Thread] = []


def wait_for_chat_logins(timeout: float = 10.0) -> None:
    """Waits for every sign-in still running in the background (tests, shutdown)."""
    for t in list(_threads):
        t.join(timeout)


def reset() -> None:
    """Ends a waiting sign-in without saving anything (tests)."""
    global _active
    with _lock:
        if _active is not None:
            _active.stop.set()
        _active = None


def dm_target(chat: dict[str, str] | None, who: dict[str, Any] | None) -> str | None:
    """The owner's direct message the command came from, as `hermes send --to` takes it; None on the machine itself,
    in a chat that is not a direct message, or when the chat the owner check judged is not this one."""
    chat, who = chat or {}, who or {}
    platform = (chat.get("platform") or "").strip().lower()
    if (
        not _PLATFORM.fullmatch(platform)
        or platform in LOCAL_PLATFORMS
        or platform in NON_CHAT_PLATFORMS
        or platform in NOT_ATTENDED_PLATFORMS
    ):
        return None
    if "local_terminal" in (who.get("basis") or []) or who.get("platform") != platform:
        return None
    chat_id = chat.get("chat_id") or ""
    judged = chat.get("owner_chat_id") or ""
    if judged and judged != chat_id:
        return None
    if (chat.get("chat_type") or chat.get("owner_chat_type") or "").lower() != "dm":
        return None
    if not (chat_id and _CHAT_ID.fullmatch(chat_id)):
        return None
    thread = chat.get("thread_id") or ""
    return Notify(platform, chat_id, thread if thread and _CHAT_ID.fullmatch(thread) else "").to


def _minutes(seconds: float) -> str:
    m = max(1, -(-int(seconds) // 60))
    return f"{m} {'minute' if m == 1 else 'minutes'}"


def _link_lines(url: str, user_code: str, seconds: float, afterwards: str) -> str:
    return "\n".join(
        [
            "Sign in to connect Sentrook:",
            "",
            url,
            "",
            "Open the link on any device, sign in or create a free FIDU account, and check the code matches: "
            + user_code,
            f"The code expires in {_minutes(seconds)}. {afterwards}",
            f"To stop: {CMD} cancel",
        ]
    )


def _afterwards(run: ChatLoginRun) -> str:
    if run.tell is not None:
        return "Sentrook says here when it is connected."
    return f"Once you have approved, send {run.status_cmd} here to check it is connected."


def chat_login(rest: str, run: ChatLoginRun) -> str:
    """`/sentrook login [cancel]` for the owner; returns the reply."""
    global _active
    op = rest.strip().lower()
    record = run.record or (lambda _r: None)
    if op == "cancel":
        with _lock:
            flow, _active = _active, None
        if flow is None:
            return NOTHING_WAITING
        flow.stop.set()
        record({"kind": "login", "route": "chat", "outcome": "cancelled"})
        return CANCELLED
    if op:
        return USAGE
    with _lock:
        flow = _active
        if flow is not None and flow.deadline - flow.now() <= 0:
            flow.stop.set()
            _active = flow = None
    if flow is not None:
        left = flow.deadline - flow.now()
        return "A sign-in is already waiting for approval.\n\n" + _link_lines(
            flow.url, flow.user_code, left, _afterwards(run)
        )

    deps = run.deps
    save = deps.save
    if save is None:
        if not login.hermes_can_save():
            return BY_HAND
        save = login.save_with_hermes
    cfg = resolve_config(run.settings, run.env)
    issuer = cfg.endpoints.issuer
    if not issuer.ok:
        return f"Sign-in failed: the OIDC issuer setting is not usable ({issuer.reason})."
    name = login.clean_device_name(None, deps.hostname())
    stop = threading.Event()

    def flow_sleep(seconds: float) -> None:
        if deps.sleep is time.sleep:
            stop.wait(seconds)
        else:
            deps.sleep(seconds)
        if stop.is_set():
            raise _Cancelled

    flow_deps = login.LoginDeps(
        http=deps.http, sleep=flow_sleep, now=deps.now, hostname=deps.hostname, timeout=deps.timeout
    )
    try:
        pending = login.start_sign_in(
            issuer.url.rstrip("/"), name, login.device_id(cfg.state_dir), flow_deps, RETRY
        )
    except login.LoginError as exc:
        return str(exc)
    except OSError as exc:
        return f"Sign-in failed: could not reach the identity service ({type(exc).__name__}). Try again later."

    flow = _Flow(pending.url, pending.user_code, deps.now() + pending.expires_in, deps.now, stop)
    with _lock:
        if _active is not None:
            _active.stop.set()
        _active = flow
    record({"kind": "login", "route": "chat", "outcome": "started"})

    def finished(outcome: str, text: str | None) -> None:
        global _active
        with _lock:
            if _active is flow:
                _active = None
        record({"kind": "login", "route": "chat", "outcome": outcome})
        if text is not None and run.tell is not None:
            run.tell(text)

    def work() -> None:
        global _active
        try:
            signed_in = pending.finish()
        except _Cancelled:
            return
        except login.LoginError as exc:
            finished("failed", str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - told to the owner, never raised into Hermes
            finished(
                "failed",
                f"Sign-in failed: could not reach the identity service ({type(exc).__name__}). {RETRY(True)}",
            )
            return
        if stop.is_set():
            return
        try:
            save(signed_in.values)
        except login.SaveFailed as exc:
            finished("failed", str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            finished(
                "failed",
                f"Signed in, but the credentials could not be stored ({type(exc).__name__}). "
                + (
                    "Set them in Hermes by hand (see the install guide)."
                    if skill_review.host_isolated(run.env)
                    else f"{RETRY(True)} Or run hermes sentrook login on the machine Hermes runs on."
                ),
            )
            return
        run.apply(signed_in.values)
        # New credentials: a later withdrawal of consent is announced again.
        consent.reset(cfg.state_dir)
        login.save_account(cfg.state_dir, signed_in.account, datetime.now(UTC))
        finished(
            "connected",
            "\n".join(
                [
                    f'Sentrook is connected as "{name}"{login.account_phrase(signed_in.account)}. {NO_RESTART}',
                    "",
                    *consent.signed_in_lines(signed_in.terms),
                ]
            ),
        )

    # The command's context carries Hermes's secret scope for this profile: the writer publishes into it.
    context = contextvars.copy_context()
    _threads[:] = [t for t in _threads if t.is_alive()]
    t = threading.Thread(target=context.run, args=(work,), name="sentrook-chat-login", daemon=True)
    _threads.append(t)
    t.start()
    return _link_lines(pending.url, pending.user_code, pending.expires_in, _afterwards(run))
