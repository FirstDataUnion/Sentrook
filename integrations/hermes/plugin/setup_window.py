"""Setup window: for the first hour after a new install's first successful scan, the owner's own reviews are snoozed.

A new owner often goes from install straight to a chat app where approval prompts are not set up yet, so every review
there waits for an answer nobody can give, and the setup conversation that would fix it is made of reviewed calls.
The window lets that conversation through without turning protection off:

- It starts on the first successful scan (`begin`), not at install: before sign-in nothing is scanned, so nothing
  would stop a block either. Once per install: `setup-window.json` in the state folder records it, so signing in
  again never starts another. An install that has scanned before (a session in the state folder holds a scored call)
  is an upgrade, not a new install: it gets no window.
- It is a snooze entry with scope `setup` in `snooze.json`, covering every session for `WINDOW`, so status, the setup
  report and `snooze off` see it. It relaxes only what a snooze relaxes on the owner's own message turn: a review the
  scanner did not enforce, under the block line, is allowed and logged (`snoozed: true`, `snooze_scope: "setup"`).
  It never turns a block into a question: blocks, floors, enforced reviews, anyone else's turn, unattended runs,
  sub-agents and background saves are as without it.
- It ends at its expiry, with `snooze off`, or as soon as setup is complete (`complete`, `end`).

The owner is told once when it starts and once when it ends, in a line added to the agent's next reply to them
(`line_for`): in a direct chat with what it does and how to end it, or, at the end, what is still missing for the chat
they use; in a room only that Sentrook is connected or that setup mode ended. `SENTROOK_SETUP_WINDOW=off` starts none.
The OpenClaw plugin keeps the same file, rule and text.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import snooze
from .store import Store, file_lock, read_time

WINDOW = timedelta(hours=1)
FILE = "setup-window.json"
#: Who set the window's snooze entry.
SET_BY = {"basis": ["setup_window"], "platform": "", "sender_ref": None}
ENV = "SENTROOK_SETUP_WINDOW"
_MAX_ENTRIES = 200


def enabled(env: Mapping[str, str]) -> bool:
    """`SENTROOK_SETUP_WINDOW=off` (or 0, false, no): a new install starts no setup window."""
    return str(env.get(ENV) or "").strip().lower() not in ("off", "0", "false", "no")


def load(state_dir: Path) -> dict[str, Any] | None:
    try:
        data = json.loads((Path(state_dir) / FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save(state_dir: Path, m: dict[str, Any]) -> None:
    path = Path(state_dir) / FILE
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(m, f)
    tmp.replace(path)


def _update(state_dir: Path, fn: Callable[[dict[str, Any]], bool]) -> bool:
    path = Path(state_dir) / FILE
    if not path.exists():
        return False
    with file_lock(path):
        m = load(state_dir)
        if m is None or not fn(m):
            return False
        _save(state_dir, m)
        return True


def scanned_before(state_dir: Path) -> bool:
    """A session in the state folder holds a scored call: this install has scanned before."""
    folder = Path(state_dir) / "sessions"
    try:
        files = [p for p in folder.iterdir() if p.suffix == ".json"]
    except OSError:
        return False
    for p in files:
        try:
            s = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        history = s.get("history") if isinstance(s, dict) else None
        if isinstance(history, list) and any(
            isinstance(e, dict)
            and isinstance(e.get("risk"), (int, float))
            and not isinstance(e.get("risk"), bool)
            for e in history
        ):
            return True
    return False


def until(data: dict[str, Any] | None, now: datetime) -> datetime | None:
    """The window's live snooze entry's expiry, or None."""
    out = None
    for e in (data or {}).get("snoozes") or []:
        if not isinstance(e, dict) or e.get("scope") != "setup":
            continue
        at = read_time(e.get("expires_at"))
        if at is not None and now < at <= now + WINDOW and (out is None or at > out):
            out = at
    return out


def begin(state_dir: Path, now: datetime) -> datetime | None:
    """On a successful scan: start the window if this install never had one. Returns its expiry when it started now.
    The marker is created exclusively first, so of two processes scanning at once only one starts it."""
    state_dir = Path(state_dir)
    path = state_dir / FILE
    if path.exists():
        return None
    earlier = scanned_before(state_dir)
    ends = now + WINDOW
    marker: dict[str, Any] = (
        {"version": 1, "skipped": "scanned_before"}
        if earlier
        else {
            "version": 1,
            "started_at": snooze.iso(now),
            "expires_at": snooze.iso(ends),
            "start_shown": False,
            "end_shown": False,
        }
    )
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(marker, f)
    if earlier:
        return None
    store = Store(state_dir)
    with snooze._LOCK, file_lock(state_dir / "snooze.json"):
        data = store.load_snooze()
        if data is None:
            return None
        entry = {
            "scope": "setup",
            "set_at": snooze.iso(now),
            "expires_at": snooze.iso(ends),
            "set_by": SET_BY,
        }
        kept = [
            e for e in data["snoozes"] if not (isinstance(e, dict) and e.get("scope") == "setup")
        ]
        data["snoozes"] = [*kept, entry][-_MAX_ENTRIES:]
        store.save_snooze(data)
    return ends


def phase(m: dict[str, Any] | None, data: dict[str, Any] | None, now: datetime) -> str:
    """Where the window stands: `none` (never started), `live`, or ended: `complete`, `expired` or `off` (the owner
    turned it off with `snooze off`)."""
    if not m or not m.get("started_at"):
        return "none"
    if m.get("end_reason") == "complete":
        return "complete"
    if until(data, now) is not None:
        return "live"
    ends = read_time(m.get("expires_at"))
    return "off" if ends is not None and now < ends else "expired"


def complete(s: dict[str, Any]) -> bool:
    """Setup is complete: signed in with valid scan settings, not in observe mode, a notice target set, and no chat
    app where approval prompts cannot reach the owner (one where Sentrook cannot tell does not hold the window
    open)."""
    routes = s.get("approval_routes")
    return (
        bool(s.get("scan_ok"))
        and not s.get("credentials_missing")
        and s.get("mode") != "observe"
        and bool((s.get("notice") or {}).get("target"))
        and isinstance(routes, list)
        and all(r.get("ok") is not False for r in routes)
    )


def end(state_dir: Path, now: datetime) -> bool:
    """End a live window because setup is complete: its snooze entry goes and the marker says why."""
    state_dir = Path(state_dir)
    store = Store(state_dir)
    with snooze._LOCK, file_lock(state_dir / "snooze.json"):
        data = store.load_snooze()
        if data is None or until(data, now) is None:
            return False
        data["snoozes"] = [
            e for e in data["snoozes"] if not (isinstance(e, dict) and e.get("scope") == "setup")
        ]
        store.save_snooze(data)

    def mark(m: dict[str, Any]) -> bool:
        m["ended_at"] = snooze.iso(now)
        m["end_reason"] = "complete"
        return True

    _update(state_dir, mark)
    return True


def mark_shown(state_dir: Path, which: str) -> None:
    """Record that the start or end line was shown (or, for a window the owner turned off, needs none)."""
    key = "start_shown" if which == "start" else "end_shown"

    def mark(m: dict[str, Any]) -> bool:
        if m.get(key):
            return False
        m[key] = True
        return True

    _update(Path(state_dir), mark)


def clock(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%H:%M UTC")


def line_for(
    m: dict[str, Any] | None,
    data: dict[str, Any] | None,
    now: datetime,
    direct: bool,
    cmd: Callable[[str], str],
    route: dict[str, Any] | None = None,
    notice_missing: bool = False,
) -> tuple[str, str] | None:
    """The line to add to the owner's reply now, and which one it is (`start` or `end`); None when there is none.
    `direct`: the owner's own direct chat (details); otherwise a room or a chat the plugin cannot tell, where the line
    says no more than that Sentrook is connected or that setup mode ended. `route`: whether approval prompts reach the
    owner in the chat app in use (`setup_report.approval_routes`' entry for it)."""
    p = phase(m, data, now)
    if p == "none" or not m:
        return None
    if p == "live":
        if m.get("start_shown"):
            return None
        ends = until(data, now)
        assert ends is not None
        return "start", (
            f"Sentrook is connected. Setup mode until {clock(ends)}: actions you ask for that would need your "
            f"approval are allowed and logged; blocks still stop. End it now: {cmd('snooze')} off."
            if direct
            else "Sentrook is connected."
        )
    if m.get("end_shown") or p == "off":
        return None
    if not direct:
        return "end", "Sentrook setup mode has ended."
    parts = [
        "Setup mode ended: setup is complete, so actions that need your approval ask you again."
        if p == "complete"
        else "Setup mode ended: actions that need your approval ask you again."
    ]
    if route and route.get("ok") is False:
        parts.append(
            f"Approval cards do not reach you in {route.get('app')} yet: {route.get('text')}"
        )
    if notice_missing:
        parts.append(f"No notice target is set: send {cmd('notify')} here in this chat.")
    return "end", " ".join(parts)


def status_text(data: dict[str, Any] | None, now: datetime) -> str | None:
    """`status` and the setup report: the window while it is on, or None."""
    ends = until(data, now)
    return f"on until {ends.astimezone(UTC).strftime('%Y-%m-%d %H:%M UTC')}" if ends else None


def with_line(content: str, line: str) -> str:
    """The reply with the line added, as the owner's other notices are marked."""
    return f"{content}\n\n🪶 {line}"


#: How long after the owner's turn a reply still counts as the reply to it.
TURN = timedelta(minutes=15)
