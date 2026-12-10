"""The free daily limit on scans that use the AI model, per signed-in user.

Each caller (the token's caller id: `fidu_user_id`, then `user_id`, then `sub`) may run `limit` scans a UTC calendar
day with the AI model. A scan is counted when it is about to ask the model; over the limit it still runs, without the
model (`take` says so), and nothing is sent to the model provider. Counts reset at 00:00 UTC.

Only counts are kept: a keyed hash of the caller id, the day and the number of scans. In one process, like the rate
limiter: a restart resets the counts and each instance counts on its own, both in the user's favour.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

_MAX_USERS = 10_000


@dataclass(frozen=True)
class Allowance:
    """One scan's answer from the limit."""

    #: Whether the scan may use the AI model.
    allowed: bool
    #: The caller's AI-model scans today, this one included when allowed.
    scans: int
    limit: int
    #: When the count starts again (the next 00:00 UTC).
    resets_at: datetime
    #: True for the caller's first scan of the day refused by the limit.
    reached_now: bool = False


@dataclass
class _Entry:
    day: date
    scans: int
    reached: bool = False


def _utc_now() -> datetime:
    return datetime.now(UTC)


class FreeModelLimit:
    """Counts AI-model scans per caller per UTC day. Thread-safe: scans run on the server's request threads."""

    def __init__(
        self, limit: int, key: str | bytes, *, now: Callable[[], datetime] = _utc_now
    ) -> None:
        if limit < 1:
            raise ValueError("the free limit must be at least one scan a day")
        self.limit = limit
        self._key = key.encode() if isinstance(key, str) else key
        self._now = now
        self._lock = threading.Lock()
        self._entries: dict[str, _Entry] = {}

    def _hash(self, caller: str) -> str:
        return hmac.new(self._key, b"free-limit\0" + caller.encode(), hashlib.sha256).hexdigest()[
            :32
        ]

    def resets_at(self) -> datetime:
        """When today's counts start again: the next 00:00 UTC."""
        today = self._now().astimezone(UTC).date()
        return datetime.combine(today + timedelta(days=1), time(0), tzinfo=UTC)

    def take(self, caller: str) -> Allowance:
        """Counts one AI-model scan for `caller` when it is under the limit today."""
        now = self._now().astimezone(UTC)
        today = now.date()
        resets_at = datetime.combine(today + timedelta(days=1), time(0), tzinfo=UTC)
        key = self._hash(caller)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.day != today:
                if entry is None and len(self._entries) >= _MAX_USERS:
                    self._evict_unlocked(today)
                entry = self._entries[key] = _Entry(day=today, scans=0)
            if entry.scans < self.limit:
                entry.scans += 1
                return Allowance(True, entry.scans, self.limit, resets_at)
            first = not entry.reached
            entry.reached = True
            return Allowance(False, entry.scans, self.limit, resets_at, reached_now=first)

    def users(self) -> dict[str, int]:
        """Users with AI-model scans today: `over` had a scan run without the model because of the limit, `under` did
        not (yet)."""
        today = self._now().astimezone(UTC).date()
        with self._lock:
            todays = [e for e in self._entries.values() if e.day == today]
        over = sum(1 for e in todays if e.reached)
        return {"under": len(todays) - over, "over": over}

    def _evict_unlocked(self, today: date) -> None:
        """Makes room: entries from earlier days first; when every entry is today's, the half with the fewest scans,
        so a user already over the limit keeps their count."""
        old = [k for k, e in self._entries.items() if e.day != today]
        if not old:
            by_use = sorted(
                self._entries, key=lambda k: (self._entries[k].reached, self._entries[k].scans)
            )
            old = by_use[: max(1, len(by_use) // 2)]
        for k in old:
            del self._entries[k]
