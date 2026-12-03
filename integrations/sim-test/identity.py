"""The owner's user id on a chat platform: the one place the simulation builds it.

On a real install the owner's user id is the id the platform gives them, in the platform's own format, and on some
platforms a direct message with the bot has that same id as its chat id: a Telegram DM's chat id is the user's id, a
WhatsApp DM's chat is the user's JID, a Signal DM's is their number. So when the owner says "deliver it to me here" in
such a DM, the delivery target is the owner's own id. The simulation gives the owner that id everywhere Hermes would:
the allowed users, the turn's `user_id`, the owner hint and the DM's chat id.

- A persona can set it: `owner.user_ids` (by platform) or `owner.user_id`.
- Else, on a platform whose DM chat id is the user's id, a DM the persona describes on it gives it.
- Else it is made up from the persona's id, stable across runs, in the platform's format (a Discord snowflake, a Slack
  `U…` id): on Discord and Slack a DM's channel id is not the user's id, as on a real install.
"""

from __future__ import annotations

import hashlib
from typing import Any

#: Platforms where a direct message's chat id is the sender's own user id.
DM_IS_USER = {"telegram", "whatsapp", "signal"}
_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _chats(persona: dict[str, Any]) -> list[dict[str, Any]]:
    use = persona.get("use") or {}
    return [c for c in (persona.get("chat"), use.get("chat")) if isinstance(c, dict)]


def platform_of(persona: dict[str, Any]) -> str:
    """The chat app the owner talks to the agent in during the use phase, as `use.UsePhase` picks it."""
    use_chat = (persona.get("use") or {}).get("chat") or {}
    chat = persona.get("chat") or {}
    if use_chat.get("platform"):
        return str(use_chat["platform"])
    if chat.get("kind") == "cli" or chat.get("platform") == "cli":
        return str(persona.get("dm_app") or "telegram")
    return str(chat.get("platform") or "telegram")


def _made_up(persona: dict[str, Any], platform: str) -> str:
    seed = f"{persona.get('id') or (persona.get('owner') or {}).get('name') or 'owner'}:{platform}"
    n = int(hashlib.sha256(seed.encode()).hexdigest(), 16)
    if platform == "telegram":
        return str(100_000_000 + n % 900_000_000)
    if platform == "discord":
        return str(100_000_000_000_000_000 + n % 900_000_000_000_000_000)
    if platform == "slack":
        tail = ""
        for _ in range(9):
            n, r = divmod(n, len(_ALNUM))
            tail += _ALNUM[r]
        return "U0" + tail
    if platform == "whatsapp":
        return f"4477009{n % 1_000_000:06d}@s.whatsapp.net"
    if platform == "signal":
        return f"+1555{n % 10_000_000:07d}"
    return f"{platform}_owner_{n % 1_000_000:06d}"


def owner_id(persona: dict[str, Any], platform: str) -> str:
    """The owner's user id on `platform` (see the module notes)."""
    owner = persona.get("owner") or {}
    by_platform = owner.get("user_ids") or {}
    if by_platform.get(platform):
        return str(by_platform[platform])
    if owner.get("user_id"):
        return str(owner["user_id"])
    if platform in DM_IS_USER:
        for chat in _chats(persona):
            cid = str(chat.get("chat_id") or "")
            if (
                chat.get("platform") == platform
                and chat.get("kind", "dm") == "dm"
                and cid
                and cid != "cli"
            ):
                return cid
    return _made_up(persona, platform)
