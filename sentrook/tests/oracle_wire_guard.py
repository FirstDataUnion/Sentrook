"""The check every oracle lookup in the test suite passes: no value sent to the remote oracle carries a
local part, the text before an `@` that makes an address a person's.

An `@` is allowed only as a leading mark (a recipient's mail domain `@domain`, an npm scope `@scope/…`,
`npm:@scope/…`) and, for a package, MCP server or plugin, before the version or dist-tag pinned at its end
(`@1.4.2`, `@^0.3`, `@latest`). A recipient goes as `@domain` and nothing else. `%40` and the full-width
and small commercial at count as an `@`. This is written apart from the client's own rule, and in places
stricter, so a change there cannot quietly loosen it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

PINNED_KINDS = frozenset({"package", "mcp_server", "plugin"})
TAGS = frozenset(
    {"latest", "next", "beta", "alpha", "canary", "rc", "dev", "nightly", "stable", "experimental"}
)

_AT_LIKE = re.compile(r"%40|＠|﹫", re.IGNORECASE)
_HOST_CHAR = r"[^\s@()<>?,;:\"'\[\]\\/.]"
_RECIPIENT = re.compile(rf"@{_HOST_CHAR}+(?:\.{_HOST_CHAR}+)+")
_SCOPE = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?@[a-z0-9][a-z0-9._~-]*/", re.IGNORECASE)


def _is_pin(pin: str) -> bool:
    """A version (`1.4.2`, `^0.3`, `1.x`, `2.0.0-rc.1`) or a dist-tag by name, never a word with a dot whose
    last part is letters (a mail domain)."""
    if pin.lower() in TAGS:
        return True
    if not pin or pin.lstrip("^~<>=v")[:1] not in tuple("0123456789"):
        return False
    if any(c in pin for c in " /:@"):
        return False
    if re.split(r"[-+]", pin, maxsplit=1)[0].count(".") > 2:  # an IPv4 address, not a version
        return False
    last = pin.rsplit(".", 1)[-1]
    return "." not in pin or not last.isalpha() or last.lower() == "x"


def local_parts(entities: Iterable[dict[str, Any]]) -> list[str]:
    """The `kind:value` of every wire entity whose value has a local part (empty when the request is clean)."""
    bad = []
    for e in entities:
        kind, value = str(e.get("kind")), str(e.get("value"))
        seen = _AT_LIKE.sub("@", value)
        if kind == "recipient":
            if not _RECIPIENT.fullmatch(seen):
                bad.append(f"{kind}:{value}")
            continue
        rest = _SCOPE.sub("", seen, count=1)
        remote = kind == "mcp_server" and seen.strip().lower().startswith(
            "remote:"
        )  # a host: never pinned
        if kind in PINNED_KINDS and not remote and "@" in rest:
            name, _, pin = rest.rpartition("@")
            if name and _is_pin(pin):
                rest = name
        if "@" in rest:
            bad.append(f"{kind}:{value}")
    return bad
