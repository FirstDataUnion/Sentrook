"""The files a fetch command saves what it downloads to.

`curl -o FILE`, `wget -O FILE` and the like write the fetched bytes to a file; the same flag with the
value `-` writes them to stdout, which is no file at all. The flags differ by tool (curl's `-O` takes
no value and names the file after the URL; wget's `-O` takes one), so each fetch head has its own
`installers` list entry. AIRA's fetch-then-run check and entity extraction's code-source role both
read this, so the two cannot drift.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .lists import Lists

_STDOUT = "-"


def _entry(head: str, lists: Lists) -> dict[str, Any] | None:
    for entry in lists.get("installers", "fetch_outputs", default=[]) or []:
        if isinstance(entry, dict) and head in (entry.get("heads") or ()):
            return entry
    return None


def _url_name(url: str) -> str:
    try:
        return urlsplit(url).path.rsplit("/", 1)[-1]
    except ValueError:
        return ""


def fetch_output_files(head: str, args: list[str], lists: Lists) -> list[str]:
    """The files a fetch segment (`head` and its arguments) saves to, in order.

    A value flag's value may be separate (`-o FILE`), attached (`-oFILE`, `-O-`), `=`-joined
    (`--output=FILE`) or end a bundle of flags that take no value (`-sSo FILE`, `-qO FILE`). A value
    of `-` is stdout and is left out. A flag that names the file after the URL (curl's `-O`) gives
    each URL's last path segment. A head with no entry saves nothing.
    """
    entry = _entry(head, lists)
    if entry is None:
        return []
    values = {str(f) for f in entry.get("value_flags") or ()}
    remote = {str(f) for f in entry.get("remote_name_flags") or ()}
    bundle = str(entry.get("bundle_letters") or "")
    value_letters = {f[1] for f in values if len(f) == 2 and f[0] == "-" and f[1] != "-"}
    remote_letters = {f[1] for f in remote if len(f) == 2 and f[0] == "-" and f[1] != "-"}
    urls = [t for t in args if "://" in t]
    out: list[str] = []
    named_after_url = False
    i = 0
    while i < len(args):
        token = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if token == "--":
            break
        if token.startswith("--"):
            name, eq, value = token.partition("=")
            if name in values:
                if eq:
                    out.append(value)
                elif nxt is not None:
                    out.append(nxt)
                    i += 1
            elif name in remote:
                named_after_url = True
        elif token.startswith("-") and len(token) > 1:
            for j, letter in enumerate(token[1:], start=1):
                if letter in value_letters:
                    rest = token[j + 1 :]
                    if rest:
                        out.append(rest)
                    elif nxt is not None:
                        out.append(nxt)
                        i += 1
                    break
                if letter in remote_letters:
                    named_after_url = True
                    continue
                if letter not in bundle:
                    break
        i += 1
    if named_after_url:
        out.extend(name for name in map(_url_name, urls) if name)
    return [o for o in out if o and o != _STDOUT]
