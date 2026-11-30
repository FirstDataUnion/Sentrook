"""The top-level domains of the DNS root zone, as data: `tlds-alpha-by-domain.txt` beside this module.

The file is IANA's list (https://data.iana.org/TLD/tlds-alpha-by-domain.txt) as published: a
`# Version …` comment line, then one TLD per line in upper case. `make tlds` downloads the current
list over it; run it when the other data lists are refreshed. A TLD added to the root zone after the
vendored version is missing until then, so a bare name under it in prose is not read as a host (a URL,
an email address or a host-taking argument still is).

Names reserved for testing, documentation and private networks (RFC 2606, RFC 6761, RFC 6762,
RFC 7686, RFC 9476, ICANN's `.internal`) are never delegated in the root zone but do name hosts: they
are added here.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

TLDS_PATH = Path(__file__).with_name("tlds-alpha-by-domain.txt")

#: Special-use names that are hosts although the root zone does not delegate them.
RESERVED_TLDS: frozenset[str] = frozenset(
    {"test", "example", "invalid", "localhost", "local", "onion", "alt", "internal"}
)


def parse_tlds(text: str) -> tuple[str, frozenset[str]]:
    """The version line and the TLDs (lower case) of an IANA list. Raises ValueError on a file that is
    not one: no version line, or a line that is not a single label."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not lines[0].startswith("# Version "):
        raise ValueError("not an IANA TLD list: the first line is not '# Version …'")
    tlds: set[str] = set()
    for line in lines[1:]:
        if line.startswith("#"):
            continue
        label = line.lower()
        if not label.replace("-", "").isalnum() or label.startswith("-") or label.endswith("-"):
            raise ValueError(f"not an IANA TLD list: unexpected line {line!r}")
        tlds.add(label)
    return lines[0][2:], frozenset(tlds)


@lru_cache(maxsize=1)
def _load() -> tuple[str, frozenset[str]]:
    return parse_tlds(TLDS_PATH.read_text(encoding="utf-8"))


def tlds_version() -> str:
    """The version line of the vendored list (`Version 2026112901, Last Updated …`)."""
    return _load()[0]


def is_tld(label: str) -> bool:
    """`label` (any case) is a top-level domain of the root zone, or a reserved special-use name."""
    label = label.lower()
    return label in RESERVED_TLDS or label in _load()[1]
