#!/usr/bin/env python3
"""Rebuild integrations/feedback-catalog.json from public MCP server and skill listings.

The plugins' weekly usage profile names an installed MCP server or skill only when the name is in
this catalog; every other name is counted as `custom`. Run before each release:

    uv run python integrations/tools/update_feedback_catalog.py           # fetch and write
    uv run python integrations/tools/update_feedback_catalog.py --check   # validate, no network

Sources (all public, no auth). Requests carry only a generic User-Agent and the listing's own
paging parameters; nothing about the user or the machine is sent.

- The official MCP registry: every active server, by its full name (`ac.compare/air-conditioners`)
  and by its last path segment (`air-conditioners`), since local MCP config keys are short aliases.
- ClawHub, OpenClaw's skill hub: every listed skill, by slug and by display name.
- The Hermes Agent skills hub index, the file `hermes skills search` reads: by skill name and by the
  last segment of its hub identifier. It aggregates several hubs (ClawHub among them).

Stdlib only (Python 3.12+); no project dependencies needed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "feedback-catalog.json"

ABOUT = (
    "Public MCP server and skill names the plugins may name in the weekly usage profile; any other"
    " name is counted as custom. Rebuilt with integrations/tools/update_feedback_catalog.py before"
    " each release."
)

MCP_REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0/servers"
MCP_META_KEY = "io.modelcontextprotocol.registry/official"
CLAWHUB_URL = "https://clawhub.ai/api/v1/skills"
HERMES_INDEX_URL = "https://hermes-agent.nousresearch.com/docs/api/skills-index.json"

USER_AGENT = "sentrook-catalog-builder"
TIMEOUT = 30  # seconds, per listing page
INDEX_TIMEOUT = 180  # seconds, the Hermes index is one file of tens of MB
PAGE_DELAY = 0.25  # seconds between pages of one listing
MAX_PAGES = 5000  # a stuck cursor stops here instead of looping forever
RETRIES = 4

NAME = re.compile(r"^[a-z0-9][a-z0-9._/@-]{0,99}$")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SOURCES = ("mcp_registry", "clawhub", "hermes_skills_hub")


class SourceError(RuntimeError):
    pass


def fetch_json(url: str, timeout: float = TIMEOUT) -> object:
    """GETs one JSON document, retrying throttling, server errors and dropped connections."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", "Accept-Encoding": "gzip"}
    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(
                urllib.request.Request(url, headers=headers), timeout=timeout
            ) as r:
                body = r.read()
                if r.headers.get("Content-Encoding", "").lower() == "gzip":
                    body = gzip.decompress(body)
            return json.loads(body)
        except urllib.error.HTTPError as e:
            if e.code != 429 and e.code < 500 or attempt == RETRIES:
                raise SourceError(f"{url}: HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == RETRIES:
                raise SourceError(f"{url}: {e}") from e
        except json.JSONDecodeError as e:
            raise SourceError(f"{url}: not JSON ({e})") from e
        time.sleep(2 ** (attempt + 1))
    raise AssertionError("unreachable")


def pages(url: str, params: dict[str, str], next_cursor) -> Iterator[dict]:
    """Yields each page of a cursor-paged listing; `next_cursor(page)` reads the next cursor."""
    cursor, seen = None, set()
    for n in range(MAX_PAGES):
        query = dict(params, **({"cursor": cursor} if cursor else {}))
        page = fetch_json(f"{url}?{urllib.parse.urlencode(query)}")
        if not isinstance(page, dict):
            raise SourceError(f"{url}: page {n + 1} is not an object")
        yield page
        cursor = next_cursor(page)
        if not cursor:
            return
        if cursor in seen:
            raise SourceError(f"{url}: cursor repeated after page {n + 1}")
        seen.add(cursor)
        time.sleep(PAGE_DELAY)
    raise SourceError(f"{url}: still paging after {MAX_PAGES} pages")


def clean(names: Iterable[object]) -> set[str]:
    """Lowercased, stripped names that fit the catalog's name shape; anything else is dropped."""
    out = set()
    for name in names:
        if isinstance(name, str):
            name = name.strip().lower()
            if NAME.match(name):
                out.add(name)
    return out


def last_segment(name: object) -> object:
    return name.rstrip("/").rsplit("/", 1)[-1] if isinstance(name, str) else None


def mcp_registry() -> set[str]:
    names = []
    params = {"limit": "100", "version": "latest"}
    for page in pages(
        MCP_REGISTRY_URL, params, lambda p: (p.get("metadata") or {}).get("nextCursor")
    ):
        for entry in page.get("servers") or []:
            server = entry.get("server") or {}
            status = ((entry.get("_meta") or {}).get(MCP_META_KEY) or {}).get("status", "active")
            if status != "active":
                continue
            names += [server.get("name"), last_segment(server.get("name"))]
    return clean(names)


def clawhub() -> set[str]:
    names = []
    for page in pages(CLAWHUB_URL, {"limit": "200"}, lambda p: p.get("nextCursor")):
        for item in page.get("items") or []:
            names += [item.get("slug"), item.get("displayName")]
    return clean(names)


def hermes_skills_hub() -> set[str]:
    index = fetch_json(HERMES_INDEX_URL, timeout=INDEX_TIMEOUT)
    skills = index.get("skills") if isinstance(index, dict) else None
    if not isinstance(skills, list):
        raise SourceError(f"{HERMES_INDEX_URL}: no skills list")
    names = []
    for skill in skills:
        if isinstance(skill, dict):
            names += [skill.get("name"), last_segment(skill.get("identifier"))]
    return clean(names)


def build() -> dict:
    found: dict[str, set[str]] = {}
    for key, fetch in (
        ("mcp_registry", mcp_registry),
        ("clawhub", clawhub),
        ("hermes_skills_hub", hermes_skills_hub),
    ):
        print(f"{key}: fetching", file=sys.stderr, flush=True)
        found[key] = fetch()
        print(f"{key}: {len(found[key])} names", file=sys.stderr, flush=True)
        if not found[key]:
            raise SourceError(f"{key} returned no names; refusing to write a catalog without it")
    return {
        "about": ABOUT,
        "generated_at": dt.datetime.now(dt.UTC).date().isoformat(),
        # Distinct catalog names each source contributed (a name may come from several).
        "sources": {key: len(found[key]) for key in SOURCES},
        "mcp_servers": sorted(found["mcp_registry"]),
        "skills": sorted(found["clawhub"] | found["hermes_skills_hub"]),
    }


def problems(catalog: object) -> list[str]:
    """What is wrong with a loaded catalog; empty when it is well formed."""
    if not isinstance(catalog, dict):
        return ["not a JSON object"]
    out = []
    if not isinstance(catalog.get("about"), str) or not catalog["about"]:
        out.append("about: missing")
    if not isinstance(catalog.get("generated_at"), str) or not DAY.match(catalog["generated_at"]):
        out.append("generated_at: not YYYY-MM-DD")
    sources = catalog.get("sources")
    if not isinstance(sources, dict) or any(
        not isinstance(sources.get(k), int) or isinstance(sources.get(k), bool) or sources[k] < 0
        for k in SOURCES
    ):
        out.append(f"sources: needs a count for each of {', '.join(SOURCES)}")
    for key in ("mcp_servers", "skills"):
        names = catalog.get(key)
        if not isinstance(names, list) or not names:
            out.append(f"{key}: missing or empty")
        elif not all(isinstance(n, str) and NAME.match(n) for n in names):
            out.append(f"{key}: holds a name that is not a lowercase catalog name")
        elif any(a >= b for a, b in zip(names, names[1:], strict=False)):
            out.append(f"{key}: not sorted and unique")
    return out


def check(path: Path) -> int:
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"{path}: missing", file=sys.stderr)
        return 1
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"{path}: unreadable ({e})", file=sys.stderr)
        return 1
    found = problems(catalog)
    for p in found:
        print(f"{path}: {p}", file=sys.stderr)
    if not found:
        print(
            f"{path}: ok, {len(catalog['mcp_servers'])} MCP servers, {len(catalog['skills'])} skills,"
            f" generated {catalog['generated_at']}"
        )
    return 1 if found else 0


def write(path: Path, catalog: dict) -> None:
    # One entry per line: readable, and a rebuild diffs name by name.
    text = json.dumps(catalog, indent=0, ensure_ascii=False) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_OUT, help="catalog file (default: %(default)s)"
    )
    parser.add_argument(
        "--check", action="store_true", help="only validate the existing file; no network"
    )
    args = parser.parse_args(argv)
    if args.check:
        return check(args.out)
    try:
        catalog = build()
    except SourceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    found = problems(catalog)
    if found:
        print("error: built catalog is malformed: " + "; ".join(found), file=sys.stderr)
        return 1
    write(args.out, catalog)
    print(
        f"wrote {args.out}: {len(catalog['mcp_servers'])} MCP servers, {len(catalog['skills'])} skills"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
