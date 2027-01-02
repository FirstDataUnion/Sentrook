"""Renders the per-host documentation pages from one template each.

Both hosts share every idea in the docs, but spell almost every command and setting differently. Each page in
`docs/src/` is written once and rendered into `docs/<host>/`, so a reader only ever sees their own host's commands
and the two hosts' pages cannot drift apart. The rendered pages are committed, so they read on GitHub; `docs.py
check` fails when one is out of date.

A template is markdown with:
- `{{cmd VERB}}`: the chat command as the owner types it on the host (`/sentrook grant`, `/sentrook grant`);
- `{{cli VERB}}`: its command-line form (`hermes sentrook grant`);
- `{{NAME}}`: the host's value for NAME (`VALUES`), which may itself hold placeholders;
- a block for one host only: a line `{{#openclaw}}`, the lines for that host, then a line `{{/openclaw}}`.

Command spellings come from the agent skills' renderer (`integrations/skills/render.py`), so the docs and the
skills always name a command the same way.

    python3 integrations/docs/pages.py          # write the rendered pages
    python3 integrations/docs/pages.py --check  # exit 1 when a rendered page is out of date
    python3 integrations/docs/pages.py --store DIR  # write each host's store page into DIR, to read it

The store pages (`store-page.md`, one template for both hosts) are what each plugin store shows: they are rendered
into the host READMEs (`READMES`), which the Hermes catalog and ClawHub display. `--store` renders them elsewhere, to
read a draft.

`{{tested_floor}}` and `{{tested_latest}}` are the host versions the compatibility check runs on, read from
`integrations/<host>/compat/versions.txt`, so a version bump only has to render the pages again.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SRC = REPO / "docs" / "src"
STORE_PAGE = HERE / "store-page.md"

sys.path.insert(0, str(REPO / "integrations" / "skills"))

import render as skills  # noqa: E402

#: Where a store page's links point. A store shows the page away from this repository, so its links are absolute.
#: `docs` is the documentation website (integrations/docs/website.py builds it from `docs/`): a page
#: `docs/a/b.md` is at `{docs}/a/b/`. Images stay on GitHub: ClawHub shows a store page's images through an image
#: proxy that loads only from hosts it allows, and it refuses firstdataunion.org.
LINKS = {
    "repo": "https://github.com/FirstDataUnion/Sentrook",
    "docs": "https://firstdataunion.org/sentrook/docs",
    "images": "https://raw.githubusercontent.com/FirstDataUnion/Sentrook/main/docs/images",
}

#: What differs between the hosts, beyond how commands are spelled.
VALUES: dict[str, dict[str, str]] = {
    "openclaw": {
        "host": "OpenClaw",
        "other_host": "Hermes",
        "other_host_dir": "hermes",
        "min_version": "2026.9.5",
        "version_command": "openclaw --version",
        "agent": "the agent",
        "store": "ClawHub",
        "store_button": "Install in OpenClaw",
        # The store command is a best guess until the listing is live: it is used nowhere else.
        "install": "openclaw plugins install clawhub:@firstdataunion/sentrook-openclaw",
        "enable": "openclaw plugins enable sentrook && openclaw gateway restart",
        "restart": "openclaw gateway restart",
        "docker_login": "docker compose exec <service> openclaw sentrook login",
        "terminal_chat": "openclaw tui",
        "host_dir": "openclaw",
        "plugin_facts": "plugin version",
        "unscanned_extra": ", and OpenClaw's tool catalog calls (`tool_search`, `tool_describe`)",
        "hook_before": "before_tool_call",
        "k_review": "reviewAt",
        "k_block": "blockAt",
        "k_timeout": "timeoutMs",
        "k_history": "historyLimit",
        "k_input_cap": "inputCapBytes",
        "k_scan_error": "onScanError",
        "always_line": '"Always allow" also trusts paste.example.net until you revoke it.',
        "unattended": "a scheduled job, a heartbeat, a sub-agent or a webhook",
        "dashboard": "the Control UI (`openclaw dashboard`)",
        "config_set": "openclaw config set plugins.entries.sentrook.config",
        "hide_key": "hideToolCalls",
        "state_dir": "~/.openclaw/sentrook/",
        "update": "openclaw plugins update sentrook && openclaw gateway restart",
        "uninstall": "openclaw plugins uninstall sentrook --force && openclaw gateway restart",
        "disable": "openclaw plugins disable sentrook",
        **LINKS,
        "first_prompt": "list the files in your workspace",
        "observe": "openclaw config set plugins.entries.sentrook.config.mode observe",
    },
    "hermes": {
        "host": "Hermes",
        "other_host": "OpenClaw",
        "other_host_dir": "openclaw",
        "min_version": "0.23.0",
        "version_command": "hermes --version",
        "agent": "the bot",
        "store": "the Hermes plugin catalog",
        "store_button": "Install in Hermes",
        # The store command is a best guess until the listing is live: it is used nowhere else.
        "install": "hermes plugins install sentrook --enable",
        "restart": "hermes gateway restart",
        "docker_login": "docker exec -it <container> hermes sentrook login",
        "terminal_chat": "hermes chat",
        "host_dir": "hermes",
        "plugin_facts": "plugin version and build",
        "unscanned_extra": "",
        "hook_before": "pre_tool_call",
        "k_review": "review_at",
        "k_block": "block_at",
        "k_timeout": "timeout_ms",
        "k_history": "history_limit",
        "k_input_cap": "input_cap_bytes",
        "k_scan_error": "on_scan_error",
        "always_line": '"Session" also trusts paste.example.net in this chat, "Always" until you revoke it.',
        "unattended": "a scheduled job, a webhook or the API server",
        "dashboard": "`hermes dashboard`",
        "config_set": "hermes config set plugins.entries.sentrook.settings",
        "hide_key": "hide_tool_calls",
        "state_dir": "~/.hermes/sentrook/",
        "update": "hermes plugins update sentrook && hermes gateway restart",
        "uninstall": "hermes plugins remove sentrook && hermes gateway restart",
        "disable": "hermes plugins disable sentrook",
        **LINKS,
        "first_prompt": "list the files in your home folder",
        "observe": "hermes config set plugins.entries.sentrook.settings.mode observe",
    },
}

NOTE = "<!-- Generated from docs/src/{name} by integrations/docs/pages.py. Edit the template, then render. -->\n\n"
STORE_NOTE = (
    "<!-- Generated from integrations/docs/store-page.md by integrations/docs/pages.py. Edit the template, then "
    "render. -->\n\n"
)

#: Where each host's store page is written. A store shows the README of what it lists: the Hermes catalog the
#: mirror's (a copy of the host README), ClawHub and npm the package's.
READMES = {
    "hermes": ("integrations/hermes/README.md",),
    "openclaw": ("integrations/openclaw/README.md", "integrations/openclaw/plugin/README.md"),
}


def tested(host: str) -> dict[str, str]:
    """The host versions the compatibility check runs on (`compat/versions.txt`): its floor and the latest."""
    roles = {}
    for raw in (REPO / "integrations" / host / "compat" / "versions.txt").read_text().splitlines():
        line = raw.split("#", 1)[0].split()
        if len(line) == 2:
            roles[line[0]] = line[1]
    return {"tested_floor": roles["floor"], "tested_latest": roles["latest"]}


BLOCK = re.compile(r"^\{\{#([a-z]+)\}\}\n(.*?)^\{\{/\1\}\}\n", re.M | re.S)
PLACEHOLDER = re.compile(r"\{\{(?:(cmd|cli) ([a-z-]+(?: [a-z]+)?)|([a-z_]+))\}\}")


def render(text: str, host: str) -> str:
    """`text` for `host`: other hosts' blocks dropped, every placeholder replaced."""

    def block(m: re.Match[str]) -> str:
        if m[1] not in VALUES:
            raise KeyError(f"no host {m[1]!r}")
        return m[2] if m[1] == host else ""

    def sub(m: re.Match[str]) -> str:
        if m[1] == "cmd":
            return skills.chat(host, m[2])
        if m[1] == "cli":
            verb, _, more = m[2].partition(" ")
            return f"{skills.cli(host, verb)} {more}".rstrip()
        if m[3] in ("tested_floor", "tested_latest"):
            return tested(host)[m[3]]
        return PLACEHOLDER.sub(sub, VALUES[host][m[3]])

    out = PLACEHOLDER.sub(sub, BLOCK.sub(block, text))
    left = re.search(r"\{\{.*?\}\}", out)
    if left:
        raise ValueError(f"unknown placeholder {left[0]!r}")
    return out


def store_page(host: str) -> str:
    """The host's store page: what its store shows as the plugin's page. The OpenClaw page carries the disclosure
    paragraph between `docs.py`'s markers; the Hermes catalog carries it in the listing's description."""
    import docs  # noqa: PLC0415  (docs.py imports this module for `check`)

    text = render(STORE_PAGE.read_text(), host)
    details = docs.LISTING_DETAILS.get(f"integrations/{host}/plugin/README.md")
    return docs.synced(text, STORE_PAGE.name, details) if details else text


def outputs() -> dict[Path, str]:
    """Every rendered page, by path, with its expected contents."""
    out: dict[Path, str] = {}
    for template in sorted(SRC.glob("*.md")):
        for host in VALUES:
            out[REPO / "docs" / host / template.name] = NOTE.format(name=template.name) + render(
                template.read_text(), host
            )
    for host, paths in READMES.items():
        for rel in paths:
            out[REPO / rel] = STORE_NOTE + store_page(host)
    return out


def stale() -> list[Path]:
    """Rendered pages that are missing or differ from their template."""
    return [
        p.relative_to(REPO)
        for p, text in outputs().items()
        if not p.exists() or p.read_text() != text
    ]


def main(argv: list[str]) -> int:
    if "--store" in argv:
        out = Path(argv[argv.index("--store") + 1])
        out.mkdir(parents=True, exist_ok=True)
        for host in VALUES:
            (out / f"store-{host}.md").write_text(store_page(host))
            print(f"wrote {out / f'store-{host}.md'}")
        return 0
    if "--check" in argv:
        old = stale()
        if old:
            print("out of date (run python3 integrations/docs/pages.py):")
            print("\n".join(f"  {p}" for p in old))
        return 1 if old else 0
    for path, text in outputs().items():
        if path.exists() and path.read_text() == text:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        print(f"wrote {path.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
