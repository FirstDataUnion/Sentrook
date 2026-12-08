#!/usr/bin/env python3
"""Build the documentation website from the Markdown pages in `docs/`.

Every page under `docs/` (the rendered host pages and the shared ones, not the templates in `docs/src/`)
becomes one HTML page with the site's navigation around it. The site is plain files: no script runs in the
reader's browser and nothing is loaded from another site.

    uv run python integrations/docs/website.py build --out _site
    uv run python integrations/docs/website.py build --out _site --base /sentrook/docs/

`--base` is the address the site is served under (default `/sentrook/docs/`). A page `docs/a/b.md` is written
to `<out>/a/b/index.html` and served at `<base>a/b/`. The build fails on a link to a page or heading that
does not exist.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import posixpath
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from markdown_it import MarkdownIt
from markdown_it.token import Token

REPO = Path(__file__).resolve().parents[2]
DOCS = REPO / "docs"
HERE = Path(__file__).resolve().parent

REPO_URL = "https://github.com/FirstDataUnion/Sentrook"
SITE_NAME = "Sentrook docs"
DEFAULT_BASE = "/sentrook/docs/"
#: The website's own font stylesheet, on the same host as the docs. Without it the pages use system fonts.
DEFAULT_FONTS = "/wp-content/themes/fidu-theme/assets/css/fonts.css"

HOST_PAGES = (
    ("Quick start", "quick-start.md"),
    ("Everyday use", "guide.md"),
    ("Commands", "commands.md"),
    ("Behaviour", "behaviour.md"),
    ("Settings", "settings.md"),
)

#: The navigation, in order: (group title, ((label, page path under docs/), ...)).
NAV: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("", (("Overview", "README.md"),)),
    ("OpenClaw", tuple((label, f"openclaw/{name}") for label, name in HOST_PAGES)),
    ("Hermes", tuple((label, f"hermes/{name}") for label, name in HOST_PAGES)),
    (
        "About Sentrook",
        (
            ("How Sentrook works", "how-it-works.md"),
            ("Privacy and data", "privacy.md"),
            ("FAQ and troubleshooting", "faq.md"),
            ("Running it yourself", "self-hosting.md"),
        ),
    ),
)

FOOT_LINKS = (
    ("Privacy policy", "https://firstdataunion.org/privacy-policy/"),
    ("Terms of service", "https://firstdataunion.org/sentrook/terms/"),
    ("Companies that handle your data", "https://firstdataunion.org/sentrook/subprocessors/"),
    ("GitHub", REPO_URL),
)


class BuildError(Exception):
    """A page links somewhere that does not exist, or a page in the navigation is missing."""


@dataclass
class Page:
    source: str  # path under docs/, e.g. "openclaw/guide.md"
    title: str = ""
    description: str = ""
    body: str = ""
    anchors: set[str] = field(default_factory=set)
    toc: list[tuple[str, str]] = field(
        default_factory=list
    )  # (heading id, heading text), level 2 only
    links: list[tuple[str, str]] = field(default_factory=list)  # (target page, fragment) to check


def sources() -> list[str]:
    """Every page of the site, as a path under docs/."""
    found = []
    for path in sorted(DOCS.rglob("*.md")):
        relative = path.relative_to(DOCS).as_posix()
        if not relative.startswith("src/"):
            found.append(relative)
    return found


def page_url(source: str, base: str) -> str:
    """The address a page is served at."""
    if source == "README.md":
        return base
    return f"{base}{source.removesuffix('.md')}/"


def out_path(source: str, out: Path) -> Path:
    if source == "README.md":
        return out / "index.html"
    return out / source.removesuffix(".md") / "index.html"


def slug(text: str, used: dict[str, int]) -> str:
    """A heading's id, made the way GitHub makes it, so the same `#anchor` works in both places."""
    value = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    count = used.get(value, 0)
    used[value] = count + 1
    return value if count == 0 else f"{value}-{count}"


def plain(token: Token) -> str:
    """The text of an inline token, without markup."""
    parts = []
    for child in token.children or []:
        if child.type in ("text", "code_inline"):
            parts.append(child.content)
        elif child.type in ("softbreak", "hardbreak"):
            parts.append(" ")
    return "".join(parts)


def rewrite(target: str, page: Page, base: str, pages: set[str]) -> str:
    """Where a link or image in `page` points on the site."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("/"):
        return target
    path, _, fragment = target.partition("#")
    if not path:
        page.links.append((page.source, fragment))
        return target
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(page.source), path))
    if resolved in pages:
        page.links.append((resolved, fragment))
        return page_url(resolved, base) + (f"#{fragment}" if fragment else "")
    if resolved.startswith("images/"):
        if not (DOCS / resolved).is_file():
            raise BuildError(f"{page.source}: image {target} does not exist")
        return f"{base}{resolved}"
    # Anything else lives in the repository, outside the site.
    in_repo = posixpath.normpath(posixpath.join("docs", resolved))
    if in_repo.startswith("..") or not (REPO / in_repo).exists():
        raise BuildError(f"{page.source}: link {target} points at nothing")
    return f"{REPO_URL}/blob/main/{in_repo}" + (f"#{fragment}" if fragment else "")


def render_page(source: str, base: str, pages: set[str]) -> Page:
    page = Page(source=source)
    markdown = MarkdownIt("commonmark", {"html": False}).enable("table")
    text = (DOCS / source).read_text(encoding="utf-8")
    # A rendered page opens with a "generated from" comment for editors; it is not part of the page.
    tokens = markdown.parse(re.sub(r"\A\s*<!--.*?-->\s*", "", text, flags=re.DOTALL))
    used: dict[str, int] = {}
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            text = plain(tokens[index + 1])
            if token.tag == "h1":
                page.title = page.title or text
                continue
            anchor = slug(text, used)
            token.attrSet("id", anchor)
            page.anchors.add(anchor)
            if token.tag == "h2":
                page.toc.append((anchor, text))
            link = Token("html_inline", "", 0)
            link.content = (
                f'<a class="anchor" href="#{anchor}" aria-label="Link to this section">#</a>'
            )
            tokens[index + 1].children.append(link)
        elif token.type == "inline":
            if not page.description and index and tokens[index - 1].type == "paragraph_open":
                page.description = re.sub(r"\s+", " ", plain(token)).strip()
            for child in token.children or []:
                if child.type == "link_open":
                    child.attrSet("href", rewrite(str(child.attrGet("href")), page, base, pages))
                elif child.type == "image":
                    child.attrSet("src", rewrite(str(child.attrGet("src")), page, base, pages))
                    child.attrSet("loading", "lazy")
    if not page.title:
        raise BuildError(f"{source}: no '# Title' heading")
    markdown.options["html"] = (
        True  # only for the anchor links added above; the page text was parsed without it
    )
    body = markdown.renderer.render(tokens, markdown.options, {})
    page.body = body.replace("<table>", '<div class="table"><table>').replace(
        "</table>", "</table></div>"
    )
    return page


def navigation(current: str, base: str) -> str:
    parts = []
    for title, entries in NAV:
        if title:
            parts.append(f"<h2>{html.escape(title)}</h2>")
        parts.append("<ul>")
        for label, source in entries:
            here = ' aria-current="page"' if source == current else ""
            parts.append(
                f'<li><a href="{page_url(source, base)}"{here}>{html.escape(label)}</a></li>'
            )
        parts.append("</ul>")
    return "\n".join(parts)


def document(page: Page, base: str, fonts: str, style: str) -> str:
    toc = ""
    if len(page.toc) > 1:
        items = "\n".join(
            f'<li><a href="#{anchor}">{html.escape(text)}</a></li>' for anchor, text in page.toc
        )
        toc = f"<h2>On this page</h2>\n<ul>\n{items}\n</ul>"
    title = SITE_NAME if page.source == "README.md" else f"{page.title} · {SITE_NAME}"
    description = html.escape(page.description[:200], quote=True)
    foot = " · ".join(f'<a href="{url}">{html.escape(label)}</a>' for label, url in FOOT_LINKS)
    fonts_link = (
        f'<link rel="stylesheet" href="{html.escape(fonts, quote=True)}">\n' if fonts else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{description}">
<link rel="icon" href="{base}assets/sentrook-icon.png">
{fonts_link}<link rel="stylesheet" href="{base}assets/site.css?v={style}">
</head>
<body>
<header class="top">
<a class="brand" href="{base}"><img src="{base}assets/sentrook-mark.svg" alt="" width="28" height="28">{SITE_NAME}</a>
<nav aria-label="Site">
<a href="https://firstdataunion.org/sentrook/">Sentrook</a>
<a href="{REPO_URL}">GitHub</a>
</nav>
</header>
<div class="layout">
<aside class="side">
<input type="checkbox" id="pages-toggle" class="pages-toggle">
<label for="pages-toggle" class="pages-label">Pages</label>
<nav aria-label="Documentation">
{navigation(page.source, base)}
</nav>
</aside>
<main>
{page.body}
<footer class="foot">
<p>{foot}</p>
<p>Sentrook is run by First International Data Union Ltd, a UK not-for-profit.</p>
</footer>
</main>
<aside class="toc" aria-label="On this page">
{toc}
</aside>
</div>
</body>
</html>
"""


def check(pages: dict[str, Page]) -> None:
    """Every page in the navigation exists, every page is in the navigation, every link lands."""
    listed = [source for _, entries in NAV for _, source in entries]
    problems = [
        f"navigation lists {source}, which is not in docs/"
        for source in listed
        if source not in pages
    ]
    problems += [
        f"docs/{source} is not in the navigation" for source in pages if source not in listed
    ]
    for page in pages.values():
        for target, fragment in page.links:
            if fragment and fragment not in pages[target].anchors:
                problems.append(f"docs/{page.source}: no heading #{fragment} in docs/{target}")
    if problems:
        raise BuildError("\n".join(problems))


def build(out: Path, base: str = DEFAULT_BASE, fonts: str = DEFAULT_FONTS) -> list[Path]:
    """Write the site to `out` (emptied first) and return the files written."""
    if not base.startswith("/") or not base.endswith("/"):
        raise BuildError(f"--base must start and end with '/': {base}")
    names = set(sources())
    pages = {source: render_page(source, base, names) for source in sorted(names)}
    check(pages)

    if out.exists():
        # Only ever empty a folder this script wrote, or an empty one.
        if any(out.iterdir()) and not (out / "assets" / "site.css").is_file():
            raise BuildError(
                f"{out} is not empty and was not written by this script; choose another folder"
            )
        shutil.rmtree(out)
    assets = out / "assets"
    assets.mkdir(parents=True)
    css = (HERE / "website.css").read_text(encoding="utf-8")
    (assets / "site.css").write_text(css, encoding="utf-8")
    shutil.copyfile(REPO / "brand" / "sentrook-mark-white.svg", assets / "sentrook-mark.svg")
    shutil.copyfile(REPO / "brand" / "sentrook-icon-512.png", assets / "sentrook-icon.png")
    shutil.copytree(DOCS / "images", out / "images")
    style = hashlib.sha256(css.encode()).hexdigest()[:10]

    written = []
    for source, page in pages.items():
        target = out_path(source, out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(document(page, base, fonts, style), encoding="utf-8")
        written.append(target)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    build_command = commands.add_parser("build", help="write the site to a folder")
    build_command.add_argument(
        "--out", type=Path, required=True, help="folder to write; emptied first"
    )
    build_command.add_argument(
        "--base", default=DEFAULT_BASE, help=f"address the site is served under ({DEFAULT_BASE})"
    )
    build_command.add_argument(
        "--fonts", default=DEFAULT_FONTS, help="font stylesheet to link; empty for none"
    )
    args = parser.parse_args(argv)
    try:
        written = build(args.out, args.base, args.fonts)
    except BuildError as error:
        print(error, file=sys.stderr)
        return 1
    print(f"wrote {len(written)} pages to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
