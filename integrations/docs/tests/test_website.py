"""The documentation website built from `docs/` (integrations/docs/website.py)."""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import website  # noqa: E402

BASE = "/sentrook/docs/"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    website.build(out, BASE)
    return out


def pages(out: Path) -> list[Path]:
    return sorted(out.rglob("index.html"))


def local_file(out: Path, address: str) -> Path:
    path = out / address[len(BASE) :]
    return path / "index.html" if address.endswith("/") else path


def test_every_docs_page_is_built_at_its_own_address(built):
    for source in website.sources():
        assert website.out_path(source, built).is_file(), source
    assert (built / "index.html").is_file()
    assert (built / "openclaw" / "quick-start" / "index.html").is_file()
    assert len(pages(built)) == len(website.sources())


def test_every_link_and_image_on_the_site_lands(built):
    ids = {
        page: set(re.findall(r'\bid="([^"]+)"', page.read_text(encoding="utf-8")))
        for page in pages(built)
    }
    for page in pages(built):
        text = page.read_text(encoding="utf-8")
        for address in re.findall(r'(?:href|src)="([^"]+)"', text):
            assert not re.search(r"\.md(#|$)", address) or address.startswith("https://"), (
                page,
                address,
            )
            if address.startswith("#"):
                assert address[1:] in ids[page], (page, address)
            elif address.startswith(BASE):
                path, _, fragment = address.partition("#")
                target = local_file(built, path.partition("?")[0])
                assert target.is_file(), (page, address)
                if fragment:
                    assert fragment in ids[target], (page, address)


def test_a_page_loads_nothing_from_another_site_and_runs_no_script(built):
    for page in pages(built):
        text = page.read_text(encoding="utf-8")
        assert "<script" not in text, page
        for address in re.findall(r'<(?:link|img)[^>]+(?:href|src)="([^"]+)"', text):
            assert address.startswith("/"), (page, address)


def test_the_editors_note_at_the_top_of_a_rendered_page_is_not_shown(built):
    text = (built / "openclaw" / "quick-start" / "index.html").read_text(encoding="utf-8")
    assert "Generated from" not in text
    assert "<h1>Quick start: Sentrook for OpenClaw</h1>" in text


def test_the_current_page_is_marked_in_the_navigation(built):
    text = (built / "hermes" / "guide" / "index.html").read_text(encoding="utf-8")
    assert re.findall(r'<a href="([^"]+)" aria-current="page">', text) == [f"{BASE}hermes/guide/"]


def test_heading_addresses_match_the_ones_github_gives():
    used: dict[str, int] = {}
    assert website.slug("What is sent with each check", used) == "what-is-sent-with-each-check"
    assert website.slug("2. Sign in", used) == "2-sign-in"
    assert website.slug("Grants & bindings: `file`", used) == "grants--bindings-file"
    assert website.slug("2. Sign in", used) == "2-sign-in-1"


def test_a_link_to_a_page_that_does_not_exist_stops_the_build():
    page = website.Page(source="openclaw/guide.md")
    names = set(website.sources())
    assert (
        website.rewrite("../privacy.md#what-is-kept", page, BASE, names)
        == f"{BASE}privacy/#what-is-kept"
    )
    assert (
        website.rewrite("../images/dashboard-risk.png", page, BASE, names)
        == f"{BASE}images/dashboard-risk.png"
    )
    with pytest.raises(website.BuildError):
        website.rewrite("missing.md", page, BASE, names)


def test_a_folder_the_build_did_not_write_is_never_emptied(tmp_path):
    (tmp_path / "keep.txt").write_text("mine")
    with pytest.raises(website.BuildError):
        website.build(tmp_path, BASE)
    assert (tmp_path / "keep.txt").read_text() == "mine"


SITE = "https://firstdataunion.org/sentrook/docs/"


def test_links_to_the_live_site_from_store_pages_and_skills_name_pages_it_has(built):
    import pages

    repo = website.REPO
    texts = {
        path: (repo / path).read_text(encoding="utf-8")
        for paths in pages.READMES.values()
        for path in paths
    }
    for path in sorted(repo.glob("integrations/*/plugin/skills/*/SKILL.md")) + [repo / "README.md"]:
        texts[str(path.relative_to(repo))] = path.read_text(encoding="utf-8")
    assert pages.LINKS["docs"] + "/" == SITE
    found = 0
    for name, text in texts.items():
        for address in re.findall(re.escape(SITE) + r"[^\s)>\"`]*", text):
            path, _, fragment = address[len(SITE) :].rstrip(".,:;").partition("#")
            target = built / path / "index.html" if path.endswith("/") or not path else built / path
            assert target.is_file(), (name, address)
            if fragment:
                assert f'id="{fragment}"' in target.read_text(encoding="utf-8"), (name, address)
            found += 1
    assert found > 20
