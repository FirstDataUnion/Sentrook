"""The per-host documentation pages (integrations/docs/pages.py)."""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pages  # noqa: E402


def test_each_host_gets_its_own_spelling_of_a_command():
    text = "Send `{{cmd grant}}` or run `{{cli grant}}`. Open to all: `{{cmd status}}`. `{{cli history}} 5`."
    assert pages.render(text, "openclaw") == (
        "Send `/sentrook grant` or run `openclaw sentrook grant`. Open to all: `/sentrook status`. "
        "`openclaw sentrook history 5`."
    )
    assert pages.render(text, "hermes") == (
        "Send `/sentrook grant` or run `hermes sentrook grant`. Open to all: `/sentrook status`. "
        "`hermes sentrook history 5`."
    )


def test_a_block_is_kept_only_for_its_host():
    text = "Both.\n{{#openclaw}}\nOnly OpenClaw.\n{{/openclaw}}\n{{#hermes}}\nOnly {{host}}.\n{{/hermes}}\nEnd.\n"
    assert pages.render(text, "openclaw") == "Both.\nOnly OpenClaw.\nEnd.\n"
    assert pages.render(text, "hermes") == "Both.\nOnly Hermes.\nEnd.\n"


@pytest.mark.parametrize(
    "text", ["{{nothing_like_this}}", "{{cmd no-such-verb}}", "{{#windows}}\nx\n{{/windows}}\n"]
)
def test_an_unknown_placeholder_command_or_host_fails(text):
    with pytest.raises((KeyError, ValueError)):
        pages.render(text, "hermes")


def test_a_block_left_open_fails():
    with pytest.raises(ValueError):
        pages.render("{{#hermes}}\nnever closed\n", "hermes")


def test_both_hosts_define_the_same_values():
    assert set(pages.VALUES["openclaw"]) - {"enable"} == set(pages.VALUES["hermes"])


def test_the_committed_pages_are_current():
    assert pages.stale() == [], "run python3 integrations/docs/pages.py"


def test_every_template_renders_for_both_hosts_and_names_only_its_own():
    out = pages.outputs()
    assert out, "no templates in docs/src"
    for path, text in out.items():
        host = "openclaw" if "openclaw" in path.parts else "hermes"
        other = "hermes" if host == "openclaw" else "openclaw"
        assert "{{" not in text, path
        # The other host's commands never appear: only a link to its pages may name it.
        assert not re.search(rf"\b{other} (sentrook|plugins|config|gateway)\b", text), path


def test_links_between_pages_point_at_pages_that_exist_or_are_planned():
    planned = {"guide.md", "commands.md", "settings.md", "privacy.md", "faq.md", "self-hosting.md"}
    for path, text in pages.outputs().items():
        for target in re.findall(r"\]\(([^)#]+\.md)\)", text):
            if target.startswith("https://") or Path(target).name in planned:
                continue
            assert (path.parent / target).resolve().exists() or (
                path.parent / target
            ).resolve() in {p.resolve() for p in pages.outputs()}, f"{path}: {target}"


def test_store_pages_meet_what_the_stores_and_release_checks_need():
    import docs

    for host in pages.VALUES:
        page = pages.store_page(host)
        assert not docs.missing_phrases(docs.section(page, "What is sent")), host
        assert docs.section(page, "What the plugin does on your machine"), host
        # A store shows the page away from the repository: every link is absolute.
        assert not re.search(r"\]\((?!https://)", page), host
        assert "{{" not in page and "(filled in by docs.py)" not in page, host
    # The Hermes catalog drops raw HTML, comments included.
    assert "<" not in re.sub(
        r"<(platform|chat id|server id|[a-z ]+)>", "", pages.store_page("hermes")
    )


def test_store_page_images_load_from_github_and_exist_in_the_repository():
    # ClawHub loads a store page's images through a proxy that allows only some hosts; GitHub's raw files load,
    # firstdataunion.org does not.
    images = pages.LINKS["images"] + "/"
    assert images == "https://raw.githubusercontent.com/FirstDataUnion/Sentrook/main/docs/images/"
    found = 0
    for host in pages.VALUES:
        for address in re.findall(r"!\[[^\]]*\]\(([^)\s]+)", pages.store_page(host)):
            assert address.startswith(images), (host, address)
            assert (pages.REPO / "docs" / "images" / address[len(images) :]).is_file(), (
                host,
                address,
            )
            found += 1
    assert found
