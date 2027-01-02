"""The plugin tells the scanner where Hermes keeps its files when that is not `~/.hermes`."""

from pathlib import Path

import pytest

import plugin
from plugin import config


@pytest.fixture
def user(tmp_path):
    home = tmp_path.resolve() / "user"
    (home / ".hermes").mkdir(parents=True)
    return home


@pytest.mark.parametrize("leaf", ["", "/", "/profiles/work"])
def test_the_usual_home_is_not_named(user, leaf):
    assert config.agent_homes({}, user) == []
    assert config.agent_homes({"HERMES_HOME": f"{user}/.hermes{leaf}"}, user) == []


def test_another_home_is_named(user, tmp_path):
    there = tmp_path.resolve() / "volume" / "agent"
    there.mkdir(parents=True)
    assert config.agent_homes({"HERMES_HOME": str(there)}, user) == [str(there)]


def test_a_linked_home_is_named_as_configured_and_as_resolved(user, tmp_path):
    there = tmp_path.resolve() / "volume"
    there.mkdir()
    link = tmp_path.resolve() / "link"
    link.symlink_to(there)
    assert config.agent_homes({"HERMES_HOME": str(link)}, user) == [str(link), str(there)]


def test_the_usual_home_linked_elsewhere_names_where_it_leads(tmp_path):
    user = tmp_path.resolve() / "u"
    there = tmp_path.resolve() / "volume"
    user.mkdir()
    there.mkdir()
    (user / ".hermes").symlink_to(there)
    assert config.agent_homes({}, user) == [str(there)]


def test_the_profile_of_the_turn_is_named(user, monkeypatch):
    monkeypatch.setattr(config, "turn_home", lambda: Path("/srv/agent/profiles/work"))
    assert config.agent_homes({"HERMES_HOME": "/srv/agent"}, user)[0] == "/srv/agent/profiles/work"


def test_a_scan_names_the_home(harness, monkeypatch):
    def scanned():
        harness.ctx.hooks["pre_tool_call"](
            tool_name="terminal", args={"command": "ls"}, tool_call_id="c", session_id="s"
        )
        return harness.scans[-1]["host"]

    assert scanned()["agent_homes"][0] == str(harness.dir)
    monkeypatch.setenv("HERMES_HOME", str(Path.home() / ".hermes"))
    monkeypatch.setattr(plugin.config, "turn_home", lambda: None)
    if not (Path.home() / ".hermes").is_symlink():
        assert "agent_homes" not in scanned()
