"""The owner's allowlists are read the way Hermes reads them for the turn.

One Hermes gateway can serve several profiles. Hermes then reads `<PLATFORM>_ALLOWED_USERS` and
`GATEWAY_ALLOWED_USERS` from the turn's own profile (`gateway.platforms._shared.platform_gate_env`), never from
the process environment, and takes a platform's variable name from its registry
(`gateway.platform_env.authz_field`), which is not always the upper-cased platform name. The owner check reads
the same lists; without those Hermes functions the environment the plugin was given decides, as before.
"""

import sys
import types

import pytest

from plugin import hold, owner
from plugin.intent import sender_of

OWNER = {"relation": "owner", "basis": ["host_allowlist_dm"]}
OTHER = {"relation": "other", "basis": ["host_open_access"]}


def dm(platform, user):
    return {"platform": platform, "chat_type": "dm", "user_id": user}


@pytest.fixture
def hermes(monkeypatch):
    """Hermes's allowlist reader (`.scope`: what the turn's profile holds), its bundled variable names
    (`.names`: platform to variable) and its platform registry (`.entries`: platform to entry, for a platform a
    plugin adds). Each test sets what it needs."""
    state = types.SimpleNamespace(scope={}, names={}, entries={})

    def module(name, **attrs):
        mod = types.ModuleType(name)
        mod.__path__ = []
        for k, v in attrs.items():
            setattr(mod, k, v)
        monkeypatch.setitem(sys.modules, name, mod)

    module("gateway")
    module("gateway.platforms")
    module(
        "gateway.platforms._shared",
        platform_gate_env=lambda name, default="": state.scope.get(name, default).strip(),
    )
    module(
        "gateway.platform_env",
        authz_field=lambda name, field, entry=None: (
            getattr(entry, field, None)
            or (state.names.get(name) if field == "allowed_users_env" else None)
        ),
    )
    module(
        "gateway.platform_registry",
        platform_registry=types.SimpleNamespace(get=lambda name: state.entries.get(name)),
    )
    return state


def test_a_sender_listed_only_in_the_turns_profile_is_the_owner(hermes):
    hermes.scope = {"TELEGRAM_ALLOWED_USERS": "u-owner"}
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert sender_of("telegram", dm("telegram", "u-owner"), None, {}) == OWNER
    assert owner.owner_of(dm("telegram", "u-owner"), {})["owner"] is True


def test_the_gateway_list_is_read_from_the_turns_profile(hermes):
    hermes.scope = {"GATEWAY_ALLOWED_USERS": "u-owner"}
    assert sender_of("telegram", dm("telegram", "u-owner"), None, {}) == OWNER


def test_the_process_environment_is_not_read_when_hermes_reads_the_profile(hermes):
    """Another profile's list can sit in the process environment; Hermes does not admit by it."""
    env = {"TELEGRAM_ALLOWED_USERS": "u-other", "GATEWAY_ALLOWED_USERS": "u-other"}
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert sender_of("telegram", dm("telegram", "u-other"), None, env) == OTHER


def test_the_platforms_variable_name_comes_from_hermes(hermes):
    hermes.scope = {"QQ_ALLOWED_USERS": "u-owner", "QQBOT_ALLOWED_USERS": "u-wrong"}
    hermes.names = {"qqbot": "QQ_ALLOWED_USERS"}
    assert sender_of("qqbot", dm("qqbot", "u-owner"), None, {}) == OWNER
    assert sender_of("qqbot", dm("qqbot", "u-wrong"), None, {}) == OTHER


def test_a_platform_hermes_names_no_variable_for_uses_the_usual_name(hermes):
    hermes.scope = {"MATTERMOST_ALLOWED_USERS": "u-owner"}
    assert sender_of("mattermost", dm("mattermost", "u-owner"), None, {}) == OWNER


def test_a_sender_listed_nowhere_is_not_the_owner(hermes):
    hermes.scope = {"TELEGRAM_ALLOWED_USERS": "u-owner", "GATEWAY_ALLOWED_USERS": "u-owner"}
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert sender_of("telegram", dm("telegram", "u-someone"), None, {}) == OTHER
    assert owner.owner_of(dm("telegram", "u-someone"), {})["owner"] is False


def test_a_wildcard_in_the_profile_names_no_one(hermes):
    hermes.scope = {"TELEGRAM_ALLOWED_USERS": "*", "GATEWAY_ALLOWED_USERS": "*"}
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert sender_of("telegram", dm("telegram", "u-someone"), None, {}) == OTHER


def test_without_hermes_the_given_environment_decides(monkeypatch):
    for name in ("gateway.platforms._shared", "gateway.platform_env"):
        monkeypatch.setitem(sys.modules, name, None)
    env = {"TELEGRAM_ALLOWED_USERS": "u-owner", "QQBOT_ALLOWED_USERS": "u-qq"}
    assert sender_of("telegram", dm("telegram", "u-owner"), None, env) == OWNER
    assert sender_of("qqbot", dm("qqbot", "u-qq"), None, env) == OWNER
    assert sender_of("telegram", dm("telegram", "u-someone"), None, env) == OTHER
    assert sender_of("slack", dm("slack", "u-gw"), None, {"GATEWAY_ALLOWED_USERS": "u-gw"}) == OWNER


def test_a_failing_hermes_reader_falls_back_to_the_given_environment(hermes, monkeypatch):
    def broken(*_a, **_k):
        raise RuntimeError("scope unavailable")

    monkeypatch.setattr(sys.modules["gateway.platforms._shared"], "platform_gate_env", broken)
    monkeypatch.setattr(sys.modules["gateway.platform_env"], "authz_field", broken)
    env = {"TELEGRAM_ALLOWED_USERS": "u-owner"}
    assert sender_of("telegram", dm("telegram", "u-owner"), None, env) == OWNER
    assert sender_of("telegram", dm("telegram", "u-someone"), None, env) == OTHER


def test_a_plugin_platforms_own_variable_name_is_read(hermes):
    """A platform a plugin adds names its list on its registry entry, as Hermes reads it."""
    hermes.entries = {"myplat": types.SimpleNamespace(allowed_users_env="MYPLAT_OWNERS")}
    hermes.scope = {"MYPLAT_OWNERS": "u-owner", "MYPLAT_ALLOWED_USERS": "u-wrong"}
    assert sender_of("myplat", dm("myplat", "u-owner"), None, {}) == OWNER
    assert sender_of("myplat", dm("myplat", "u-wrong"), None, {}) == OTHER


def test_a_failing_registry_still_reads_the_bundled_name(hermes, monkeypatch):
    def broken(_name):
        raise RuntimeError("registry unavailable")

    monkeypatch.setattr(sys.modules["gateway.platform_registry"].platform_registry, "get", broken)
    hermes.scope = {"QQ_ALLOWED_USERS": "u-owner"}
    hermes.names = {"qqbot": "QQ_ALLOWED_USERS"}
    assert sender_of("qqbot", dm("qqbot", "u-owner"), None, {}) == OWNER


# A held call's notice, with no target set, can go to the owner's direct message: the one person on the platform's
# allowed users, read the same way.


def test_a_notice_finds_the_owner_listed_only_in_the_profile(hermes):
    hermes.scope = {"TELEGRAM_ALLOWED_USERS": "12345"}
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert hold.owner_dm_target({}, ["telegram"]) == "telegram:12345"


def test_a_notice_reads_the_platforms_variable_name_from_hermes(hermes):
    hermes.scope = {"TG_OWNERS": "12345", "TELEGRAM_ALLOWED_USERS": "67890"}
    hermes.names = {"telegram": "TG_OWNERS"}
    assert hold.owner_dm_target({}, ["telegram"]) == "telegram:12345"


def test_a_notice_finds_no_owner_listed_nowhere(hermes):
    hermes.names = {"telegram": "TELEGRAM_ALLOWED_USERS"}
    assert hold.owner_dm_target({}, ["telegram"]) is None
    # Only in the process environment, which Hermes does not admit by while it reads the profile.
    assert hold.owner_dm_target({"TELEGRAM_ALLOWED_USERS": "12345"}, ["telegram"]) is None


def test_a_notice_without_hermes_reads_the_given_environment(monkeypatch):
    for name in ("gateway.platforms._shared", "gateway.platform_env", "gateway.platform_registry"):
        monkeypatch.setitem(sys.modules, name, None)
    assert (
        hold.owner_dm_target({"TELEGRAM_ALLOWED_USERS": "12345"}, ["telegram"]) == "telegram:12345"
    )
    assert hold.owner_dm_target({}, ["telegram"]) is None
