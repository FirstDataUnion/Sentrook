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

from plugin import owner
from plugin.intent import sender_of

OWNER = {"relation": "owner", "basis": ["host_allowlist_dm"]}
OTHER = {"relation": "other", "basis": ["host_open_access"]}


def dm(platform, user):
    return {"platform": platform, "chat_type": "dm", "user_id": user}


@pytest.fixture
def hermes(monkeypatch):
    """Hermes's allowlist reader (`.scope`: what the turn's profile holds) and its variable names
    (`.names`: platform to variable). Each test sets what it needs."""
    state = types.SimpleNamespace(scope={}, names={})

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
            state.names.get(name) if field == "allowed_users_env" else None
        ),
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
