"""Grants and channel bindings set by command, kept in `<state>/sentrook/grants.json`."""

import argparse
import json
import re
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import plugin  # noqa: E402
from plugin import config, grants, proposals
from plugin.config import (
    credential_pattern_ok,
    destination_ok,
    nothing_literal,
    resolve_config,
    wildcard_domain_ok,
)
from plugin.planir import (
    binding_problem,
    call_cwd,
    call_platform,
    provider_for,
    relevant_grants,
    session_ref,
)
from plugin.tests.conftest import TEST_SALT

from .conftest import refusals

#: Shared with the OpenClaw plugin's tests: both hosts print the same text for the same state.
#: Times are read at NOW; the listing is seen from session `S1`, which `gr-1a2b3c` is bound to.
FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "grants"
NOW = datetime(2026, 10, 29, 12, 0, tzinfo=UTC)
CMD = "/sentrook {}".format
S1 = session_ref("S1", TEST_SALT)
S2 = session_ref("S2", TEST_SALT)


def golden(name):
    return (FIXTURES / name).read_text().rstrip("\n").replace("{bind}", "/sentrook bind")


@pytest.fixture
def term(harness, monkeypatch):
    """Commands run from the local terminal unless a test sets chat facts."""
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM"):
        monkeypatch.delenv(k, raising=False)
    facts = {}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(facts))
    monkeypatch.setattr(plugin, "session_surface", lambda: "" if facts.get("platform") else "cli")
    harness.facts = facts
    harness.file = harness.dir / "sentrook" / "grants.json"
    return harness


def slash(h, raw_args, session_id="S1"):
    """`/sentrook ...` sent from the session `session_id` (None: Hermes passed no session)."""
    context = {} if session_id is None else {"session_id": session_id}
    return h.ctx.commands["sentrook"]["handler"](raw_args, **context)


def cli(h, capsys, *argv):
    parser = argparse.ArgumentParser()
    h.ctx.cli["setup_fn"](parser)
    h.ctx.cli["handler_fn"](parser.parse_args(list(argv)))
    return capsys.readouterr().out.rstrip("\n")


def stored(h):
    return json.loads(h.file.read_text())


def store_session_grant(h, ref=S1, **more):
    """A session grant as the file holds one set by command before every grant was persistent."""
    entry = {"id": "gr-000001", "kind": "destination", "pattern": "#ops", "scope": "session"}
    entry |= {"session_ref": ref, "granted_at": "2026-10-29T09:00:00Z", **more}
    h.file.parent.mkdir(parents=True, exist_ok=True)
    h.file.write_text(json.dumps({"grants": [entry]}))
    return entry


def records(h, kind):
    return [r for r in h.traffic() if r.get("kind") == kind]


def scan_grants(h, cmd, sid="S1", **kw):
    """The grants sent with one scan of `cmd` in session `sid`."""
    h.ctx.hooks["pre_tool_call"](
        tool_name="terminal",
        args={"command": cmd},
        tool_call_id=f"c{len(h.scans)}",
        session_id=sid,
        **kw,
    )
    return h.scans[-1]["grants"]


def fixture_state(h):
    cfg = json.loads((FIXTURES / "config.json").read_text())
    h.ctx.settings.update(cfg)
    h.file.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(FIXTURES / "grants.json", h.file)


def test_the_fixture_renders(term):
    fixture_state(term)
    cfg = resolve_config(term.ctx.settings)
    data = grants.load(cfg.state_dir)
    assert grants.format_grants(cfg, data, NOW, CMD, S1) == golden("grants.txt")
    assert grants.format_bindings(cfg, data) == golden("bindings.txt")
    assert grants.effective(cfg, data, NOW, S1) == json.loads(
        (FIXTURES / "planir-grants.json").read_text()
    )
    # From the command line, every session grant shows the session it is bound to.
    listing = grants.format_grants(cfg, data, NOW, CMD, None)
    assert f"session {S1}; set 2026-10-29 09:00 UTC (local_terminal)" in listing
    assert "this session" not in listing


def test_a_grant_round_trips_through_the_file_and_into_scans(term):
    out = slash(term, "grant destination #ops")
    [g] = stored(term)["grants"]
    assert out == f"Granted {g['id']}: destination `#ops` (persistent, until you revoke it)."
    assert g["id"].startswith("gr-")
    assert (g["kind"], g["pattern"], g["scope"]) == ("destination", "#ops", "persistent")
    assert "session_ref" not in g
    assert "allows" not in g and "expires_at" not in g
    assert g["set_by"] == {"basis": ["local_terminal"], "platform": "", "sender_ref": None}
    assert datetime.fromisoformat(g["granted_at"].replace("Z", "+00:00")) <= datetime.now(UTC)
    assert f"{g['id']}  destination  persistent  `#ops`   set " in slash(term, "grants")
    sent = scan_grants(term, "post to #ops")
    assert sent == [
        {
            "grant_ref": "g_1",
            "kind": "destination",
            "pattern": "#ops",
            "scope": "persistent",
            "granted_at": g["granted_at"],
        }
    ]
    assert slash(term, f"revoke {g['id']}") == f"Revoked {g['id']}: destination `#ops`."
    assert stored(term)["grants"] == []
    assert scan_grants(term, "post to #ops") == []


def test_a_credential_grant_is_persistent_and_reaches_scans_that_use_its_key_or_host(term):
    out = slash(term, "grant credential EXAMPLE_API_KEY@API.Example.Invalid")
    [g] = stored(term)["grants"]
    # the host is read as Sentrook reads it; a key's home rarely changes, so it lasts until revoked
    assert (
        out
        == f"Granted {g['id']}: credential `EXAMPLE_API_KEY@api.example.invalid` (persistent, until you revoke it)."
    )
    assert (g["kind"], g["pattern"], g["scope"]) == (
        "credential",
        "EXAMPLE_API_KEY@api.example.invalid",
        "persistent",
    )
    assert "session_ref" not in g
    sent = scan_grants(term, "curl -H 'Authorization: Bearer x' https://api.example.invalid/v1/me")
    assert [(x["kind"], x["pattern"]) for x in sent] == [
        ("credential", "EXAMPLE_API_KEY@api.example.invalid")
    ]
    # an exec call may run a script that holds both, which Sentrook reads too: the grant goes on every one
    assert [x["kind"] for x in scan_grants(term, "python3 sync.py")] == ["credential"]


def test_scans_send_the_expiry_and_bind_session_grants(term):
    session = store_session_grant(term)
    slash(term, "grant file /srv/reports/* --allows write --expires 12h")
    _, persistent = stored(term)["grants"]
    sent = scan_grants(term, "cp a /srv/reports/today.md && post to #ops")
    assert [(g["pattern"], g.get("expires_at"), g.get("session_ref")) for g in sent] == [
        ("#ops", None, session["session_ref"]),
        ("/srv/reports/*", persistent["expires_at"], None),
    ]


def test_options_allows_and_expiry(term):
    before = datetime.now(UTC)
    out = slash(term, "grant file /srv/reports/* --persistent --allows=read,write --expires 12h")
    [g] = stored(term)["grants"]
    assert (g["scope"], g["allows"]) == ("persistent", ["read", "write"])
    expires = datetime.fromisoformat(g["expires_at"].replace("Z", "+00:00"))
    assert timedelta(hours=11, minutes=59) < expires - before <= timedelta(hours=12, seconds=5)
    assert out.startswith(
        f"Granted {g['id']}: file `/srv/reports/*` (persistent, allows read,write, expires "
    )
    # past its end it is not sent
    data = stored(term)
    assert grants.effective(resolve_config({}), data, before, S2)[0]["pattern"] == "/srv/reports/*"
    assert grants.effective(resolve_config({}), data, before + timedelta(hours=13), S2) == []


@pytest.mark.parametrize(
    "option",
    ["", " --persistent", " --scope persistent", " --scope=persistent", " --until-revoked"],
)
def test_the_options_that_say_what_every_grant_is_change_nothing(term, option):
    out = slash(term, f"grant repo github.com/kestrelwade/yard-helper{option}")
    [g] = stored(term)["grants"]
    assert (g["kind"], g["pattern"], g["scope"]) == (
        "repo",
        "github.com/kestrelwade/yard-helper",
        "persistent",
    )
    assert "expires_at" not in g and "session_ref" not in g
    assert out.endswith("(persistent, until you revoke it).")


@pytest.mark.parametrize(
    ("grant", "call"),
    [
        ("destination status.example.invalid", "curl https://status.example.invalid/v1"),
        ("file /srv/reports/*", "cat /srv/reports/today.md"),
        ("provider npm:left-pad", "npx left-pad"),
        ("repo github.com/kestrelwade/yard-helper", "git clone github.com/kestrelwade/yard-helper"),
    ],
)
def test_a_grant_with_no_options_reaches_every_session(term, grant, call):
    """Typed in one chat, it is sent from another, from a cron job and from a subagent."""
    kind, pattern = grant.split()
    slash(term, f"grant {grant}")
    data = grants.load(term.file.parent)
    in_force = grants.effective(resolve_config({}), data, datetime.now(UTC), S2)
    assert [(g["kind"], g["pattern"], g["scope"]) for g in in_force] == [
        (kind, pattern, "persistent")
    ]
    if kind == "provider":  # sent with the MCP server's own calls only
        return
    for sid, kw in (
        ("S2", {}),
        ("cron_daily_20261029", {}),
        ("sub-1", {"parent_session_id": "S1"}),
    ):
        assert [g["pattern"] for g in scan_grants(term, call, sid, **kw)] == [pattern]


@pytest.mark.parametrize(
    "kind", ["destination #ops", "credential EXAMPLE_API_KEY@api.example.invalid"]
)
@pytest.mark.parametrize(
    "option",
    [
        "--session s_0123456789ab",
        "--session=s_0123456789ab",
        "--session",
        "--scope session",
        "--scope=session",
        "--persistent --scope session",
        "--scope session --persistent",
        "--expires 4h --session s_0123456789ab",
    ],
)
def test_a_grant_for_one_session_is_refused_and_sets_nothing(term, kind, option):
    out = slash(term, f"grant {kind} {option}")
    assert out == f"{grants.NO_SESSION_GRANTS}\n{grants.grant_usage(CMD)}"
    assert "grants are persistent" in out and "--expires" in out.splitlines()[0]
    assert not term.file.exists()
    assert records(term, "grants") == []


@pytest.mark.parametrize(
    ("args", "reply"),
    [
        (
            "grant destination #ops --scope persistant",
            'Unknown scope "persistant": grants are persistent, so leave --scope out.',
        ),
        (
            "grant destination #ops --scope=Persistent",
            'Unknown scope "Persistent": grants are persistent, so leave --scope out.',
        ),
        ("grant destination #ops --persistant", "Unknown option --persistant."),
        (
            "grant destinaton #ops",
            'Unknown grant kind "destinaton": use destination, file, provider, repo, credential, folder or script.',
        ),
        (
            "grant credential EXAMPLE_API_KEY",
            "`EXAMPLE_API_KEY` is not a credential pattern: use `NAME@host`, such as "
            "`MY_SERVICE_TOKEN@api.myservice.example` (`NAME` may end in `*` after three or more "
            "characters, host may be `*.example.com`).",
        ),
        (
            "grant credential EX*@api.example.invalid",
            "`EX*@api.example.invalid` is not a credential pattern: use `NAME@host`, such as "
            "`MY_SERVICE_TOKEN@api.myservice.example` (`NAME` may end in `*` after three or more "
            "characters, host may be `*.example.com`).",
        ),
        (
            "grant credential EXAMPLE_API_KEY@*.invalid",
            "`EXAMPLE_API_KEY@*.invalid` is not a credential pattern: use `NAME@host`, such as "
            "`MY_SERVICE_TOKEN@api.myservice.example` (`NAME` may end in `*` after three or more "
            "characters, host may be `*.example.com`).",
        ),
        (
            "grant credential EXAMPLE_API_KEY@https://api.example.invalid/",
            "`EXAMPLE_API_KEY@https://api.example.invalid/` is not a credential pattern: use `NAME@host`, such as "
            "`MY_SERVICE_TOKEN@api.myservice.example` (`NAME` may end in `*` after three or more "
            "characters, host may be `*.example.com`).",
        ),
        (
            "grant credential EXAMPLE_API_KEY@api.example.invalid --allows read",
            "--allows applies to file grants only.",
        ),
        (
            "grant file /x --allows read,wrte",
            'Unknown allows value "wrte": use read, write, edit, delete or exec.',
        ),
        ("grant destination #ops --allows write", "--allows applies to file grants only."),
        (
            "grant destination #ops --expires 2w",
            'Unknown expiry "2w": use a number with m, h or d, from 1m to 365d.',
        ),
        (
            "grant destination #ops --expires 366d",
            'Unknown expiry "366d": use a number with m, h or d, from 1m to 365d.',
        ),
        ("grant destination #ops --expires", "--expires needs a value."),
        ("grant destination", None),
        ("grant destination #ops extra", None),
        ("grant destination " + "x" * 257, "The pattern must be at most 256 printable characters."),
    ],
)
def test_bad_input_is_refused_and_nothing_is_written(term, args, reply):
    out = slash(term, args)
    usage = grants.grant_usage(CMD)
    assert out == (f"{reply}\n{usage}" if reply else usage)
    assert not term.file.exists()
    assert records(term, "grants") == []


def test_config_scope_is_strict():
    cfg = resolve_config(
        {
            "grants": [
                {"kind": "destination", "pattern": "a.example"},
                {"kind": "destination", "pattern": "b.example", "scope": "persistent"},
                {"kind": "destination", "pattern": "c.example", "scope": "session"},
                {"kind": "destination", "pattern": "d.example", "scope": "persistant"},
                {"kind": "destination", "pattern": "e.example", "scope": "Persistent"},
                {"kind": "destination", "pattern": "f.example", "scope": True},
            ]
        },
        {},
    )
    assert [g["scope"] for g in cfg.grants] == [
        "persistent",
        "persistent",
        "session",
        "session",
        "session",
        "session",
    ]
    assert cfg.unsent_grants == {
        2: "no session",
        3: 'unknown scope "persistant"',
        4: 'unknown scope "Persistent"',
        5: "unknown scope true",
    }


# ---- config grants: a session scope names no session, so they are never sent -------------------------

#: An entry the parser drops (no pattern), two config grants that never apply (scope session, a scope
#: typo) and two that apply everywhere. The dropped entry takes no cfg-N.
UNSENT_CONFIG = [
    {"kind": "destination", "scope": "session"},
    {"kind": "destination", "pattern": "#ops", "scope": "session"},
    {"kind": "destination", "pattern": "#standup", "scope": "persistant"},
    {"kind": "destination", "pattern": "#daily"},
    {"kind": "destination", "pattern": "#weekly", "scope": "persistent"},
]
UNSENT_SUMMARY = 'cfg-1 (no session), cfg-2 (unknown scope "persistant")'


def test_a_config_session_grant_is_never_sent(term):
    """Must stay silent in two sessions, a cron run and a subagent; persistent ones go everywhere."""
    term.ctx.settings["grants"] = UNSENT_CONFIG
    cmd = "post to #ops #standup #daily #weekly"
    for kw in (
        {},
        {"sid": "S2"},
        {"sid": "cron_daily_20261029"},
        {"sid": "sub-1", "parent_session_id": "S1"},
    ):
        sent = scan_grants(term, cmd, **kw)
        assert [(g["pattern"], g["scope"]) for g in sent] == [
            ("#daily", "persistent"),
            ("#weekly", "persistent"),
        ]


def test_listing_status_and_verify_flag_config_grants_never_sent(term, monkeypatch):
    term.ctx.settings["grants"] = UNSENT_CONFIG
    rows = {line.split()[0]: line for line in slash(term, "grants").splitlines()[2:6]}
    assert rows["cfg-1"].endswith("config, read-only; no session, never sent")
    assert rows["cfg-2"].endswith('config, read-only; unknown scope "persistant", never sent')
    assert rows["cfg-3"].endswith("config, read-only")
    assert rows["cfg-4"].endswith("config, read-only")
    assert "grants: 4 in config (2 never sent), 0 by command" in slash(term, "status").splitlines()
    monkeypatch.setattr(plugin.cli, "http_json", lambda *a, **k: (200, {"version": "t"}, {}))
    monkeypatch.setattr(plugin.cli, "get_scan_access_token", lambda *a, **k: "tok")
    report = {n: (ok, d) for n, ok, d in plugin.cli.run_verify(plugin._settings(), env={})}
    # Reported, not failed: a grant that is never sent only makes Sentrook stricter.
    assert report["config grants"] == (True, f"4 in config; never sent: {UNSENT_SUMMARY}")
    term.ctx.settings["grants"] = UNSENT_CONFIG[3:]
    assert "grants: 2 in config, 0 by command" in slash(term, "status").splitlines()
    report = {n: (ok, d) for n, ok, d in plugin.cli.run_verify(plugin._settings(), env={})}
    assert report["config grants"] == (True, "2 in config")


def test_startup_warns_about_config_grants_never_sent(term, caplog):
    term.ctx.settings["grants"] = UNSENT_CONFIG
    with caplog.at_level("WARNING", logger=plugin.logger.name):
        plugin.register(term.ctx)
    [warning] = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert UNSENT_SUMMARY in warning and "/sentrook grants" in warning
    caplog.clear()
    term.ctx.settings["grants"] = UNSENT_CONFIG[3:]
    with caplog.at_level("WARNING", logger=plugin.logger.name):
        plugin.register(term.ctx)
    assert [r for r in caplog.records if r.levelname == "WARNING"] == []


@pytest.mark.parametrize(
    "facts",
    [
        {"platform": "mattermost", "chat_type": "group", "user_id": "u1"},
        {"platform": "mattermost", "chat_type": "dm", "user_id": "u2"},
        {"platform": "api_server"},
    ],
)
@pytest.mark.parametrize(
    ("verb", "args"),
    [
        ("grants", ""),
        ("grant", "destination #ops"),
        ("revoke", "gr-1a2b3c"),
        ("bind", "add #ops"),
        ("bind", "remove discord:1234"),
        ("bind", "list"),
    ],
)
def test_a_non_owner_is_refused_and_nothing_changes(term, monkeypatch, facts, verb, args):
    monkeypatch.setenv("MATTERMOST_ALLOWED_USERS", "u1")
    fixture_state(term)
    before = term.file.read_text()
    term.facts.update(facts)
    assert slash(term, f"{verb} {args}") in refusals(verb)
    assert term.file.read_text() == before
    [rec] = records(term, "command")
    assert (rec["verb"], rec["outcome"]) == (verb, "refused")
    assert records(term, "grants") == []


def test_the_owner_in_a_dm_is_recorded_as_the_setter(term, monkeypatch):
    monkeypatch.setenv("MATTERMOST_ALLOWED_USERS", "u1")
    term.facts.update({"platform": "mattermost", "chat_type": "dm", "user_id": "u1"})
    slash(term, "grant destination #ops")
    [g] = stored(term)["grants"]
    assert g["set_by"]["basis"] == ["host_allowlist_dm"]
    assert g["set_by"]["platform"] == "mattermost"
    assert g["set_by"]["sender_ref"].startswith("u_") and "u1" not in g["set_by"]["sender_ref"]


def test_config_entries_are_read_only(term):
    fixture_state(term)
    before = term.file.read_text()
    assert slash(term, "revoke cfg-1") == "cfg-1 is set in the plugin config; remove it there."
    assert slash(term, "revoke gr-zzzzzz") == "No grant gr-zzzzzz; see /sentrook grants."
    assert slash(term, "revoke") == "usage: /sentrook revoke <id>, with an id from /sentrook grants"
    assert (
        slash(term, "bind remove #daily-brief")
        == "`#daily-brief` is bound in the plugin config; remove it there."
    )
    assert (
        slash(term, "bind add #daily-brief")
        == "`#daily-brief` is already bound in the plugin config."
    )
    assert slash(term, "bind add discord:1234") == "`discord:1234` is already bound."
    assert slash(term, "bind remove #nowhere") == "`#nowhere` is not bound."
    assert term.file.read_text() == before
    assert records(term, "grants") == []


def test_bindings_round_trip(term):
    assert slash(term, "bind add discord:999") == "Channel binding added: `discord:999`."
    [b] = stored(term)["bindings"]
    assert b["pattern"] == "discord:999" and b["set_by"]["basis"] == ["local_terminal"]
    assert "`discord:999`  set " in slash(term, "bind list")
    assert slash(term, "bind") == slash(term, "bind list")
    assert scan_grants(term, "send to discord:999")[0] | {"granted_at": None} == {
        "grant_ref": "g_1",
        "kind": "destination",
        "pattern": "discord:999",
        "scope": "persistent",
        "granted_at": None,
    }
    assert slash(term, "bind remove discord:999") == "Channel binding removed: `discord:999`."
    assert stored(term)["bindings"] == []
    assert (
        slash(term, "bind frob x")
        == "usage: /sentrook bind add|remove <channel>, or /sentrook bind list"
    )


def test_every_change_is_audited(term):
    slash(term, "grant destination #ops")
    gid = stored(term)["grants"][0]["id"]
    slash(term, f"revoke {gid}")
    slash(term, "bind add discord:999")
    slash(term, "bind remove discord:999")
    changes = records(term, "grants")
    assert [r["op"] for r in changes] == ["grant", "revoke", "bind_add", "bind_remove"]
    assert changes[0]["entry"]["id"] == gid and changes[1]["entry"]["id"] == gid
    assert changes[2]["entry"]["pattern"] == "discord:999"
    assert all(r["entry"]["set_by"]["basis"] == ["local_terminal"] for r in changes)
    assert [r["verb"] for r in records(term, "command")] == ["grant", "revoke", "bind", "bind"]


def test_expired_grants_are_not_sent_and_are_dropped_on_the_next_change(term):
    fixture_state(term)
    sent = scan_grants(term, "npm install npm:left-pad then post to #ops")
    assert [g["pattern"] for g in sent] == ["#ops"]
    slash(term, "bind add discord:999")
    assert "gr-4d5e6f" not in [g.get("id") for g in stored(term)["grants"]]
    assert "gr-1a2b3c" in [g.get("id") for g in stored(term)["grants"]]


def test_an_expired_grant_can_still_be_revoked(term):
    fixture_state(term)
    assert slash(term, "revoke gr-4d5e6f") == "Revoked gr-4d5e6f: provider `npm:left-pad`."
    assert [r["op"] for r in records(term, "grants")] == ["revoke"]


def test_an_over_broad_pattern_of_another_kind_is_stored_as_typed(term):
    """Whether a provider pattern is too broad to relieve on is the scanner's call, not the plugin's."""
    out = slash(term, "grant provider *")
    assert out.startswith("Granted ") and out.endswith(
        ": provider `*` (persistent, until you revoke it)."
    )
    assert stored(term)["grants"][0]["pattern"] == "*"


DESTINATION_PATTERNS = json.loads((FIXTURES / "destination-patterns.json").read_text())


@pytest.mark.parametrize("c", DESTINATION_PATTERNS["cases"], ids=lambda c: c["typed"])
def test_a_destination_pattern_is_taken_as_sentrook_takes_it(c):
    """Shared with the OpenClaw plugin's tests and the scanner's: a wildcard over a whole public suffix is
    refused, and one in the settings is never sent. A scanner-only case is taken as typed; `@domain` is
    stored as `*@domain`."""
    ok = c["ok"] or c.get("scanner_only", False)
    parsed = grants.parse_grant(f"destination {c['typed']} --persistent")
    if ok:
        pattern = c.get("stored", c["typed"])
        assert parsed == {"kind": "destination", "pattern": pattern, "scope": "persistent"}
    else:
        assert parsed == DESTINATION_PATTERNS["refusal"].format(pattern=c["typed"])
    cfg = resolve_config({"grants": [{"kind": "destination", "pattern": c["typed"]}]}, {})
    assert cfg.unsent_grants == ({} if ok else {0: "too broad"})


def long_runs(divisor: int = 1) -> list[str]:
    """Long runs of `.` and `[` (100k at full size, 1/`divisor` of it for the growth check), which a pattern
    check with nested or overlapping repeats would take quadratic time over."""
    n = 100_000 // divisor
    return [
        "[" * n,
        "*." + "[" * n,
        "a" + "[" * n + "*",
        "." * n + "x",
        "*." + "." * n + "a",
        "*." + "a." * (n // 2) + "." * n,
        "slack:" + "[" * n + "*",
        "*@" + "." * n + "*",
    ]


def test_pattern_checks_take_linear_time_on_long_runs(scaling):
    """Time that grows linearly with the input (sentrook/tests/scaling.py)."""

    def run(patterns: list[str]) -> None:
        for p in patterns:
            destination_ok(p)
            nothing_literal(p)
            binding_problem(p)
            wildcard_domain_ok(p)
            credential_pattern_ok("NAME@" + p)
            relevant_grants([{"kind": "destination", "pattern": p, "scope": "persistent"}], p)

    scaling.assert_linear(long_runs, run, "destination pattern checks")


def test_a_public_suffix_destination_grant_is_refused_and_nothing_is_stored(term):
    out = slash(term, "grant destination *.com --persistent")
    assert out.startswith(
        "`*.com` is too broad for a destination grant: a wildcard may cover only one registrable domain"
    )
    assert out.endswith(grants.grant_usage(CMD))
    assert not term.file.exists() or stored(term)["grants"] == []
    assert records(term, "grants") == []


def _outside_code(s):
    """The text outside code spans: a star there is read as emphasis by a platform that renders Markdown."""
    return re.sub(r"(`+).*?\1", "", s, flags=re.S)


def test_grant_replies_put_patterns_in_code_spans(term):
    refused = slash(term, "grant destination *.com --persistent").split("\n")[0]
    for p in ("`*.com`", "`*.example.com`", "`discord:#ops-*`", "`*@example.com`", "`*.co.uk`"):
        assert p in refused
    assert "*" not in _outside_code(refused)
    credential = slash(term, "grant credential AB*@*.com")
    assert credential.startswith("`AB*@*.com` is not a credential pattern")
    assert "*" not in _outside_code(credential)

    granted = slash(term, "grant file ~/notes/* --persistent")
    m = re.fullmatch(
        r"Granted (gr-[0-9a-f]{6}): file `~/notes/\*` \(persistent, until you revoke it\)\.",
        granted,
    )
    assert m, granted
    slash(term, "grant destination *.example.com --persistent")
    listed = slash(term, "grants")
    assert "`~/notes/*`" in listed and "`*.example.com`" in listed
    assert "*" not in _outside_code(listed)
    assert slash(term, f"revoke {m[1]}") == f"Revoked {m[1]}: file `~/notes/*`."

    assert slash(term, "bind add discord:#ops-*") == "Channel binding added: `discord:#ops-*`."
    assert slash(term, "bind add discord:#ops-*") == "`discord:#ops-*` is already bound."
    assert "`discord:#ops-*`" in slash(term, "bind list")
    assert slash(term, "bind remove discord:#ops-*") == "Channel binding removed: `discord:#ops-*`."
    assert slash(term, "bind remove discord:#ops-*") == "`discord:#ops-*` is not bound."


def test_a_pattern_with_a_backtick_in_it_still_shows_whole_in_its_code_span():
    assert grants.code("a`b*") == "`` a`b* ``"
    assert grants.code("*.example.com") == "`*.example.com`"


def test_a_too_broad_config_grant_is_dropped_and_the_others_still_load(term, monkeypatch):
    """One bad entry never disables the rest: it keeps its cfg-N, is listed as too broad and never sent."""
    term.ctx.settings["grants"] = [
        {"kind": "destination", "pattern": "*.mycorp.example"},
        {"kind": "destination", "pattern": "*.com"},
        {"kind": "destination", "pattern": "api.example.com"},
    ]
    sent = scan_grants(
        term, "curl -d x https://a.mycorp.example https://api.example.com https://b.com"
    )
    assert [g["pattern"] for g in sent] == ["*.mycorp.example", "api.example.com"]
    rows = {line.split()[0]: line for line in slash(term, "grants").splitlines()[2:5]}
    assert rows["cfg-2"].endswith("config, read-only; too broad, never sent")
    assert rows["cfg-1"].endswith("config, read-only")
    assert "grants: 3 in config (1 never sent), 0 by command" in slash(term, "status").splitlines()
    monkeypatch.setattr(plugin.cli, "http_json", lambda *a, **k: (200, {"version": "t"}, {}))
    monkeypatch.setattr(plugin.cli, "get_scan_access_token", lambda *a, **k: "tok")
    report = {n: (ok, d) for n, ok, d in plugin.cli.run_verify(plugin._settings(), env={})}
    assert report["config grants"] == (True, "3 in config; never sent: cfg-2 (too broad)")


PROVIDER_PATTERNS = json.loads((FIXTURES / "provider-patterns.json").read_text())


@pytest.mark.parametrize("c", PROVIDER_PATTERNS["cases"], ids=lambda c: c["typed"])
def test_a_provider_pattern_is_taken_as_sentrook_takes_it(c):
    """Shared with the OpenClaw plugin's tests and the scanner's: a remote server's host may use a wildcard
    only as a destination's host may, and one in the settings that does not is never sent."""
    parsed = grants.parse_grant(f"provider {c['typed']} --persistent")
    if c["ok"]:
        assert parsed == {"kind": "provider", "pattern": c["typed"], "scope": "persistent"}
    else:
        assert parsed == PROVIDER_PATTERNS["refusal"].format(pattern=c["typed"])
    cfg = resolve_config({"grants": [{"kind": "provider", "pattern": c["typed"]}]}, {})
    assert cfg.unsent_grants == ({} if c["ok"] else {0: "too broad"})


HOST_FORMS = json.loads((FIXTURES / "host-forms.json").read_text())


def host_form_refusal(c):
    if c["refusal"] == "too_broad":
        fx = DESTINATION_PATTERNS if c["kind"] == "destination" else PROVIDER_PATTERNS
        return fx["refusal"].format(pattern=c["typed"])
    return HOST_FORMS["refusals"][c["refusal"]].format(
        typed=f"`{c['typed']}`", write=f"`{c.get('write', '')}`"
    )


@pytest.mark.parametrize("c", HOST_FORMS["cases"], ids=lambda c: f"{c['kind']} {c['typed']}")
def test_a_grant_written_as_a_url_or_with_a_port_is_stored_as_its_host(c, tmp_path):
    """Shared with the OpenClaw plugin's tests: Sentrook reads a call's host without its scheme or port, so
    the grant command stores the host alone and says so, or refuses a pattern whose host alone would cover
    more than was written."""
    rest = f"{c['kind']} {c['typed']} --persistent"
    parsed = grants.parse_grant(rest)
    reply, record = grants.add_grant(tmp_path, rest, {}, NOW, CMD)
    if "refusal" in c:
        assert parsed == host_form_refusal(c)
        assert reply.startswith(host_form_refusal(c) + "\n") and record is None
        return
    stored = c.get("stored", c["typed"])
    assert parsed == {"kind": c["kind"], "pattern": stored, "scope": "persistent"}
    assert record["entry"]["pattern"] == stored
    note = HOST_FORMS["notes"][c.get("note", c["kind"])].format(stored=f"`{stored}`")
    if "stored" in c:
        assert reply.endswith(f"(persistent, until you revoke it). {note}")
    else:
        assert reply.endswith("(persistent, until you revoke it).")


@pytest.mark.parametrize("c", HOST_FORMS["cases"], ids=lambda c: f"{c['kind']} {c['typed']}")
def test_a_grant_already_set_with_a_port_is_sent_as_its_host(c):
    """A grant in the config or the grants file is sent as the grant command would store it; one it would
    refuse is sent as written (it covers nothing), or not at all when it is too broad."""
    raw = {"kind": c["kind"], "pattern": c["typed"]}
    cfg = resolve_config({"grants": [raw]}, {})
    data = {"grants": [{"id": "gr-000001", **raw, "scope": "persistent"}], "bindings": []}
    sent = grants.effective(resolve_config({}, {}), data, NOW, S1)
    if c.get("refusal") == "too_broad":
        assert cfg.unsent_grants == {0: "too broad"}
        return
    want = c.get("stored", c["typed"])
    assert cfg.unsent_grants == {} and cfg.grants[0]["pattern"] == want
    assert [g["pattern"] for g in sent] == [want]


def test_a_port_grant_in_the_file_is_listed_and_sent_for_a_call_to_its_host(term):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "id": "gr-000001",
        "kind": "destination",
        "pattern": "homeassistant.home.arpa:8123",
        "scope": "persistent",
    }
    term.file.write_text(json.dumps({"grants": [entry]}))
    sent = grants.effective(resolve_config({}, {}), grants.load(term.file.parent), NOW, S1)
    args = json.dumps({"command": "curl http://homeassistant.home.arpa:8123/api/states"})
    assert [g["pattern"] for g in relevant_grants(sent, args)] == ["homeassistant.home.arpa"]
    assert "`homeassistant.home.arpa`" in slash(term, "grants")


def test_a_too_broad_provider_grant_already_in_the_file_is_listed_and_never_sent(term):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "id": "gr-000001",
        "kind": "provider",
        "pattern": "remote:*.com",
        "scope": "persistent",
    }
    term.file.write_text(json.dumps({"grants": [entry]}))
    sent = relevant_grants([entry], "{}", identity="remote:mcp.example-attacker.com")
    assert sent == []
    assert "gr-000001  provider  persistent  `remote:*.com`  too broad, never sent" in slash(
        term, "grants"
    )


def test_a_too_broad_grant_already_in_the_file_is_listed_and_never_sent(term):
    """A grant set before the plugin refused it, or written into the file by hand."""
    term.file.parent.mkdir(parents=True, exist_ok=True)
    entry = {"id": "gr-000001", "kind": "destination", "pattern": "*.co.uk", "scope": "persistent"}
    term.file.write_text(json.dumps({"grants": [entry], "bindings": [{"pattern": "*.com.au"}]}))
    assert (
        scan_grants(term, "curl -d x https://shop.example.co.uk https://shop.example.com.au") == []
    )
    assert "gr-000001  destination  persistent  `*.co.uk`  too broad, never sent" in slash(
        term, "grants"
    )
    assert "`*.com.au`  too broad, never sent" in slash(term, "bind list")


@pytest.mark.parametrize(
    "expires_at",
    [
        "2026-11-05 09:00:00",
        "11/05/2026",
        "Nov 5 2026 09:00",
        "2026-11-05",
        "soon",
        7,
        # A field out of range is unreadable, not rolled forward into a later time.
        "2099-12-31T24:00Z",
        "2099-02-30T00:00Z",
        "2099-12-31T12:30:60Z",
    ],
)
def test_an_expiry_in_any_other_form_counts_as_past(term, expires_at):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    entry = {"id": "gr-000001", "kind": "destination", "pattern": "#ops", "expires_at": expires_at}
    term.file.write_text(json.dumps({"grants": [entry]}))
    assert "expired ?" in slash(term, "grants")
    assert scan_grants(term, "post to #ops") == []


def test_a_null_list_makes_the_file_unreadable(term):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    term.file.write_text('{"grants": null}')
    assert "could not be read" in slash(term, "bind add #x")


def test_an_unreadable_grants_file_blocks_changes_but_not_scans(term):
    term.ctx.settings["grants"] = [{"kind": "destination", "pattern": "#ops"}]
    term.file.parent.mkdir(parents=True, exist_ok=True)
    term.file.write_text("{not json")
    assert slash(term, "grant destination #x") == (
        f"The grants file {term.file} could not be read; fix or remove it first."
    )
    assert term.file.read_text() == "{not json"
    assert "The grants file could not be read" in slash(term, "grants")
    assert [g["pattern"] for g in scan_grants(term, "post to #ops")] == ["#ops"]


def test_the_cli_forms_match_the_slash_forms(term, capsys):
    fixture_state(term)
    assert cli(term, capsys, "grants") == slash(term, "grants", session_id=None)
    assert cli(term, capsys, "bind", "list") == slash(term, "bind list")
    out = cli(term, capsys, "grant", "file", "/srv/x/*", "--allows", "read", "--persistent")
    gid = out.split()[1].rstrip(":")
    assert out == f"Granted {gid}: file `/srv/x/*` (persistent, allows read, until you revoke it)."
    first = cli(term, capsys, "grant", "--persistent", "--expires=1h", "destination", "#y")
    assert first.endswith(").") and ": destination `#y` (persistent, expires " in first
    slash(term, f"revoke {first.split()[1].rstrip(':')}")
    assert cli(term, capsys, "grant", "file", "/x", "--scope", "persistant").startswith(
        'Unknown scope "persistant"'
    )
    for option in (["--session", S2], ["--scope", "session"]):
        refused = cli(term, capsys, "grant", "destination", "#z", *option)
        assert refused.startswith(grants.NO_SESSION_GRANTS)
    assert "#z" not in [g.get("pattern") for g in stored(term)["grants"]]
    # no session and no option are needed there
    for option in ([], ["--until-revoked"]):
        out = cli(term, capsys, "grant", "destination", "#w", *option)
        assert out.endswith(": destination `#w` (persistent, until you revoke it).")
    assert cli(term, capsys, "revoke", gid) == f"Revoked {gid}: file `/srv/x/*`."
    assert cli(term, capsys, "bind", "add", "discord:5") == "Channel binding added: `discord:5`."
    assert {r["basis"][0] for r in records(term, "command")} == {"local_terminal"}


def test_status_counts_grants_from_both_sources(term):
    fixture_state(term)
    out = slash(term, "status").splitlines()
    assert "grants: 2 in config (1 never sent), 8 by command" in out
    assert "channel bindings: 1 in config, 1 by command" in out


def test_help_lists_the_grant_commands(term):
    text = slash(term, "help")
    for usage in ("/sentrook grants", "/sentrook grant <kind> <pattern>", "/sentrook revoke <id>"):
        assert usage in text
    assert "/sentrook bind add <channel>" in text


# ---- session grants stored before every grant was persistent: bound to their session ----------------


def test_a_session_grant_relieves_only_in_its_own_session(term):
    """Must relieve in session A; must stay silent in session B, a cron run and a subagent."""
    g = store_session_grant(term)
    assert [x["pattern"] for x in scan_grants(term, "post to #ops")] == ["#ops"]
    assert scan_grants(term, "post to #ops", sid="S2") == []
    assert scan_grants(term, "post to #ops", sid="cron_daily_20261029") == []
    assert scan_grants(term, "post to #ops", sid="sub-1", parent_session_id="S1") == []
    assert [x["pattern"] for x in scan_grants(term, "post to #ops")] == ["#ops"]
    # another grant set since leaves it as it is
    slash(term, "grant destination #daily")
    assert stored(term)["grants"][0] == g
    assert scan_grants(term, "post to #ops", sid="S2") == []
    assert "gr-000001  destination  session     `#ops`    this session; set " in slash(
        term, "grants"
    )
    assert f"`#ops`    session {S1}; set " in slash(term, "grants", session_id="S2")


@pytest.mark.parametrize("scope", [{}, {"scope": "persistent", "session_ref": None}])
def test_a_stored_expiry_still_applies(term, scope):
    store_session_grant(term, expires_at="2099-01-01T00:00:00Z", **scope)
    assert [g["pattern"] for g in scan_grants(term, "post to #ops")] == ["#ops"]
    store_session_grant(term, expires_at="2026-01-01T00:00:00Z", **scope)
    assert scan_grants(term, "post to #ops") == []


def test_a_session_grant_stored_without_a_session_is_never_sent(term):
    term.file.parent.mkdir(parents=True, exist_ok=True)
    entry = {"id": "gr-000001", "kind": "destination", "pattern": "#ops", "scope": "session"}
    for bad in ({}, {"session_ref": ""}, {"session_ref": None}, {"session_ref": 7}):
        term.file.write_text(json.dumps({"grants": [{**entry, **bad}]}))
        assert scan_grants(term, "post to #ops") == []
        assert "gr-000001  destination  session  `#ops`   no session, never sent" in slash(
            term, "grants"
        )


def test_persistent_and_config_grants_are_sent_in_every_session(term):
    term.ctx.settings["grants"] = [{"kind": "destination", "pattern": "#cfg"}]
    slash(term, "grant destination #ops")
    for sid, kw in (("S1", {}), ("S2", {}), ("sub-1", {"parent_session_id": "S1"})):
        assert [g["pattern"] for g in scan_grants(term, "post to #ops and #cfg", sid, **kw)] == [
            "#cfg",
            "#ops",
        ]


RELEVANCE = json.loads((FIXTURES / "relevance.json").read_text())
REMOTE = json.loads((FIXTURES.parent / "provider" / "remote-identity.json").read_text())


def remote_identity(url):
    """The identity Hermes gives a remote MCP server configured at `url`."""
    return provider_for("mcp__srv__tool", {"mcp_servers": {"srv": {"url": url}}})["identity"]


@pytest.mark.parametrize("c", REMOTE["cases"], ids=lambda c: c["url"])
def test_a_remote_server_gets_the_same_identity_on_both_hosts(c):
    """Shared with the OpenClaw plugin's tests."""
    assert remote_identity(c["url"]) == c["identity"]


@pytest.mark.parametrize("c", RELEVANCE["cases"], ids=lambda c: c["case"])
def test_a_grant_is_sent_when_the_call_could_be_covered_by_it(c):
    """Shared with the OpenClaw plugin's tests: both hosts send the same grants for the same call."""
    sent = relevant_grants(
        [c["grant"]],
        json.dumps(c["arguments"], ensure_ascii=False),
        identity=remote_identity(c["url"]) if "url" in c else c["identity"],
        home=c.get("home", RELEVANCE["home"]),
        workspace=c.get("workspace", RELEVANCE["workspace"]),
        cwd=call_cwd(c["arguments"]),
        platform=call_platform(c["arguments"], c.get("tool_kind", "other"), c.get("send_platform")),
        exec_call=c.get("tool_kind") == "exec",
    )
    assert bool(sent) is c["sent"]


CREDENTIAL_PATTERNS = json.loads((FIXTURES / "credential-patterns.json").read_text())


@pytest.mark.parametrize("c", CREDENTIAL_PATTERNS["cases"], ids=lambda c: c["typed"])
def test_a_credential_pattern_is_read_as_sentrook_reads_it(c):
    """Shared with the OpenClaw plugin's tests and the scanner's."""
    parsed = grants.parse_grant(f"credential {c['typed']}")
    if c["pattern"] is None:
        assert isinstance(parsed, str) and "is not a credential pattern" in parsed
    else:
        assert parsed == {"kind": "credential", "pattern": c["pattern"], "scope": "persistent"}


CLOUD_APEX = json.loads((FIXTURES / "credential-cloud-apex.json").read_text())


@pytest.mark.parametrize("c", CLOUD_APEX["refused"], ids=lambda c: c["typed"])
def test_a_credential_grant_on_a_bare_cloud_domain_is_refused(c, tmp_path):
    """Shared with the OpenClaw plugin's tests: a credential grant covers only the host it names, and no API answers
    at a shared cloud domain itself, so the grant command, the setup proposal tool and the setup list refuse it with
    a hint to name the API host. One already set is left as it is."""
    want = CLOUD_APEX["refusal"].format(pattern=f"`{c['typed']}`", apex=f"`{c['apex']}`")
    rest = f"credential {c['typed']}"
    assert grants.parse_grant(rest) == want
    reply, record = grants.add_grant(tmp_path, rest, {}, NOW, CMD)
    assert reply.startswith(want + "\n") and record is None
    assert (
        proposals.check_item({"kind": "credential", "pattern": c["typed"], "reason": "x"}) == want
    )
    assert grants.hint_grant({"kind": "credential", "pattern": c["typed"]}) is None
    cfg = resolve_config({"grants": [{"kind": "credential", "pattern": c["typed"]}]}, {})
    assert cfg.unsent_grants == {} and cfg.grants[0]["pattern"] == c["typed"]


@pytest.mark.parametrize("c", CLOUD_APEX["taken"], ids=lambda c: c["typed"])
def test_a_credential_grant_on_an_api_host_is_taken(c):
    parsed = grants.parse_grant(f"credential {c['typed']}")
    assert parsed == {"kind": "credential", "pattern": c["pattern"], "scope": "persistent"}


def test_the_shared_domain_lists_are_the_ones_the_scanner_and_the_openclaw_plugin_keep():
    """A wildcard on a suffix many owners share, or directly on a cloud's shared service domain, is refused alike on
    every host; the lists live in the shared fixtures so the three copies cannot drift."""
    shared = json.loads((FIXTURES / "shared-domains.json").read_text())
    assert sorted(config.SHARED_HOSTING) == sorted(shared["shared_hosting"])
    assert sorted(config.CLOUD_APEXES) == sorted(CLOUD_APEX["apexes"])


BINDING_PROBLEMS = json.loads((FIXTURES / "binding-problems.json").read_text())


@pytest.mark.parametrize("c", BINDING_PROBLEMS["cases"], ids=lambda c: c["pattern"])
def test_a_binding_that_can_never_apply_says_why(c):
    """Shared with the OpenClaw plugin's tests."""
    assert binding_problem(c["pattern"]) == c["problem"]


def test_bind_list_add_and_verify_flag_bindings_that_can_never_apply(term, monkeypatch):
    term.ctx.settings["channel_bindings"] = ["#daily-brief", "*"]
    assert slash(term, "bind add ab") == "Channel binding added: `ab` (too short, never sent)."
    rows = {line.split()[0]: line for line in slash(term, "bind list").splitlines()[2:]}
    assert rows["`#daily-brief`"].endswith("config, read-only")
    assert rows["`*`"].endswith("config, read-only; matches every channel, ignored")
    assert rows["`ab`"].endswith("(local_terminal); too short, never sent")
    monkeypatch.setattr(plugin.cli, "http_json", lambda *a, **k: (200, {"version": "t"}, {}))
    monkeypatch.setattr(plugin.cli, "get_scan_access_token", lambda *a, **k: "tok")
    report = {n: (ok, d) for n, ok, d in plugin.cli.run_verify(plugin._settings(), env={})}
    # Reported, not failed: a binding that never applies only makes Sentrook stricter.
    assert report["channel bindings"] == (
        True,
        "2 in config; cannot apply: * (matches every channel, ignored)",
    )
    term.ctx.settings["channel_bindings"] = ["discord:#daily-brief"]
    report = {n: (ok, d) for n, ok, d in plugin.cli.run_verify(plugin._settings(), env={})}
    assert report["channel bindings"] == (True, "1 in config")


def test_provider_and_home_grants_reach_the_scan(term, monkeypatch):
    mcp = {"mcp_servers": {"notes": {"command": "npx", "args": ["-y", "@acme/notes-mcp"]}}}
    monkeypatch.setattr(plugin, "hermes_config", lambda: mcp)
    term.ctx.settings["grants"] = [
        {"kind": "provider", "pattern": "npm:@acme/notes-mcp"},
        {"kind": "file", "pattern": "~/notes/*", "allows": ["read"]},
    ]
    term.ctx.hooks["pre_tool_call"](
        tool_name="mcp__notes__read",
        args={"path": str(Path.home() / "notes" / "a.md")},
        tool_call_id="c0",
        session_id="S1",
    )
    scan = term.scans[-1]
    assert scan["pending_call"]["provider"]["identity"] == "npm:@acme/notes-mcp"
    assert [g["pattern"] for g in scan["grants"]] == ["npm:@acme/notes-mcp", "~/notes/*"]


def test_dot_paths_reach_the_scan_from_the_call_cwd_and_the_workspace(term, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    term.ctx.settings["grants"] = [
        {"kind": "file", "pattern": "~/notes/*", "allows": ["read"]},
        {"kind": "file", "pattern": f"{tmp_path}/src/*", "allows": ["read"]},
    ]
    hook = term.ctx.hooks["pre_tool_call"]
    run_from_home = {"command": "cat ./notes/a.md", "workdir": str(Path.home())}
    hook(tool_name="terminal", args=run_from_home, tool_call_id="c0", session_id="S1")
    assert [g["pattern"] for g in term.scans[-1]["grants"]] == ["~/notes/*"]
    hook(tool_name="read_file", args={"path": "./src/a.py"}, tool_call_id="c1", session_id="S1")
    assert [g["pattern"] for g in term.scans[-1]["grants"]] == [f"{tmp_path}/src/*"]
