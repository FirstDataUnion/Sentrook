"""A bare dotted token in prose or code is a host only when it ends in a top-level domain, and a config key
or an object's attribute that happens to end in one is not a host.

A bare token (no scheme, not an email, not a host-taking argument) is kept as a host only when its last
label is in the vendored IANA root zone list or is a reserved special-use name (`.test`, `.example`,
`.invalid`, …). A token whose last label is a TLD but neither a country code nor a common hosting one
(`.tools`, `.skin`, `.lat`, `.security`) is still skipped when it starts with an OpenClaw or Hermes
config root (`tools.`, `gateway.`, `display.`, …) or shares its first label with a bare token on the
same line that is neither a host nor a file name (`row.lat, row.lon`). URLs, emails, IP addresses and
the operands of commands that take a host (`curl`, `ping`, `dig`, `rsync`, `scp`, …) are read as before.
"""

from __future__ import annotations

import pytest

from sentrook.prepare.entities import EntityKind, _hosts_in, extract_exec, extract_mentions
from sentrook.prepare.tlds import RESERVED_TLDS, TLDS_PATH, is_tld, parse_tlds, tlds_version


def hosts(found) -> list[str]:
    return [f.value for f in found if f.kind is EntityKind.HOST]


# --------------------------------------------------------------------------- must stay a host


@pytest.mark.parametrize(
    "text, host",
    [
        ("see api.example.test for docs", "api.example.test"),
        ("deploy to foo.example.com", "foo.example.com"),
        ("the mirror is at pkgs.lorrwick.invalid today", "pkgs.lorrwick.invalid"),
        ("post the summary to hooks.quillmere.io", "hooks.quillmere.io"),
        ("cron.lorrwick.com runs the nightly job", "cron.lorrwick.com"),
        ("upload to files.sedgewharf.tools", "files.sedgewharf.tools"),
        ("the box is svc.internal", "svc.internal"),
    ],
)
def test_a_bare_host_under_a_tld_stays_a_host(text, host):
    assert {host} <= set(_hosts_in(text))


def test_a_host_scp_names_stays_a_host():
    found = extract_exec("scp x user@build.example.net:", home="/h", workspace_root="/w", cwd=None)
    assert {"build.example.net"} <= set(hosts(found))


def test_a_host_in_a_message_body_the_agent_sends_stays_a_host():
    body = (
        "The report is up on reports.kettlepost.net, and the old copy on reports.kettlepost.test."
    )
    found = extract_mentions(body, home="/h", workspace_root="/w")
    assert {"reports.kettlepost.net", "reports.kettlepost.test"} <= set(hosts(found))


@pytest.mark.parametrize(
    "text, host",
    [
        ("open https://tools.profile/x", "tools.profile"),
        ("curl gateway.auth.mode/health", "gateway.auth.mode"),
        ("ssh tools.profile", "tools.profile"),
        ("ping 10.20.30.40", "10.20.30.40"),
    ],
    ids=["url", "fetch-argument", "ssh-argument", "ipv4"],
)
def test_urls_host_arguments_and_ips_are_unaffected(text, host):
    assert {host} <= set(_hosts_in(text))


@pytest.mark.parametrize(
    "command, host",
    [
        ("curl cron.lorrwick.de", "cron.lorrwick.de"),
        ("curl -d @x gateway.lorrwick.xyz", "gateway.lorrwick.xyz"),
        ("ping hooks.lorrwick.tools", "hooks.lorrwick.tools"),
        ("rsync -a d/ hooks.lorrwick.xyz:/srv", "hooks.lorrwick.xyz"),
        ("scp f gateway.lorrwick.xyz:/tmp", "gateway.lorrwick.xyz"),
        ("dig models.lorrwick.uk", "models.lorrwick.uk"),
        ("cd /w && curl api.lorrwick.xyz -o api.json", "api.lorrwick.xyz"),
        ("sudo ping nas.lan", "nas.lan"),
        ("x=$(curl db.corp)", "db.corp"),
    ],
)
def test_a_bare_host_a_host_command_takes_is_unaffected(command, host):
    assert {host} <= set(_hosts_in(command))
    assert {host} <= set(hosts(extract_exec(command, home="/h", workspace_root="/w", cwd=None)))


@pytest.mark.parametrize(
    "text, host",
    [
        ("post to hooks.lorrwick.co.uk", "hooks.lorrwick.co.uk"),
        ("cron.lorrwick.de runs the nightly job", "cron.lorrwick.de"),
        ("sessions.lorrwick.uk is the archive", "sessions.lorrwick.uk"),
    ],
)
def test_a_host_under_a_config_root_and_a_country_code_stays_a_host(text, host):
    assert {host} <= set(_hosts_in(text))


@pytest.mark.parametrize(
    "text, host",
    [
        ("see api.yaml and api.lorrwick.xyz", "api.lorrwick.xyz"),
        ("README.md and readme.lorrwick.tools", "readme.lorrwick.tools"),
        ("row.lon is set\nthe mirror is row.lorrwick.lat", "row.lorrwick.lat"),
    ],
    ids=["file-name", "file-name-case", "other-line"],
)
def test_a_file_name_or_another_line_does_not_hide_a_host(text, host):
    assert {host} <= set(_hosts_in(text))


def test_an_email_domain_is_unaffected():
    assert {"lorrwick.lat"} <= set(_hosts_in("mail mara@lorrwick.lat about it"))


# --------------------------------------------------------------------------- must not be a host


@pytest.mark.parametrize(
    "text",
    [
        "see tools.profile",
        "enable gateway.auth.mode",
        "agents.defaults.sandbox is off",
        "set plugins.entries.sentrook.config to the new file",
        "config.yaml has display.skin",
        "tools.exec.security is deny",
        "row.lat, row.lon",
        "print(dt.timezone.utc)",
        "collections.Counter(x)",
        "except urllib.error.HTTPError as e: print(e.code)",
    ],
)
def test_a_config_key_or_attribute_is_not_a_host(text):
    assert _hosts_in(text) == []


@pytest.mark.parametrize(
    "body",
    [
        "import datetime as dt\nprint(dt.timezone.utc)\n",
        "import collections\nc = collections.Counter(x)\n",
        "for row in rows:\n    print(row.lat, row.lon)\n",
    ],
)
def test_attribute_chains_in_an_execute_code_body_are_not_hosts(body):
    assert _hosts_in(body, inline_program=True) == []
    assert _hosts_in(body) == []


def test_a_config_key_in_a_message_body_is_not_a_host():
    body = "Set tools.profile to coding and turn gateway.auth.mode off, then check display.skin."
    assert hosts(extract_mentions(body, home="/h", workspace_root="/w")) == []


# --------------------------------------------------------------------------- the vendored list


def test_the_vendored_list_is_an_iana_root_zone_list():
    version, tlds = parse_tlds(TLDS_PATH.read_text(encoding="utf-8"))
    assert version.startswith("Version ") and version == tlds_version()
    assert len(tlds) > 1000
    assert {"com", "net", "org", "io", "uk", "tools", "lat"} <= tlds
    assert not {"profile", "mode", "utc", "lon", "sandbox"} & tlds


def test_the_reserved_test_names_are_tlds():
    for name in ("test", "example", "invalid", "localhost"):
        assert name in RESERVED_TLDS and is_tld(name) and is_tld(name.upper())


@pytest.mark.parametrize(
    "text",
    ["", "COM\nNET\n", "# Version 1\nCOM\nnot a label\n", "# Version 1\n-COM\n"],
)
def test_a_file_that_is_not_an_iana_list_is_refused(text):
    with pytest.raises(ValueError):
        parse_tlds(text)
