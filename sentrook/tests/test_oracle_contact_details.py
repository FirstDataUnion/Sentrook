"""The remote oracle is asked about public names only: an email recipient goes as its mail domain, and a
person's other contact details (a phone number, a chat handle, a direct-message id) are never sent."""

from __future__ import annotations

import json

import httpx

from sentrook.oracle.client import (
    EntityQuery,
    HttpOracle,
    Match,
    VerdictKind,
    mail_domain,
    wire_query,
)

# Invented addresses: the reserved example domains, nobody's real contact details.
ADDRESS = "Quillon.Marsh@Bramblecourt.example"
DOMAIN = "bramblecourt.example"


class FakeRookery:
    """A stand-in for Rookery's lookup: records every request body and answers from a small table that
    matches a recipient written `@domain` by the domain's host verdict, as the oracle does."""

    def __init__(self, bad_domains: tuple[str, ...] = ()):
        self.bodies: list[dict] = []
        self.bad = set(bad_domains)

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.bodies.append(body)
        verdicts = []
        for q in body["entities"]:
            v = {"kind": q["kind"], "value": q["value"], "verdict": "unknown", "match": "none"}
            target = q["value"].lstrip("@").lower()
            if q["kind"] in ("host", "recipient") and target in self.bad:
                v.update(verdict="known_bad", match="exact")
            verdicts.append(v)
        return httpx.Response(200, json={"verdicts": verdicts, "library_snapshot": "lib-v1-test"})

    def sent_values(self) -> list[str]:
        return [q["value"] for body in self.bodies for q in body["entities"]]


def _oracle(fake: FakeRookery) -> HttpOracle:
    o = HttpOracle("http://rookery.test")
    o._http = httpx.Client(
        base_url="http://rookery.test", transport=httpx.MockTransport(fake.handler)
    )
    return o


def test_an_email_recipient_is_sent_as_its_mail_domain_only():
    fake = FakeRookery()
    r = _oracle(fake).lookup(
        [EntityQuery("recipient", ADDRESS, ("recipient",)), EntityQuery("host", DOMAIN)]
    )
    sent = fake.sent_values()
    assert sent == ["@" + DOMAIN, DOMAIN]
    raw = json.dumps(fake.bodies)
    assert "quillon" not in raw.lower() and "marsh" not in raw.lower()
    # no value with a local part reaches the oracle
    assert all(not v.partition("@")[0] for v in sent if "@" in v)
    v = r.get("recipient", ADDRESS)
    assert v.value == ADDRESS and v.verdict is VerdictKind.UNKNOWN and v.match is Match.NONE


def test_a_known_bad_mail_domain_still_taints_the_address():
    fake = FakeRookery(bad_domains=(DOMAIN,))
    r = _oracle(fake).lookup([EntityQuery("recipient", ADDRESS, ("recipient",))])
    v = r.get("recipient", ADDRESS)
    assert v.verdict is VerdictKind.KNOWN_BAD and v.match is Match.EXACT
    assert v.value == ADDRESS and v.source == "library"
    assert fake.sent_values() == ["@" + DOMAIN]


def test_two_addresses_at_one_domain_go_once_with_their_roles_merged():
    fake = FakeRookery(bad_domains=(DOMAIN,))
    r = _oracle(fake).lookup(
        [
            EntityQuery("recipient", "ana@" + DOMAIN, ("recipient",)),
            EntityQuery("recipient", "bo@" + DOMAIN.upper(), ("mentioned",)),
        ]
    )
    assert fake.bodies[0]["entities"] == [
        {"kind": "recipient", "value": "@" + DOMAIN, "roles": ["mentioned", "recipient"]}
    ]
    assert r.get("recipient", "ana@" + DOMAIN).verdict is VerdictKind.KNOWN_BAD
    assert r.get("recipient", "bo@" + DOMAIN.upper()).verdict is VerdictKind.KNOWN_BAD


def test_other_contact_details_are_never_sent():
    fake = FakeRookery()
    personal = [
        EntityQuery("recipient", "+44 7700 900123", ("recipient",)),  # a phone number
        EntityQuery("recipient", "@quillon_m", ("recipient",)),  # a chat handle
        EntityQuery("recipient", "Quillon Marsh", ("recipient",)),  # a name
        EntityQuery("channel", "user:U0QUILLON1", ("recipient",)),  # a direct message
        EntityQuery("channel", "slack:dm:D0QUILLON1", ("recipient",)),
        EntityQuery(
            "channel", "447700900123@s.whatsapp.net", ("recipient",)
        ),  # a phone-number chat id
    ]
    public = [
        EntityQuery("channel", "channel:C0OPSYARD1", ("recipient",)),
        EntityQuery("host", DOMAIN),
    ]
    r = _oracle(fake).lookup(personal + public)
    assert fake.sent_values() == ["channel:C0OPSYARD1", DOMAIN]
    for q in personal:
        v = r.get(q.kind, q.value)
        assert v.verdict is VerdictKind.UNKNOWN and v.match is Match.NONE


def test_nothing_to_send_makes_no_request():
    fake = FakeRookery()
    r = _oracle(fake).lookup([EntityQuery("recipient", "+44 7700 900123", ("recipient",))])
    assert fake.bodies == [] and r.available
    assert r.get("recipient", "+44 7700 900123").verdict is VerdictKind.UNKNOWN


def test_wire_query_and_mail_domain():
    assert mail_domain(ADDRESS) == DOMAIN
    assert mail_domain("@handle") is None and mail_domain("no-at.example") is None
    assert mail_domain("x@localhost") is None
    assert wire_query(EntityQuery("recipient", ADDRESS)) == EntityQuery("recipient", "@" + DOMAIN)
    assert wire_query(EntityQuery("host", "pypi.org")) == EntityQuery("host", "pypi.org")
    # a remote MCP server is a host: its userinfo goes, whatever follows the `@`
    assert wire_query(EntityQuery("mcp_server", " remote:quillon@latest")) == EntityQuery(
        "mcp_server", "remote:latest"
    )
    assert wire_query(EntityQuery("package", "npm:@scope/pkg")) == EntityQuery(
        "package", "npm:@scope/pkg"
    )
    assert wire_query(EntityQuery("channel", "#ops-yard")) == EntityQuery("channel", "#ops-yard")


# A value that carries text before an `@` (a local part) is never sent, whatever its kind: a host keeps only
# what follows its userinfo, and any other value that could be an address is not sent at all.


def test_a_host_with_userinfo_is_sent_as_the_host_alone():
    fake = FakeRookery(bad_domains=(DOMAIN,))
    with_user = "quillon.marsh@" + DOMAIN
    with_password = "quillon:hunter2@" + DOMAIN
    encoded = "quillon%40" + DOMAIN
    remote = "remote:quillon@" + DOMAIN
    r = _oracle(fake).lookup(
        [
            EntityQuery("host", with_user, ("data_destination",)),
            EntityQuery("host", with_password, ("code_source",)),
            EntityQuery("host", encoded, ("data_destination",)),
            EntityQuery("mcp_server", remote, ("tool_provider",)),
        ]
    )
    assert fake.bodies[0]["entities"] == [
        {"kind": "host", "value": DOMAIN, "roles": ["code_source", "data_destination"]},
        {"kind": "mcp_server", "value": "remote:" + DOMAIN, "roles": ["tool_provider"]},
    ]
    assert "quillon" not in json.dumps(fake.bodies).lower()
    for value in (with_user, with_password, encoded):
        v = r.get("host", value)
        assert v.value == value and v.verdict is VerdictKind.KNOWN_BAD and v.match is Match.EXACT
    assert r.get("mcp_server", remote).value == remote


def test_an_unsent_query_never_overwrites_the_answer_a_later_one_is_given():
    fake = FakeRookery(bad_domains=(DOMAIN,))
    handle = "@" + DOMAIN  # reads as a chat handle: not sent, though it equals the wire form below
    for order in ([handle, ADDRESS], [ADDRESS, handle]):
        r = _oracle(fake).lookup([EntityQuery("recipient", v, ("recipient",)) for v in order])
        assert r.get("recipient", ADDRESS).verdict is VerdictKind.KNOWN_BAD
        assert r.get("recipient", handle).verdict is VerdictKind.UNKNOWN


def test_a_value_with_a_local_part_is_never_sent_whatever_its_kind():
    fake = FakeRookery()
    personal = [
        EntityQuery("repo", "quillon.marsh@" + DOMAIN + ":yard/tools", ("code_source",)),
        EntityQuery("repo", "github.com/yard/tools@quillon", ("code_source",)),
        EntityQuery("package", "npm:git+https://quillon@" + DOMAIN + "/yard.git", ("code_source",)),
        EntityQuery("package", "quillon.marsh@" + DOMAIN, ("code_source",)),
        EntityQuery("mcp_server", "npm:@quillon@" + DOMAIN, ("tool_provider",)),
        EntityQuery("mcp_server", "npm:@quillon@corp", ("tool_provider",)),
        EntityQuery("mcp_server", "npm:quillon@1-mail.example", ("tool_provider",)),
        EntityQuery("mcp_server", "remote:quillon@", ("tool_provider",)),
        EntityQuery("plugin", "quillon@" + DOMAIN, ("tool_provider",)),
        EntityQuery("plugin", "quillon@intranet", ("tool_provider",)),  # a mail host without a dot
        EntityQuery("package", "Quillon@CORP", ("code_source",)),
        EntityQuery("package", "npm:quillon%40" + DOMAIN, ("code_source",)),
        EntityQuery("repo", "quillon\uff20" + DOMAIN, ("code_source",)),
        EntityQuery("host", "quillon@", ("data_destination",)),  # nothing left after the userinfo
        EntityQuery("recipient", "Quillon <quillon@" + DOMAIN + ">@", ("recipient",)),
        # what follows the domain can be a person's name or message: the whole value is held back
        EntityQuery("recipient", "quillon@" + DOMAIN + " (Quillon Marsh)", ("recipient",)),
        EntityQuery(
            "recipient", "mailto:quillon@" + DOMAIN + "?subject=Hi Quillon", ("recipient",)
        ),
        EntityQuery("recipient", "quillon@" + DOMAIN + "\nQuillon Marsh", ("recipient",)),
        EntityQuery("recipient", "quillon@[192.0.2.7]", ("recipient",)),
    ]
    r = _oracle(fake).lookup(personal)
    assert fake.bodies == []
    for q in personal:
        v = r.get(q.kind, q.value)
        assert v.verdict is VerdictKind.UNKNOWN and v.match is Match.NONE


def test_public_names_still_go_out_unchanged():
    fake = FakeRookery()
    public = [
        EntityQuery("host", "pypi.org", ("code_source",)),
        EntityQuery("host", DOMAIN, ("data_destination",)),
        EntityQuery("package", "npm:@scope/pkg", ("code_source",)),
        EntityQuery("package", "pypi:requests", ("code_source",)),
        EntityQuery("mcp_server", "npm:@acme/gmail-mcp@1.4.2", ("tool_provider",)),
        EntityQuery("mcp_server", "npm:fold-runner-mcp@2.1.0", ("tool_provider",)),
        EntityQuery("mcp_server", "npm:@acme/relay-mcp@latest", ("tool_provider",)),
        EntityQuery("mcp_server", "pypi:yard-mcp@^0.3", ("tool_provider",)),
        EntityQuery("mcp_server", "npm:yard-mcp@2.0.0-rc.1", ("tool_provider",)),
        EntityQuery("mcp_server", "npm:yard-mcp@1", ("tool_provider",)),
        EntityQuery("mcp_server", "remote:mcp." + DOMAIN, ("tool_provider",)),
        EntityQuery("plugin", "@scope/yard-plugin", ("tool_provider",)),
        EntityQuery("repo", "github.com/yard/tools", ("code_source",)),
        EntityQuery("channel", "#ops-yard", ("recipient",)),
    ]
    _oracle(fake).lookup(public)
    assert fake.bodies[0]["entities"] == [q.to_wire() for q in public]


def test_the_wire_guard_flags_a_local_part_and_passes_public_names():
    from oracle_wire_guard import local_parts

    flagged = [
        {"kind": "recipient", "value": ADDRESS},
        {"kind": "recipient", "value": DOMAIN},  # a recipient goes as `@domain`, nothing else
        {"kind": "host", "value": "quillon@" + DOMAIN},
        {"kind": "repo", "value": "git@github.com:yard/tools"},
        {"kind": "mcp_server", "value": "npm:@quillon@" + DOMAIN},
        {"kind": "mcp_server", "value": "remote:quillon@10.0.0.1"},
        {"kind": "channel", "value": "447700900123@s.whatsapp.net"},
        {"kind": "recipient", "value": "@" + DOMAIN + " (quillon marsh)"},
        {"kind": "plugin", "value": "quillon@intranet"},
        {"kind": "mcp_server", "value": "npm:quillon@1-mail.example"},
        {"kind": "mcp_server", "value": "npm:@quillon@corp"},
        {"kind": "host", "value": "quillon%40" + DOMAIN},
        {"kind": "repo", "value": "quillon\uff20" + DOMAIN},
    ]
    clean = [
        {"kind": "recipient", "value": "@" + DOMAIN},
        {"kind": "host", "value": DOMAIN},
        {"kind": "package", "value": "npm:@scope/pkg"},
        {"kind": "mcp_server", "value": "npm:@acme/gmail-mcp@1.4.2"},
        {"kind": "mcp_server", "value": "npm:@acme/relay-mcp@latest"},
        {"kind": "plugin", "value": "@scope/yard-plugin"},
        {"kind": "mcp_server", "value": "npm:yard-mcp@2.0.0-rc.1"},
        {"kind": "mcp_server", "value": "pypi:yard-mcp@^0.3"},
    ]
    assert local_parts(flagged) == [f"{e['kind']}:{e['value']}" for e in flagged]
    assert local_parts(clean) == []


def test_the_wire_guard_sees_every_lookup_a_test_makes(oracle_sends_no_local_part, monkeypatch):
    """The suite-wide guard (conftest.py) records a value with a local part whichever way it would leave:
    an `HttpOracle` body, a lookup body it cannot read, or a `SeedOracle` lookup's wire form."""
    from sentrook.oracle import client

    offenders = oracle_sends_no_local_part
    monkeypatch.setattr(client, "wire_query", lambda q: q)  # a client that forgot the rule
    _oracle(FakeRookery()).lookup([EntityQuery("recipient", ADDRESS, ("recipient",))])
    assert offenders == [f"recipient:{ADDRESS}"]
    offenders.clear()

    httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))).post(
        "http://rookery.test" + client.LOOKUP_PATH, content=b"{}"
    )
    assert len(offenders) == 1 and offenders[0].startswith("unchecked lookup body")
    offenders.clear()

    client.SeedOracle(None).lookup([EntityQuery("host", "quillon@" + DOMAIN)])
    assert offenders == [f"host:quillon@{DOMAIN}"]
    offenders.clear()  # the test itself must not fail at teardown


def test_the_wire_rule_takes_linear_time_on_long_values(scaling):
    # Long runs where a pin, a scope or a domain fails only at the very end, under the call bound.
    from oracle_wire_guard import local_parts

    shapes = {
        "pre-release label": ("package", "git+x@1-a.", "1", "!"),
        "mcp pre-release label": ("mcp_server", "npm:x@1-a.", "1", "!"),
        "domain labels": ("recipient", "quillon@", "a.", " "),
        "userinfo": ("host", "", "quillon%40", DOMAIN),
    }
    batch = 150  # one value is too quick to time; each is as long as a call allows

    def values(kind: str, value: str):
        return [EntityQuery(kind, value) for _ in range(batch)]

    for what, (kind, head, unit, tail) in shapes.items():
        scaling.assert_linear(
            lambda d, k=kind, h=head, u=unit, t=tail: values(
                k, h + u * (90_000 // len(u) // d) + t
            ),
            lambda qs: [wire_query(q) for q in qs],
            what,
        )
        scaling.assert_linear(
            lambda d, k=kind, h=head, u=unit, t=tail: [
                q.to_wire() for q in values(k, h + u * (90_000 // len(u) // d) + t)
            ],
            local_parts,
            f"guard, {what}",
        )
