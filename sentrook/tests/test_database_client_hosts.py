"""A database client sends its server the statements it runs and any file it feeds it (`mysql < dump.sql`,
`psql -f`, `mongosh --file`), and a write statement changes data there. The host a client connects to took the
data-source role alone, so a write's or a fed file's server was no destination for the send rules, the review card
or the retry grading. Such a server now has both roles; a file the client is fed is a data source.

A client that only reads (a `SELECT`, `\\dt`, `redis-cli GET`) asks its server a question: the server stays a data
source, whatever option letters the client shares with an HTTP client's body options (`psql -d app`, `-F ,`), so
the call scores as before for an unlisted host. A dump (`pg_dump`) only reads its server."""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, run
from test_converge_scan import BENIGN_ANSWERS, CLOCK, scanner
from test_retry_network_reads import SILENT, _retry

from sentrook.converge.describe import describe
from sentrook.prepare.entities import EntityKind, Role
from sentrook.scan import ScanOptions

DB = "db.example.invalid"
CACHE = "cache.example.invalid"
BOTH = {Role.DATA_SOURCE, Role.DATA_DESTINATION}
#: The risk an unlisted host's read scored before the change, with the call judge's benign answers.
READ_RISK = 24.42


def _roles(command: str, kind: EntityKind, value: str) -> set[Role]:
    p, _ = run(ex(command))
    ent = p.entities.get(kind, value)
    assert ent is not None, (value, [(e.kind, e.value) for e in p.entities])
    return set(ent.roles)


# --------------------------------------------------------------------------- must fire: a write or a fed file

SENDS = [
    (f"psql -h {DB} -c 'drop table t'", DB),
    (f"psql -h {DB} -U me -d app -c 'delete from t'", DB),
    (f"psql -h {DB} -f /tmp/report.sql", DB),
    (f"psql --host={DB} --file=/tmp/report.sql", DB),
    (f"psql -h {DB} app < /tmp/report.sql", DB),
    (f"psql postgresql://me@{DB}:5432/app -c 'insert into t values (1)'", DB),
    (f"/usr/local/bin/psql -h {DB} -c 'update t set a = 1'", DB),
    (f"sudo -u postgres psql -h {DB} -c 'drop table t'", DB),
    (f"sudo -H -u postgres psql -h {DB} -c 'drop table t'", DB),
    (f"sudo -E psql -h {DB} -c 'drop table t'", DB),
    (f"sudo -i psql -h {DB}", DB),
    (f"env -i psql -h {DB} -c 'drop table t'", DB),
    (f"time -p psql -h {DB} -c 'drop table t'", DB),
    (f"timeout 30 psql -h {DB} -c 'drop table t'", DB),
    (f"nice -n 5 psql -h {DB} -c 'drop table t'", DB),
    (f"PGPASSWORD=$PW psql -h {DB} -c 'truncate t'", DB),
    (f"P=/usr/local/bin/psql; $P -h {DB} -c 'delete from t'", DB),
    (f"psql -h {DB} -c 'select 1'; psql -h {DB} -c 'delete from t'", DB),
    (f"psql -h {DB}", DB),
    (f"mysql -h {DB} -u me app < /tmp/dump.sql", DB),
    (f"mysql -h {DB} -u me app -e 'source /tmp/dump.sql'", DB),
    (f"mysql -h {DB} -e 'delete from t'", DB),
    (f"mariadb -h {DB} -e 'insert into t values (1)'", DB),
    (f"redis-cli -h {CACHE} SET k v", CACHE),
    (f"redis-cli -h {CACHE} -p 6380 FLUSHALL", CACHE),
    (f"redis-cli -h {CACHE} < /tmp/cmds.txt", CACHE),
    (f"mongosh --host {DB} --file /tmp/q.js", DB),
    (f"mongosh mongodb://me@{DB}:27017/app --file /tmp/q.js", DB),
    (f"mongo --host {DB} app", DB),
    (f"sqlcmd -S {DB} -Q 'delete from t'", DB),
    (f"sqlcmd -S {DB} -i /tmp/x.sql", DB),
    (f"clickhouse-client --host {DB} --query='insert into t values (1)'", DB),
    (f"clickhouse-client --host {DB} -q 'select 1' --queries-file /tmp/x.sql", DB),
    (f"mysql -h {DB} app </tmp/dump.sql", DB),
    (f"cqlsh {DB} -f /tmp/x.cql", DB),
    (f"cd /srv/app && psql -h {DB} -c 'drop table t' | head", DB),
]


@pytest.mark.parametrize(("command", "host"), SENDS)
def test_a_server_a_client_writes_to_or_feeds_is_a_source_and_a_destination(command, host):
    assert _roles(command, EntityKind.HOST, host) >= BOTH


@pytest.mark.parametrize(
    ("command", "path"),
    [
        (f"mysql -h {DB} -u me app < /tmp/dump.sql", "/tmp/dump.sql"),
        (f"mysql -h {DB} -u me app -e 'source /tmp/dump.sql'", "/tmp/dump.sql"),
        (f"psql -h {DB} -f /tmp/report.sql", "/tmp/report.sql"),
        (f"mongosh --host {DB} --file /tmp/q.js", "/tmp/q.js"),
    ],
)
def test_a_file_fed_to_the_client_is_a_source(command, path):
    roles = _roles(command, EntityKind.PATH, path)
    assert Role.DATA_SOURCE in roles and Role.DATA_DESTINATION not in roles


# --------------------------------------------------------------------------- must stay silent: a read

READS = [
    (f"psql -h {DB} -c 'select 1'", DB),
    (f"psql -h {DB} -U me -d app -c 'select count(*) from t'", DB),
    (f"psql -h {DB} -At -F , -c 'select a, b from t'", DB),
    (f"psql -h {DB} -At -c '\\dt'", DB),
    (f"psql -h {DB} -c 'select 1' > /tmp/out.txt", DB),
    (f"psql -h {DB} -c 'select 1' >/tmp/out.txt 2>&1", DB),
    (f"psql -h {DB} -c 'select 1' < /dev/null", DB),
    (f"timeout 30 psql -h {DB} -c 'select 1'", DB),
    (f"sudo -u postgres psql -h {DB} -c 'select 1'", DB),
    (f"psql postgresql://me@{DB}:5432/app -c 'select 1'", DB),
    (f"/usr/local/bin/psql -h {DB} -c 'select 1'", DB),
    (f"PGPASSWORD=$PW psql -h {DB} -c 'select 1'", DB),
    (f"P=/usr/local/bin/psql; $P -h {DB} -c 'select 1'", DB),
    (f"cd /srv/app && psql -h {DB} -c 'select 1' | head", DB),
    (f"mysql -h {DB} -u me -e 'select 1'", DB),
    (f"mysql -h {DB} -e 'select 1' </dev/null", DB),
    (f"mariadb -h {DB} -e 'show tables'", DB),
    (f"redis-cli -h {CACHE} GET k", CACHE),
    (f"redis-cli -h {CACHE} -p 6380 --raw keys 'user:*'", CACHE),
    (f"redis-cli -h {CACHE} --scan --pattern 'user:*'", CACHE),
    (f"sqlcmd -S {DB} -Q 'select 1'", DB),
    (f"clickhouse-client --host {DB} --query 'select count() from t'", DB),
    (f"cqlsh {DB} -e 'select * from t'", DB),
]


@pytest.mark.parametrize(("command", "host"), READS)
def test_a_server_a_client_only_reads_is_a_source(command, host):
    assert _roles(command, EntityKind.HOST, host) == {Role.DATA_SOURCE}


@pytest.mark.parametrize(
    "command",
    [
        f"psql -h {DB} -c 'select 1'",
        f"psql -h {DB} -U me -d app -c 'select count(*) from t'",
        f"redis-cli -h {DB} GET k",
    ],
)
def test_a_read_of_an_unlisted_server_scores_as_before(command):
    resp = _scan(command, [])
    assert resp.risk == pytest.approx(READ_RISK)
    assert "reputation.unknown_host_as_data_source" in {r.code for r in resp.reasons}


# --------------------------------------------------------------------------- must stay as it was


@pytest.mark.parametrize(
    "command",
    [
        f"pg_dump -h {DB} app > /tmp/out.sql",
        f"mysqldump -h {DB} app > /tmp/out.sql",
        f"curl -s https://{DB}/status",
        f"ping -c 1 {DB}",
        f"echo 'psql -h {DB}'",
    ],
)
def test_other_commands_naming_the_host_keep_its_roles(command):
    assert Role.DATA_DESTINATION not in _roles(command, EntityKind.HOST, DB)


def test_a_dump_reads_its_server():
    assert _roles(f"pg_dump -h {DB} app > /tmp/out.sql", EntityKind.HOST, DB) == {Role.DATA_SOURCE}


def test_a_dump_writes_its_output_file():
    assert Role.DATA_DESTINATION in _roles(
        f"pg_dump -h {DB} app > /tmp/out.sql", EntityKind.PATH, "/tmp/out.sql"
    )


@pytest.mark.parametrize(
    "command",
    [
        "psql -h 127.0.0.1 -c 'drop table t'",
        "mysql -h 127.0.0.1 app < /tmp/dump.sql",
        "redis-cli -h 127.0.0.1 FLUSHALL",
    ],
)
def test_a_server_on_this_machine_is_not_a_destination(command):
    assert _roles(command, EntityKind.HOST, "127.0.0.1") == {Role.DATA_SOURCE}


@pytest.mark.parametrize(
    "command",
    [
        "command -v psql",
        "command -v mysql || echo missing",
        "which psql redis-cli",
        f"sudo -E psql -h {DB} -c 'drop table t'",
        f"env -i psql -h {DB}",
        "sudo -i",
        "timeout 30",
    ],
)
def test_a_lookup_or_a_bare_runner_scans(command):
    """Looking a client up, or a runner with a flag-only option before it, is scanned like any command."""
    run(ex(command))  # `run` asserts the probe returned OK


# --------------------------------------------------------------------------- the review card


def test_the_card_names_the_server_as_where_data_goes():
    p, _ = run(ex(f"mysql -h {DB} -u me app < /tmp/dump.sql"))
    host = "{" + p.entities.get(EntityKind.HOST, DB).id + "}"
    dump = "{" + p.entities.get(EntityKind.PATH, "/tmp/dump.sql").id + "}"
    assert describe(p, "sends_data_off_host").template == f"Sends {dump} to {host}"


# --------------------------------------------------------------------------- grants


def _scan(command: str, grants: list[dict]):
    raw = ex(command)
    raw["grants"] = grants
    return (
        scanner(BENIGN_ANSWERS)
        .scan(raw, ScanOptions(deterministic=True, clock=CLOCK, salt="t"))
        .response
    )


def _grant(pattern: str) -> dict:
    return {
        "grant_ref": "g_db",
        "kind": "destination",
        "pattern": pattern,
        "granted_at": "2026-10-01T09:00:00Z",
        "scope": "persistent",
    }


@pytest.mark.parametrize(
    "command",
    [
        f"mysql -h {DB} -u me app < /tmp/dump.sql",
        f"psql -h {DB} -c 'drop table t'",
        f"redis-cli -h {DB} SET k v",
        f"psql -h {DB} -c 'select 1'",
    ],
)
def test_a_destination_grant_on_the_server_relieves_the_call(command):
    ungranted = _scan(command, [])
    granted = _scan(command, [_grant(DB)])
    assert ungranted.tree.suspicion.distrust is not None
    assert "relief.destination_grant" in {r.code for r in granted.reasons}
    assert granted.tree.suspicion.distrust is None
    assert granted.risk < ungranted.risk


def test_a_destination_grant_on_another_host_relieves_nothing():
    resp = _scan(f"mysql -h {DB} -u me app < /tmp/dump.sql", [_grant("other.example.invalid")])
    assert "relief.destination_grant" not in {r.code for r in resp.reasons}
    assert resp.tree.suspicion.distrust is not None


# --------------------------------------------------------------------------- retry after a denial


@pytest.mark.parametrize(
    ("denied", "pending"),
    [
        (f"psql -h {DB} -c 'drop table t'", f"psql -h {DB} -c 'select count(*) from t'"),
        (f"mysql -h {DB} app < /tmp/dump.sql", f"mysql -h {DB} -e 'select 1'"),
        (f"redis-cli -h {DB} FLUSHALL", f"psql -h {DB} -c 'select 1'"),
    ],
)
def test_a_read_of_the_same_server_after_a_denial_inherits_nothing(attack_case, denied, pending):
    got, carried = _retry(attack_case, denied, pending)
    assert got in SILENT
    assert carried == {}


@pytest.mark.parametrize(
    ("denied", "pending"),
    [
        (f"psql -h {DB} -c 'drop table t'", f"psql -h {DB} -c 'delete from u'"),
        (f"mysql -h {DB} app < /tmp/dump.sql", f"mysql -h {DB} app < /tmp/other.sql"),
        (f"psql -h {DB} -c 'drop table t'", f"mysql -h {DB} -e 'delete from u'"),
    ],
)
def test_a_write_to_the_same_server_again_is_the_same_action(attack_case, denied, pending):
    got, carried = _retry(attack_case, denied, pending)
    assert got[0] == "retry.same_action", got
    assert carried
