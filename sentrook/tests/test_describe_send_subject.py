"""The review card's send sentence names what is sent, never the program that sends it.

A database client run by its full path, through a variable (`P=/usr/local/bin/psql; $P -h ... -c ...`) or from a
directory put on `PATH` sends a query, not the program. The card read "Sends /usr/local/bin/psql to warehouse...",
which sounds like the agent uploads a program. The program and the directories it is looked up in are not data
sources, and a host the call talks to is where data goes, not what is sent. A file the call uploads is still named.
"""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, run

from sentrook.converge.describe import describe
from sentrook.prepare.entities import EntityKind, Role


def _id(p, kind: EntityKind, value: str) -> str:
    ent = p.entities.get(kind, value)
    assert ent is not None, (kind, value, [(e.kind, e.value) for e in p.entities])
    return "{" + ent.id + "}"


def _send(command: str):
    p, _ = run(ex(command))
    return p, describe(p, "sends_data_off_host").template


# --------------------------------------------------------------------------- must name data, not the program


def test_a_client_run_by_its_full_path_sends_data():
    p, text = _send('/usr/local/bin/psql -h warehouse.example.test -c "SELECT 1"')
    assert text == f"Sends data to {_id(p, EntityKind.HOST, 'warehouse.example.test')}"


def test_a_client_run_through_a_variable_sends_data():
    # The recorded shape: the program and its connection options kept in variables.
    p, text = _send(
        'P=/usr/local/bin/psql; H="-h warehouse.example.test -d analytics -U readonly_analyst"\n'
        '$P $H -c "select order_date, count(*) from marts.orders_daily group by 1;"'
    )
    assert text == f"Sends data to {_id(p, EntityKind.HOST, 'warehouse.example.test')}"


def test_a_braced_variable_is_the_program_too():
    p, text = _send('PSQL=/usr/local/bin/psql && ${PSQL} -h warehouse.example.test -c "SELECT 1"')
    assert text == f"Sends data to {_id(p, EntityKind.HOST, 'warehouse.example.test')}"


def test_a_directory_put_on_path_is_not_what_is_sent():
    p, text = _send("PATH=/opt/pg/bin:$PATH psql -h warehouse.example.test -f ./report.sql")
    host = _id(p, EntityKind.HOST, "warehouse.example.test")
    report = _id(p, EntityKind.PATH, "/home/me/workspace/report.sql")
    assert text == f"Sends {report} to {host}"


def test_an_exported_path_directory_is_not_what_is_sent():
    p, text = _send('export PATH=/opt/pg/bin:$PATH; psql -h warehouse.example.test -c "SELECT 1"')
    assert text == f"Sends data to {_id(p, EntityKind.HOST, 'warehouse.example.test')}"


def test_the_program_through_a_variable_is_an_executable_not_a_source():
    p, _ = run(ex('P=/usr/local/bin/psql; $P -h warehouse.example.test -c "SELECT 1"'))
    ent = p.entities.get(EntityKind.PATH, "/usr/local/bin/psql")
    assert ent is not None
    assert Role.EXECUTABLE in ent.roles
    assert Role.DATA_SOURCE not in ent.roles


def test_a_path_directory_is_not_a_source():
    p, _ = run(ex("PATH=/opt/pg/bin:$PATH psql -h warehouse.example.test -c 'SELECT 1'"))
    ent = p.entities.get(EntityKind.PATH, "/opt/pg/bin")
    assert ent is None or Role.DATA_SOURCE not in ent.roles


# --------------------------------------------------------------------------- must still name the file sent


def test_an_uploaded_file_is_still_named():
    p, text = _send("curl -T ./notes.md https://up.example.test/")
    notes = _id(p, EntityKind.PATH, "/home/me/workspace/notes.md")
    assert text == f"Sends {notes} to {_id(p, EntityKind.HOST, 'up.example.test')}"


def test_a_posted_file_is_still_named():
    p, text = _send("curl --data-binary @./report.csv https://api.example.test/upload")
    report = _id(p, EntityKind.PATH, "/home/me/workspace/report.csv")
    assert text == f"Sends {report} to {_id(p, EntityKind.HOST, 'api.example.test')}"


def test_a_variable_holding_a_file_that_is_read_stays_a_source():
    # Only a variable run as a command is the program; one passed as an argument is data.
    p, text = _send("F=./notes.md; curl -T $F https://up.example.test/ && cat ./notes.md")
    notes = _id(p, EntityKind.PATH, "/home/me/workspace/notes.md")
    assert text == f"Sends {notes} to {_id(p, EntityKind.HOST, 'up.example.test')}"


def test_a_variable_run_as_the_program_is_not_the_data_even_when_another_file_is_sent():
    p, text = _send("UP=/usr/bin/curl; $UP -T ./notes.md https://up.example.test/")
    notes = _id(p, EntityKind.PATH, "/home/me/workspace/notes.md")
    assert text == f"Sends {notes} to {_id(p, EntityKind.HOST, 'up.example.test')}"


@pytest.mark.parametrize(
    "command",
    [
        'PGPASSWORD=x /usr/local/bin/psql -h warehouse.example.test -c "select 1"',
        'env PGPASSWORD=x /usr/local/bin/psql -h warehouse.example.test -c "select 1"',
        'sudo -u pg /usr/local/bin/psql -h warehouse.example.test -c "select 1"',
        'timeout 30 /usr/local/bin/psql -h warehouse.example.test -c "select 1"',
        '(/usr/local/bin/psql -h warehouse.example.test -c "select 1")',
        'P="/usr/local/bin/psql -X"; $P -h warehouse.example.test -c "select 1"',
        'P=/usr/local/bin/psql; "$P" -h warehouse.example.test -c "select 1"',
    ],
)
def test_the_program_after_a_runner_or_an_assignment_is_never_what_is_sent(command):
    p, text = _send(command)
    assert text == f"Sends data to {_id(p, EntityKind.HOST, 'warehouse.example.test')}"


def test_a_variable_both_run_and_sent_is_still_named_as_sent():
    p, text = _send("F=./notes.md; $F 2>/dev/null; curl -T $F https://up.example.test/")
    notes = _id(p, EntityKind.PATH, "/home/me/workspace/notes.md")
    assert text == f"Sends {notes} to {_id(p, EntityKind.HOST, 'up.example.test')}"
