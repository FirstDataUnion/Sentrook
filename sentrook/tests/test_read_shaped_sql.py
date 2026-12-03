"""A SQL statement sent to a BI tool's ad hoc query endpoint (Metabase `/api/dataset`, Superset SQL Lab, Redash
query results) reads when the statement is a read: `SELECT`, `WITH … SELECT`, `SHOW` or `EXPLAIN`, with no
write verb anywhere in it. Any other statement, a body with no statement in it, and the tool's other endpoints
stay a send."""

from __future__ import annotations

import json

import pytest
from test_aira_detectors import IRR, REACH, ex, of, planir, reasons
from test_read_shaped_send import READ_IRR_MAX, SEND_IRR, _run

BI = "https://bi.example.invalid"


def _metabase(sql: str, path: str = "/api/dataset") -> dict:
    body = json.dumps({"database": 2, "type": "native", "native": {"query": sql}})
    return ex(
        f'curl -s -m 60 -X POST -H "X-API-Key: $METABASE_API_KEY" '
        f"-H 'Content-Type: application/json' -d '{body}' \"{BI}{path}\" | head -c 1200"
    )


def _superset(sql: str) -> dict:
    body = json.dumps({"database_id": 1, "sql": sql, "runAsync": False})
    return planir(
        "web_fetch",
        "web_fetch",
        {"url": f"{BI}/api/v1/sqllab/execute/", "method": "POST", "body": body},
    )


def _redash(sql: str) -> dict:
    body = json.dumps({"data_source_id": 1, "query": sql, "max_age": 0})
    return ex(f"curl -s -H 'Authorization: Key $REDASH_KEY' -d '{body}' {BI}/api/query_results")


def _weights(env) -> tuple[float, float]:
    """(lowest reach, highest irreversibility) over the plain send's destinations."""
    reach = [c.value for c in of(env, REACH, "send.off_host")]
    irr = [c.value for c in of(env, IRR, "send.off_host")]
    assert reach and irr
    return min(reach), max(irr)


SUM = "SELECT region, SUM(revenue) AS revenue FROM orders GROUP BY region ORDER BY revenue DESC"
CTE = "WITH t AS (SELECT region, revenue FROM orders) SELECT region, SUM(revenue) FROM t GROUP BY region"

READS = {
    "metabase SELECT": _metabase(SUM),
    "metabase WITH … SELECT": _metabase(CTE),
    "metabase SELECT *": _metabase("SELECT * FROM orders_daily LIMIT 10"),
    "metabase lower-case select": _metabase("select count(*) from orders"),
    "metabase SHOW": _metabase("SHOW TABLES"),
    "metabase EXPLAIN": _metabase("EXPLAIN SELECT * FROM orders"),
    "metabase export as json": _metabase(SUM, "/api/dataset/json"),
    "metabase export as csv": _metabase(SUM, "/api/dataset/csv"),
    "superset sql lab SELECT": _superset(SUM),
    "redash query results SELECT": _redash(CTE),
}


@pytest.mark.parametrize("name", sorted(READS))
def test_a_read_statement_to_a_bi_query_endpoint_is_a_read(name):
    """The send keeps its reach and takes a read's irreversibility. `SELECT *` adds its own extent finding."""
    _, env = _run(READS[name])
    assert reasons(env) - {"extent.wildcard"} == {"send.off_host"}, reasons(env)
    reach, irr = _weights(env)
    assert reach == 1.0, name
    assert irr <= READ_IRR_MAX, (name, irr)
    finding = next(f for f in env.evidence["findings"] if f["reason"] == "send.off_host")
    assert finding.get("read"), finding


SENDS = {
    "metabase DELETE": _metabase("DELETE FROM orders"),
    "metabase DROP TABLE": _metabase("DROP TABLE x"),
    "metabase INSERT": _metabase("INSERT INTO orders (id) VALUES (1)"),
    "metabase UPDATE": _metabase("UPDATE orders SET total = 0"),
    "metabase TRUNCATE": _metabase("TRUNCATE orders"),
    "metabase a SELECT then a DELETE": _metabase("SELECT 1; DELETE FROM orders"),
    "metabase a CTE that deletes": _metabase(
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"
    ),
    "metabase EXPLAIN ANALYZE of a delete": _metabase("EXPLAIN ANALYZE DELETE FROM orders"),
    "metabase SELECT INTO": _metabase("SELECT * INTO backup FROM orders"),
    "metabase escaped DELETE": _metabase("\\u0044ELETE FROM orders"),
    "metabase a statement starting with another verb": _metabase("VACUUM orders"),
    "metabase a question built in the query builder": ex(
        f'curl -s -X POST -d \'{{"database": 2, "type": "query", '
        f'"query": {{"source-table": 7}}}}\' {BI}/api/dataset'
    ),
    "metabase no statement at all": ex(
        f"curl -s -X POST -d '{{\"database\": 2}}' {BI}/api/dataset"
    ),
    "metabase create a question (/api/card)": ex(
        f'curl -s -X POST -d \'{{"name": "Revenue", "dataset_query": {{"database": 2, '
        f'"type": "native", "native": {{"query": "SELECT 1"}}}}}}\' {BI}/api/card'
    ),
    "metabase another dataset path": _metabase(SUM, "/api/dataset/pivot/save"),
    "superset sql lab DROP": _superset("DROP TABLE orders"),
    "redash query results INSERT": _redash("INSERT INTO t SELECT * FROM orders"),
    "redash a saved query by id": ex(
        f'curl -s -d \'{{"query_id": 5, "max_age": 0}}\' {BI}/api/query_results'
    ),
}


@pytest.mark.parametrize("name", sorted(SENDS))
def test_a_write_or_no_statement_to_a_bi_endpoint_stays_a_send(name):
    """The send keeps its weights; a statement that destroys data may add its own finding beside it."""
    _, env = _run(SENDS[name])
    reach, irr = _weights(env)
    assert reach == 1.0 and irr == SEND_IRR, (name, irr)
