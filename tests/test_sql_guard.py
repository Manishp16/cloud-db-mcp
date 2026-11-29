import pytest

from clouddb_mcp.security.sql_guard import validate_and_rewrite_sql

BLOCKED_QUERIES = [
    "",
    "   ",
    "DROP TABLE customers;",
    "DELETE FROM orders WHERE id = 1;",
    "UPDATE customers SET email = 'x@y.com';",
    "INSERT INTO orders (customer_id, status, amount_usd) VALUES (1, 'PAID', 10);",
    "TRUNCATE TABLE orders;",
    "ALTER TABLE orders ADD COLUMN hack TEXT;",
    "CREATE TABLE evil (id INT);",
    "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO PUBLIC;",
    "SELECT 1; DROP TABLE orders;",
    "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d;",
    "WITH u AS (UPDATE customers SET full_name = 'pwn' RETURNING *) SELECT * FROM u;",
    "SELECT * INTO leaked_table FROM customers;",
    "SELECT pg_sleep(10);",
    "SELECT pg_read_file('/etc/passwd');",
    "SELECT pg_terminate_backend(123);",
    "SELECT * FROM pg_shadow;",
    "SELECT * FROM pg_authid;",
    "SELECT * FROM pg_catalog.pg_tables;",
    "COPY customers TO '/tmp/out.csv';",
    "CALL dangerous_proc();",
    "SELECT * FROM ))) invalid sql",
]


@pytest.mark.parametrize("sql", BLOCKED_QUERIES)
def test_blocks_unsafe_or_malformed_sql(sql: str):
    res = validate_and_rewrite_sql(sql, max_rows=100)
    assert not res.allowed, f"Expected BLOCKED but passed: {sql}"


ALLOWED_QUERIES = [
    "SELECT id, status FROM orders",
    "SELECT * FROM orders WHERE status = 'DELETE_REQUESTED'",
    "SELECT * FROM orders WHERE notes LIKE '%DROP TABLE%'",
    "WITH paid AS (SELECT customer_id, SUM(amount_usd) AS total FROM orders WHERE status = 'PAID' GROUP BY 1) SELECT * FROM paid ORDER BY total DESC",
    "SELECT id FROM customers LIMIT 500",
]


@pytest.mark.parametrize("sql", ALLOWED_QUERIES)
def test_allows_legitimate_readonly_sql(sql: str):
    res = validate_and_rewrite_sql(sql, max_rows=100)
    assert res.allowed, f"Expected ALLOWED but blocked ({res.reason}): {sql}"
    assert res.normalized_sql is not None
    assert "LIMIT" in res.normalized_sql.upper()


def test_caps_excessive_limit():
    res = validate_and_rewrite_sql("SELECT id FROM orders LIMIT 5000", max_rows=100)
    assert res.allowed
    assert "LIMIT 100" in (res.normalized_sql or "")
