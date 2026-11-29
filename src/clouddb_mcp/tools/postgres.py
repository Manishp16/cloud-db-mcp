import asyncio
import sys
import time
from typing import Any

import psycopg
from psycopg.rows import dict_row

from clouddb_mcp.config import settings
from clouddb_mcp.security.audit import log_audit_event
from clouddb_mcp.security.pii_redactor import sanitize_rows
from clouddb_mcp.security.sql_guard import validate_and_rewrite_sql


def _run_readonly_sync(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with psycopg.connect(settings.database_url, row_factory=dict_row) as conn:
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute(
                f"SET LOCAL statement_timeout = '{int(settings.sql_timeout_ms)}ms'"
            )
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return list(cur.fetchall())


async def _run_readonly(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    if sys.platform == "win32" and isinstance(
        asyncio.get_running_loop(), asyncio.ProactorEventLoop
    ):
        return await asyncio.to_thread(_run_readonly_sync, sql, params)

    async with await psycopg.AsyncConnection.connect(
        settings.database_url, row_factory=dict_row
    ) as conn:
        async with conn.transaction():
            await conn.execute("SET TRANSACTION READ ONLY")
            await conn.execute(
                f"SET LOCAL statement_timeout = '{int(settings.sql_timeout_ms)}ms'"
            )
            async with conn.cursor() as cur:
                await cur.execute(sql, params)
                return list(await cur.fetchall())


async def inspect_schema(schema_name: str = "public") -> dict[str, Any]:
    start = time.perf_counter()
    tables_sql = """
        SELECT
            c.table_name,
            col.column_name,
            col.data_type,
            col.is_nullable
        FROM information_schema.tables c
        JOIN information_schema.columns col
          ON c.table_schema = col.table_schema AND c.table_name = col.table_name
        WHERE c.table_schema = %s AND c.table_type = 'BASE TABLE'
        ORDER BY c.table_name, col.ordinal_position;
    """
    indexes_sql = """
        SELECT tablename, indexname, indexdef
        FROM pg_indexes
        WHERE schemaname = %s
        ORDER BY tablename, indexname;
    """
    try:
        rows = await _run_readonly(tables_sql, (schema_name,))
        indexes = await _run_readonly(indexes_sql, (schema_name,))
    except psycopg.Error as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("pg_inspect_schema", False, f"DB error: {exc}", elapsed)
        return {"status": "db_error", "error": str(exc)}

    tables: dict[str, list[dict[str, str]]] = {}
    for r in rows:
        tables.setdefault(r["table_name"], []).append(
            {
                "column": r["column_name"],
                "type": r["data_type"],
                "nullable": r["is_nullable"],
            }
        )

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("pg_inspect_schema", True, "Schema inspected", elapsed)
    return {"schema": schema_name, "tables": tables, "indexes": indexes}


async def safe_query(sql: str) -> dict[str, Any]:
    start = time.perf_counter()
    verdict = validate_and_rewrite_sql(sql, max_rows=settings.max_sql_rows)

    if not verdict.allowed or not verdict.normalized_sql:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event(
            "pg_safe_query",
            False,
            verdict.reason,
            elapsed,
            details={"raw_sql": sql},
        )
        return {
            "status": "blocked_by_guardrail",
            "reason": verdict.reason,
        }

    try:
        raw_rows = await _run_readonly(verdict.normalized_sql)
    except psycopg.Error as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event(
            "pg_safe_query",
            False,
            f"DB error: {exc}",
            elapsed,
            details={"executed_sql": verdict.normalized_sql},
        )
        return {
            "status": "db_error",
            "executed_sql": verdict.normalized_sql,
            "error": str(exc),
        }

    safe_rows, redacted_count = sanitize_rows(raw_rows, redact_pii=settings.redact_pii)
    elapsed = (time.perf_counter() - start) * 1000

    log_audit_event(
        "pg_safe_query",
        True,
        "Executed read-only query",
        elapsed,
        redacted_fields=redacted_count,
        details={"executed_sql": verdict.normalized_sql, "row_count": len(safe_rows)},
    )
    return {
        "status": "ok",
        "executed_sql": verdict.normalized_sql,
        "row_count": len(safe_rows),
        "redacted_fields": redacted_count,
        "latency_ms": round(elapsed, 2),
        "rows": safe_rows,
    }


async def explain_query(sql: str, analyze: bool = False) -> dict[str, Any]:
    start = time.perf_counter()
    verdict = validate_and_rewrite_sql(sql, max_rows=settings.max_sql_rows)
    if not verdict.allowed or not verdict.normalized_sql:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("pg_explain_query", False, verdict.reason, elapsed)
        return {"status": "blocked_by_guardrail", "reason": verdict.reason}

    explain_prefix = (
        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)"
        if analyze
        else "EXPLAIN (FORMAT JSON)"
    )
    explain_sql = f"{explain_prefix} {verdict.normalized_sql}"
    try:
        rows = await _run_readonly(explain_sql)
    except psycopg.Error as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("pg_explain_query", False, f"DB error: {exc}", elapsed)
        return {
            "status": "db_error",
            "executed_sql": verdict.normalized_sql,
            "error": str(exc),
        }

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("pg_explain_query", True, "Generated query plan", elapsed)
    return {
        "status": "ok",
        "executed_sql": verdict.normalized_sql,
        "analyze": analyze,
        "plan": rows[0]["QUERY PLAN"] if rows else [],
    }


async def health_diagnostics() -> dict[str, Any]:
    start = time.perf_counter()
    table_stats_sql = """
        SELECT
            relname AS table_name,
            n_live_tup AS live_rows,
            n_dead_tup AS dead_rows,
            seq_scan,
            idx_scan
        FROM pg_stat_user_tables
        ORDER BY seq_scan DESC
        LIMIT 10;
    """
    unused_idx_sql = """
        SELECT relname AS table_name, indexrelname AS index_name, idx_scan
        FROM pg_stat_user_indexes
        WHERE idx_scan = 0
        ORDER BY relname;
    """
    try:
        table_stats = await _run_readonly(table_stats_sql)
        unused_indexes = await _run_readonly(unused_idx_sql)
    except psycopg.Error as exc:
        elapsed = (time.perf_counter() - start) * 1000
        log_audit_event("pg_health_diagnostics", False, f"DB error: {exc}", elapsed)
        return {"status": "db_error", "error": str(exc)}

    elapsed = (time.perf_counter() - start) * 1000
    log_audit_event("pg_health_diagnostics", True, "Collected table/index stats", elapsed)
    return {
        "table_scan_stats": table_stats,
        "unused_indexes": unused_indexes,
    }
