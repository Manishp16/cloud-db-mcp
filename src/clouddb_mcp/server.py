import asyncio
import logging
import os
import sys
from typing import Any

from mcp.server import MCPServer

from clouddb_mcp.security.audit import read_recent_audit_events
from clouddb_mcp.tools import aws_ops, postgres

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

mcp = MCPServer("clouddb-mcp", version="0.1.0")


@mcp.tool()
async def pg_inspect_schema(schema_name: str = "public") -> dict[str, Any]:
    """Inspect PostgreSQL tables, columns, data types, and indexes for a schema."""
    return await postgres.inspect_schema(schema_name=schema_name)


@mcp.tool()
async def pg_safe_query(sql: str) -> dict[str, Any]:
    """Execute a read-only, AST-validated PostgreSQL SELECT query with PII redaction."""
    return await postgres.safe_query(sql=sql)


@mcp.tool()
async def pg_explain_query(sql: str, analyze: bool = False) -> dict[str, Any]:
    """Run EXPLAIN (or EXPLAIN ANALYZE inside a read-only txn) on a validated SELECT query."""
    return await postgres.explain_query(sql=sql, analyze=analyze)


@mcp.tool()
async def pg_health_diagnostics() -> dict[str, Any]:
    """Inspect PostgreSQL sequential scan heavy tables, dead tuples, and unused indexes."""
    return await postgres.health_diagnostics()


@mcp.tool()
def aws_ec2_security_audit() -> dict[str, Any]:
    """Audit EC2 instances and Security Groups for open 0.0.0.0/0 critical ports."""
    return aws_ops.ec2_security_audit()


@mcp.tool()
def aws_rds_health(db_identifier: str | None = None) -> dict[str, Any]:
    """Check RDS database instance status, encryption, Multi-AZ, and public exposure."""
    return aws_ops.rds_health(db_identifier=db_identifier)


@mcp.tool()
def aws_cloudwatch_recent_errors(
    log_group: str, filter_pattern: str = "ERROR", limit: int = 25
) -> dict[str, Any]:
    """Fetch and secret-redact recent error events from a CloudWatch Log Group."""
    return aws_ops.cloudwatch_recent_errors(
        log_group=log_group, filter_pattern=filter_pattern, limit=limit
    )


@mcp.tool()
def aws_s3_security_audit() -> dict[str, Any]:
    """List S3 buckets and verify whether default server-side encryption is configured."""
    return aws_ops.s3_security_audit()


@mcp.resource("audit://recent/{limit}", mime_type="application/json")
def recent_audit_logs(limit: str = "20") -> list[dict[str, Any]]:
    """Read the most recent guardrail & tool execution audit log entries."""
    return read_recent_audit_events(limit=int(limit))


@mcp.prompt()
def diagnose_slow_query(table_name: str) -> str:
    """Guided SRE workflow to diagnose slow PostgreSQL queries without modifying data."""
    return (
        f"Investigate slow query risk on table '{table_name}':\n"
        "1. Call pg_inspect_schema to check columns and existing indexes.\n"
        "2. Call pg_health_diagnostics to check seq_scan vs idx_scan counts.\n"
        "3. Run pg_explain_query with analyze=True on a representative SELECT.\n"
        "4. Recommend exact CREATE INDEX SQL (do NOT attempt to run DDL)."
    )


def main() -> None:
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport == "streamable-http":
        port = int(os.getenv("MCP_PORT", "8000"))
        mcp.run(transport="streamable-http", host="0.0.0.0", port=port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
