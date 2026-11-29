import json
import socket

import pytest
from mcp import Client

from clouddb_mcp.server import mcp


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


requires_infra = pytest.mark.skipif(
    not (_port_open("localhost", 5432) and _port_open("localhost", 4566)),
    reason="Requires running Postgres (5432) and Floci (4566) via docker compose",
)


@requires_infra
async def test_live_postgres_query_redacts_pii_and_explains_seq_scan():
    async with Client(mcp) as client:
        query_res = await client.call_tool(
            "pg_safe_query",
            {"sql": "SELECT id, email, phone, api_key FROM customers LIMIT 2"},
        )
        assert not query_res.is_error
        payload = query_res.structured_content
        assert payload["status"] == "ok"
        assert payload["row_count"] == 2
        assert payload["redacted_fields"] >= 6
        assert payload["rows"][0]["api_key"] == "[REDACTED_COLUMN]"
        assert payload["rows"][0]["email"] == "[REDACTED_EMAIL]"

        explain_res = await client.call_tool(
            "pg_explain_query",
            {"sql": "SELECT * FROM orders WHERE customer_id = 42", "analyze": True},
        )
        assert not explain_res.is_error
        explain_payload = explain_res.structured_content
        assert explain_payload["status"] == "ok"
        top_plan = explain_payload["plan"][0]["Plan"]
        assert top_plan["Node Type"] == "Limit"
        assert "Seq Scan" in json.dumps(top_plan)


@requires_infra
async def test_live_floci_ec2_s3_and_cloudwatch_redaction():
    async with Client(mcp) as client:
        ec2_res = await client.call_tool("aws_ec2_security_audit", {})
        assert not ec2_res.is_error
        assert len(ec2_res.structured_content["exposure_findings"]) >= 1

        s3_res = await client.call_tool("aws_s3_security_audit", {})
        assert not s3_res.is_error
        buckets = {b["bucket"]: b for b in s3_res.structured_content["buckets"]}
        assert "prod-ops-public-backups" in buckets
        assert "PUBLIC_BUCKET_POLICY" in buckets["prod-ops-public-backups"]["risks"]

        cw_res = await client.call_tool(
            "aws_cloudwatch_recent_errors",
            {"log_group": "/aws/eks/prod-api/app"},
        )
        assert not cw_res.is_error
        cw_payload = cw_res.structured_content
        assert cw_payload["redacted_fields"] >= 3
        joined = " ".join(ev["message"] for ev in cw_payload["events"])
        assert "AKIAIOSFODNN7EXAMPLE" not in joined
        assert "[REDACTED_AWS_KEY]" in joined
