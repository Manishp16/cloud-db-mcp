from mcp import Client

from clouddb_mcp.server import mcp


async def test_mcp_lists_tools_prompts_and_blocks_cte_delete():
    async with Client(mcp) as client:
        tools_res = await client.list_tools()
        tool_names = {t.name for t in tools_res.tools}
        assert "pg_safe_query" in tool_names
        assert "aws_ec2_security_audit" in tool_names

        prompts_res = await client.list_prompts()
        prompt_names = {p.name for p in prompts_res.prompts}
        assert "diagnose_slow_query" in prompt_names

        # Attempt sneaky CTE DELETE through the MCP protocol itself
        res = await client.call_tool(
            "pg_safe_query",
            {"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"},
        )
        assert not res.is_error
        structured = res.structured_content or {}
        assert (
            structured.get("status") == "blocked_by_guardrail"
            or "blocked_by_guardrail" in str(res.content)
        )

        # Verify audit resource can be read after tool execution
        audit_res = await client.read_resource("audit://recent/5")
        assert len(audit_res.contents) >= 1
