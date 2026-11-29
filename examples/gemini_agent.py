import asyncio
import os
from typing import Any

from dotenv import load_dotenv
from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

load_dotenv()

SYSTEM_PROMPT = """
You are an expert SRE and Database Reliability Assistant connected to a guardrailed MCP server.
- Inspect schemas with pg_inspect_schema before writing SQL.
- Use pg_explain_query when asked about slow queries.
- Report exact exposure risks from aws_ec2_security_audit and aws_s3_security_audit.
- If a query is blocked by guardrails, clearly explain why it was blocked.
"""


def _clean_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Strip JSON Schema keywords rejected by Gemini FunctionDeclaration."""
    cleaned: dict[str, Any] = {}
    for k, v in schema.items():
        if k in {"$schema", "additionalProperties", "title"}:
            continue
        if isinstance(v, dict):
            cleaned[k] = _clean_schema(v)
        elif isinstance(v, list):
            cleaned[k] = [_clean_schema(i) if isinstance(i, dict) else i for i in v]
        else:
            cleaned[k] = v
    return cleaned


async def run_agent_turn(
    client: genai.Client,
    model_id: str,
    session: ClientSession,
    prompt: str,
) -> str:
    mcp_tools = await session.list_tools()
    declarations = [
        types.FunctionDeclaration(
            name=tool.name,
            description=tool.description or "",
            parameters_json_schema=_clean_schema(
                getattr(tool, "input_schema", None)
                or getattr(tool, "inputSchema", {})
            ),
        )
        for tool in mcp_tools.tools
    ]
    gemini_tools = [types.Tool(function_declarations=declarations)]

    contents: list[Any] = [prompt]

    for _ in range(8):  # max tool-calling hops per user prompt
        response = await client.aio.models.generate_content(
            model=model_id,
            contents=contents,
            config={
                "system_instruction": SYSTEM_PROMPT,
                "tools": gemini_tools,
                "thinking_config": {"thinking_level": "low"},
            },
        )

        function_calls = response.function_calls
        if not function_calls:
            return response.text or "(No response text returned.)"

        if response.candidates and response.candidates[0].content:
            contents.append(response.candidates[0].content)

        tool_response_parts = []
        for fc in function_calls:
            print(f"  [tool] {fc.name}({fc.args or {}})")
            result = await session.call_tool(fc.name, arguments=fc.args or {})
            payload = (
                result.structured_content
                if getattr(result, "structured_content", None) is not None
                else {"output": [getattr(c, "text", str(c)) for c in result.content]}
            )
            tool_response_parts.append(
                types.Part.from_function_response(
                    name=fc.name,
                    response=payload if isinstance(payload, dict) else {"result": payload},
                )
            )

        contents.append(types.Content(role="user", parts=tool_response_parts))

    return "Reached max tool-calling turns without final answer."


async def main() -> None:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or "your_gemini" in api_key:
        raise RuntimeError("Set a real GEMINI_API_KEY in your .env file first.")

    client = genai.Client(api_key=api_key)
    model_id = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

    server_params = StdioServerParameters(
        command="uv",
        args=["run", "--quiet", "clouddb-mcp"],
        env=os.environ.copy(),
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print(f"Connected to clouddb-mcp ({len(tools.tools)} tools loaded).")
            print(
                "Try: 'Audit my AWS security groups and S3 buckets, then find why orders queries by customer_id are slow.'"
            )
            print("Type 'exit' to quit.\n")

            while True:
                prompt = input("SRE> ").strip()
                if prompt.lower() in {"exit", "quit"}:
                    break
                if not prompt:
                    continue

                answer = await run_agent_turn(client, model_id, session, prompt)
                print(f"\nGemini:\n{answer}\n")


if __name__ == "__main__":
    asyncio.run(main())
