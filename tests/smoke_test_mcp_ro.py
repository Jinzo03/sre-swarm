"""Spawn both read-only MCP servers over stdio and run live forensic queries."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT_ROOT = Path(__file__).resolve().parent.parent


async def run_server_check(module: str, calls: list[tuple[str, dict]]) -> None:
    env = {**os.environ, "PYTHONPATH": str(PROJECT_ROOT)}
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", module],
        env=env,
    )
    print(f"\n=== Connecting to {module} ===")
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tool_resp = await session.list_tools()
            tool_names = [t.name for t in tool_resp.tools]
            print("Tools exposed:", tool_names)

            for tool_name, args in calls:
                result = await session.call_tool(tool_name, args)
                text = result.content[0].text
                parsed = json.loads(text) if not result.isError else {"error": text}
                print(f"\n[{tool_name}] artifact_uri={parsed.get('artifact_uri')} truncated={parsed.get('truncated')}")
                print(json.dumps(parsed.get("data", parsed), indent=2)[:700])


async def main() -> None:
    incident_id = "inc-smoke-001"
    await run_server_check(
        "src.mcp_servers.observability_ro.server",
        [
            ("get_error_budget_snapshot", {"incident_id": incident_id, "job": "checkout-api"}),
            ("sample_error_logs", {"incident_id": incident_id, "service": "checkout-api", "lookback_minutes": 120, "limit": 10}),
        ],
    )
    await run_server_check(
        "src.mcp_servers.git_ro.server",
        [
            ("git_log", {"incident_id": incident_id, "max_commits": 5}),
            ("git_diff", {"incident_id": incident_id, "base_ref": "v1.0.0", "target_ref": "v1.1.0"}),
        ],
    )


if __name__ == "__main__":
    asyncio.run(main())