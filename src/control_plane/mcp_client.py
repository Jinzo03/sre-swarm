"""Reusable stdio MCP client wrapper with schema conversion and incident scoping."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from src.core.telemetry import get_tracer

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def mcp_tools_to_openai_schema(tools: list[Any]) -> list[dict[str, Any]]:
    """Convert FastMCP tool metadata into OpenAI-compatible function schemas."""
    return [
        {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": tool.inputSchema or {"type": "object", "properties": {}},
            },
        }
        for tool in tools
    ]


def enforce_incident_scope(
    args: dict[str, Any],
    tool_schema: dict[str, Any],
    incident_id: str,
) -> dict[str, Any]:
    """Force incident_id at the runtime layer so LLMs cannot spoof cross-incident access."""
    props = tool_schema.get("function", {}).get("parameters", {}).get("properties", {})
    scoped = dict(args)
    if "incident_id" in props:
        scoped["incident_id"] = incident_id
    return scoped


async def _run_single_model_session(
    session: ClientSession,
    openai_tools: list[dict[str, Any]],
    schema_by_name: dict[str, dict[str, Any]],
    incident_id: str,
    model_id: str,
    system_prompt: str,
    user_prompt: str,
    llm_client: Any,
    max_turns: int,
    max_budget_usd: float,
    captured_outputs: list[dict[str, Any]] | None = None,
) -> tuple[str, float, list[str]]:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    spend = 0.0
    trace_log: list[str] = [f"model={model_id}"]

    for turn in range(max_turns):
        if spend >= max_budget_usd:
            trace_log.append(f"budget_stop_at_turn_{turn}")
            break

        assistant_msg, call_cost, _ = await asyncio.to_thread(
            llm_client.chat_with_tools,
            messages=messages,
            tools=openai_tools,
            model_override=model_id,
            allow_fallback=False,  # Keep one model per session for thought_signature integrity
        )
        spend += call_cost
        messages.append(assistant_msg)

        tool_calls = assistant_msg.get("tool_calls") or []
        if not tool_calls:
            return assistant_msg.get("content") or "", spend, trace_log

        for call in tool_calls:
            name = call["function"]["name"]
            raw_args = call["function"].get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_args = {}

            tool_schema = schema_by_name.get(name, {})
            if not tool_schema:
                output_text = json.dumps({"error": f"Unknown tool: {name}"})
            else:
                safe_args = enforce_incident_scope(parsed_args, tool_schema, incident_id)
                tracer = get_tracer("sre_swarm.mcp")
                with tracer.start_as_current_span(f"mcp.tool.{name}") as tspan:
                    tspan.set_attribute("sre.incident_id", incident_id)
                    tspan.set_attribute("sre.mcp.tool", name)
                    tspan.set_attribute("sre.llm.model", model_id)
                    result = await session.call_tool(name, safe_args)
                    tspan.set_attribute("sre.mcp.is_error", bool(result.isError))
                raw_text = (
                    result.content[0].text
                    if result.content and hasattr(result.content[0], "text")
                    else ""
                )
                output_text = json.dumps({"error": raw_text}) if result.isError else raw_text
                trace_log.append(f"{name}({list(safe_args.keys())})")
                if captured_outputs is not None and not result.isError:
                    try:
                        captured_outputs.append(
                            {"tool": name, "payload": json.loads(raw_text)}
                        )
                    except json.JSONDecodeError:
                        pass

            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": output_text[:4000],
                }
            )

    if spend < max_budget_usd:
        messages.append(
            {
                "role": "user",
                "content": (
                    "Tool budget reached. Return your final findings now as valid JSON "
                    "only, following the requested schema."
                ),
            }
        )
        final_msg, call_cost, _ = await asyncio.to_thread(
            llm_client.chat_with_tools,
            messages=messages,
            tools=None,
            model_override=model_id,
            allow_fallback=False,
        )
        spend += call_cost
        return final_msg.get("content") or "", spend, trace_log
    return "", spend, trace_log


async def run_mcp_tool_session(
    server_module: str,
    incident_id: str,
    system_prompt: str,
    user_prompt: str,
    llm_client: Any,
    max_turns: int = 4,
    max_budget_usd: float = 1.0,
    captured_outputs: list[dict[str, Any]] | None = None,
) -> tuple[str, float, list[str]]:
    """Run a read-only MCP tool session with clean per-model failover."""
    from src.control_plane.llm import is_fallback_error

    env = {
        **os.environ,
        "PYTHONPATH": str(PROJECT_ROOT),
        "PYTHONUTF8": "1",
    }
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", server_module],
        env=env,
    )

    models = llm_client.settings.model_chain
    total_spend = 0.0
    fallback_notes: list[str] = []

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()
            openai_tools = mcp_tools_to_openai_schema(listed.tools)
            schema_by_name = {t["function"]["name"]: t for t in openai_tools}

            tracer = get_tracer("sre_swarm.mcp")
            session_name = server_module.split(".")[-2]
            with tracer.start_as_current_span(f"mcp.session.{session_name}") as sspan:
                sspan.set_attribute("sre.incident_id", incident_id)
                sspan.set_attribute("sre.mcp.server", server_module)
                for idx, model_id in enumerate(models):
                    remaining = max(0.0, max_budget_usd - total_spend)
                    try:
                        content, spend, trace = await _run_single_model_session(
                            session=session,
                            openai_tools=openai_tools,
                            schema_by_name=schema_by_name,
                            incident_id=incident_id,
                            model_id=model_id,
                            system_prompt=system_prompt,
                            user_prompt=user_prompt,
                            llm_client=llm_client,
                            max_turns=max_turns,
                            max_budget_usd=remaining,
                            captured_outputs=captured_outputs,
                        )
                        total_spend += spend
                        return content, total_spend, [*fallback_notes, *trace]
                    except Exception as exc:
                        if not is_fallback_error(exc) or idx == len(models) - 1:
                            raise
                        fallback_notes.append(f"fallback_from={model_id}({type(exc).__name__})")

    raise RuntimeError("No models available in model_chain")

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()
            openai_tools = mcp_tools_to_openai_schema(listed.tools)
            schema_by_name = {t["function"]["name"]: t for t in openai_tools}

            messages: list[dict[str, Any]] = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]

            for turn in range(max_turns):
                if spend >= max_budget_usd:
                    trace_log.append(f"budget_stop_at_turn_{turn}")
                    break

                assistant_msg, call_cost = llm_client.chat_with_tools(
                    messages=messages,
                    tools=openai_tools,
                )
                spend += call_cost
                messages.append(assistant_msg)

                tool_calls = assistant_msg.get("tool_calls") or []
                if not tool_calls:
                    return assistant_msg.get("content") or "", spend, trace_log

                for call in tool_calls:
                    name = call["function"]["name"]
                    raw_args = call["function"].get("arguments") or "{}"
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        parsed_args = {}

                    tool_schema = schema_by_name.get(name, {})
                    if not tool_schema:
                        output_text = json.dumps({"error": f"Unknown tool: {name}"})
                    else:
                        safe_args = enforce_incident_scope(
                            parsed_args, tool_schema, incident_id
                        )
                        result = await session.call_tool(name, safe_args)
                        raw_text = (
                            result.content[0].text
                            if result.content and hasattr(result.content[0], "text")
                            else ""
                        )
                        output_text = (
                            json.dumps({"error": raw_text}) if result.isError else raw_text
                        )
                        trace_log.append(f"{name}({list(safe_args.keys())})")

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call["id"],
                            "content": output_text[:4000],
                        }
                    )

            # Force a final summary turn without tools if max_turns was hit
            if spend < max_budget_usd:
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Tool budget reached. Return your final findings now as valid JSON "
                            "only, following the requested schema."
                        ),
                    }
                )
                final_msg, call_cost = llm_client.chat_with_tools(
                    messages=messages, tools=None
                )
                spend += call_cost
                return final_msg.get("content") or "", spend, trace_log

    return "", spend, trace_log
