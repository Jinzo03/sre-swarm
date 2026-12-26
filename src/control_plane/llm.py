"""OpenAI-compatible LLM wrapper with token-cost accounting and resilient JSON parsing."""

from __future__ import annotations

import json
import re
from typing import Any

from openai import OpenAI

from src.core.config import Settings

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from raw text, fenced blocks, or surrounding prose."""
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty LLM response; expected JSON object")

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    fence_match = _FENCE_RE.search(cleaned)
    if fence_match:
        parsed = json.loads(fence_match.group(1).strip())
        if isinstance(parsed, dict):
            return parsed

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(cleaned[start : end + 1])
        if isinstance(parsed, dict):
            return parsed

    raise ValueError(f"Could not extract JSON object from response: {cleaned[:200]!r}")


class BudgetedLLMClient:
    """Thin wrapper over OpenAI-compatible Chat Completions tracking USD spend."""

    def __init__(self, settings: Settings) -> None:
        if not settings.llm_api_key:
            raise ValueError(
                "LLM_API_KEY is missing. Copy .env.example to .env and configure a provider."
            )
        self.settings = settings
        self.client = OpenAI(
            api_key=settings.llm_api_key,
            base_url=settings.llm_base_url or None,
            timeout=45.0,
        )

    def _compute_cost_usd(self, usage: Any) -> float:
        if usage is None:
            return 0.0
        prompt_tokens = getattr(usage, "prompt_tokens", 0) or 0
        completion_tokens = getattr(usage, "completion_tokens", 0) or 0
        return round(
            (prompt_tokens / 1_000_000) * self.settings.llm_input_cost_per_1m
            + (completion_tokens / 1_000_000) * self.settings.llm_output_cost_per_1m,
            6,
        )

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
    ) -> tuple[dict[str, Any], float]:
        kwargs: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": messages,
            "temperature": 0.0,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        elif json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        resp = self.client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message
        cost = self._compute_cost_usd(resp.usage)

        serialized: dict[str, Any] = {
            "role": "assistant",
            "content": msg.content or "",
        }
        if msg.tool_calls:
            serialized["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments,
                    },
                }
                for tc in msg.tool_calls
            ]
        return serialized, cost