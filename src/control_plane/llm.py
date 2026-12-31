"""OpenAI-compatible Gemini client with model fallback, thought_signature retention, and cost tracking."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any

from opentelemetry.trace import Status, StatusCode
from src.core.telemetry import get_tracer
from openai import (
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
    NotFoundError,
    OpenAI,
    PermissionDeniedError,
    RateLimitError,
)

from src.core.config import ModelSpec, Settings
from src.core.spend_ledger import get_incident_spend, record_llm_spend

logger = logging.getLogger("sre_swarm.llm")

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)

FALLBACK_ERRORS = (
    RateLimitError,
    APITimeoutError,
    APIConnectionError,
    InternalServerError,
    NotFoundError,
    PermissionDeniedError,
)
MODEL_COOLDOWN_SECONDS = 180.0


class ModelCoolingDown(RuntimeError):
    """Raised when every eligible model is inside its transient-failure cooldown."""


class LLMBudgetExceeded(RuntimeError):
    """Raised before an API call when durable incident spend reached its cap."""


def is_fallback_error(exc: Exception) -> bool:
    """Return True for transient quota, timeout, 5xx, or model-access errors."""
    return isinstance(exc, (*FALLBACK_ERRORS, ModelCoolingDown))


def resolve_reasoning_effort(requested: str | None, spec: ModelSpec) -> str | None:
    """Clamp reasoning_effort to values supported by the target model."""
    if not requested:
        return None
    effort = requested.lower().strip()
    if effort == "minimal" and not spec.supports_minimal_effort:
        return "low"
    if effort == "xhigh" and not spec.supports_xhigh_effort:
        return "high"
    return effort


def serialize_tool_call(tc: Any) -> dict[str, Any]:
    """Preserve tool-call fields plus Gemini extra_content (thought_signature)."""
    if hasattr(tc, "model_dump"):
        dumped = tc.model_dump(exclude_none=True)
    else:
        dumped = {
            "id": tc.id,
            "type": "function",
            "function": {
                "name": tc.function.name,
                "arguments": tc.function.arguments,
            },
        }

    # Ensure extra_content survives even if Pydantic keeps it on model_extra or attr
    extra_content = getattr(tc, "extra_content", None)
    if extra_content is None and getattr(tc, "model_extra", None):
        extra_content = tc.model_extra.get("extra_content")
    if extra_content is not None and "extra_content" not in dumped:
        dumped["extra_content"] = extra_content

    return dumped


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
    """Wrapper over Gemini's OpenAI-compatible endpoint with fallback and USD tracking."""

    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        if not client and not settings.llm_api_key:
            raise ValueError(
                "LLM_API_KEY is missing. Copy .env.example to .env and add your Gemini API key."
            )
        self.settings = settings
        self._cooldowns: dict[str, float] = {}
        self._cooldown_lock = threading.Lock()
        self.client = client or OpenAI(
            api_key=settings.llm_api_key,
            base_url=settings.llm_base_url or None,
            timeout=30.0,
            max_retries=0,
        )

    def _compute_cost_usd(self, usage: Any, spec: ModelSpec) -> float:
        if usage is None:
            return 0.0
        prompt_tokens = getattr(usage, "prompt_tokens", 0) or 0
        completion_tokens = getattr(usage, "completion_tokens", 0) or 0
        return round(
            (prompt_tokens / 1_000_000) * spec.input_cost_per_1m
            + (completion_tokens / 1_000_000) * spec.output_cost_per_1m,
            6,
        )

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
        model_override: str | None = None,
        allow_fallback: bool = True,
        incident_id: str | None = None,
        max_budget_usd: float | None = None,
    ) -> tuple[dict[str, Any], float, str]:
        """Call Chat Completions; return (assistant_msg, cost_usd, model_used)."""
        if model_override and not allow_fallback:
            candidates = [model_override]
        elif model_override:
            candidates = [
                model_override,
                *[m for m in self.settings.model_chain if m != model_override],
            ]
        else:
            candidates = self.settings.model_chain

        last_exc: Exception | None = None
        for idx, model_id in enumerate(candidates):
            now = time.monotonic()
            with self._cooldown_lock:
                cooldown_until = self._cooldowns.get(model_id, 0.0)
            if cooldown_until > now:
                last_exc = ModelCoolingDown(
                    f"Model {model_id} cooling down for {cooldown_until - now:.1f}s"
                )
                logger.warning("Skipping %s: circuit open for %.0fs", model_id, cooldown_until - now)
                continue

            if incident_id is not None and max_budget_usd is not None:
                committed_spend = get_incident_spend(incident_id)
                if committed_spend >= max_budget_usd:
                    raise LLMBudgetExceeded(
                        f"Incident {incident_id} reached durable LLM spend cap "
                        f"(${committed_spend:.6f} / ${max_budget_usd:.6f})"
                    )

            spec = self.settings.get_model_spec(model_id)
            is_last_model = idx == len(candidates) - 1
            max_attempts = 3 if is_last_model else 2
            kwargs: dict[str, Any] = {
                "model": model_id,
                "messages": messages,
            }
            if not spec.fixed_temperature:
                kwargs["temperature"] = 0.0

            effort = resolve_reasoning_effort(self.settings.llm_reasoning_effort, spec)
            if effort:
                kwargs["reasoning_effort"] = effort

            if tools:
                kwargs["tools"] = tools
                kwargs["tool_choice"] = "auto"
            elif json_mode:
                kwargs["response_format"] = {"type": "json_object"}

            tracer = get_tracer("sre_swarm.llm")
            for attempt in range(1, max_attempts + 1):
                with tracer.start_as_current_span(f"chat {model_id}") as span:
                    span.set_attribute("gen_ai.operation.name", "chat")
                    span.set_attribute("gen_ai.provider.name", "gcp.gen_ai")
                    span.set_attribute("gen_ai.system", "google_gemini")
                    span.set_attribute("gen_ai.request.model", model_id)
                    span.set_attribute("sre.fallback_attempt", idx)
                    span.set_attribute("sre.retry_attempt", attempt)
                    if effort:
                        span.set_attribute("gen_ai.request.reasoning_effort", effort)

                    try:
                        resp = self.client.chat.completions.create(**kwargs)
                        msg = resp.choices[0].message
                        cost = self._compute_cost_usd(resp.usage, spec)

                        in_tok = getattr(resp.usage, "prompt_tokens", 0) or 0
                        out_tok = getattr(resp.usage, "completion_tokens", 0) or 0
                        span.set_attribute("gen_ai.response.model", model_id)
                        span.set_attribute("gen_ai.usage.input_tokens", in_tok)
                        span.set_attribute("gen_ai.usage.output_tokens", out_tok)
                        span.set_attribute("sre.cost_usd", cost)
                        span.set_attribute("sre.fallback_triggered", idx > 0)
                        if incident_id is not None:
                            record_llm_spend(
                                incident_id=incident_id,
                                model=model_id,
                                cost_usd=cost,
                                input_tokens=in_tok,
                                output_tokens=out_tok,
                            )
                        with self._cooldown_lock:
                            self._cooldowns.pop(model_id, None)

                        serialized: dict[str, Any] = {
                            "role": "assistant",
                            "content": msg.content or "",
                        }
                        if msg.tool_calls:
                            serialized["tool_calls"] = [
                                serialize_tool_call(tc) for tc in msg.tool_calls
                            ]
                            span.set_attribute("sre.tool_call_count", len(msg.tool_calls))
                        return serialized, cost, model_id

                    except Exception as exc:
                        span.record_exception(exc)
                        span.set_status(Status(StatusCode.ERROR, f"{type(exc).__name__}: {exc}"))
                        last_exc = exc
                        transient_same_model = isinstance(
                            exc, (InternalServerError, RateLimitError)
                        ) or (
                            is_last_model and isinstance(exc, (APITimeoutError, APIConnectionError))
                        )
                        if is_fallback_error(exc) and not isinstance(exc, (ModelCoolingDown, LLMBudgetExceeded)):
                            with self._cooldown_lock:
                                self._cooldowns[model_id] = time.monotonic() + MODEL_COOLDOWN_SECONDS
                        if transient_same_model and attempt < max_attempts:
                            delay = 2.0 * attempt
                            logger.warning(
                                "Model %s hit %s (attempt %d/%d); retrying in %.0fs...",
                                model_id,
                                type(exc).__name__,
                                attempt,
                                max_attempts,
                                delay,
                            )
                            time.sleep(delay)
                            continue

                        span.set_attribute("sre.fallback_triggered", True)
                        if not allow_fallback or not is_fallback_error(exc) or is_last_model:
                            raise
                        logger.warning(
                            "Model %s failed (%s: %s); falling back to %s",
                            model_id,
                            type(exc).__name__,
                            exc,
                            candidates[idx + 1],
                        )
                        break

        if isinstance(last_exc, ModelCoolingDown):
            raise last_exc
        raise RuntimeError(f"All models in chain failed: {last_exc}")
