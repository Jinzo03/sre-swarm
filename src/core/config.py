"""Central runtime configuration with Gemini model registry and fallback chain."""

from __future__ import annotations

import os
from dataclasses import dataclass

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_POLICY_SIGNING_SECRET = "dev-local-sre-policy-secret-change-in-prod"


@dataclass(frozen=True)
class ModelSpec:
    model_id: str
    input_cost_per_1m: float
    output_cost_per_1m: float
    supports_minimal_effort: bool = False
    supports_xhigh_effort: bool = False
    fixed_temperature: bool = False

# Paid-tier reference prices (USD per 1M tokens, output includes thinking).
# On Google AI Studio Free Tier, these act as shadow costs for the budget circuit breaker.
# Note: gemini-3.8-flash and gemini-3.6-flash promo pricing ($0.75/$3.75) rises to $1.50/$7.50 on Jan 1, 2027.
MODEL_REGISTRY: dict[str, ModelSpec] = {
    "gemini-helium": ModelSpec(
        model_id="gemini-helium",
        input_cost_per_1m=1.50,
        output_cost_per_1m=7.50,
        supports_minimal_effort=True,
        supports_xhigh_effort=True,
        fixed_temperature=True,
    ),
    "gemini-4-hydrogen": ModelSpec(
        model_id="gemini-4-hydrogen",
        input_cost_per_1m=1.50,
        output_cost_per_1m=7.50,
        supports_minimal_effort=False,
        supports_xhigh_effort=True,
        fixed_temperature=True,
    ),
    "gemini-3.8-flash": ModelSpec(
        model_id="gemini-3.8-flash",
        input_cost_per_1m=0.75,
        output_cost_per_1m=3.75,
        supports_minimal_effort=False,
        supports_xhigh_effort=False,
        fixed_temperature=True,
    ),
    "gemini-3.6-flash": ModelSpec(
        model_id="gemini-3.6-flash",
        input_cost_per_1m=0.75,
        output_cost_per_1m=3.75,
        supports_minimal_effort=True,
        supports_xhigh_effort=False,
        fixed_temperature=True,
    ),
    "gemini-3.5-flash-lite": ModelSpec(
        model_id="gemini-3.5-flash-lite",
        input_cost_per_1m=0.30,
        output_cost_per_1m=2.50,
        supports_minimal_effort=True,
        supports_xhigh_effort=False,
        fixed_temperature=True,
    ),
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        
    )

    postgres_uri: str = "postgresql://sre:sre_dev_pass@localhost:5432/sre_swarm"

    llm_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    llm_api_key: str = ""
    llm_model: str = "gemini-helium"
    llm_fallback_models: str = "gemini-4-hydrogen,gemini-3.8-flash,gemini-3.6-flash,gemini-3.5-flash-lite"
    llm_reasoning_effort: str = "medium"

    llm_input_cost_per_1m: float = 1.50
    llm_output_cost_per_1m: float = 7.50

    max_agent_tool_turns: int = 4
    policy_signing_secret: str = DEFAULT_POLICY_SIGNING_SECRET
    environment: str = Field(default="development", validation_alias="ENV")
    otel_service_name: str = "sre-swarm-control-plane"
    otel_otlp_endpoint: str = "http://localhost:4318/v1/traces"

    @property
    def model_chain(self) -> list[str]:
        """Deduplicated ordered list: [primary, fallback1, fallback2, ...]."""
        raw = [self.llm_model, *self.llm_fallback_models.split(",")]
        seen: set[str] = set()
        chain: list[str] = []
        for item in raw:
            model_id = item.strip()
            if model_id and model_id not in seen:
                seen.add(model_id)
                chain.append(model_id)
        return chain

    def get_model_spec(self, model_id: str) -> ModelSpec:
        return MODEL_REGISTRY.get(
            model_id,
            ModelSpec(
                model_id=model_id,
                input_cost_per_1m=self.llm_input_cost_per_1m,
                output_cost_per_1m=self.llm_output_cost_per_1m,
            ),
        )


settings = Settings(_env_file=None if os.getenv("SRE_SWARM_MCP_SERVER") == "1" else ".env")
