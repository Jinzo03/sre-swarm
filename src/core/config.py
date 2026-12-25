"""Central runtime configuration loaded from environment or .env."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    postgres_uri: str = "postgresql://sre:sre_dev_pass@localhost:5432/sre_swarm"

    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_input_cost_per_1m: float = 0.15
    llm_output_cost_per_1m: float = 0.60

    max_agent_tool_turns: int = 4


settings = Settings()