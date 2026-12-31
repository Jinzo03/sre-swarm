"""Durable per-incident LLM spend accounting in PostgreSQL."""

from __future__ import annotations

import uuid

import psycopg

from src.core.config import settings


def _ensure_table(cur: psycopg.Cursor) -> None:
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS spend_ledger (
            request_id UUID PRIMARY KEY,
            incident_id TEXT NOT NULL,
            model TEXT NOT NULL,
            cost_usd NUMERIC(14, 6) NOT NULL CHECK (cost_usd >= 0),
            input_tokens BIGINT NOT NULL,
            output_tokens BIGINT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        """
    )


def record_llm_spend(
    *, incident_id: str, model: str, cost_usd: float, input_tokens: int, output_tokens: int
) -> None:
    with psycopg.connect(settings.postgres_uri) as conn:
        with conn.cursor() as cur:
            _ensure_table(cur)
            cur.execute(
                """
                INSERT INTO spend_ledger
                    (request_id, incident_id, model, cost_usd, input_tokens, output_tokens)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (uuid.uuid4(), incident_id, model, cost_usd, input_tokens, output_tokens),
            )


def get_incident_spend(incident_id: str) -> float:
    with psycopg.connect(settings.postgres_uri) as conn:
        with conn.cursor() as cur:
            _ensure_table(cur)
            cur.execute(
                """
                SELECT COALESCE(SUM(cost_usd), 0)
                FROM spend_ledger
                WHERE incident_id = %s
                """,
                (incident_id,),
            )
            return float(cur.fetchone()[0])
