"""PostgreSQL distributed incident locking and alert-storm absorption ledger."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from psycopg_pool import ConnectionPool

ACTIVE_STATUSES = ("active", "awaiting_hitl")


@dataclass(frozen=True)
class LockAcquisition:
    acquired: bool
    incident_id: str
    dedup_fingerprint: str
    status: str
    storm_alert_count: int


class PostgresIncidentLockStore:
    """ACID distributed lock using a partial unique index on active dedup_fingerprints."""

    def __init__(self, pool: ConnectionPool) -> None:
        self.pool = pool

    def setup(self) -> None:
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incident_locks (
                        incident_id TEXT PRIMARY KEY,
                        dedup_fingerprint TEXT NOT NULL,
                        root_service TEXT NOT NULL,
                        alert_summary TEXT NOT NULL,
                        status TEXT NOT NULL,
                        storm_alert_count INTEGER NOT NULL DEFAULT 1,
                        absorbed_alerts JSONB NOT NULL DEFAULT '[]'::jsonb,
                        lease_expires_at TIMESTAMPTZ NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS uq_active_incident_fingerprint
                    ON incident_locks (dedup_fingerprint)
                    WHERE status IN ('active', 'awaiting_hitl')
                    """
                )

    def acquire_or_absorb(
        self,
        *,
        dedup_fingerprint: str,
        root_service: str,
        alert_summary: str,
        alert_count: int,
        absorbed_records: list[dict[str, Any]],
        lease_seconds: int = 900,
    ) -> LockAcquisition:
        """Atomically acquire a new incident lock or absorb alerts into the active one."""
        records_json = json.dumps(absorbed_records[:25])

        for _ in range(2):
            candidate_id = f"inc-{uuid.uuid4().hex[:8]}"
            with self.pool.connection() as conn:
                with conn.cursor() as cur:
                    # 1. Reclaim crashed worker locks (never expire awaiting_hitl here)
                    cur.execute(
                        """
                        UPDATE incident_locks
                        SET status = 'escalated', updated_at = NOW()
                        WHERE dedup_fingerprint = %s
                          AND status = 'active'
                          AND lease_expires_at < NOW()
                        """,
                        (dedup_fingerprint,),
                    )

                    # 2. Attempt atomic lock acquisition
                    cur.execute(
                        """
                        INSERT INTO incident_locks (
                            incident_id, dedup_fingerprint, root_service, alert_summary,
                            status, storm_alert_count, absorbed_alerts, lease_expires_at
                        )
                        VALUES (
                            %s, %s, %s, %s,
                            'active', %s, %s::jsonb,
                            NOW() + make_interval(secs => %s)
                        )
                        ON CONFLICT (dedup_fingerprint)
                        WHERE status IN ('active', 'awaiting_hitl')
                        DO NOTHING
                        RETURNING incident_id, status, storm_alert_count
                        """,
                        (
                            candidate_id,
                            dedup_fingerprint,
                            root_service,
                            alert_summary,
                            alert_count,
                            records_json,
                            lease_seconds,
                        ),
                    )
                    won = cur.fetchone()
                    if won:
                        return LockAcquisition(
                            acquired=True,
                            incident_id=won[0],
                            dedup_fingerprint=dedup_fingerprint,
                            status=won[1],
                            storm_alert_count=int(won[2]),
                        )

                    # 3. Lock already held -> atomically absorb storm alerts
                    cur.execute(
                        """
                        UPDATE incident_locks
                        SET storm_alert_count = storm_alert_count + %s,
                            absorbed_alerts = absorbed_alerts || %s::jsonb,
                            updated_at = NOW()
                        WHERE dedup_fingerprint = %s
                          AND status IN ('active', 'awaiting_hitl')
                        RETURNING incident_id, status, storm_alert_count
                        """,
                        (alert_count, records_json, dedup_fingerprint),
                    )
                    existing = cur.fetchone()
                    if existing:
                        return LockAcquisition(
                            acquired=False,
                            incident_id=existing[0],
                            dedup_fingerprint=dedup_fingerprint,
                            status=existing[1],
                            storm_alert_count=int(existing[2]),
                        )

        raise RuntimeError(f"Lock contention retry exhausted for {dedup_fingerprint}")

    def transition_status(
        self,
        incident_id: str,
        new_status: str,
        *,
        lease_seconds: int = 900,
    ) -> None:
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE incident_locks
                    SET status = %s,
                        lease_expires_at = NOW() + make_interval(secs => %s),
                        updated_at = NOW()
                    WHERE incident_id = %s
                    """,
                    (new_status, lease_seconds, incident_id),
                )

    def claim_hitl_decision(self, incident_id: str, lease_seconds: int = 300) -> bool:
        """Atomically move awaiting_hitl -> active so duplicate approve clicks cannot race."""
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE incident_locks
                    SET status = 'active',
                        lease_expires_at = NOW() + make_interval(secs => %s),
                        updated_at = NOW()
                    WHERE incident_id = %s
                      AND status = 'awaiting_hitl'
                    RETURNING incident_id
                    """,
                    (lease_seconds, incident_id),
                )
                return cur.fetchone() is not None

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT incident_id, dedup_fingerprint, root_service, alert_summary,
                           status, storm_alert_count, absorbed_alerts,
                           lease_expires_at, created_at, updated_at
                    FROM incident_locks
                    WHERE incident_id = %s
                    """,
                    (incident_id,),
                )
                row = cur.fetchone()
                return self._row_to_dict(row) if row else None

    def list_incidents(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT incident_id, dedup_fingerprint, root_service, alert_summary,
                           status, storm_alert_count, absorbed_alerts,
                           lease_expires_at, created_at, updated_at
                    FROM incident_locks
                    ORDER BY created_at DESC
                    LIMIT %s
                    """,
                    (max(1, min(limit, 100)),),
                )
                return [self._row_to_dict(r) for r in cur.fetchall()]

    @staticmethod
    def _row_to_dict(row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "incident_id": row[0],
            "dedup_fingerprint": row[1],
            "root_service": row[2],
            "alert_summary": row[3],
            "status": row[4],
            "storm_alert_count": int(row[5]),
            "absorbed_alerts": row[6],
            "lease_expires_at": row[7].isoformat() if row[7] else None,
            "created_at": row[8].isoformat() if row[8] else None,
            "updated_at": row[9].isoformat() if row[9] else None,
        }