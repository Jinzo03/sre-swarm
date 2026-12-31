"""FastAPI Alertmanager ingestion, storm deduplication, and HITL control-plane gateway."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.types import Command
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

from src.control_plane.full_swarm_graph import build_production_swarm
from src.core.config import settings
from src.core.telemetry import flush_telemetry, get_tracer, init_telemetry
from src.gateway.dedup import AlertmanagerWebhook, CollapsedIncident, collapse_alert_storm
from src.gateway.locks import PostgresIncidentLockStore

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sre_swarm.gateway")


class HitlDecisionRequest(BaseModel):
    approver: str = Field(..., min_length=2, max_length=80)


def _initial_swarm_state(incident_id: str, collapsed: CollapsedIncident) -> dict[str, Any]:
    return {
        "incident_id": incident_id,
        "dedup_fingerprint": collapsed.dedup_fingerprint,
        "service_name": collapsed.root_service,
        "alert_summary": collapsed.alert_summary,
        "status": "triaging",
        "evidence": [],
        "forensics_notes": [],
        "remediation_notes": [],
        "token_spend_usd": 0.0,
        "max_budget_usd": 1.50,
        "root_cause_hypothesis": None,
        "suspected_bad_ref": None,
        "suspected_good_ref": None,
        "should_escalate": False,
        "escalation_reason": None,
        "verify_attempts": 0,
        "verification": None,
        "proposed_action": None,
        "policy_decision": None,
        "policy_reason": None,
        "approval_decision": None,
        "execution_result": None,
        "canary_result": None,
    }


def _update_lock_from_result(
    lock_store: PostgresIncidentLockStore,
    incident_id: str,
    result: dict[str, Any],
) -> None:
    if result.get("__interrupt__"):
        # Hold the lock for 24h while waiting on human signoff so duplicate alerts stay absorbed
        lock_store.transition_status(incident_id, "awaiting_hitl", lease_seconds=86_400)
        return
    final_status = str(result.get("status") or "escalated")
    mapped = "resolved" if final_status == "resolved" else "escalated"
    lock_store.transition_status(incident_id, mapped, lease_seconds=60)


def create_app(
    *,
    lock_store: Any | None = None,
    swarm_launcher: Callable[[str, CollapsedIncident], None] | None = None,
    hitl_resumer: Callable[[str, bool, str], dict[str, Any]] | None = None,
    state_reader: Callable[[str], dict[str, Any] | None] | None = None,
) -> FastAPI:
    """Create the FastAPI gateway with optional dependency overrides for testing."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        pool: ConnectionPool | None = None
        executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="swarm-worker")
        app.state.executor = executor

        if lock_store is not None:
            app.state.lock_store = lock_store
            app.state.swarm_app = None
        else:
            pool = ConnectionPool(
                conninfo=settings.postgres_uri,
                max_size=12,
                kwargs={"autocommit": True, "prepare_threshold": 0},
            )
            checkpointer = PostgresSaver(pool)
            checkpointer.setup()

            pg_locks = PostgresIncidentLockStore(pool)
            pg_locks.setup()

            app.state.pool = pool
            app.state.lock_store = pg_locks
            app.state.swarm_app = build_production_swarm(checkpointer=checkpointer)

        def _default_launch(incident_id: str, collapsed: CollapsedIncident) -> None:
            def _worker() -> None:
                init_telemetry(incident_id)
                tracer = get_tracer("sre_swarm.gateway")
                config = {"configurable": {"thread_id": incident_id}}
                try:
                    with tracer.start_as_current_span("gateway.swarm.start") as span:
                        span.set_attribute("sre.incident_id", incident_id)
                        span.set_attribute("sre.dedup_fingerprint", collapsed.dedup_fingerprint)
                        res = app.state.swarm_app.invoke(
                            _initial_swarm_state(incident_id, collapsed),
                            config=config,
                        )
                    _update_lock_from_result(app.state.lock_store, incident_id, res)
                    logger.info(
                        "Swarm finished initial phase for %s (interrupted=%s, status=%s)",
                        incident_id,
                        bool(res.get("__interrupt__")),
                        res.get("status"),
                    )
                except Exception as exc:
                    logger.exception("Swarm worker crashed for %s: %s", incident_id, exc)
                    app.state.lock_store.transition_status(incident_id, "escalated")
                finally:
                    flush_telemetry()

            executor.submit(_worker)

        def _default_resume(incident_id: str, approved: bool, approver: str) -> dict[str, Any]:
            def _worker() -> None:
                init_telemetry(incident_id)
                tracer = get_tracer("sre_swarm.gateway")
                config = {"configurable": {"thread_id": incident_id}}
                try:
                    with tracer.start_as_current_span("gateway.swarm.hitl_resume") as span:
                        span.set_attribute("sre.incident_id", incident_id)
                        span.set_attribute("sre.hitl.approved", approved)
                        span.set_attribute("sre.hitl.approver", approver)
                        res = app.state.swarm_app.invoke(
                            Command(resume={"approved": approved, "approver": approver}),
                            config=config,
                        )
                    _update_lock_from_result(app.state.lock_store, incident_id, res)
                except Exception as exc:
                    logger.exception("HITL resume crashed for %s: %s", incident_id, exc)
                    app.state.lock_store.transition_status(incident_id, "escalated")
                finally:
                    flush_telemetry()

            executor.submit(_worker)
            return {
                "incident_id": incident_id,
                "decision": "approved" if approved else "rejected",
                "approver": approver,
                "status": "resuming",
            }

        def _default_read_state(incident_id: str) -> dict[str, Any] | None:
            if app.state.swarm_app is None:
                return None
            snap = app.state.swarm_app.get_state({"configurable": {"thread_id": incident_id}})
            if not snap.values:
                return None
            pending_card = None
            for task in snap.tasks:
                if getattr(task, "interrupts", None):
                    pending_card = task.interrupts[0].value
                    break
            return {
                "graph_status": snap.values.get("status"),
                "root_cause_hypothesis": snap.values.get("root_cause_hypothesis"),
                "verify_attempts": snap.values.get("verify_attempts"),
                "token_spend_usd": snap.values.get("token_spend_usd"),
                "pending_hitl_card": pending_card,
                "execution_result": snap.values.get("execution_result"),
                "canary_result": snap.values.get("canary_result"),
            }

        app.state.launch_swarm = swarm_launcher or _default_launch
        app.state.resume_hitl = hitl_resumer or _default_resume
        app.state.read_state = state_reader or _default_read_state

        try:
            yield
        finally:
            executor.shutdown(wait=False)
            if pool is not None:
                pool.close()

    app = FastAPI(title="sre-swarm-gateway", version="0.8.0", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "sre-swarm-gateway"}

    @app.post("/webhooks/alertmanager", status_code=202)
    def ingest_alertmanager(payload: AlertmanagerWebhook) -> JSONResponse:
        collapsed = collapse_alert_storm(payload)
        if collapsed is None:
            return JSONResponse(
                status_code=200,
                content={"action": "ignored", "reason": "no_firing_alerts"},
            )

        lock = app.state.lock_store.acquire_or_absorb(
            dedup_fingerprint=collapsed.dedup_fingerprint,
            root_service=collapsed.root_service,
            alert_summary=collapsed.alert_summary,
            alert_count=collapsed.firing_count,
            absorbed_records=collapsed.absorbed_records,
        )

        if lock.acquired:
            app.state.launch_swarm(lock.incident_id, collapsed)
            return JSONResponse(
                status_code=202,
                content={
                    "action": "started",
                    "incident_id": lock.incident_id,
                    "root_service": collapsed.root_service,
                    "dedup_fingerprint": lock.dedup_fingerprint,
                    "storm_alert_count": lock.storm_alert_count,
                },
            )

        return JSONResponse(
            status_code=202,
            content={
                "action": "deduplicated",
                "incident_id": lock.incident_id,
                "root_service": collapsed.root_service,
                "dedup_fingerprint": lock.dedup_fingerprint,
                "active_status": lock.status,
                "storm_alert_count": lock.storm_alert_count,
            },
        )

    @app.get("/incidents")
    def list_incidents(limit: int = 20) -> dict[str, Any]:
        return {"incidents": app.state.lock_store.list_incidents(limit=limit)}

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        record = app.state.lock_store.get_incident(incident_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
        return {
            "lock": record,
            "workflow": app.state.read_state(incident_id),
        }

    @app.post("/incidents/{incident_id}/approve", status_code=202)
    def approve_incident(incident_id: str, body: HitlDecisionRequest) -> dict[str, Any]:
        if not app.state.lock_store.claim_hitl_decision(incident_id):
            raise HTTPException(
                status_code=409,
                detail=f"Incident {incident_id} is not in awaiting_hitl state (already claimed or finished).",
            )
        return app.state.resume_hitl(incident_id, True, body.approver)

    @app.post("/incidents/{incident_id}/reject", status_code=202)
    def reject_incident(incident_id: str, body: HitlDecisionRequest) -> dict[str, Any]:
        if not app.state.lock_store.claim_hitl_decision(incident_id):
            raise HTTPException(
                status_code=409,
                detail=f"Incident {incident_id} is not in awaiting_hitl state.",
            )
        return app.state.resume_hitl(incident_id, False, body.approver)

    return app


app = create_app()