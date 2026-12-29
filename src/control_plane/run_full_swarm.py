"""CLI for full SRE swarm lifecycle: start -> pause at HITL -> approve/reject -> canary."""

from __future__ import annotations

import json
import sys

from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.types import Command
from psycopg_pool import ConnectionPool

from src.control_plane.full_swarm_graph import build_production_swarm
from src.core.config import settings
from src.core.telemetry import flush_telemetry, get_tracer, init_telemetry


def _print_outcome(result: dict) -> None:
    interrupts = result.get("__interrupt__")
    if interrupts:
        card = interrupts[0].value
        print("\n================ HITL APPROVAL REQUIRED (PAUSED IN POSTGRES) ================")
        print(f"Incident:        {card['incident_id']} ({card['service']})")
        print(f"Policy Reason:   {card['policy_reason']}")
        print(f"Idempotency Key: {card['idempotency_key']}")
        print(f"Rollback Ref:    {card['rollback_ref']}")
        print(f"Root Cause:      {card['root_cause']}")
        print("\nVerification Proof:")
        print(json.dumps(card["verification"], indent=2))
        print("\nVerified Unified Diff:")
        print(card["diff"])
        print("=============================================================================")
        print(f"To APPROVE & DEPLOY: uv run python -m src.control_plane.run_full_swarm approve {card['incident_id']}")
        print(f"To REJECT:           uv run python -m src.control_plane.run_full_swarm reject {card['incident_id']}")
        return

    print("\n================ FINAL SWARM OUTCOME ================")
    print(f"Status:       {result.get('status')}")
    print(f"Spend (USD):  ${result.get('token_spend_usd', 0.0):.6f}")
    if result.get("escalation_reason"):
        print(f"Escalation:   {result['escalation_reason']}")
    if result.get("execution_result"):
        print("\nExecution Result (mcp-prod-mutate):")
        print(json.dumps(result["execution_result"], indent=2))
    if result.get("canary_result"):
        print("\nCanary Watchdog Result:")
        print(json.dumps(result["canary_result"], indent=2))


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in ("start", "approve", "reject", "resume"):
        print("Usage: python -m src.control_plane.run_full_swarm <start|approve|reject|resume> <incident_id> [approver]")
        sys.exit(1)

    cmd = sys.argv[1]
    incident_id = sys.argv[2]
    approver = sys.argv[3] if len(sys.argv) > 3 else "oncall-engineer"
    config = {"configurable": {"thread_id": incident_id}}
    trace_path = init_telemetry(incident_id)
    tracer = get_tracer("sre_swarm.cli")

    root_span = tracer.start_span(f"swarm.cli.{cmd}")
    root_span.set_attribute("sre.incident_id", incident_id)
    root_span.set_attribute("sre.cli.command", cmd)
    from opentelemetry import trace

    span_context = trace.use_span(root_span, end_on_exit=False)
    span_context.__enter__()
    try:
        _run_command(cmd, incident_id, approver, config)
    finally:
        span_context.__exit__(None, None, None)
        root_span.end()
        flush_telemetry()
        print(f"\n[telemetry] Spans flushed -> Alloy (Jaeger UI :16686) & {trace_path.as_posix()}")


def _run_command(cmd: str, incident_id: str, approver: str, config: dict) -> None:
    with ConnectionPool(
        conninfo=settings.postgres_uri,
        max_size=10,
        kwargs={"autocommit": True, "prepare_threshold": 0},
    ) as pool:
        checkpointer = PostgresSaver(pool)
        checkpointer.setup()
        app = build_production_swarm(checkpointer=checkpointer)

        if cmd == "start":
            initial_state = {
                "incident_id": incident_id,
                "dedup_fingerprint": "fp-checkout-api-5xx",
                "service_name": "checkout-api",
                "alert_summary": "HTTP 500 error rate spiked above 30% on POST /checkout",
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
            print(f"Starting production SRE swarm for {incident_id}...")
            res = app.invoke(initial_state, config=config)
            _print_outcome(res)

        elif cmd == "approve":
            snap = app.get_state(config)
            has_interrupt = any(getattr(task, "interrupts", None) for task in snap.tasks)
            if has_interrupt:
                print(f"Resuming paused HITL interrupt for {incident_id} (approver={approver})...", flush=True)
                res = app.invoke(
                    Command(resume={"approved": True, "approver": approver}),
                    config=config,
                )
            elif snap.next:
                print(f"Already approved; recovering {incident_id} from next={snap.next}...", flush=True)
                res = app.invoke(None, config=config)
            else:
                print(f"Incident {incident_id} already finished (status={snap.values.get('status')}).")
                res = snap.values
            _print_outcome(res)

        elif cmd == "reject":
            print(f"Resuming {incident_id} from Postgres checkpoint with REJECTION by {approver}...")
            res = app.invoke(
                Command(resume={"approved": False, "approver": approver}),
                config=config,
            )
            _print_outcome(res)

        elif cmd == "resume":
            print(f"Recovering {incident_id} from last Postgres checkpoint (zero LLM re-execution)...")
            res = app.invoke(None, config=config)
            _print_outcome(res)


if __name__ == "__main__":
    main()
