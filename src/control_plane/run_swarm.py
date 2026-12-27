"""Run Forensics + Red-Green Sandbox Verification end-to-end with Postgres checkpoints."""

from __future__ import annotations

import json
import sys

from langgraph.checkpoint.postgres import PostgresSaver
from psycopg_pool import ConnectionPool

from src.control_plane.swarm_graph import build_swarm_graph
from src.core.config import settings


def main() -> None:
    incident_id = sys.argv[1] if len(sys.argv) > 1 else "inc-live-002"
    config = {"configurable": {"thread_id": incident_id}}

    with ConnectionPool(
        conninfo=settings.postgres_uri,
        max_size=10,
        kwargs={"autocommit": True, "prepare_threshold": 0},
    ) as pool:
        checkpointer = PostgresSaver(pool)
        checkpointer.setup()
        app = build_swarm_graph(checkpointer=checkpointer)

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
        }

        print(f"Running full SRE swarm (Forensics + Red-Green Sandbox) for {incident_id}...")
        final_state = app.invoke(initial_state, config=config)

        print("\n=== SWARM OUTCOME ===")
        print(f"Status:          {final_state['status']}")
        print(f"Verify Attempts: {final_state['verify_attempts']}")
        print(f"Spend (USD):     ${final_state['token_spend_usd']:.6f}")
        print(f"Hypothesis:      {final_state['root_cause_hypothesis']}")
        print(f"Bad / Good:      {final_state.get('suspected_bad_ref')} / {final_state.get('suspected_good_ref')}")
        if final_state.get("escalation_reason"):
            print(f"Escalation:      {final_state['escalation_reason']}")
        print("\n=== FORENSICS NOTES ===")
        for note in final_state.get("forensics_notes", []):
            print(f"  - {note}")
        if final_state.get("verification"):
            print("\n=== SERVER-MINTED VERIFICATION PROOF ===")
            print(json.dumps(final_state["verification"], indent=2))

        if final_state.get("proposed_action"):
            action = final_state["proposed_action"]
            print("\n=== PROPOSED ACTION (READY FOR POLICY & HITL GATE) ===")
            print(f"Action Type:     {action['action_type']}")
            print(f"Idempotency Key: {action['idempotency_key']}")
            print(f"Rollback Cmd:    {action['rollback_command']}")
            print("\n--- Verified Unified Diff ---")
            print(action["diff_or_payload"])

        print("\n=== REMEDIATION TRACE ===")
        for note in final_state.get("remediation_notes", []):
            print(f"  - {note}")


if __name__ == "__main__":
    main()