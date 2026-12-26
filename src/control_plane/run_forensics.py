"""Run the durable forensics swarm against the live Chaos Lab and print Postgres checkpoints."""

from __future__ import annotations

import json
import sys

from langgraph.checkpoint.postgres import PostgresSaver
from psycopg_pool import ConnectionPool

from src.control_plane.forensics_graph import build_forensics_graph
from src.core.config import settings


def main() -> None:
    incident_id = sys.argv[1] if len(sys.argv) > 1 else "inc-live-001"
    config = {"configurable": {"thread_id": incident_id}}

    with ConnectionPool(
        conninfo=settings.postgres_uri,
        max_size=10,
        kwargs={"autocommit": True, "prepare_threshold": 0},
    ) as pool:
        checkpointer = PostgresSaver(pool)
        checkpointer.setup()
        app = build_forensics_graph(checkpointer=checkpointer)

        initial_state = {
            "incident_id": incident_id,
            "dedup_fingerprint": "fp-checkout-api-5xx",
            "service_name": "checkout-api",
            "alert_summary": "HTTP 500 error rate spiked above 30% on POST /checkout",
            "status": "triaging",
            "evidence": [],
            "forensics_notes": [],
            "token_spend_usd": 0.0,
            "max_budget_usd": 1.00,
            "root_cause_hypothesis": None,
            "suspected_bad_ref": None,
            "suspected_good_ref": None,
            "should_escalate": False,
            "escalation_reason": None,
        }

        print(f"Running durable forensics swarm for thread_id={incident_id}...")
        final_state = app.invoke(initial_state, config=config)

        print("\n=== FORENSICS RESULT ===")
        print(f"Status:       {final_state['status']}")
        print(f"Bad / Good:   {final_state['suspected_bad_ref']} / {final_state['suspected_good_ref']}")
        print(f"Spend (USD):  ${final_state['token_spend_usd']:.6f}")
        print(f"Hypothesis:   {final_state['root_cause_hypothesis']}")
        print("\nNotes:")
        for note in final_state["forensics_notes"]:
            print(f"  - {note}")
        print(f"\nEvidenceRefs ({len(final_state['evidence'])}):")
        print(json.dumps(final_state["evidence"], indent=2))

        print("\n=== POSTGRES CHECKPOINT HISTORY (Newest First) ===")
        for idx, snap in enumerate(app.get_state_history(config), start=1):
            cp_id = snap.config["configurable"]["checkpoint_id"]
            print(
                f"  {idx}. checkpoint={cp_id} | status={snap.values.get('status')} "
                f"| evidence={len(snap.values.get('evidence', []))} | next={snap.next}"
            )


if __name__ == "__main__":
    main()