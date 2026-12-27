"""Full durable LangGraph swarm: Parallel Forensics -> Red-Green Sandbox Verification."""

from __future__ import annotations

import asyncio
import json
import operator
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from src.control_plane.forensics_graph import (
    REPO_PROMPT,
    SUPERVISOR_PROMPT,
    TELEMETRY_PROMPT,
    SynthesisOutput,
    _validate_evidence_list,
)
from src.control_plane.llm import BudgetedLLMClient, extract_json_object
from src.control_plane.mcp_client import run_mcp_tool_session
from src.core.config import settings
from src.core.contracts import ProposedAction, VerificationProof

REMEDIATION_PROMPT = """You are the Remediation & Verification Agent in an SRE Incident Swarm.
You operate inside an isolated --network none Docker sandbox via mcp-sandbox.

Follow this exact Red-Green workflow:
1. Call create_sandbox using the suspected_bad_ref (e.g., "v1.1.0").
2. Call read_sandbox_file on the implicated file (e.g., "pricing.py") to inspect exact lines.
3. RED PHASE: Call write_repro_test (path MUST match tests/test_repro_<name>.py) with a minimal
   pytest test that triggers the exact production bug. Confirm pre_patch_exit_code != 0.
4. GREEN PHASE: Call edit_source_file with a minimal, defensive fix (never touch tests/).
5. Call verify_fix and confirm is_valid_fix is true (repro test passes AND full suite passes).
6. Call destroy_sandbox to clean up the container.
7. Return ONLY valid JSON:
{
  "fix_summary": "concise description of the patch",
  "target_file": "e.g. pricing.py"
}
"""


class FullSwarmState(TypedDict):
    incident_id: str
    dedup_fingerprint: str
    service_name: str
    alert_summary: str
    status: str
    evidence: Annotated[list[dict[str, Any]], operator.add]
    forensics_notes: Annotated[list[str], operator.add]
    remediation_notes: Annotated[list[str], operator.add]
    token_spend_usd: Annotated[float, operator.add]
    max_budget_usd: float
    root_cause_hypothesis: str | None
    suspected_bad_ref: str | None
    suspected_good_ref: str | None
    should_escalate: bool
    escalation_reason: str | None
    verify_attempts: int
    verification: dict[str, Any] | None
    proposed_action: dict[str, Any] | None


def build_swarm_graph(
    checkpointer: Any,
    llm_client: BudgetedLLMClient | None = None,
):
    client = llm_client or BudgetedLLMClient(settings)

    def triage_node(state: FullSwarmState) -> dict[str, Any]:
        return {"status": "investigating"}

    def _run_forensics_branch(
        state: FullSwarmState,
        server_module: str,
        system_prompt: str,
        label: str,
    ) -> dict[str, Any]:
        remaining = max(0.0, state["max_budget_usd"] - state.get("token_spend_usd", 0.0))
        branch_budget = remaining / 2.0
        if branch_budget <= 0.0:
            return {
                "evidence": [],
                "forensics_notes": [f"{label}: skipped (budget exhausted)"],
                "token_spend_usd": 0.0,
            }

        user_prompt = (
            f"Incident ID: {state['incident_id']}\n"
            f"Service: {state['service_name']}\n"
            f"Alert: {state['alert_summary']}"
        )
        raw_out, spend, trace = asyncio.run(
            run_mcp_tool_session(
                server_module=server_module,
                incident_id=state["incident_id"],
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                llm_client=client,
                max_turns=settings.max_agent_tool_turns,
                max_budget_usd=branch_budget,
            )
        )
        try:
            parsed = extract_json_object(raw_out)
            evidence = _validate_evidence_list(parsed.get("evidence", []))
            note = f"{label}: {parsed.get('note', 'done')} | calls={trace}"
        except Exception as exc:
            evidence = []
            note = f"{label}: parse error ({exc}) | calls={trace}"

        return {
            "evidence": evidence,
            "forensics_notes": [note],
            "token_spend_usd": spend,
        }

    def telemetry_forensics_node(state: FullSwarmState) -> dict[str, Any]:
        return _run_forensics_branch(
            state, "src.mcp_servers.observability_ro.server", TELEMETRY_PROMPT, "telemetry"
        )

    def repo_forensics_node(state: FullSwarmState) -> dict[str, Any]:
        return _run_forensics_branch(
            state, "src.mcp_servers.git_ro.server", REPO_PROMPT, "repo"
        )

    def supervisor_synthesis_node(state: FullSwarmState) -> dict[str, Any]:
        if state.get("token_spend_usd", 0.0) >= state["max_budget_usd"]:
            return {
                "status": "escalated",
                "should_escalate": True,
                "escalation_reason": "Budget circuit breaker tripped before synthesis.",
            }

        dossier = json.dumps(
            {
                "incident_id": state["incident_id"],
                "service_name": state["service_name"],
                "alert_summary": state["alert_summary"],
                "evidence": state.get("evidence", []),
                "notes": state.get("forensics_notes", []),
            },
            indent=2,
        )
        msg, spend, model_used = client.chat_with_tools(
            messages=[
                {"role": "system", "content": SUPERVISOR_PROMPT},
                {"role": "user", "content": dossier},
            ],
            tools=None,
            json_mode=True,
        )
        synthesis = SynthesisOutput.model_validate(extract_json_object(msg["content"]))
        return {
            "status": "escalated" if synthesis.should_escalate else "verifying",
            "root_cause_hypothesis": synthesis.root_cause_hypothesis,
            "suspected_bad_ref": synthesis.suspected_bad_ref,
            "suspected_good_ref": synthesis.suspected_good_ref,
            "should_escalate": synthesis.should_escalate,
            "escalation_reason": synthesis.escalation_reason,
            "forensics_notes": [f"supervisor: model={model_used}"],
            "token_spend_usd": spend,
        }

    def remediation_sandbox_node(state: FullSwarmState) -> dict[str, Any]:
        attempt = state.get("verify_attempts", 0) + 1
        remaining = max(0.0, state["max_budget_usd"] - state.get("token_spend_usd", 0.0))
        if remaining <= 0.0:
            return {
                "verify_attempts": attempt,
                "status": "escalated",
                "should_escalate": True,
                "escalation_reason": "Budget exhausted before sandbox verification.",
                "remediation_notes": [f"attempt {attempt}: aborted (budget exhausted)"],
            }

        bad_ref = state.get("suspected_bad_ref") or "HEAD"
        good_ref = state.get("suspected_good_ref") or "HEAD~1"
        prior_notes = "\n".join(state.get("remediation_notes", []))

        user_prompt = (
            f"Incident ID: {state['incident_id']}\n"
            f"Service: {state['service_name']}\n"
            f"Suspected bad ref: {bad_ref}\n"
            f"Previous good ref: {good_ref}\n"
            f"Root cause hypothesis: {state['root_cause_hypothesis']}\n"
            f"Attempt: {attempt} of 3\n"
            + (f"Previous attempt notes:\n{prior_notes}\n" if prior_notes else "")
        )

        captured: list[dict[str, Any]] = []
        raw_out, spend, trace = asyncio.run(
            run_mcp_tool_session(
                server_module="src.mcp_servers.sandbox.server",
                incident_id=state["incident_id"],
                system_prompt=REMEDIATION_PROMPT,
                user_prompt=user_prompt,
                llm_client=client,
                max_turns=8,
                max_budget_usd=remaining,
                captured_outputs=captured,
            )
        )

        # Trust ONLY server-minted verify_fix output, never LLM claims
        verify_events = [c["payload"] for c in captured if c["tool"] == "verify_fix"]
        if verify_events:
            latest = verify_events[-1]
            proof = VerificationProof.model_validate(latest["verification_proof"])
            if proof.is_valid_fix:
                action = ProposedAction(
                    action_type="open_pr",
                    target_service=state["service_name"],
                    target_revision=bad_ref,
                    blast_radius_tier="tier_2_hitl_required",
                    diff_or_payload=latest.get("unified_diff", ""),
                    rollback_command=f"git checkout {good_ref} && docker compose restart {state['service_name']}",
                    idempotency_key=ProposedAction.build_idempotency_key(
                        incident_id=state["incident_id"],
                        action_type="open_pr",
                        target_service=state["service_name"],
                        target_revision=bad_ref,
                    ),
                )
                return {
                    "verify_attempts": attempt,
                    "status": "awaiting_hitl",
                    "verification": proof.model_dump(mode="json"),
                    "proposed_action": action.model_dump(mode="json"),
                    "token_spend_usd": spend,
                    "remediation_notes": [
                        f"attempt {attempt}: VERIFIED RED->GREEN | calls={trace}"
                    ],
                }

        failed_note = f"attempt {attempt}: verification incomplete | calls={trace} | out={raw_out[:200]}"
        escalate_now = attempt >= 3
        return {
            "verify_attempts": attempt,
            "status": "escalated" if escalate_now else "verifying",
            "should_escalate": escalate_now,
            "escalation_reason": (
                "Remediation agent failed Red-Green sandbox verification after 3 attempts."
                if escalate_now
                else None
            ),
            "token_spend_usd": spend,
            "remediation_notes": [failed_note],
        }

    def route_after_synthesis(
        state: FullSwarmState,
    ) -> Literal["remediation_sandbox", "__end__"]:
        if state.get("should_escalate"):
            return END
        return "remediation_sandbox"

    def route_after_remediation(
        state: FullSwarmState,
    ) -> Literal["remediation_sandbox", "__end__"]:
        if state.get("status") == "verifying" and state.get("verify_attempts", 0) < 3:
            return "remediation_sandbox"
        return END

    builder = StateGraph(FullSwarmState)
    builder.add_node("triage", triage_node)
    builder.add_node("telemetry_forensics", telemetry_forensics_node)
    builder.add_node("repo_forensics", repo_forensics_node)
    builder.add_node("supervisor_synthesis", supervisor_synthesis_node)
    builder.add_node("remediation_sandbox", remediation_sandbox_node)

    builder.add_edge(START, "triage")
    builder.add_edge("triage", "telemetry_forensics")
    builder.add_edge("triage", "repo_forensics")
    builder.add_edge("telemetry_forensics", "supervisor_synthesis")
    builder.add_edge("repo_forensics", "supervisor_synthesis")
    builder.add_conditional_edges("supervisor_synthesis", route_after_synthesis)
    builder.add_conditional_edges("remediation_sandbox", route_after_remediation)

    return builder.compile(checkpointer=checkpointer)