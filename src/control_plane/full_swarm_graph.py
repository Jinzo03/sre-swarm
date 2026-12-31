"""Complete production SRE swarm: Forensics -> Sandbox -> Policy -> HITL -> Mutate -> Canary."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from typing import Any, Literal

import httpx
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from src.control_plane.forensics_types import SynthesisOutput, validate_evidence_list
from src.control_plane.llm import BudgetedLLMClient, extract_json_object
from src.control_plane.mcp_client import mcp_server_env, run_mcp_tool_session
from src.control_plane.prompts import (
    REMEDIATION_PROMPT,
    REPO_PROMPT,
    SUPERVISOR_PROMPT,
    TELEMETRY_PROMPT,
)
from src.control_plane.swarm_state import FullSwarmState
from src.core.config import settings
from src.core.contracts import ProposedAction, VerificationProof
from src.policy.engine import evaluate_policy, mint_attestation_token
from src.core.telemetry import get_tracer
from src.core.spend_ledger import get_incident_spend

class ProductionSwarmState(FullSwarmState):
    policy_decision: str | None
    policy_reason: str | None
    approval_decision: dict[str, Any] | None
    execution_result: dict[str, Any] | None
    canary_result: dict[str, Any] | None


async def _call_single_mcp_tool(
    server_module: str,
    tool_name: str,
    args: dict[str, Any],
    timeout_sec: float = 120.0,
) -> dict[str, Any]:
    """Deterministically invoke one MCP tool with a hard timeout."""
    server_env = mcp_server_env(server_module)
    if server_module == "src.mcp_servers.prod_mutate.server":
        server_env["POSTGRES_URI"] = settings.postgres_uri
        server_env["POLICY_SIGNING_SECRET"] = settings.policy_signing_secret
        server_env["ENV"] = settings.environment
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", server_module],
        env=server_env,
    )
    print(f"[control-plane] Invoking {server_module} -> {tool_name}...", flush=True)

    async def _invoke() -> dict[str, Any]:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, args)
                text = (
                    result.content[0].text
                    if result.content and hasattr(result.content[0], "text")
                    else ""
                )
                if result.isError:
                    raise RuntimeError(f"MCP tool {tool_name} failed: {text}")
                return json.loads(text)

    tracer = get_tracer("sre_swarm.mcp")
    with tracer.start_as_current_span(f"mcp.tool.{tool_name}") as span:
        span.set_attribute("gen_ai.tool.name", tool_name)
        span.set_attribute("sre.mcp.server", server_module)
        span.set_attribute("sre.mcp.tool", tool_name)
        if "incident_id" in args:
            span.set_attribute("sre.incident_id", str(args["incident_id"]))
        if "target_service" in args:
            span.set_attribute("sre.target_service", str(args["target_service"]))
        return await asyncio.wait_for(_invoke(), timeout=timeout_sec)


def build_production_swarm(
    checkpointer: Any,
    llm_client: BudgetedLLMClient | None = None,
):
    client = llm_client or BudgetedLLMClient(settings)

    def triage_node(state: ProductionSwarmState) -> dict[str, Any]:
        return {"status": "investigating"}

    def _run_forensics_branch(
        state: ProductionSwarmState,
        server_module: str,
        system_prompt: str,
        label: str,
    ) -> dict[str, Any]:
        spent = max(
            state.get("token_spend_usd", 0.0),
            get_incident_spend(state["incident_id"]),
        )
        remaining = max(0.0, state["max_budget_usd"] - spent)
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
                incident_budget_usd=state["max_budget_usd"],
            )
        )
        try:
            parsed = extract_json_object(raw_out)
            evidence = validate_evidence_list(parsed.get("evidence", []))
            note = f"{label}: {parsed.get('note', 'done')} | calls={trace}"
        except Exception as exc:
            evidence = []
            note = f"{label}: parse error ({exc}) | calls={trace}"

        return {
            "evidence": evidence,
            "forensics_notes": [note],
            "token_spend_usd": spend,
        }

    def telemetry_forensics_node(state: ProductionSwarmState) -> dict[str, Any]:
        return _run_forensics_branch(
            state, "src.mcp_servers.observability_ro.server", TELEMETRY_PROMPT, "telemetry"
        )

    def repo_forensics_node(state: ProductionSwarmState) -> dict[str, Any]:
        return _run_forensics_branch(
            state, "src.mcp_servers.git_ro.server", REPO_PROMPT, "repo"
        )

    def supervisor_synthesis_node(state: ProductionSwarmState) -> dict[str, Any]:
        if max(
            state.get("token_spend_usd", 0.0),
            get_incident_spend(state["incident_id"]),
        ) >= state["max_budget_usd"]:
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
            incident_id=state["incident_id"],
            max_budget_usd=state["max_budget_usd"],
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

    def remediation_sandbox_node(state: ProductionSwarmState) -> dict[str, Any]:
        attempt = state.get("verify_attempts", 0) + 1
        spent = max(
            state.get("token_spend_usd", 0.0),
            get_incident_spend(state["incident_id"]),
        )
        remaining = max(0.0, state["max_budget_usd"] - spent)
        if remaining <= 0.0:
            return {
                "verify_attempts": attempt,
                "status": "escalated",
                "should_escalate": True,
                "escalation_reason": "Budget exhausted before sandbox verification.",
                "remediation_notes": [f"attempt {attempt}: aborted (budget exhausted)"],
            }

        bad_ref = state.get("suspected_bad_ref") or "HEAD"
        good_ref = state.get("suspected_good_ref") or "v1.0.0"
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
                incident_budget_usd=state["max_budget_usd"],
                captured_outputs=captured,
            )
        )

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
                    rollback_command=good_ref,
                    idempotency_key=ProposedAction.build_idempotency_key(
                        incident_id=state["incident_id"],
                        action_type="open_pr",
                        target_service=state["service_name"],
                        target_revision=bad_ref,
                    ),
                )
                return {
                    "verify_attempts": attempt,
                    "status": "verifying",
                    "verification": proof.model_dump(mode="json"),
                    "proposed_action": action.model_dump(mode="json"),
                    "token_spend_usd": spend,
                    "remediation_notes": [
                        f"attempt {attempt}: VERIFIED RED->GREEN | calls={trace}"
                    ],
                }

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
            "remediation_notes": [
                f"attempt {attempt}: verification incomplete | calls={trace} | out={raw_out[:180]}"
            ],
        }

    # --- STEP 6: ZERO-LLM POLICY, HITL INTERRUPT, MUTATION & CANARY ---

    def policy_gate_node(state: ProductionSwarmState) -> dict[str, Any]:
        action = ProposedAction.model_validate(state["proposed_action"])
        proof = (
            VerificationProof.model_validate(state["verification"])
            if state.get("verification")
            else None
        )
        verdict = evaluate_policy(action, proof)
        if verdict.decision == "DENY":
            return {
                "policy_decision": verdict.decision,
                "policy_reason": verdict.reason,
                "status": "escalated",
                "should_escalate": True,
                "escalation_reason": f"Policy DENY: {verdict.reason}",
            }
        return {
            "policy_decision": verdict.decision,
            "policy_reason": verdict.reason,
            "status": "awaiting_hitl" if verdict.decision == "REQUIRE_HITL" else "executing",
        }

    def hitl_approval_node(state: ProductionSwarmState) -> dict[str, Any]:
        action = state["proposed_action"]
        approval_card = {
            "incident_id": state["incident_id"],
            "service": state["service_name"],
            "root_cause": state["root_cause_hypothesis"],
            "policy_reason": state["policy_reason"],
            "idempotency_key": action["idempotency_key"],
            "rollback_ref": action["rollback_command"],
            "verification": state["verification"],
            "diff": action["diff_or_payload"],
        }
        # Durable pause: workflow state is saved to Postgres until Command(resume=...) is sent
        human_reply = interrupt(approval_card)

        approved = bool(human_reply.get("approved"))
        approver = str(human_reply.get("approver") or "unknown-oncall")
        if not approved:
            return {
                "approval_decision": {"approved": False, "approver": approver},
                "status": "escalated",
                "should_escalate": True,
                "escalation_reason": f"Human reviewer ({approver}) rejected remediation.",
            }
        return {
            "approval_decision": {"approved": True, "approver": approver},
            "status": "executing",
        }

    def execute_mutation_node(state: ProductionSwarmState) -> dict[str, Any]:
        action = ProposedAction.model_validate(state["proposed_action"])
        approver = (state.get("approval_decision") or {}).get("approver", "policy-auto")

        token = mint_attestation_token(
            secret=settings.policy_signing_secret,
            incident_id=state["incident_id"],
            action=action,
            approver=str(approver),
            ttl_seconds=300,
        )
        result = asyncio.run(
            _call_single_mcp_tool(
                "src.mcp_servers.prod_mutate.server",
                "deploy_verified_patch",
                {
                    "incident_id": state["incident_id"],
                    "target_service": action.target_service,
                    "base_ref": action.target_revision,
                    "unified_diff": action.diff_or_payload,
                    "idempotency_key": action.idempotency_key,
                    "policy_attestation_token": token,
                },
            )
        )
        return {
            "execution_result": result,
            "status": "monitoring",
        }

    def canary_guard_node(state: ProductionSwarmState) -> dict[str, Any]:
        """Deterministic live canary probe; auto-rolls back on any 5xx failure."""
        action = ProposedAction.model_validate(state["proposed_action"])
        checkout_url = "http://localhost:8000/checkout"
        prom_url = "http://localhost:9090/api/v1/query"

        probes = [
            {"order_id": "canary-ok-1", "items": [{"sku": "W1", "unit_price": 40.0, "quantity": 1}], "promo_code": "SAVE10"},
            {"order_id": "canary-ok-2", "items": [{"sku": "W2", "unit_price": 25.0, "quantity": 2}], "promo_code": None},
            {"order_id": "canary-fix-1", "items": [{"sku": "KIT", "unit_price": 29.0, "quantity": 1}], "promo_code": "WELCOME100"},
            {"order_id": "canary-fix-2", "items": [{"sku": "KIT", "unit_price": 99.0, "quantity": 1}], "promo_code": "WELCOME100"},
        ]

        statuses: list[int] = []
        with httpx.Client(timeout=5.0) as http:
            for payload in probes:
                resp = http.post(checkout_url, json=payload)
                statuses.append(resp.status_code)

            # Wait one Prometheus scrape interval to confirm zero 5xx after rebuild
            time.sleep(6)
            prom = http.get(
                prom_url,
                params={"query": 'checkout_http_requests_total{status="500"}'},
            ).json()
            prom_series = prom.get("data", {}).get("result", [])
            live_5xx = float(prom_series[0]["value"][1]) if prom_series else 0.0

        all_200 = all(code == 200 for code in statuses)
        if all_200 and live_5xx == 0.0:
            return {
                "canary_result": {
                    "passed": True,
                    "probe_statuses": statuses,
                    "prometheus_5xx": live_5xx,
                },
                "status": "resolved",
            }

        # Deterministic auto-rollback on canary drift (no LLM call)
        rollback_ref = action.rollback_command or "v1.0.0"
        rb_action = ProposedAction(
            action_type="rollback_deploy",
            target_service=action.target_service,
            target_revision=rollback_ref,
            blast_radius_tier="tier_1_bounded_auto",
            diff_or_payload=rollback_ref,
            rollback_command=rollback_ref,
            idempotency_key=ProposedAction.build_idempotency_key(
                incident_id=state["incident_id"],
                action_type="rollback_deploy",
                target_service=action.target_service,
                target_revision=rollback_ref,
            ),
        )
        rb_token = mint_attestation_token(
            secret=settings.policy_signing_secret,
            incident_id=state["incident_id"],
            action=rb_action,
            approver="canary-watchdog",
            ttl_seconds=120,
        )
        rb_res = asyncio.run(
            _call_single_mcp_tool(
                "src.mcp_servers.prod_mutate.server",
                "rollback_release",
                {
                    "incident_id": state["incident_id"],
                    "target_service": action.target_service,
                    "rollback_ref": rollback_ref,
                    "idempotency_key": rb_action.idempotency_key,
                    "policy_attestation_token": rb_token,
                },
            )
        )
        return {
            "canary_result": {
                "passed": False,
                "probe_statuses": statuses,
                "prometheus_5xx": live_5xx,
                "auto_rollback": rb_res,
            },
            "status": "escalated",
            "should_escalate": True,
            "escalation_reason": "Canary probe failed post-deploy; deterministic auto-rollback executed.",
        }

    # --- Routing ---

    def route_after_synthesis(
        state: ProductionSwarmState,
    ) -> Literal["remediation_sandbox", "__end__"]:
        return END if state.get("should_escalate") else "remediation_sandbox"

    def route_after_remediation(
        state: ProductionSwarmState,
    ) -> Literal["remediation_sandbox", "policy_gate", "__end__"]:
        if state.get("proposed_action") and state.get("verification"):
            return "policy_gate"
        if state.get("status") == "verifying" and state.get("verify_attempts", 0) < 3:
            return "remediation_sandbox"
        return END

    def route_after_policy(
        state: ProductionSwarmState,
    ) -> Literal["hitl_approval", "execute_mutation", "__end__"]:
        decision = state.get("policy_decision")
        if decision == "REQUIRE_HITL":
            return "hitl_approval"
        if decision == "ALLOW_AUTO":
            return "execute_mutation"
        return END

    def route_after_hitl(
        state: ProductionSwarmState,
    ) -> Literal["execute_mutation", "__end__"]:
        if (state.get("approval_decision") or {}).get("approved"):
            return "execute_mutation"
        return END

    tracer = get_tracer("sre_swarm.graph")

    def _traced_node(
        node_name: str, fn: Any, *, suppress_interrupt_err: bool = False
    ):
        def _wrapped(state: ProductionSwarmState) -> dict[str, Any]:
            with tracer.start_as_current_span(
                f"swarm.node.{node_name}",
                record_exception=not suppress_interrupt_err,
                set_status_on_exception=not suppress_interrupt_err,
            ) as span:
                span.set_attribute("sre.incident_id", state["incident_id"])
                span.set_attribute("sre.node", node_name)
                out = fn(state)
                if isinstance(out, dict):
                    if "status" in out:
                        span.set_attribute("sre.status", str(out["status"]))
                    if out.get("policy_decision"):
                        span.set_attribute("sre.policy.decision", str(out["policy_decision"]))
                    verification = out.get("verification")
                    if verification:
                        span.set_attribute(
                            "sre.verification.reproduced",
                            bool(verification.get("reproduced_failure")),
                        )
                    canary_result = out.get("canary_result")
                    if canary_result:
                        span.set_attribute("sre.canary.passed", bool(canary_result.get("passed")))
                return out

        return _wrapped

    builder = StateGraph(ProductionSwarmState)
    builder.add_node("triage", _traced_node("triage", triage_node))
    builder.add_node("telemetry_forensics", _traced_node("telemetry_forensics", telemetry_forensics_node))
    builder.add_node("repo_forensics", _traced_node("repo_forensics", repo_forensics_node))
    builder.add_node("supervisor_synthesis", _traced_node("supervisor_synthesis", supervisor_synthesis_node))
    builder.add_node("remediation_sandbox", _traced_node("remediation_sandbox", remediation_sandbox_node))
    builder.add_node("policy_gate", _traced_node("policy_gate", policy_gate_node))
    builder.add_node("hitl_approval", _traced_node("hitl_approval", hitl_approval_node, suppress_interrupt_err=True))
    builder.add_node("execute_mutation", _traced_node("execute_mutation", execute_mutation_node))
    builder.add_node("canary_guard", _traced_node("canary_guard", canary_guard_node))

    builder.add_edge(START, "triage")
    builder.add_edge("triage", "telemetry_forensics")
    builder.add_edge("triage", "repo_forensics")
    builder.add_edge("telemetry_forensics", "supervisor_synthesis")
    builder.add_edge("repo_forensics", "supervisor_synthesis")
    builder.add_conditional_edges("supervisor_synthesis", route_after_synthesis)
    builder.add_conditional_edges("remediation_sandbox", route_after_remediation)
    builder.add_conditional_edges("policy_gate", route_after_policy)
    builder.add_conditional_edges("hitl_approval", route_after_hitl)
    builder.add_edge("execute_mutation", "canary_guard")
    builder.add_edge("canary_guard", END)

    return builder.compile(checkpointer=checkpointer)
