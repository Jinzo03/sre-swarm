"""Canonical state type shared by the production swarm graph."""

import operator
from typing import Annotated, Any, TypedDict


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
