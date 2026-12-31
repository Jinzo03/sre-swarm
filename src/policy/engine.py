"""Deterministic blast-radius policy engine and HMAC attestation token minter."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Literal

from src.core.contracts import ProposedAction, VerificationProof

ALLOWED_TARGET_SERVICES = {"checkout-api"}
PROTECTED_SERVICES = {"auth-service", "payment-db", "iam-core", "postgres"}
MAX_DIFF_BYTES = 16_384
POLICY_TOKEN_AUDIENCE = "mcp-prod-mutate"


@dataclass(frozen=True)
class PolicyDecision:
    decision: Literal["ALLOW_AUTO", "REQUIRE_HITL", "DENY"]
    reason: str
    enforced_tier: Literal["tier_0_readonly", "tier_1_bounded_auto", "tier_2_hitl_required"]


def compute_payload_hash(diff_or_payload: str) -> str:
    return hashlib.sha256(diff_or_payload.encode("utf-8")).hexdigest()


def evaluate_policy(
    action: ProposedAction,
    verification: VerificationProof | None,
) -> PolicyDecision:
    """Evaluate blast-radius and safety invariants strictly outside the LLM."""
    if action.target_service in PROTECTED_SERVICES:
        return PolicyDecision(
            decision="DENY",
            reason=f"Target service '{action.target_service}' is on the protected deny-list.",
            enforced_tier="tier_2_hitl_required",
        )

    if action.target_service not in ALLOWED_TARGET_SERVICES:
        return PolicyDecision(
            decision="DENY",
            reason=f"Target service '{action.target_service}' is not authorized for automated remediation.",
            enforced_tier="tier_2_hitl_required",
        )

    if len(action.diff_or_payload.encode("utf-8")) > MAX_DIFF_BYTES:
        return PolicyDecision(
            decision="DENY",
            reason=f"Patch payload exceeds maximum allowed size ({MAX_DIFF_BYTES} bytes).",
            enforced_tier="tier_2_hitl_required",
        )

    if action.action_type in ("open_pr", "config_patch"):
        if verification is None or not verification.is_valid_fix:
            return PolicyDecision(
                decision="DENY",
                reason="Code or config patches require a valid Red-Green VerificationProof.",
                enforced_tier="tier_2_hitl_required",
            )
        if not action.diff_or_payload.strip():
            return PolicyDecision(
                decision="DENY",
                reason="Patch payload is empty.",
                enforced_tier="tier_2_hitl_required",
            )
        # All production code patches require explicit human approval (Tier 2)
        return PolicyDecision(
            decision="REQUIRE_HITL",
            reason="Verified code patch targets production service; Tier-2 human signoff required.",
            enforced_tier="tier_2_hitl_required",
        )

    if action.action_type in ("rollback_deploy", "restart_service"):
        return PolicyDecision(
            decision="ALLOW_AUTO",
            reason="Bounded Tier-1 recovery action on an authorized stateless service.",
            enforced_tier="tier_1_bounded_auto",
        )

    return PolicyDecision(
        decision="DENY",
        reason=f"Action type '{action.action_type}' cannot be executed by mutation runtime.",
        enforced_tier="tier_2_hitl_required",
    )


def mint_attestation_token(
    *,
    secret: str,
    incident_id: str,
    action: ProposedAction,
    approver: str,
    ttl_seconds: int = 300,
) -> str:
    """Mint a short-lived HMAC-SHA256 token bound to exact action + diff SHA-256."""
    claims = {
        "aud": POLICY_TOKEN_AUDIENCE,
        "incident_id": incident_id,
        "idempotency_key": action.idempotency_key,
        "action_type": action.action_type,
        "target_service": action.target_service,
        "diff_sha256": compute_payload_hash(action.diff_or_payload),
        "approver": approver,
        "exp": int(time.time()) + ttl_seconds,
    }
    body = base64.urlsafe_b64encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_attestation_token(
    *,
    secret: str,
    token: str,
    expected_incident_id: str,
    expected_idempotency_key: str,
    expected_service: str,
    expected_diff_or_payload: str,
) -> dict[str, object]:
    """Verify signature, expiry, and cryptographic binding to the exact diff payload."""
    if not token or "." not in token:
        raise ValueError("Malformed policy attestation token")

    body, provided_sig = token.rsplit(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise ValueError("Invalid policy attestation signature")

    claims = json.loads(base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8"))
    if claims.get("aud") != POLICY_TOKEN_AUDIENCE:
        raise ValueError("Policy attestation audience mismatch")
    if int(claims.get("exp", 0)) < int(time.time()):
        raise ValueError("Policy attestation token has expired")
    if claims.get("incident_id") != expected_incident_id:
        raise ValueError("Token incident_id mismatch")
    if claims.get("idempotency_key") != expected_idempotency_key:
        raise ValueError("Token idempotency_key mismatch")
    if claims.get("target_service") != expected_service:
        raise ValueError("Token target_service mismatch")

    actual_hash = compute_payload_hash(expected_diff_or_payload)
    if not hmac.compare_digest(str(claims.get("diff_sha256", "")), actual_hash):
        raise ValueError("Patch payload modified after policy approval (SHA-256 mismatch)")

    return claims
