import pytest

from src.core.contracts import ProposedAction, VerificationProof
from src.policy.engine import (
    evaluate_policy,
    mint_attestation_token,
    verify_attestation_token,
)


def _sample_proof() -> VerificationProof:
    return VerificationProof(
        reproduced_failure=True,
        failing_test_cmd="pytest tests/test_repro_x.py",
        pre_patch_exit_code=1,
        post_patch_exit_code=0,
        regression_suite_passed=True,
        sandbox_log_uri="artifacts/inc-1/sandbox.json",
    )


def _sample_action(service: str = "checkout-api", diff: str = "+fixed") -> ProposedAction:
    return ProposedAction(
        action_type="open_pr",
        target_service=service,
        target_revision="v1.1.0",
        blast_radius_tier="tier_2_hitl_required",
        diff_or_payload=diff,
        rollback_command="v1.0.0",
        idempotency_key=ProposedAction.build_idempotency_key("inc-1", "open_pr", service, "v1.1.0"),
    )


def test_policy_denies_prompt_injected_protected_service():
    verdict = evaluate_policy(_sample_action(service="auth-service"), _sample_proof())
    assert verdict.decision == "DENY"


def test_policy_denies_unverified_code_patch():
    verdict = evaluate_policy(_sample_action(), verification=None)
    assert verdict.decision == "DENY"


def test_policy_requires_hitl_for_verified_prod_patch():
    verdict = evaluate_policy(_sample_action(), _sample_proof())
    assert verdict.decision == "REQUIRE_HITL"


def test_attestation_token_rejects_diff_tampering():
    action = _sample_action(diff="+safe_patch")
    token = mint_attestation_token(
        secret="top-secret",
        incident_id="inc-1",
        action=action,
        approver="oncall-alice",
    )
    claims = verify_attestation_token(
        secret="top-secret",
        token=token,
        expected_incident_id="inc-1",
        expected_idempotency_key=action.idempotency_key,
        expected_service="checkout-api",
        expected_diff_or_payload="+safe_patch",
    )
    assert claims["approver"] == "oncall-alice"
    assert claims["aud"] == "mcp-prod-mutate"

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_attestation_token(
            secret="top-secret",
            token=token,
            expected_incident_id="inc-1",
            expected_idempotency_key=action.idempotency_key,
            expected_service="checkout-api",
            expected_diff_or_payload="+tampered_backdoor",
        )
