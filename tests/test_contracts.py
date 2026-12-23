import pytest
from pydantic import ValidationError

from src.core.contracts import EvidenceRef, IncidentState, ProposedAction, VerificationProof


def test_evidence_rejects_raw_log_dump():
    with pytest.raises(ValidationError):
        EvidenceRef(
            source="loki",
            summary="x" * 601,
            artifact_uri="artifacts/inc-1/loki.json",
            confidence=0.9,
        )


def test_verification_proof_enforces_red_green_invariant():
    with pytest.raises(ValidationError):
        VerificationProof(
            reproduced_failure=True,
            failing_test_cmd="pytest tests/test_checkout.py",
            pre_patch_exit_code=0,  # Invalid: cannot claim reproduction on exit code 0
            post_patch_exit_code=0,
            regression_suite_passed=True,
            sandbox_log_uri="artifacts/inc-1/sandbox.log",
        )

    valid = VerificationProof(
        reproduced_failure=True,
        failing_test_cmd="pytest tests/test_checkout.py",
        pre_patch_exit_code=1,
        post_patch_exit_code=0,
        regression_suite_passed=True,
        sandbox_log_uri="artifacts/inc-1/sandbox.log",
    )
    assert valid.is_valid_fix is True


def test_idempotency_key_is_deterministic():
    k1 = ProposedAction.build_idempotency_key("inc-42", "open_pr", "checkout-api", "a1b2c3d")
    k2 = ProposedAction.build_idempotency_key("inc-42", "open_pr", "checkout-api", "a1b2c3d")
    k3 = ProposedAction.build_idempotency_key("inc-42", "open_pr", "checkout-api", "deadbee")
    assert k1 == k2
    assert k1 != k3


def test_budget_circuit_breaker():
    state = IncidentState(
        incident_id="inc-42",
        dedup_fingerprint="fp-checkout-5xx",
        service_name="checkout-api",
        alert_summary="HTTP 500 error rate spiked above 15%",
        token_spend_usd=4.05,
        max_budget_usd=4.00,
    )
    assert state.budget_exhausted() is True