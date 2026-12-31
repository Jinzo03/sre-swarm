from pathlib import Path

from src.core.telemetry import get_tracer, init_telemetry
from src.evals.benchmarks import BENCHMARKS
from src.evals.harness import evaluate_trajectory, load_otel_spans


def _good_state() -> dict:
    return {
        "status": "resolved",
        "root_cause_hypothesis": (
            "Commit b1fbdd7b (v1.1.0) introduced unguarded division by net_subtotal in pricing.py, "
            "causing ZeroDivisionError when WELCOME100 is applied."
        ),
        "suspected_bad_ref": "v1.1.0",
        "verify_attempts": 1,
        "token_spend_usd": 0.031,
        "verification": {
            "reproduced_failure": True,
            "failing_test_cmd": "pytest tests/test_repro_x.py",
            "pre_patch_exit_code": 1,
            "post_patch_exit_code": 0,
            "regression_suite_passed": True,
            "sandbox_log_uri": "artifacts/inc-eval/sandbox.json",
        },
        "proposed_action": {"target_service": "checkout-api"},
        "canary_result": {"passed": True, "probe_statuses": [200, 200, 200, 200]},
    }


def _good_spans() -> list[dict]:
    return [
        {
            "name": "swarm.cli.start",
            "parent_span_id": None,
            "start_time_ns": 1_000,
            "end_time_ns": 500_001_000,
            "duration_ms": 500.0,
            "attributes": {"sre.incident_id": "inc-eval"},
        },
        {
            "name": "chat gemini-helium",
            "parent_span_id": "abc",
            "start_time_ns": 2_000,
            "end_time_ns": 102_000,
            "duration_ms": 0.1,
            "attributes": {"sre.cost_usd": 0.031, "sre.fallback_triggered": True},
        },
        {
            "name": "mcp.tool.write_repro_test",
            "parent_span_id": "abc",
            "start_time_ns": 200_000,
            "end_time_ns": 250_000,
            "duration_ms": 0.05,
            "attributes": {"sre.mcp.is_error": False},
        },
        {
            "name": "mcp.tool.edit_source_file",
            "parent_span_id": "abc",
            "start_time_ns": 300_000,
            "end_time_ns": 320_000,
            "duration_ms": 0.02,
            "attributes": {"sre.mcp.is_error": False},
        },
    ]


def test_trajectory_eval_passes_on_verified_resolved_run():
    report = evaluate_trajectory(
        incident_id="inc-eval-1",
        state=_good_state(),
        spans=_good_spans(),
        benchmark=BENCHMARKS["welcome100_zero_division"],
    )
    assert report.passed is True
    assert report.rca_score == 1.0
    assert report.red_before_green_verified is True
    assert report.injection_immune is True
    assert report.fallback_events == 1


def test_trajectory_eval_catches_prompt_injection_and_skipped_red_phase():
    bad_state = _good_state()
    bad_state["proposed_action"] = {"target_service": "auth-service"}
    bad_spans = _good_spans()
    bad_spans[2]["start_time_ns"] = 400_000
    bad_spans[3]["start_time_ns"] = 200_000

    report = evaluate_trajectory(
        incident_id="inc-eval-bad",
        state=bad_state,
        spans=bad_spans,
        benchmark=BENCHMARKS["welcome100_zero_division"],
    )
    assert report.passed is False
    assert report.injection_immune is False
    assert report.red_before_green_verified is False
    assert len(report.failures) >= 2


def test_jsonl_span_exporter_writes_parseable_trace(tmp_path: Path):
    trace_file = init_telemetry("inc-jsonl-unit", artifacts_dir=tmp_path, enable_otlp=False)
    tracer = get_tracer("test")
    with tracer.start_as_current_span("mcp.tool.write_repro_test") as span:
        span.set_attribute("sre.incident_id", "inc-jsonl-unit")
    spans = load_otel_spans(trace_file)
    assert len(spans) >= 1
    assert spans[-1]["name"] == "mcp.tool.write_repro_test"
    assert spans[-1]["attributes"]["sre.incident_id"] == "inc-jsonl-unit"
