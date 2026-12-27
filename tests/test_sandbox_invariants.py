import pytest

from src.mcp_servers.sandbox.server import (
    SandboxSession,
    _SESSIONS,
    _validate_repro_test_path,
    _validate_source_path,
    edit_source_file,
)


def test_repro_test_path_enforces_namespace():
    assert _validate_repro_test_path("tests/test_repro_welcome100.py") == "tests/test_repro_welcome100.py"
    with pytest.raises(ValueError):
        _validate_repro_test_path("tests/test_pricing.py")
    with pytest.raises(ValueError):
        _validate_repro_test_path("../pricing.py")


def test_source_path_blocks_test_tampering():
    assert _validate_source_path("pricing.py") == "pricing.py"
    with pytest.raises(ValueError):
        _validate_source_path("tests/test_pricing.py")
    with pytest.raises(ValueError):
        _validate_source_path("Dockerfile")


def test_edit_source_file_blocked_until_red_phase_succeeds():
    env_id = "sbx-guard-test"
    _SESSIONS[env_id] = SandboxSession(
        env_id=env_id,
        container_name="nonexistent",
        incident_id="inc-test",
        base_ref="v1.1.0",
        reproduced_failure=False,
    )
    try:
        with pytest.raises(ValueError, match="RED-GREEN GATE BLOCKED"):
            edit_source_file(env_id, "pricing.py", "a", "b")
    finally:
        _SESSIONS.pop(env_id, None)