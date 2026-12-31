from src.control_plane.llm import extract_json_object
from src.control_plane.mcp_client import enforce_incident_scope, mcp_server_env


def test_extract_json_object_handles_fences_and_prose():
    raw = 'Here is the result:\n```json\n{"status": "ok", "count": 2}\n```\nDone.'
    assert extract_json_object(raw) == {"status": "ok", "count": 2}


def test_enforce_incident_scope_overrides_spoofed_id():
    schema = {
        "function": {
            "parameters": {
                "properties": {"incident_id": {"type": "string"}, "service": {"type": "string"}}
            }
        }
    }
    scoped = enforce_incident_scope(
        args={"incident_id": "inc-other-tenant", "service": "checkout-api"},
        tool_schema=schema,
        incident_id="inc-live-001",
    )
    assert scoped["incident_id"] == "inc-live-001"
    assert scoped["service"] == "checkout-api"


def test_mcp_environment_is_server_scoped(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "secret-llm")
    monkeypatch.setenv("POLICY_SIGNING_SECRET", "secret-policy")
    monkeypatch.setenv("POSTGRES_URI", "secret-postgres")
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom:9090")

    observability_env = mcp_server_env("src.mcp_servers.observability_ro.server")
    assert observability_env["PROMETHEUS_URL"] == "http://prom:9090"
    assert "LLM_API_KEY" not in observability_env
    assert "POLICY_SIGNING_SECRET" not in observability_env
    assert "POSTGRES_URI" not in observability_env

    mutate_env = mcp_server_env("src.mcp_servers.prod_mutate.server")
    assert mutate_env["POSTGRES_URI"] == "secret-postgres"
    assert mutate_env["POLICY_SIGNING_SECRET"] == "secret-policy"
    assert "LLM_API_KEY" not in mutate_env
