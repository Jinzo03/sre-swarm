from src.control_plane.llm import extract_json_object
from src.control_plane.mcp_client import enforce_incident_scope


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