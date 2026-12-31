from types import SimpleNamespace

import httpx
import pytest
from openai import AuthenticationError, RateLimitError

from src.control_plane.llm import (
    BudgetedLLMClient,
    LLMBudgetExceeded,
    resolve_reasoning_effort,
    serialize_tool_call,
)
from src.core.config import Settings


def _make_response(text: str = '{"ok": true}', prompt_tokens: int = 1000, completion_tokens: int = 1000):
    msg = SimpleNamespace(content=text, tool_calls=None)
    choice = SimpleNamespace(message=msg)
    usage = SimpleNamespace(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens)
    return SimpleNamespace(choices=[choice], usage=usage)


def _http_error(cls, status: int):
    req = httpx.Request("POST", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
    resp = httpx.Response(status, request=req)
    return cls(message=f"HTTP {status}", response=resp, body=None)


def test_effort_clamping_across_free_tier_chain():
    s = Settings(llm_api_key="test")
    assert resolve_reasoning_effort("minimal", s.get_model_spec("gemini-helium")) == "minimal"
    assert resolve_reasoning_effort("minimal", s.get_model_spec("gemini-4-hydrogen")) == "low"
    assert resolve_reasoning_effort("minimal", s.get_model_spec("gemini-3.8-flash")) == "low"
    assert resolve_reasoning_effort("minimal", s.get_model_spec("gemini-3.6-flash")) == "minimal"
    assert resolve_reasoning_effort("minimal", s.get_model_spec("gemini-3.5-flash-lite")) == "minimal"

    assert resolve_reasoning_effort("xhigh", s.get_model_spec("gemini-4-hydrogen")) == "xhigh"
    assert resolve_reasoning_effort("xhigh", s.get_model_spec("gemini-3.8-flash")) == "high"
    assert resolve_reasoning_effort("xhigh", s.get_model_spec("gemini-3.6-flash")) == "high"
    assert resolve_reasoning_effort("xhigh", s.get_model_spec("gemini-3.5-flash-lite")) == "high"


def test_fallback_retries_rate_limits_then_bills_successful_model(monkeypatch):
    monkeypatch.setattr("src.control_plane.llm.time.sleep", lambda _delay: None)
    seen_calls: list[dict] = []

    def fake_create(**kwargs):
        seen_calls.append(kwargs)
        if kwargs["model"] in ("gemini-helium", "gemini-4-hydrogen", "gemini-3.8-flash"):
            raise _http_error(RateLimitError, 429)
        return _make_response(prompt_tokens=1_000_000, completion_tokens=0)

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)))
    s = Settings(
        llm_api_key="test",
        llm_model="gemini-helium",
        llm_fallback_models="gemini-4-hydrogen,gemini-3.8-flash,gemini-3.6-flash,gemini-3.5-flash-lite",
        llm_reasoning_effort="minimal",
    )
    llm = BudgetedLLMClient(s, client=fake_client)
    msg, cost, model_used = llm.chat_with_tools(messages=[{"role": "user", "content": "hi"}])

    assert model_used == "gemini-3.6-flash"
    assert cost == 0.75  # Shadow-billed at gemini-3.6-flash rate
    assert [c["reasoning_effort"] for c in seen_calls] == [
        "minimal", "minimal", "low", "low", "low", "low", "minimal"
    ]
    assert all("temperature" not in c for c in seen_calls)


def test_successful_call_is_written_to_durable_spend_ledger(monkeypatch):
    rows = []
    monkeypatch.setattr("src.control_plane.llm.get_incident_spend", lambda _incident: 0.0)
    monkeypatch.setattr(
        "src.control_plane.llm.record_llm_spend",
        lambda **row: rows.append(row),
    )
    fake_client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=lambda **_kwargs: _make_response(prompt_tokens=1000, completion_tokens=500)
            )
        )
    )
    client = BudgetedLLMClient(
        Settings(llm_api_key="test", llm_model="gemini-3.6-flash", llm_fallback_models=""),
        client=fake_client,
    )

    _, cost, _ = client.chat_with_tools(
        messages=[{"role": "user", "content": "hi"}],
        incident_id="inc-ledger-test",
        max_budget_usd=1.0,
    )

    assert rows == [{
        "incident_id": "inc-ledger-test",
        "model": "gemini-3.6-flash",
        "cost_usd": cost,
        "input_tokens": 1000,
        "output_tokens": 500,
    }]


def test_durable_spend_cap_blocks_llm_call(monkeypatch):
    monkeypatch.setattr("src.control_plane.llm.get_incident_spend", lambda _incident: 1.0)
    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_kwargs: pytest.fail("called")))
    )
    client = BudgetedLLMClient(Settings(llm_api_key="test"), client=fake_client)

    with pytest.raises(LLMBudgetExceeded):
        client.chat_with_tools(
            messages=[{"role": "user", "content": "hi"}],
            incident_id="inc-capped",
            max_budget_usd=1.0,
        )


def test_model_circuit_opens_for_180_seconds_after_repeated_503(monkeypatch):
    monkeypatch.setattr("src.control_plane.llm.time.sleep", lambda _delay: None)
    calls = []

    def fake_create(**kwargs):
        calls.append(kwargs["model"])
        if kwargs["model"] == "gemini-helium" and calls.count("gemini-helium") <= 2:
            raise _http_error(RateLimitError, 429)
        return _make_response()

    client = BudgetedLLMClient(
        Settings(
            llm_api_key="test",
            llm_model="gemini-helium",
            llm_fallback_models="gemini-3.6-flash",
        ),
        client=SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
        ),
    )
    client.chat_with_tools(messages=[{"role": "user", "content": "first"}])
    client.chat_with_tools(messages=[{"role": "user", "content": "second"}])

    assert calls == ["gemini-helium", "gemini-helium", "gemini-3.6-flash", "gemini-3.6-flash"]
