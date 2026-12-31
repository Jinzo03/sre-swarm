"""Fire 25 concurrent Alertmanager v4 webhooks to prove Postgres storm deduplication."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import httpx

GATEWAY_URL = "http://localhost:8080/webhooks/alertmanager"


def _build_payload(idx: int) -> dict:
    alerts = [
        {
            "status": "firing",
            "labels": {
                "alertname": "CheckoutHigh5xxRate" if idx % 2 == 0 else "CheckoutErrorBudgetBurn",
                "service": "checkout-api",
                "severity": "critical",
                "instance": f"checkout-api-{idx % 3}",
            },
            "annotations": {
                "summary": "HTTP 500 error rate spiked above 30% on POST /checkout",
            },
            "fingerprint": f"fp-alert-{idx}",
        }
    ]
    # Simulate downstream cascade symptoms on every 3rd webhook
    if idx % 3 == 0:
        alerts.append(
            {
                "status": "firing",
                "labels": {
                    "alertname": "ApiGatewayUpstream5xx",
                    "service": "api-gateway",
                    "severity": "warning",
                },
                "annotations": {"summary": "api-gateway seeing 502/500 from checkout-api"},
                "fingerprint": f"fp-gw-{idx}",
            }
        )
    return {
        "version": "4",
        "groupKey": f"storm-{idx}",
        "status": "firing",
        "receiver": "sre-swarm-gateway",
        "alerts": alerts,
    }


def _send_one(idx: int) -> dict:
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(GATEWAY_URL, json=_build_payload(idx))
        resp.raise_for_status()
        return resp.json()


def main() -> None:
    total = 25
    print(f"Firing {total} concurrent Alertmanager webhooks at {GATEWAY_URL}...")
    with ThreadPoolExecutor(max_workers=15) as pool:
        results = list(pool.map(_send_one, range(total)))

    actions = Counter(r["action"] for r in results)
    incident_ids = {r["incident_id"] for r in results}
    max_absorbed = max(r["storm_alert_count"] for r in results)

    print(f"Actions:            {dict(actions)}")
    print(f"Unique incidents:   {incident_ids} (expected 1)")
    print(f"Max alerts absorbed:{max_absorbed}")
    assert actions["started"] == 1, f"Expected exactly 1 started workflow, got {actions}"
    assert len(incident_ids) == 1, f"Expected 1 incident_id, got {incident_ids}"
    print("PASS: Alert storm collapsed cleanly into 1 active incident!")


if __name__ == "__main__":
    main()