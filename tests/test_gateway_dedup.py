from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from src.gateway.app import create_app
from src.gateway.dedup import AlertmanagerAlert, AlertmanagerWebhook, collapse_alert_storm
from src.gateway.locks import LockAcquisition


class InMemoryLockStore:
    """Thread-safe stand-in for PostgresIncidentLockStore used in fast unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_by_fp: dict[str, dict] = {}
        self._by_id: dict[str, dict] = {}
        self._seq = 0

    def acquire_or_absorb(
        self,
        *,
        dedup_fingerprint: str,
        root_service: str,
        alert_summary: str,
        alert_count: int,
        absorbed_records: list[dict],
        lease_seconds: int = 900,
    ) -> LockAcquisition:
        with self._lock:
            existing = self._active_by_fp.get(dedup_fingerprint)
            if existing and existing["status"] in ("active", "awaiting_hitl"):
                existing["storm_alert_count"] += alert_count
                existing["absorbed_alerts"].extend(absorbed_records)
                return LockAcquisition(
                    acquired=False,
                    incident_id=existing["incident_id"],
                    dedup_fingerprint=dedup_fingerprint,
                    status=existing["status"],
                    storm_alert_count=existing["storm_alert_count"],
                )
            self._seq += 1
            inc_id = f"inc-mem-{self._seq}"
            rec = {
                "incident_id": inc_id,
                "dedup_fingerprint": dedup_fingerprint,
                "root_service": root_service,
                "alert_summary": alert_summary,
                "status": "active",
                "storm_alert_count": alert_count,
                "absorbed_alerts": list(absorbed_records),
            }
            self._active_by_fp[dedup_fingerprint] = rec
            self._by_id[inc_id] = rec
            return LockAcquisition(
                acquired=True,
                incident_id=inc_id,
                dedup_fingerprint=dedup_fingerprint,
                status="active",
                storm_alert_count=alert_count,
            )

    def claim_hitl_decision(self, incident_id: str, lease_seconds: int = 300) -> bool:
        with self._lock:
            rec = self._by_id.get(incident_id)
            if not rec or rec["status"] != "awaiting_hitl":
                return False
            rec["status"] = "active"
            return True

    def get_incident(self, incident_id: str) -> dict | None:
        return self._by_id.get(incident_id)

    def list_incidents(self, limit: int = 20) -> list[dict]:
        return list(self._by_id.values())[:limit]


def test_topology_collapses_downstream_cascade_to_upstream_root():
    webhook = AlertmanagerWebhook(
        alerts=[
            AlertmanagerAlert(
                status="firing",
                labels={"alertname": "Storefront5xx", "service": "storefront-web"},
            ),
            AlertmanagerAlert(
                status="firing",
                labels={"alertname": "ApiGateway502", "service": "api-gateway"},
            ),
            AlertmanagerAlert(
                status="firing",
                labels={"alertname": "CheckoutHigh5xxRate", "service": "checkout-api"},
                annotations={"summary": "checkout-api 500s spiked"},
            ),
        ]
    )
    collapsed = collapse_alert_storm(webhook)
    assert collapsed is not None
    assert collapsed.root_service == "checkout-api"
    assert collapsed.alert_class == "http_5xx"
    assert collapsed.firing_count == 3


def test_resolved_only_webhook_is_ignored():
    webhook = AlertmanagerWebhook(
        status="resolved",
        alerts=[
            AlertmanagerAlert(
                status="resolved",
                labels={"alertname": "CheckoutHigh5xxRate", "service": "checkout-api"},
            )
        ],
    )
    assert collapse_alert_storm(webhook) is None


def test_concurrent_alert_storm_spawns_strictly_one_swarm_and_guards_hitl():
    store = InMemoryLockStore()
    launched: list[str] = []
    resumed: list[tuple[str, bool, str]] = []

    app = create_app(
        lock_store=store,
        swarm_launcher=lambda inc_id, _: launched.append(inc_id),
        hitl_resumer=lambda inc_id, ok, who: (
            resumed.append((inc_id, ok, who)) or {"incident_id": inc_id, "status": "resuming"}
        ),
        state_reader=lambda inc_id: {"graph_status": "awaiting_hitl"},
    )

    payload = {
        "version": "4",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {"alertname": "CheckoutHigh5xxRate", "service": "checkout-api"},
                "annotations": {"summary": "5xx spike"},
            }
        ],
    }

    with TestClient(app) as client:
        with ThreadPoolExecutor(max_workers=10) as pool:
            responses = list(
                pool.map(
                    lambda _: client.post("/webhooks/alertmanager", json=payload).json(),
                    range(20),
                )
            )

        assert len(launched) == 1
        assert sum(1 for r in responses if r["action"] == "started") == 1
        assert sum(1 for r in responses if r["action"] == "deduplicated") == 19

        inc_id = launched[0]
        # Before awaiting_hitl, approve is rejected with 409 Conflict
        assert client.post(f"/incidents/{inc_id}/approve", json={"approver": "alice"}).status_code == 409

        # Once paused in awaiting_hitl, first approve succeeds and duplicate click returns 409
        store._by_id[inc_id]["status"] = "awaiting_hitl"
        r1 = client.post(f"/incidents/{inc_id}/approve", json={"approver": "alice"})
        r2 = client.post(f"/incidents/{inc_id}/approve", json={"approver": "bob"})
        assert r1.status_code == 202
        assert r2.status_code == 409
        assert resumed == [(inc_id, True, "alice")]