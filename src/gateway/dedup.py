"""Alertmanager v4 webhook models and service-topology alert storm collapsing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, Field

# Maps downstream service -> its direct upstream dependencies.
# When both downstream and upstream fire together, collapse onto the upstream root.
SERVICE_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "storefront-web": ("api-gateway",),
    "api-gateway": ("checkout-api", "auth-service"),
    "checkout-api": ("postgres",),
}

ALERT_CLASS_HINTS: tuple[tuple[str, str], ...] = (
    ("5xx", "http_5xx"),
    ("500", "http_5xx"),
    ("error", "http_5xx"),
    ("latency", "high_latency"),
    ("timeout", "high_latency"),
    ("oom", "resource_exhaustion"),
    ("crashloop", "crash_loop"),
)


class AlertmanagerAlert(BaseModel):
    status: str
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None
    endsAt: str | None = None
    fingerprint: str | None = None


class AlertmanagerWebhook(BaseModel):
    version: str = "4"
    groupKey: str = ""
    status: str = "firing"
    receiver: str = "sre-swarm"
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)
    alerts: list[AlertmanagerAlert] = Field(default_factory=list)


@dataclass(frozen=True)
class CollapsedIncident:
    root_service: str
    alert_class: str
    dedup_fingerprint: str
    alert_summary: str
    firing_count: int
    absorbed_records: list[dict[str, Any]]


def _extract_service(alert: AlertmanagerAlert, common_labels: dict[str, str]) -> str:
    for key in ("service", "job", "app"):
        val = alert.labels.get(key) or common_labels.get(key)
        if val:
            return val.strip().lower()
    return "unknown-service"


def _classify_alert(alert: AlertmanagerAlert) -> str:
    explicit = alert.labels.get("alert_class")
    if explicit:
        return explicit.strip().lower()
    name = alert.labels.get("alertname", "").lower()
    for token, cls_name in ALERT_CLASS_HINTS:
        if token in name:
            return cls_name
    return "general_anomaly"


def _is_upstream_of(candidate_upstream: str, downstream: str, visited: set[str] | None = None) -> bool:
    seen = visited or set()
    if downstream in seen:
        return False
    seen.add(downstream)
    direct = SERVICE_DEPENDENCIES.get(downstream, ())
    if candidate_upstream in direct:
        return True
    return any(_is_upstream_of(candidate_upstream, dep, seen) for dep in direct)


def select_root_service(services: set[str]) -> str:
    """Choose the deepest upstream service when cascading downstream alerts fire together."""
    if not services:
        return "unknown-service"
    if len(services) == 1:
        return next(iter(services))

    # Drop any service whose upstream dependency is also actively firing
    roots = {
        svc
        for svc in services
        if not any(
            other != svc and _is_upstream_of(other, svc)
            for other in services
        )
    }
    return sorted(roots or services)[0]


def collapse_alert_storm(payload: AlertmanagerWebhook) -> CollapsedIncident | None:
    """Collapse firing Alertmanager alerts into one root-cause dedup fingerprint."""
    firing = [a for a in payload.alerts if a.status.lower() == "firing"]
    if not firing:
        return None

    services = {_extract_service(a, payload.commonLabels) for a in firing}
    root_service = select_root_service(services)

    root_alerts = [
        a for a in firing if _extract_service(a, payload.commonLabels) == root_service
    ] or firing

    classes = sorted({_classify_alert(a) for a in root_alerts})
    primary_class = "http_5xx" if "http_5xx" in classes else classes[0]

    raw_fp = f"{root_service}:{primary_class}"
    digest = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()[:12]
    dedup_fingerprint = f"fp-{root_service}-{primary_class}-{digest}"

    summaries: list[str] = []
    absorbed: list[dict[str, Any]] = []
    for alert in firing:
        svc = _extract_service(alert, payload.commonLabels)
        name = alert.labels.get("alertname", "UnnamedAlert")
        summary = (
            alert.annotations.get("summary")
            or alert.annotations.get("description")
            or f"{name} firing on {svc}"
        )
        if svc == root_service and summary not in summaries:
            summaries.append(summary)
        absorbed.append(
            {
                "alertname": name,
                "service": svc,
                "severity": alert.labels.get("severity", "unknown"),
                "fingerprint": alert.fingerprint,
            }
        )

    combined_summary = "; ".join(summaries[:3]) if summaries else f"Firing alerts on {root_service}"
    return CollapsedIncident(
        root_service=root_service,
        alert_class=primary_class,
        dedup_fingerprint=dedup_fingerprint,
        alert_summary=combined_summary[:500],
        firing_count=len(firing),
        absorbed_records=absorbed,
    )