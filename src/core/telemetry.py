"""OpenTelemetry instrumentation: dual export to Grafana Alloy (OTLP) and local JSONL."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Sequence

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)

from src.core.config import settings

logger = logging.getLogger("sre_swarm.telemetry")


class JsonlSpanExporter(SpanExporter):
    """Append every completed OTel span to a local JSONL file for offline trajectory evals."""

    def __init__(self, trace_path: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._trace_path = trace_path

    def set_trace_path(self, trace_path: Path | None) -> None:
        with self._lock:
            self._trace_path = trace_path
            if trace_path is not None:
                trace_path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def serialize_span(span: ReadableSpan) -> dict[str, Any]:
        ctx = span.get_span_context()
        parent_id = f"{span.parent.span_id:016x}" if span.parent else None
        start_ns = span.start_time or 0
        end_ns = span.end_time or start_ns
        return {
            "name": span.name,
            "trace_id": f"{ctx.trace_id:032x}",
            "span_id": f"{ctx.span_id:016x}",
            "parent_span_id": parent_id,
            "start_time_ns": start_ns,
            "end_time_ns": end_ns,
            "duration_ms": round((end_ns - start_ns) / 1_000_000, 3),
            "status": span.status.status_code.name,
            "status_description": span.status.description or "",
            "attributes": dict(span.attributes or {}),
            "events": [
                {
                    "name": ev.name,
                    "timestamp_ns": ev.timestamp,
                    "attributes": dict(ev.attributes or {}),
                }
                for ev in (span.events or ())
            ],
        }

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        with self._lock:
            if self._trace_path is None:
                return SpanExportResult.SUCCESS
            try:
                self._trace_path.parent.mkdir(parents=True, exist_ok=True)
                with self._trace_path.open("a", encoding="utf-8") as fh:
                    for span in spans:
                        fh.write(json.dumps(self.serialize_span(span), default=str) + "\n")
                return SpanExportResult.SUCCESS
            except Exception as exc:
                logger.warning("JsonlSpanExporter write failed: %s", exc)
                return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        return None


_PROVIDER: TracerProvider | None = None
_JSONL_EXPORTER = JsonlSpanExporter()
_INIT_LOCK = threading.Lock()


def trace_file_for_incident(incident_id: str, artifacts_dir: str | Path = "artifacts") -> Path:
    return Path(artifacts_dir) / incident_id / "otel-traces.jsonl"


def init_telemetry(
    incident_id: str,
    *,
    artifacts_dir: str | Path = "artifacts",
    enable_otlp: bool = True,
) -> Path:
    """Initialize OTel TracerProvider once and point JSONL output to this incident."""
    global _PROVIDER
    trace_path = trace_file_for_incident(incident_id, artifacts_dir)
    _JSONL_EXPORTER.set_trace_path(trace_path)

    with _INIT_LOCK:
        if _PROVIDER is None:
            resource = Resource.create(
                {
                    "service.name": settings.otel_service_name,
                    "service.version": "0.7.0",
                }
            )
            provider = TracerProvider(resource=resource)
            provider.add_span_processor(SimpleSpanProcessor(_JSONL_EXPORTER))

            if enable_otlp and settings.otel_otlp_endpoint:
                otlp_exporter = OTLPSpanExporter(
                    endpoint=settings.otel_otlp_endpoint,
                    timeout=5,
                )
                provider.add_span_processor(
                    BatchSpanProcessor(
                        otlp_exporter,
                        schedule_delay_millis=1000,
                        export_timeout_millis=5000,
                    )
                )

            trace.set_tracer_provider(provider)
            _PROVIDER = provider

    return trace_path


def get_tracer(name: str = "sre_swarm") -> trace.Tracer:
    return trace.get_tracer(name)


def flush_telemetry(timeout_millis: int = 5000) -> None:
    """Force-flush buffered OTLP spans to Grafana Alloy before CLI exit."""
    if _PROVIDER is not None:
        _PROVIDER.force_flush(timeout_millis=timeout_millis)