"""Artifact offloading, secret/PII redaction, and safe paginated slicing."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1[REDACTED]"),
    (
        re.compile(
            r'(?i)(api[_-]?key|token|secret|password)(["\']?\s*[:=]\s*["\']?)([A-Za-z0-9._\-/+]{8,})'
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_KEY]"),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
]


def redact_text(text: str) -> str:
    """Scrub common credentials, bearer tokens, and email addresses."""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_obj(value: Any) -> Any:
    """Recursively redact strings inside dicts/lists prior to persistence or LLM return."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {k: redact_obj(v) for k, v in value.items()}
    return value


def _validate_segment(value: str, label: str) -> str:
    if not _SAFE_SEGMENT_RE.match(value) or ".." in value:
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


class ArtifactStore:
    """Local filesystem artifact store (swappable for S3/GCS in production)."""

    def __init__(self, base_dir: str | Path = "artifacts") -> None:
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def write_and_compact(
        self,
        incident_id: str,
        name: str,
        full_payload: Any,
        inline_preview: Any,
        max_inline_chars: int = 3000,
    ) -> dict[str, Any]:
        """Redact and persist full_payload; return a bounded inline preview + URI."""
        safe_incident = _validate_segment(incident_id, "incident_id")
        safe_name = _validate_segment(name, "artifact name")

        redacted_full = redact_obj(full_payload)
        serialized_full = json.dumps(redacted_full, indent=2, default=str)
        digest = hashlib.sha256(serialized_full.encode("utf-8")).hexdigest()[:10]

        incident_dir = (self.base_dir / safe_incident).resolve()
        if not incident_dir.is_relative_to(self.base_dir):
            raise ValueError("Resolved artifact directory escaped base_dir")
        incident_dir.mkdir(parents=True, exist_ok=True)

        file_path = (incident_dir / f"{digest}-{safe_name}.json").resolve()
        file_path.write_text(serialized_full, encoding="utf-8")

        artifact_uri = file_path.relative_to(self.base_dir.parent).as_posix()
        redacted_preview = redact_obj(inline_preview)
        preview_json = json.dumps(redacted_preview, default=str)

        truncated = len(preview_json) > max_inline_chars
        payload_out: Any = (
            preview_json[:max_inline_chars] + "...[TRUNCATED]"
            if truncated
            else redacted_preview
        )

        return {
            "artifact_uri": artifact_uri,
            "byte_size": len(serialized_full.encode("utf-8")),
            "truncated": truncated,
            "data": payload_out,
        }

    def read_slice(
        self,
        artifact_uri: str,
        offset: int = 0,
        max_chars: int = 2000,
    ) -> dict[str, Any]:
        """Paginate safely inside base_dir without allowing path traversal."""
        if offset < 0:
            raise ValueError("offset must be >= 0")
        clamped_max = max(100, min(max_chars, 4000))

        candidate = (self.base_dir.parent / artifact_uri).resolve()
        if not candidate.is_relative_to(self.base_dir):
            raise ValueError("Access denied: artifact_uri escapes artifacts directory")
        if not candidate.is_file():
            raise FileNotFoundError(f"Artifact not found: {artifact_uri}")

        content = candidate.read_text(encoding="utf-8")
        end = min(offset + clamped_max, len(content))
        return {
            "artifact_uri": artifact_uri,
            "offset": offset,
            "returned_chars": end - offset,
            "total_chars": len(content),
            "has_more": end < len(content),
            "next_offset": end if end < len(content) else None,
            "content": content[offset:end],
        }

    