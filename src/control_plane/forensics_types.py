"""Shared validated output types for production incident forensics."""

from pydantic import BaseModel, Field

from src.core.contracts import EvidenceRef


class SynthesisOutput(BaseModel):
    root_cause_hypothesis: str = Field(..., min_length=10)
    suspected_bad_ref: str | None = None
    suspected_good_ref: str | None = None
    should_escalate: bool = False
    escalation_reason: str | None = None


def validate_evidence_list(raw_items: list[dict]) -> list[dict]:
    validated: list[dict] = []
    for item in raw_items:
        summary = str(item.get("summary", ""))[:590]
        ref = EvidenceRef(
            source=item["source"],
            summary=summary,
            artifact_uri=str(item.get("artifact_uri", "unknown")),
            confidence=float(item.get("confidence", 0.5)),
        )
        validated.append(ref.model_dump(mode="json"))
    return validated
