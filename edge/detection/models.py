from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True, frozen=True)
class DetectionHit:
    """Structured output from deterministic rule evaluation."""

    id: str
    rule_id: str
    timestamp: datetime
    severity: str
    reason: str
    tags: tuple[str, ...]
    evidence: dict[str, object]
