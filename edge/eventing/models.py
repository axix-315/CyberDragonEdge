from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True, frozen=True)
class SecurityEvent:
    """Normalized security event produced from detection hits."""

    event_id: str
    event_type: str
    rule_id: str
    timestamp: datetime
    asset_id: str
    asset_role: str
    src_ip: str
    dst_ip: str
    protocol: str
    function_code: int | None
    source_zone: str
    destination_zone: str
    zone_violation: bool
    severity: str
    confidence: float
    session_id: str
    tags: tuple[str, ...]
    raw_evidence: dict[str, object]
    edge_id: str
    site_id: str
