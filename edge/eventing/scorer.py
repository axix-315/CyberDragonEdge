from __future__ import annotations

from dataclasses import dataclass

from .models import SecurityEvent
from .profile import SeverityProfile

_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_INV_ORDER = {v: k for k, v in _ORDER.items()}


@dataclass(slots=True)
class SeverityScorer:
    """
    Initial severity matrix scorer.

    Step 4 keeps this compact and deterministic; matrix expands in later steps.
    """

    severity_profile: SeverityProfile = SeverityProfile()

    def score(self, event: SecurityEvent) -> SecurityEvent:
        severity = event.severity if event.severity in _ORDER else "MEDIUM"
        dst_criticality = str(event.raw_evidence.get("dst_criticality", "LOW")).upper()
        rank = _ORDER[severity]
        if event.event_type == "INDUSTRIAL_COMMAND_EVENT" and event.asset_role == "PLC":
            if event.zone_violation:
                rank = max(rank, _ORDER["CRITICAL"])
            elif event.severity in ("LOW", "MEDIUM"):
                rank = max(rank, _ORDER["HIGH"])
        if dst_criticality == "CRITICAL":
            escalated = self.severity_profile.criticality_escalation.get(severity)
            if escalated and escalated in _ORDER:
                rank = max(rank, _ORDER[escalated])
        if event.zone_violation:
            rank = max(rank, _ORDER[self.severity_profile.zone_violation_floor])
        if event.confidence >= self.severity_profile.confidence_promote_threshold:
            rank = min(_ORDER["CRITICAL"], rank + 1)
        elif event.confidence < self.severity_profile.confidence_demote_threshold:
            rank = max(_ORDER["LOW"], rank - 1)
        severity = _INV_ORDER[rank]

        return SecurityEvent(
            event_id=event.event_id,
            event_type=event.event_type,
            rule_id=event.rule_id,
            timestamp=event.timestamp,
            asset_id=event.asset_id,
            asset_role=event.asset_role,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            protocol=event.protocol,
            function_code=event.function_code,
            source_zone=event.source_zone,
            destination_zone=event.destination_zone,
            zone_violation=event.zone_violation,
            severity=severity,
            confidence=event.confidence,
            session_id=event.session_id,
            tags=event.tags,
            raw_evidence=event.raw_evidence,
            edge_id=event.edge_id,
            site_id=event.site_id,
        )
