from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from edge.detection.models import DetectionHit
from edge.session.models import SessionSnapshot
from edge.zone.models import ZoneContext

from .models import SecurityEvent
from .profile import ConfidenceProfile


@dataclass(slots=True)
class EventClassifier:
    """Convert detection hits into normalized security events."""

    edge_id: str = "edge-local"
    site_id: str = "site-local"
    confidence_profile: ConfidenceProfile = ConfidenceProfile()

    def build(self, hit: DetectionHit, session: SessionSnapshot, zone_context: ZoneContext) -> SecurityEvent:
        event_type = self._event_type_for_rule(hit.rule_id)
        role_conf = float(hit.evidence.get("dst_role_confidence", 0.9))
        confidence = role_conf
        cp = self.confidence_profile
        if zone_context.decision.violation:
            confidence += cp.zone_violation_boost
        if any(tag in set(cp.boosted_tags) for tag in hit.tags):
            confidence += cp.tagged_risk_boost
        if str(hit.evidence.get("dst_criticality", "LOW")).upper() == "CRITICAL":
            confidence += cp.critical_asset_boost
        confidence = max(cp.base_min, min(cp.base_max, confidence))
        return SecurityEvent(
            event_id=str(uuid4()),
            event_type=event_type,
            rule_id=hit.rule_id,
            timestamp=hit.timestamp,
            asset_id=f"asset:{session.dst_ip}",
            asset_role=str(hit.evidence.get("dst_role", "UNKNOWN")),
            src_ip=session.src_ip,
            dst_ip=session.dst_ip,
            protocol=session.protocol.value,
            function_code=session.function_code,
            source_zone=zone_context.source_zone,
            destination_zone=zone_context.destination_zone,
            zone_violation=zone_context.decision.violation,
            severity=hit.severity,
            confidence=confidence,
            session_id=session.session_id,
            tags=hit.tags,
            raw_evidence=hit.evidence,
            edge_id=self.edge_id,
            site_id=self.site_id,
        )

    @staticmethod
    def _event_type_for_rule(rule_id: str) -> str:
        if rule_id.startswith("CROSS_ZONE_"):
            return "ZONE_VIOLATION"
        if rule_id.endswith("_ANOMALY") or "ANOMALY" in rule_id:
            return "PROTOCOL_ANOMALY"
        if rule_id.startswith("MODBUS_") or "WRITE" in rule_id:
            return "INDUSTRIAL_COMMAND_EVENT"
        return "PROTOCOL_ANOMALY"
