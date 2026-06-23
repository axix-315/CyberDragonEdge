from __future__ import annotations

from datetime import datetime, timezone

import pytest

from edge.detection.models import DetectionHit
from edge.eventing.classifier import EventClassifier
from edge.eventing.profile import ConfidenceProfile, SeverityProfile
from edge.eventing.scorer import SeverityScorer
from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot
from edge.zone.models import ZoneContext, ZoneDecision


def _session() -> SessionSnapshot:
    ts = datetime(2026, 3, 10, 12, 0, 0, tzinfo=timezone.utc)
    return SessionSnapshot(
        session_id="sess-10",
        src_ip="172.21.0.6",
        dst_ip="172.21.0.2",
        src_port=49210,
        dst_port=502,
        protocol=Protocol.MODBUS,
        protocol_detail="MODBUS_WRITE",
        operation="WRITE",
        function_code=0x10,
        register_addr=40001,
        packet_count=4,
        byte_count=60,
        first_seen=ts,
        last_seen=ts,
        duration_seconds=0.0,
        flags=(),
    )


def _hit() -> DetectionHit:
    return DetectionHit(
        id="hit-1",
        rule_id="MODBUS_WRITE_TO_PLC",
        timestamp=datetime(2026, 3, 10, 12, 0, 1, tzinfo=timezone.utc),
        severity="MEDIUM",
        reason="write detected",
        tags=("ics", "modbus", "write"),
        evidence={"dst_role": "PLC", "dst_role_confidence": 0.95, "dst_criticality": "HIGH"},
    )


def test_classifier_builds_security_event() -> None:
    classifier = EventClassifier(edge_id="edge-a", site_id="site-a")
    ctx = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )
    event = classifier.build(_hit(), _session(), ctx)

    assert event.rule_id == "MODBUS_WRITE_TO_PLC"
    assert event.event_type == "INDUSTRIAL_COMMAND_EVENT"
    assert event.asset_role == "PLC"
    assert event.confidence == 0.98
    assert event.edge_id == "edge-a"
    assert event.site_id == "site-a"


def test_scorer_raises_plc_write_to_high() -> None:
    classifier = EventClassifier()
    scorer = SeverityScorer()
    ctx = ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )
    raw = classifier.build(_hit(), _session(), ctx)

    scored = scorer.score(raw)

    assert scored.severity == "CRITICAL"


def test_scorer_raises_high_to_critical_for_critical_asset() -> None:
    classifier = EventClassifier()
    scorer = SeverityScorer()
    hit = DetectionHit(
        id="hit-2",
        rule_id="SOME_RULE",
        timestamp=datetime(2026, 3, 10, 12, 0, 2, tzinfo=timezone.utc),
        severity="HIGH",
        reason="critical target",
        tags=("ics",),
        evidence={"dst_role": "RTU", "dst_role_confidence": 0.9, "dst_criticality": "CRITICAL"},
    )
    ctx = ZoneContext(
        source_zone="OT_DMZ",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_DMZ",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="allowed_flow",
        ),
    )
    raw = classifier.build(hit, _session(), ctx)
    scored = scorer.score(raw)
    assert scored.severity == "CRITICAL"


def test_scorer_can_lower_low_confidence_signal() -> None:
    classifier = EventClassifier()
    scorer = SeverityScorer()
    hit = DetectionHit(
        id="hit-lowconf",
        rule_id="GENERIC_ANOMALY",
        timestamp=datetime(2026, 3, 10, 12, 0, 3, tzinfo=timezone.utc),
        severity="MEDIUM",
        reason="weak signal",
        tags=("ics",),
        evidence={"dst_role": "UNKNOWN", "dst_role_confidence": 0.3, "dst_criticality": "LOW"},
    )
    ctx = ZoneContext(
        source_zone="OT_DMZ",
        destination_zone="OT_DMZ",
        decision=ZoneDecision(
            source_zone="OT_DMZ",
            destination_zone="OT_DMZ",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    )
    raw = classifier.build(hit, _session(), ctx)
    scored = scorer.score(raw)
    assert scored.severity == "LOW"


def test_classifier_uses_custom_confidence_profile() -> None:
    classifier = EventClassifier(
        confidence_profile=ConfidenceProfile(
            base_min=0.1,
            base_max=0.99,
            zone_violation_boost=0.1,
            tagged_risk_boost=0.0,
            critical_asset_boost=0.0,
            boosted_tags=(),
        )
    )
    hit = DetectionHit(
        id="hit-cf",
        rule_id="CROSS_ZONE_IT_TO_OT_CORE",
        timestamp=datetime(2026, 3, 10, 12, 0, 4, tzinfo=timezone.utc),
        severity="HIGH",
        reason="blocked",
        tags=("zone",),
        evidence={"dst_role": "PLC", "dst_role_confidence": 0.7, "dst_criticality": "HIGH"},
    )
    ctx = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )
    event = classifier.build(hit, _session(), ctx)
    assert event.confidence == pytest.approx(0.8)


def test_scorer_uses_custom_severity_profile() -> None:
    scorer = SeverityScorer(
        severity_profile=SeverityProfile(
            zone_violation_floor="CRITICAL",
            confidence_promote_threshold=0.99,
            confidence_demote_threshold=0.3,
            criticality_escalation={"MEDIUM": "HIGH"},
        )
    )
    classifier = EventClassifier()
    raw = classifier.build(_hit(), _session(), ZoneContext(
        source_zone="OT_CORE",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="OT_CORE",
            destination_zone="OT_CORE",
            is_allowed=True,
            is_blocked=False,
            violation=False,
            reason="same_zone",
        ),
    ))
    scored = scorer.score(raw)
    assert scored.severity == "HIGH"


def test_classifier_sets_zone_violation_event_type() -> None:
    classifier = EventClassifier()
    hit = DetectionHit(
        id="hit-z",
        rule_id="CROSS_ZONE_IT_TO_OT_CORE",
        timestamp=datetime(2026, 3, 10, 12, 1, 0, tzinfo=timezone.utc),
        severity="CRITICAL",
        reason="blocked",
        tags=("zone",),
        evidence={"dst_role": "PLC"},
    )
    ctx = ZoneContext(
        source_zone="IT_CORP",
        destination_zone="OT_CORE",
        decision=ZoneDecision(
            source_zone="IT_CORP",
            destination_zone="OT_CORE",
            is_allowed=False,
            is_blocked=True,
            violation=True,
            reason="blocked_flow",
        ),
    )

    event = classifier.build(hit, _session(), ctx)

    assert event.event_type == "ZONE_VIOLATION"
    assert event.zone_violation is True
