from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from edge.behavior.engine import BehaviorEngine
from edge.detection.engine import RuleEngine
from edge.detection.models import DetectionHit
from edge.detection.suppression import SuppressionConfig
from edge.eventing.classifier import EventClassifier
from edge.eventing.models import SecurityEvent
from edge.eventing.scorer import SeverityScorer
from edge.parsers.interfaces import ProtocolEventSink
from edge.parsers.models import ProtocolEvent
from edge.zone.loader import ZoneConfig, default_zone_config
from edge.zone.mapper import ZoneMapper
from edge.zone.models import ZoneContext
from edge.zone.policy import ZonePolicyEngine

from .aggregator import SessionAggregator
from .models import SessionSnapshot


@dataclass(slots=True)
class SessionSink(ProtocolEventSink):
    """
    ProtocolEvent sink that maintains live session aggregation.

    For Step 2 wiring, this sink logs session snapshots and idle expirations
    while the existing event storage and transport pipeline remains unchanged.
    """

    aggregator: SessionAggregator = field(default_factory=SessionAggregator)
    rule_engine: RuleEngine = field(default_factory=RuleEngine)
    behavior_engine: BehaviorEngine = field(default_factory=BehaviorEngine)
    event_classifier: EventClassifier = field(default_factory=EventClassifier)
    severity_scorer: SeverityScorer = field(default_factory=SeverityScorer)
    security_event_sink: object | None = None
    session_store_sink: object | None = None
    zone_config: ZoneConfig = field(default_factory=default_zone_config)
    dedup_window: timedelta = timedelta(seconds=10)
    suppression_config: SuppressionConfig = field(default_factory=SuppressionConfig)
    logger: logging.Logger = field(
        default_factory=lambda: logging.getLogger("cyberdragon.session")
    )
    _last_snapshot: SessionSnapshot | None = None
    _last_expired: tuple[SessionSnapshot, ...] = ()
    _last_hits: tuple[DetectionHit, ...] = ()
    _last_security_events: tuple[SecurityEvent, ...] = ()
    _last_zone_context: ZoneContext | None = None
    _zone_mapper: ZoneMapper | None = None
    _zone_policy: ZonePolicyEngine | None = None
    _last_emitted_at: dict[tuple[str, str], datetime] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._zone_mapper = ZoneMapper(self.zone_config)
        self._zone_policy = ZonePolicyEngine(self.zone_config)
        # Backward compatibility: honor legacy dedup_window when suppression config is default.
        if (
            self.suppression_config.default_window_seconds == 10.0
            and not (self.suppression_config.per_rule_window_seconds or {})
            and self.dedup_window.total_seconds() != 10.0
        ):
            self.suppression_config = SuppressionConfig(
                default_window_seconds=self.dedup_window.total_seconds(),
                per_rule_window_seconds=self.suppression_config.per_rule_window_seconds,
            )

    def handle_event(self, event: ProtocolEvent) -> None:
        snapshot = self.aggregator.consume(event)
        expired = self.aggregator.expire_idle(event.timestamp)
        zone_context = self._build_zone_context(snapshot)
        if self.session_store_sink and hasattr(self.session_store_sink, "handle_session_snapshot"):
            self.session_store_sink.handle_session_snapshot(snapshot)
        if self.session_store_sink and hasattr(self.session_store_sink, "handle_session_expired"):
            for item in expired:
                self.session_store_sink.handle_session_expired(item)

        self._last_snapshot = snapshot
        self._last_expired = tuple(expired)
        self._last_zone_context = zone_context
        hits = self.rule_engine.evaluate(snapshot, zone_context)
        hits.extend(self.behavior_engine.evaluate(snapshot, event.timestamp))
        self._last_hits = tuple(hits)
        security_events: list[SecurityEvent] = []
        for hit in hits:
            if self._is_deduped(snapshot.session_id, hit.rule_id, event.timestamp):
                continue
            normalized = self.event_classifier.build(hit, snapshot, zone_context)
            scored = self.severity_scorer.score(normalized)
            security_events.append(scored)
            if self.security_event_sink and hasattr(self.security_event_sink, "handle_security_event"):
                self.security_event_sink.handle_security_event(scored)
        self._last_security_events = tuple(security_events)

        self.logger.debug(
            "session_update id=%s protocol=%s detail=%s packets=%d bytes=%d",
            snapshot.session_id,
            snapshot.protocol.value,
            snapshot.protocol_detail,
            snapshot.packet_count,
            snapshot.byte_count,
        )
        for item in expired:
            self.logger.debug(
                "session_expired id=%s protocol=%s duration=%.3f packets=%d",
                item.session_id,
                item.protocol.value,
                item.duration_seconds,
                item.packet_count,
            )
        for hit in hits:
            self.logger.info(
                "detection_hit rule=%s severity=%s session_id=%s",
                hit.rule_id,
                hit.severity,
                snapshot.session_id,
            )

    @property
    def last_snapshot(self) -> SessionSnapshot | None:
        return self._last_snapshot

    @property
    def last_expired(self) -> tuple[SessionSnapshot, ...]:
        return self._last_expired

    @property
    def last_hits(self) -> tuple[DetectionHit, ...]:
        return self._last_hits

    @property
    def last_security_events(self) -> tuple[SecurityEvent, ...]:
        return self._last_security_events

    @property
    def last_zone_context(self) -> ZoneContext | None:
        return self._last_zone_context

    def flush_idle(self, now: datetime) -> tuple[SessionSnapshot, ...]:
        """Expire idle sessions at an explicit timestamp."""
        expired = tuple(self.aggregator.expire_idle(now=now))
        self._last_expired = expired
        for item in expired:
            self.logger.debug(
                "session_expired id=%s protocol=%s duration=%.3f packets=%d",
                item.session_id,
                item.protocol.value,
                item.duration_seconds,
                item.packet_count,
            )
        return expired

    def _build_zone_context(self, snapshot: SessionSnapshot) -> ZoneContext:
        assert self._zone_mapper is not None
        assert self._zone_policy is not None
        src_zone = self._zone_mapper.resolve_zone(snapshot.src_ip).name
        dst_zone = self._zone_mapper.resolve_zone(snapshot.dst_ip).name
        decision = self._zone_policy.evaluate(src_zone, dst_zone)
        return ZoneContext(source_zone=src_zone, destination_zone=dst_zone, decision=decision)

    def _is_deduped(self, session_id: str, rule_id: str, now: datetime) -> bool:
        key = (session_id, rule_id)
        last = self._last_emitted_at.get(key)
        window = timedelta(seconds=self.suppression_config.rule_window_seconds(rule_id))
        if last is not None and (now - last) < window:
            return True
        self._last_emitted_at[key] = now
        return False

    def status(self) -> dict[str, object]:
        active = self.aggregator.active_snapshots(limit=200)
        return {
            "dedup_window_seconds": self.dedup_window.total_seconds(),
            "suppression_default_window_seconds": self.suppression_config.default_window_seconds,
            "suppression_rules_count": len(self.suppression_config.per_rule_window_seconds or {}),
            "rule_engine": self.rule_engine.status(),
            "behavior_engine": self.behavior_engine.status(),
            "last_snapshot_session_id": self._last_snapshot.session_id if self._last_snapshot else None,
            "active_sessions_count": len(active),
            "active_sessions": [
                {
                    "session_id": s.session_id,
                    "src_ip": s.src_ip,
                    "dst_ip": s.dst_ip,
                    "src_port": s.src_port,
                    "dst_port": s.dst_port,
                    "protocol": s.protocol.value,
                    "operation": s.operation,
                    "packet_count": s.packet_count,
                    "byte_count": s.byte_count,
                    "duration_seconds": s.duration_seconds,
                    "last_seen": s.last_seen.isoformat(),
                }
                for s in active
            ],
        }
