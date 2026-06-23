from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from edge.asset.classifier import AssetRoleClassifier
from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot
from edge.zone.models import ZoneContext

from .loader import RuleDefinition, load_rules, load_rules_from_directory, rules_directory_snapshot
from .models import DetectionHit


@dataclass(slots=True)
class RuleEngine:
    """
    Deterministic detection rule engine (Step 3 bootstrap).

    Rules are loaded from YAML with deterministic fallback defaults.
    """

    asset_classifier: AssetRoleClassifier = field(default_factory=AssetRoleClassifier)
    rules_path: Path = Path("config/rules/detection_rules.yaml")
    rules_dir: Path = Path("config/rules")
    _rules: list[RuleDefinition] = field(default_factory=list)
    _rules_snapshot: dict[str, float] = field(default_factory=dict)
    _last_reload_at: datetime | None = None

    def __post_init__(self) -> None:
        self._reload_rules()

    def evaluate(self, session: SessionSnapshot, zone_context: ZoneContext) -> list[DetectionHit]:
        self._reload_if_needed()
        hits: list[DetectionHit] = []
        destination_role = self.asset_classifier.infer_destination_role(session)
        destination_role_confidence = self.asset_classifier.infer_destination_confidence(session)
        destination_criticality = self.asset_classifier.criticality_for_role(destination_role)
        for rule in self._rules:
            if not self._matches(rule, session, zone_context, destination_role):
                continue
            hits.append(
                DetectionHit(
                    id=str(uuid4()),
                    rule_id=rule.id,
                    timestamp=datetime.now(timezone.utc),
                    severity=rule.severity,
                    reason=rule.reason,
                    tags=rule.tags,
                    evidence={
                        "session_id": session.session_id,
                        "src_ip": session.src_ip,
                        "dst_ip": session.dst_ip,
                        "src_zone": zone_context.source_zone,
                        "dst_zone": zone_context.destination_zone,
                        "dst_role": destination_role,
                        "dst_role_confidence": destination_role_confidence,
                        "dst_criticality": destination_criticality,
                        "function_code": session.function_code,
                        "register_addr": session.register_addr,
                    },
                )
            )

        return hits

    def _reload_if_needed(self) -> None:
        current = rules_directory_snapshot(self.rules_dir)
        if current != self._rules_snapshot:
            self._reload_rules()

    def _reload_rules(self) -> None:
        loaded = load_rules_from_directory(self.rules_dir)
        if not loaded:
            loaded = load_rules(self.rules_path)
        self._rules = loaded if loaded else self._fallback_rules()
        self._rules_snapshot = rules_directory_snapshot(self.rules_dir)
        self._last_reload_at = datetime.now(timezone.utc)

    def status(self) -> dict[str, object]:
        return {
            "loaded_rule_ids": [rule.id for rule in self._rules],
            "rule_count": len(self._rules),
            "last_reload_at": self._last_reload_at.isoformat() if self._last_reload_at else None,
            "rules_snapshot": dict(self._rules_snapshot),
        }

    @staticmethod
    def _matches(
        rule: RuleDefinition,
        session: SessionSnapshot,
        zone_context: ZoneContext,
        destination_role: str,
    ) -> bool:
        condition = rule.condition
        protocol = condition.get("protocol")
        if protocol and str(protocol) != session.protocol.value:
            return False
        operation = condition.get("operation")
        if operation and str(operation) != (session.operation or ""):
            return False
        dst_role = condition.get("dst_role")
        if dst_role and str(dst_role) != destination_role:
            return False
        src_zone = condition.get("src_zone")
        if src_zone and str(src_zone) != zone_context.source_zone:
            return False
        dst_zone = condition.get("dst_zone")
        if dst_zone and str(dst_zone) != zone_context.destination_zone:
            return False
        blocked_flow = condition.get("blocked_flow")
        if blocked_flow is not None and bool(blocked_flow) != zone_context.decision.is_blocked:
            return False
        return True

    @staticmethod
    def _fallback_rules() -> list[RuleDefinition]:
        return [
            RuleDefinition(
                id="MODBUS_WRITE_TO_PLC",
                severity="HIGH",
                reason="Modbus WRITE observed targeting PLC destination.",
                tags=("ics", "modbus", "write"),
                condition={"protocol": "MODBUS", "operation": "WRITE", "dst_role": "PLC"},
            ),
            RuleDefinition(
                id="CROSS_ZONE_IT_TO_OT_CORE",
                severity="CRITICAL",
                reason="Blocked direct IT_CORP to OT_CORE communication observed.",
                tags=("zone", "lateral_movement"),
                condition={"src_zone": "IT_CORP", "dst_zone": "OT_CORE", "blocked_flow": True},
            ),
        ]
