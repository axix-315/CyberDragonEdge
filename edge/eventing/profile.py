from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass(slots=True, frozen=True)
class ConfidenceProfile:
    base_min: float = 0.1
    base_max: float = 0.99
    zone_violation_boost: float = 0.05
    tagged_risk_boost: float = 0.03
    critical_asset_boost: float = 0.04
    boosted_tags: tuple[str, ...] = ("lateral_movement", "write", "policy")


@dataclass(slots=True, frozen=True)
class SeverityProfile:
    zone_violation_floor: str = "HIGH"
    confidence_promote_threshold: float = 0.95
    confidence_demote_threshold: float = 0.5
    criticality_escalation: dict[str, str] = field(
        default_factory=lambda: {"MEDIUM": "HIGH", "HIGH": "CRITICAL"}
    )


@dataclass(slots=True, frozen=True)
class ScoringProfile:
    confidence: ConfidenceProfile = field(default_factory=ConfidenceProfile)
    severity: SeverityProfile = field(default_factory=SeverityProfile)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def load_scoring_profile(path: Path) -> ScoringProfile:
    if not path.exists():
        return ScoringProfile()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    conf_raw = raw.get("confidence", {}) if isinstance(raw, dict) else {}
    sev_raw = raw.get("severity", {}) if isinstance(raw, dict) else {}

    confidence = ConfidenceProfile(
        base_min=float(conf_raw.get("base_min", 0.1)),
        base_max=float(conf_raw.get("base_max", 0.99)),
        zone_violation_boost=float(conf_raw.get("zone_violation_boost", 0.05)),
        tagged_risk_boost=float(conf_raw.get("tagged_risk_boost", 0.03)),
        critical_asset_boost=float(conf_raw.get("critical_asset_boost", 0.04)),
        boosted_tags=tuple(str(t) for t in conf_raw.get("boosted_tags", ["lateral_movement", "write", "policy"])),
    )
    confidence = ConfidenceProfile(
        base_min=_clamp(confidence.base_min, 0.0, 1.0),
        base_max=_clamp(confidence.base_max, 0.0, 1.0),
        zone_violation_boost=max(0.0, confidence.zone_violation_boost),
        tagged_risk_boost=max(0.0, confidence.tagged_risk_boost),
        critical_asset_boost=max(0.0, confidence.critical_asset_boost),
        boosted_tags=confidence.boosted_tags,
    )

    zone_floor = str(sev_raw.get("zone_violation_floor", "HIGH")).upper()
    if zone_floor not in _SEVERITIES:
        zone_floor = "HIGH"
    escalation_raw = sev_raw.get("criticality_escalation", {"MEDIUM": "HIGH", "HIGH": "CRITICAL"})
    escalation: dict[str, str] = {}
    if isinstance(escalation_raw, dict):
        for k, v in escalation_raw.items():
            k_u = str(k).upper()
            v_u = str(v).upper()
            if k_u in _SEVERITIES and v_u in _SEVERITIES:
                escalation[k_u] = v_u
    if not escalation:
        escalation = {"MEDIUM": "HIGH", "HIGH": "CRITICAL"}

    severity = SeverityProfile(
        zone_violation_floor=zone_floor,
        confidence_promote_threshold=float(sev_raw.get("confidence_promote_threshold", 0.95)),
        confidence_demote_threshold=float(sev_raw.get("confidence_demote_threshold", 0.5)),
        criticality_escalation=escalation,
    )

    return ScoringProfile(confidence=confidence, severity=severity)
