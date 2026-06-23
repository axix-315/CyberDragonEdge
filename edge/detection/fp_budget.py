from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(slots=True, frozen=True)
class RuleFamilyBudget:
    family: str
    max_fp_rate: float
    max_alerts_per_hour: float


@dataclass(slots=True, frozen=True)
class FalsePositiveBudgetProfile:
    default_max_fp_rate: float = 0.2
    default_max_alerts_per_hour: float = 200.0
    families: tuple[RuleFamilyBudget, ...] = ()

    def for_rule(self, rule_id: str) -> RuleFamilyBudget:
        family = rule_id.split("_", 1)[0].upper() if "_" in rule_id else "GENERIC"
        for item in self.families:
            if item.family == family:
                return item
        return RuleFamilyBudget(
            family=family,
            max_fp_rate=self.default_max_fp_rate,
            max_alerts_per_hour=self.default_max_alerts_per_hour,
        )


def load_fp_budget_profile(path: Path) -> FalsePositiveBudgetProfile:
    if not path.exists():
        return FalsePositiveBudgetProfile()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    default_max_fp_rate = _clamp_float(raw.get("default_max_fp_rate", 0.2), 0.0, 1.0, 0.2)
    default_max_alerts_per_hour = _clamp_float(raw.get("default_max_alerts_per_hour", 200.0), 1.0, 100000.0, 200.0)
    families_raw = raw.get("families", {})
    families: list[RuleFamilyBudget] = []
    if isinstance(families_raw, dict):
        for family_name, cfg in families_raw.items():
            if not isinstance(cfg, dict):
                continue
            family = str(family_name).strip().upper()
            if not family:
                continue
            families.append(
                RuleFamilyBudget(
                    family=family,
                    max_fp_rate=_clamp_float(cfg.get("max_fp_rate", default_max_fp_rate), 0.0, 1.0, default_max_fp_rate),
                    max_alerts_per_hour=_clamp_float(
                        cfg.get("max_alerts_per_hour", default_max_alerts_per_hour),
                        1.0,
                        100000.0,
                        default_max_alerts_per_hour,
                    ),
                )
            )
    return FalsePositiveBudgetProfile(
        default_max_fp_rate=default_max_fp_rate,
        default_max_alerts_per_hour=default_max_alerts_per_hour,
        families=tuple(families),
    )


def _clamp_float(raw: object, min_v: float, max_v: float, default: float) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return max(min_v, min(max_v, value))
