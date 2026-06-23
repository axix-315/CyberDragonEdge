from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(slots=True, frozen=True)
class SuppressionConfig:
    default_window_seconds: float = 10.0
    per_rule_window_seconds: dict[str, float] | None = None

    def rule_window_seconds(self, rule_id: str) -> float:
        per_rule = self.per_rule_window_seconds or {}
        return per_rule.get(rule_id, self.default_window_seconds)


def load_suppression_config(path: Path) -> SuppressionConfig:
    if not path.exists():
        return SuppressionConfig()

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    default_s = raw.get("default_window_seconds", 10)
    try:
        default_window = float(default_s)
    except (TypeError, ValueError):
        default_window = 10.0
    if default_window < 0:
        default_window = 0.0

    per_rule_raw = raw.get("per_rule_window_seconds", {})
    parsed: dict[str, float] = {}
    if isinstance(per_rule_raw, dict):
        for key, value in per_rule_raw.items():
            rid = str(key).strip()
            if not rid:
                continue
            try:
                seconds = float(value)
            except (TypeError, ValueError):
                continue
            if seconds < 0:
                continue
            parsed[rid] = seconds

    return SuppressionConfig(
        default_window_seconds=default_window,
        per_rule_window_seconds=parsed,
    )
