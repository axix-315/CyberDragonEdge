from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(slots=True, frozen=True)
class RuleDefinition:
    id: str
    severity: str
    reason: str
    tags: tuple[str, ...]
    condition: dict[str, object]


def load_rules(path: Path) -> list[RuleDefinition]:
    if not path.exists():
        return []

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    items = raw.get("rules", [])
    result: list[RuleDefinition] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rid = str(item.get("id", "")).strip()
        if not rid:
            continue
        result.append(
            RuleDefinition(
                id=rid,
                severity=str(item.get("severity", "MEDIUM")),
                reason=str(item.get("reason", "")),
                tags=tuple(str(t) for t in item.get("tags", [])),
                condition=dict(item.get("condition", {})),
            )
        )
    return result


def load_rules_from_directory(rules_dir: Path) -> list[RuleDefinition]:
    """
    Load and merge all rule files in a directory.

    Merge strategy:
    - read `*.yaml` sorted by filename
    - de-duplicate by rule id (later file overrides earlier definition)
    """
    if not rules_dir.exists() or not rules_dir.is_dir():
        return []

    merged: dict[str, RuleDefinition] = {}
    for path in sorted(rules_dir.glob("*.yaml")):
        for rule in load_rules(path):
            merged[rule.id] = rule
    return list(merged.values())


def rules_directory_snapshot(rules_dir: Path) -> dict[str, float]:
    """
    Snapshot file mtimes for hot-reload change detection.
    """
    if not rules_dir.exists() or not rules_dir.is_dir():
        return {}
    return {
        p.name: p.stat().st_mtime
        for p in sorted(rules_dir.glob("*.yaml"))
    }
