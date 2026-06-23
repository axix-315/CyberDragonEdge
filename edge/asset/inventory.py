from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml

_VALID_CRITICALITY = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
_VALID_ROLES = {
    "PLC",
    "RTU",
    "SCADA",
    "HMI",
    "ENG_WORKSTATION",
    "IOT_GATEWAY",
    "UNKNOWN",
}

@dataclass(slots=True, frozen=True)
class AssetInventoryHint:
    ip: str | None = None
    mac: str | None = None
    role: str | None = None
    criticality: str | None = None
    model_hint: str | None = None
    firmware_hint: str | None = None
    role_confidence: float | None = None
    approved: bool = True
    approval_ticket: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None
    review_due_at: str | None = None
    owner: str | None = None
    reviewer: str | None = None
    lifecycle_state: str = "approved"

    def matches(self, *, ip: str, mac: str | None) -> bool:
        if not self.approved:
            return False
        if self.review_due_at:
            due = _parse_iso(self.review_due_at)
            if due is not None and due < datetime.now(timezone.utc):
                return False
        if self.ip and self.ip != ip:
            return False
        if self.mac and mac and self.mac.lower() != mac.lower():
            return False
        return bool(self.ip or self.mac)


@dataclass(slots=True, frozen=True)
class AssetInventory:
    hints: tuple[AssetInventoryHint, ...] = ()

    def lookup(self, *, ip: str, mac: str | None) -> AssetInventoryHint | None:
        for hint in self.hints:
            if hint.matches(ip=ip, mac=mac):
                return hint
        return None


def load_asset_inventory(path: Path) -> AssetInventory:
    if not path.exists():
        return AssetInventory()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = raw.get("assets", [])
    hints: list[AssetInventoryHint] = []
    if isinstance(entries, list):
        for item in entries:
            if not isinstance(item, dict):
                continue
            ip = str(item.get("ip", "")).strip() or None
            mac = str(item.get("mac", "")).strip() or None
            role = str(item.get("role", "")).strip() or None
            criticality = str(item.get("criticality", "")).strip() or None
            model_hint = str(item.get("model_hint", "")).strip() or None
            firmware_hint = str(item.get("firmware_hint", "")).strip() or None
            conf_raw = item.get("role_confidence")
            approved_raw = item.get("approved", True)
            approved = bool(approved_raw)
            approval_ticket = str(item.get("approval_ticket", "")).strip() or None
            approved_by = str(item.get("approved_by", "")).strip() or None
            approved_at = str(item.get("approved_at", "")).strip() or None
            review_due_at = str(item.get("review_due_at", "")).strip() or None
            owner = str(item.get("owner", "")).strip() or None
            reviewer = str(item.get("reviewer", "")).strip() or None
            lifecycle_state = str(item.get("lifecycle_state", "approved")).strip().lower() or "approved"
            role_confidence: float | None
            if conf_raw is None:
                role_confidence = None
            else:
                try:
                    role_confidence = float(conf_raw)
                except (TypeError, ValueError):
                    role_confidence = None
            if role and role not in _VALID_ROLES:
                continue
            if criticality and criticality.upper() not in _VALID_CRITICALITY:
                continue
            if role_confidence is not None:
                role_confidence = max(0.0, min(1.0, role_confidence))
            # Governance: approved inventory entries must be attributable.
            if approved and not approval_ticket:
                continue
            if approved and (not owner or not reviewer):
                continue
            if approved and approved_at and _parse_iso(approved_at) is None:
                continue
            if review_due_at and _parse_iso(review_due_at) is None:
                continue
            if lifecycle_state not in {"draft", "review", "approved", "deprecated"}:
                continue
            hints.append(
                AssetInventoryHint(
                    ip=ip,
                    mac=mac,
                    role=role,
                    criticality=criticality.upper() if criticality else None,
                    model_hint=model_hint,
                    firmware_hint=firmware_hint,
                    role_confidence=role_confidence,
                    approved=approved,
                    approval_ticket=approval_ticket,
                    approved_by=approved_by,
                    approved_at=approved_at,
                    review_due_at=review_due_at,
                    owner=owner,
                    reviewer=reviewer,
                    lifecycle_state=lifecycle_state,
                )
            )
    return AssetInventory(hints=tuple(hints))


def _parse_iso(raw: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
