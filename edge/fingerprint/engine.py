from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from edge.parsers.models import ProtocolEvent

from edge.asset.classifier import AssetRoleClassifier
from edge.asset.inventory import AssetInventory

from .interfaces import AssetStore
from .models import Asset
from .oui import OuiResolver


@dataclass(slots=True)
class FingerprintEngine:
    """
    Consumes protocol events and maintains deduplicated asset fingerprints.

    Updates first_seen / last_seen, merges observed protocols, and
    resolves vendor from OUI when MAC is present on the event.
    """

    store: AssetStore
    oui_resolver: OuiResolver
    role_classifier: AssetRoleClassifier = field(default_factory=AssetRoleClassifier)
    inventory: AssetInventory = field(default_factory=AssetInventory)
    audit_logger: object | None = None
    _intelligence_cache: dict[str, Asset] = field(default_factory=dict)

    def handle_event(self, event: ProtocolEvent) -> None:
        """Process one protocol event: update or create assets for src and dst."""
        ts = event.timestamp
        protocol_name = event.protocol.name
        op = getattr(event, "action_type", None)

        self.role_classifier.observe_endpoint(
            ip=event.src_ip,
            protocol_name=protocol_name,
            observed_port=event.src_port,
            is_destination=False,
            operation=op,
        )
        self.role_classifier.observe_endpoint(
            ip=event.dst_ip,
            protocol_name=protocol_name,
            observed_port=event.dst_port,
            is_destination=True,
            operation=op,
        )

        self._upsert_endpoint(
            ip=event.src_ip,
            mac=event.src_mac,
            seen_at=ts,
            protocol_name=protocol_name,
            observed_port=event.src_port,
            is_destination=False,
        )
        self._upsert_endpoint(
            ip=event.dst_ip,
            mac=event.dst_mac,
            seen_at=ts,
            protocol_name=protocol_name,
            observed_port=event.dst_port,
            is_destination=True,
        )

    def _upsert_endpoint(
        self,
        ip: str,
        mac: str | None,
        seen_at: datetime,
        protocol_name: str,
        observed_port: int,
        is_destination: bool,
    ) -> None:
        existing = self.store.get_by_ip(ip)
        if existing is None:
            vendor = self.oui_resolver.lookup(mac) if mac else None
            asset = Asset(
                ip=ip,
                mac=mac,
                vendor=vendor,
                protocols=frozenset({protocol_name}),
                first_seen=seen_at,
                last_seen=seen_at,
            )
        else:
            asset = (
                existing.with_updated_seen(seen_at)
                .with_protocol_added(protocol_name)
            )
            if mac and (existing.mac != mac or existing.vendor is None):
                vendor = self.oui_resolver.lookup(mac)
                asset = asset.with_mac_and_vendor(mac, vendor)
        before = self._intelligence_cache.get(ip, existing)
        updated = self._apply_intelligence(asset, protocol_name, observed_port, is_destination)
        self.store.add_or_update(updated)
        self._intelligence_cache[ip] = updated
        self._emit_delta_events(before=before, after=updated)

    def _apply_intelligence(
        self,
        asset: Asset,
        protocol_name: str,
        observed_port: int,
        is_destination: bool,
    ) -> Asset:
        role = asset.inferred_role
        confidence = asset.role_confidence
        inferred_role, inferred_conf = self.role_classifier.infer_role_for_endpoint(asset.ip)
        if inferred_role != "UNKNOWN":
            role = inferred_role
            confidence = max(confidence, inferred_conf)
        elif is_destination:
            if protocol_name == "MODBUS" and observed_port == 502:
                role, confidence = "PLC", 0.95
            elif protocol_name == "DNP3" and observed_port == 20000:
                role, confidence = "RTU", 0.9
            elif protocol_name == "OPCUA" and observed_port == 4840:
                role, confidence = "SCADA", 0.85
        else:
            if protocol_name in {"MODBUS", "DNP3", "OPCUA"} and observed_port > 1024:
                role = "HMI"
                confidence = max(confidence, 0.6)
        criticality = self.role_classifier.criticality_for_role(role)
        primary_proto = sorted(asset.protocols)[0] if asset.protocols else protocol_name
        model_hint = f"{(asset.vendor or 'UNKNOWN_VENDOR').replace(' ', '_')}_{primary_proto}_ENDPOINT"
        firmware_hint = f"{(asset.mac or 'NO_MAC').replace(':', '')[:8]}-{len(asset.protocols)}"
        inv = self.inventory.lookup(ip=asset.ip, mac=asset.mac)
        if inv:
            if self.audit_logger is not None and hasattr(self.audit_logger, "log"):
                if inv.role and inv.role != role:
                    self.audit_logger.log(
                        "asset_inventory_drift_role",
                        {"ip": asset.ip, "inferred": role, "inventory": inv.role},
                    )
                if inv.criticality and inv.criticality != criticality:
                    self.audit_logger.log(
                        "asset_inventory_drift_criticality",
                        {"ip": asset.ip, "inferred": criticality, "inventory": inv.criticality},
                    )
            if inv.role:
                role = inv.role
            if inv.criticality:
                criticality = inv.criticality
            if inv.model_hint:
                model_hint = inv.model_hint
            if inv.firmware_hint:
                firmware_hint = inv.firmware_hint
            if inv.role_confidence is not None:
                confidence = max(confidence, inv.role_confidence)
        # History-driven confidence refinement:
        # if the inferred role is stable across successive observations, gradually
        # strengthen confidence while capping to avoid runaway escalation.
        previous = self._intelligence_cache.get(asset.ip)
        if previous is not None and previous.inferred_role == role and role != "UNKNOWN":
            confidence = min(0.99, max(confidence, previous.role_confidence + 0.01))
        return asset.with_intelligence(
            inferred_role=role,
            criticality=criticality,
            model_hint=model_hint,
            firmware_hint=firmware_hint,
            role_confidence=round(confidence, 2),
        )

    def _emit_delta_events(self, before: Asset | None, after: Asset) -> None:
        if before is None:
            return
        if self.audit_logger is None or not hasattr(self.audit_logger, "log"):
            return
        if before.model_hint != after.model_hint:
            self.audit_logger.log(
                "asset_model_delta",
                {
                    "ip": after.ip,
                    "before": before.model_hint,
                    "after": after.model_hint,
                    "role": after.inferred_role,
                },
            )
        if before.firmware_hint != after.firmware_hint:
            self.audit_logger.log(
                "asset_firmware_delta",
                {
                    "ip": after.ip,
                    "before": before.firmware_hint,
                    "after": after.firmware_hint,
                    "role": after.inferred_role,
                },
            )
