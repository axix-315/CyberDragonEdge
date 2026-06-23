from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from edge.parsers.models import Protocol


@dataclass(slots=True, frozen=True)
class Asset:
    """
    Fingerprinted network endpoint (IP, optional MAC).

    Deduplicated by IP. Vendor resolved from OUI when MAC is present.
    """

    ip: str
    mac: str | None
    vendor: str | None
    protocols: frozenset[str]
    first_seen: datetime
    last_seen: datetime
    inferred_role: str = "UNKNOWN"
    criticality: str = "LOW"
    model_hint: str | None = None
    firmware_hint: str | None = None
    role_confidence: float = 0.0

    def with_updated_seen(self, timestamp: datetime) -> Asset:
        """Return a new Asset with last_seen set to the later of current and timestamp."""
        new_last = max(self.last_seen, timestamp)
        if new_last == self.last_seen:
            return self
        return Asset(
            ip=self.ip,
            mac=self.mac,
            vendor=self.vendor,
            protocols=self.protocols,
            first_seen=self.first_seen,
            last_seen=new_last,
            inferred_role=self.inferred_role,
            criticality=self.criticality,
            model_hint=self.model_hint,
            firmware_hint=self.firmware_hint,
            role_confidence=self.role_confidence,
        )

    def with_protocol_added(self, protocol: str) -> Asset:
        """Return a new Asset with the given protocol in the protocols set."""
        if protocol in self.protocols:
            return self
        return Asset(
            ip=self.ip,
            mac=self.mac,
            vendor=self.vendor,
            protocols=self.protocols | {protocol},
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            inferred_role=self.inferred_role,
            criticality=self.criticality,
            model_hint=self.model_hint,
            firmware_hint=self.firmware_hint,
            role_confidence=self.role_confidence,
        )

    def with_mac_and_vendor(self, mac: str, vendor: str | None) -> Asset:
        """Return a new Asset with MAC and vendor set (idempotent if same)."""
        if self.mac == mac and self.vendor == vendor:
            return self
        return Asset(
            ip=self.ip,
            mac=mac,
            vendor=vendor,
            protocols=self.protocols,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            inferred_role=self.inferred_role,
            criticality=self.criticality,
            model_hint=self.model_hint,
            firmware_hint=self.firmware_hint,
            role_confidence=self.role_confidence,
        )

    def with_intelligence(
        self,
        *,
        inferred_role: str,
        criticality: str,
        model_hint: str | None,
        firmware_hint: str | None,
        role_confidence: float,
    ) -> Asset:
        if (
            self.inferred_role == inferred_role
            and self.criticality == criticality
            and self.model_hint == model_hint
            and self.firmware_hint == firmware_hint
            and self.role_confidence == role_confidence
        ):
            return self
        return Asset(
            ip=self.ip,
            mac=self.mac,
            vendor=self.vendor,
            protocols=self.protocols,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            inferred_role=inferred_role,
            criticality=criticality,
            model_hint=model_hint,
            firmware_hint=firmware_hint,
            role_confidence=role_confidence,
        )
