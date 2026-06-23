from __future__ import annotations

from dataclasses import dataclass

from .loader import ZoneConfig
from .models import ZoneDecision, ZoneFlow


@dataclass(slots=True)
class ZonePolicyEngine:
    config: ZoneConfig

    def evaluate(self, source_zone: str, destination_zone: str) -> ZoneDecision:
        if source_zone == destination_zone:
            return ZoneDecision(
                source_zone=source_zone,
                destination_zone=destination_zone,
                is_allowed=True,
                is_blocked=False,
                violation=False,
                reason="same_zone",
            )

        flow = ZoneFlow(source_zone, destination_zone)
        if flow in self.config.blocked_flows:
            return ZoneDecision(
                source_zone=source_zone,
                destination_zone=destination_zone,
                is_allowed=False,
                is_blocked=True,
                violation=True,
                reason="blocked_flow",
            )

        if flow in self.config.allowed_flows:
            return ZoneDecision(
                source_zone=source_zone,
                destination_zone=destination_zone,
                is_allowed=True,
                is_blocked=False,
                violation=False,
                reason="allowed_flow",
            )

        return ZoneDecision(
            source_zone=source_zone,
            destination_zone=destination_zone,
            is_allowed=False,
            is_blocked=False,
            violation=True,
            reason="unauthorized_flow",
        )
