from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from .loader import ZoneConfig
from .models import Zone


@dataclass(slots=True)
class ZoneMapper:
    config: ZoneConfig
    _compiled: dict[str, tuple[object, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._compiled = {
            zone_name: tuple(ip_network(cidr, strict=False) for cidr in cidrs)
            for zone_name, cidrs in self.config.zone_cidrs.items()
        }

    def resolve_zone(self, ip: str) -> Zone:
        addr = ip_address(ip)
        for zone_name, networks in self._compiled.items():
            if any(addr in network for network in networks):
                return Zone(
                    name=zone_name,
                    trust_level=self.config.trust_levels.get(zone_name, 5),
                    criticality=self.config.criticality.get(zone_name, "LOW"),
                )
        return Zone(
            name="UNKNOWN",
            trust_level=self.config.trust_levels.get("UNKNOWN", 5),
            criticality=self.config.criticality.get("UNKNOWN", "LOW"),
        )
