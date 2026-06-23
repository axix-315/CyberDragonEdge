from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_network
from pathlib import Path

import yaml
from .models import ZoneFlow


@dataclass(slots=True, frozen=True)
class ZoneConfig:
    zone_cidrs: dict[str, tuple[str, ...]]
    trust_levels: dict[str, int]
    criticality: dict[str, str]
    allowed_flows: tuple[ZoneFlow, ...] = field(default_factory=tuple)
    blocked_flows: tuple[ZoneFlow, ...] = field(default_factory=tuple)


def default_zone_config() -> ZoneConfig:
    return ZoneConfig(
        zone_cidrs={
            "OT_CORE": ("172.21.0.0/24",),
            "OT_DMZ": ("172.21.1.0/24",),
            "IT_CORP": ("192.168.1.0/24",),
            "IOT": ("10.10.0.0/24",),
        },
        trust_levels={
            "OT_CORE": 1,
            "OT_DMZ": 2,
            "IT_CORP": 3,
            "IOT": 4,
            "UNKNOWN": 5,
        },
        criticality={
            "OT_CORE": "CRITICAL",
            "OT_DMZ": "HIGH",
            "IT_CORP": "MEDIUM",
            "IOT": "MEDIUM",
            "UNKNOWN": "LOW",
        },
        allowed_flows=(
            ZoneFlow("OT_DMZ", "OT_CORE"),
            ZoneFlow("IT_CORP", "OT_DMZ"),
        ),
        blocked_flows=(
            ZoneFlow("IT_CORP", "OT_CORE"),
            ZoneFlow("IOT", "OT_CORE"),
        ),
    )


def load_zone_config(path: Path) -> ZoneConfig:
    if not path.exists():
        return default_zone_config()

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    zones_raw = raw.get("zones", {})
    allowed_raw = raw.get("allowed_flows", [])
    blocked_raw = raw.get("blocked_flows", [])

    zone_cidrs: dict[str, tuple[str, ...]] = {}
    trust_levels: dict[str, int] = {"UNKNOWN": 5}
    criticality: dict[str, str] = {"UNKNOWN": "LOW"}

    for zone_name, zone_info in zones_raw.items():
        if not isinstance(zone_info, dict):
            continue
        zone_cidrs[str(zone_name)] = tuple(str(c) for c in zone_info.get("cidrs", []))
        trust_levels[str(zone_name)] = int(zone_info.get("trust_level", 5))
        criticality[str(zone_name)] = str(zone_info.get("criticality", "LOW"))

    config = ZoneConfig(
        zone_cidrs=zone_cidrs or default_zone_config().zone_cidrs,
        trust_levels=trust_levels if len(trust_levels) > 1 else default_zone_config().trust_levels,
        criticality=criticality if len(criticality) > 1 else default_zone_config().criticality,
        allowed_flows=tuple(
            ZoneFlow(str(item.get("from", "")), str(item.get("to", "")))
            for item in allowed_raw
            if isinstance(item, dict)
        ),
        blocked_flows=tuple(
            ZoneFlow(str(item.get("from", "")), str(item.get("to", "")))
            for item in blocked_raw
            if isinstance(item, dict)
        ),
    )
    validate_zone_config(config)
    return config


def validate_zone_config(config: ZoneConfig) -> None:
    for cidrs in config.zone_cidrs.values():
        for cidr in cidrs:
            ip_network(cidr, strict=False)
