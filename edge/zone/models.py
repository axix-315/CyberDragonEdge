from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class Zone:
    name: str
    trust_level: int
    criticality: str


@dataclass(slots=True, frozen=True)
class ZoneFlow:
    source_zone: str
    destination_zone: str


@dataclass(slots=True, frozen=True)
class ZoneDecision:
    source_zone: str
    destination_zone: str
    is_allowed: bool
    is_blocked: bool
    violation: bool
    reason: str


@dataclass(slots=True, frozen=True)
class ZoneContext:
    source_zone: str
    destination_zone: str
    decision: ZoneDecision
