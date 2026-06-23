from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Tuple

from edge.parsers.models import Protocol


@dataclass(slots=True, frozen=True)
class SessionKey:
    """5-tuple style key used for in-memory session tracking."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol

    def as_tuple(self) -> Tuple[str, str, int, int, str]:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol.value)


@dataclass(slots=True)
class SessionState:
    """Mutable state for an active session."""

    session_id: str
    key: SessionKey
    protocol_detail: str
    operation: str | None
    function_code: int | None
    register_addr: int | None
    packet_count: int
    byte_count: int
    first_seen: datetime
    last_seen: datetime
    flags: list[str] = field(default_factory=list)


@dataclass(slots=True, frozen=True)
class SessionSnapshot:
    """Immutable session view returned by the aggregator."""

    session_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    protocol_detail: str
    operation: str | None
    function_code: int | None
    register_addr: int | None
    packet_count: int
    byte_count: int
    first_seen: datetime
    last_seen: datetime
    duration_seconds: float
    flags: tuple[str, ...]
