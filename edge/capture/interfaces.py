from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable


@dataclass(slots=True, frozen=True)
class PacketMetadata:
    """
    Minimal packet metadata emitted by the capture layer.

    This is intentionally protocol-agnostic. Protocol-specific
    parsing happens in the parsers layer.
    """

    timestamp: datetime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ip_protocol: str
    raw_bytes: bytes


@runtime_checkable
class PacketSink(Protocol):
    """Consumer of captured packet metadata."""

    def handle_packet(self, packet: PacketMetadata) -> None:
        """Handle a single captured packet."""


@runtime_checkable
class PacketCaptureService(Protocol):
    """
    Abstract interface for passive packet capture.

    Implementations must never transmit or inject packets.
    """

    def start(self) -> None:
        """
        Start passive capture on the configured interface.

        This call may block depending on the implementation.
        """

    def stop(self) -> None:
        """Stop packet capture and release resources."""
