from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence, runtime_checkable

from edge.capture.interfaces import PacketMetadata, PacketSink

from .models import ProtocolEvent


@runtime_checkable
class ProtocolEventSink(Protocol):
    """Consumer of structured protocol events."""

    def handle_event(self, event: ProtocolEvent) -> None:
        """Handle a single parsed protocol event."""


@runtime_checkable
class PacketParser(Protocol):
    """Parser for a specific protocol over PacketMetadata."""

    def parse(self, packet: PacketMetadata) -> ProtocolEvent | None:
        """
        Attempt to parse a packet into a protocol event.

        Returns None when the packet is not recognized for
        this parser or parsing is not possible.
        """


@dataclass(slots=True)
class ParsingPacketSink(PacketSink):
    """
    Adapter from raw packet metadata to structured protocol events.

    This implements the capture layer's PacketSink interface and
    dispatches to one or more protocol parsers. The first parser
    that successfully recognizes a packet produces an event.
    """

    parsers: Sequence[PacketParser]
    event_sink: ProtocolEventSink

    def handle_packet(self, packet: PacketMetadata) -> None:
        for parser in self.parsers:
            try:
                event = parser.parse(packet)
            except Exception:
                # Fail closed: drop packets that cannot be parsed safely.
                continue
            if event is not None:
                self.event_sink.handle_event(event)
                break

