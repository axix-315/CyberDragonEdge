from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from edge.capture.interfaces import PacketMetadata

from .interfaces import PacketParser
from .models import GenericIcsEvent, Protocol

_PORT_PROTOCOLS: Final[dict[int, Protocol]] = {
    44818: Protocol.ETHERNET_IP,
    2404: Protocol.IEC104,
    102: Protocol.S7,
    47808: Protocol.BACNET,
    34964: Protocol.PROFINET,
}


@dataclass(slots=True)
class PortSignatureParser(PacketParser):
    target_protocol: Protocol
    ports: tuple[int, ...]

    def parse(self, packet: PacketMetadata) -> GenericIcsEvent | None:
        if packet.ip_protocol not in {"TCP", "UDP"}:
            return None
        if packet.src_port not in self.ports and packet.dst_port not in self.ports:
            return None
        message_type = packet.raw_bytes[:4].hex() if packet.raw_bytes else None
        return GenericIcsEvent(
            timestamp=packet.timestamp,
            src_ip=packet.src_ip,
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_port=packet.dst_port,
            protocol=self.target_protocol,
            message_type=message_type,
            action_type="OBSERVED",
        )


def create_expansion_parsers() -> list[PacketParser]:
    parsers: list[PacketParser] = []
    for port, protocol in _PORT_PROTOCOLS.items():
        parsers.append(PortSignatureParser(target_protocol=protocol, ports=(port,)))
    return parsers
