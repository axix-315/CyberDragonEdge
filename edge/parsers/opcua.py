"""OPC-UA parser with integrated cyberdragon_edge deep semantic parsing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from edge.capture.interfaces import PacketMetadata

from .interfaces import PacketParser
from .models import OpcUaEvent, OpcUaMessageType, Protocol

OPCUA_TCP_PORT: Final[int] = 4840
OPCUA_MIN_HEADER_LENGTH: Final[int] = 8
OPCUA_HEL_HEADER: Final[bytes] = b"HELF"
OPCUA_ACK_HEADER: Final[bytes] = b"ACKF"

try:
    from cyberdragon_edge.parsers.opcua_parser import OPCUAParser as CdeOpcuaParser
    _CDE_OPCUA_AVAILABLE = True
except ImportError:
    _CDE_OPCUA_AVAILABLE = False


def _shallow_parse(packet: PacketMetadata) -> OpcUaEvent | None:
    """Fallback: parse only HEL/ACK when cyberdragon_edge is not available."""
    if packet.ip_protocol != "TCP":
        return None
    if packet.src_port != OPCUA_TCP_PORT and packet.dst_port != OPCUA_TCP_PORT:
        return None

    payload = packet.raw_bytes
    if len(payload) < OPCUA_MIN_HEADER_LENGTH:
        return None

    header = payload[:4]
    if header == OPCUA_HEL_HEADER:
        message_type: OpcUaMessageType = "HEL"
    elif header == OPCUA_ACK_HEADER:
        message_type = "ACK"
    else:
        return None

    return OpcUaEvent(
        timestamp=packet.timestamp,
        src_ip=packet.src_ip,
        src_port=packet.src_port,
        dst_ip=packet.dst_ip,
        dst_port=packet.dst_port,
        protocol=Protocol.OPCUA,
        message_type=message_type,
        action_type="SESSION",
        is_control=False,
        safety_impact=False,
        anonymous_access=False,
    )


def _deep_parse(packet: PacketMetadata) -> OpcUaEvent | None:
    """Use cyberdragon_edge for Write/Read/OPN/MSG/CLO and metadata."""
    if not _CDE_OPCUA_AVAILABLE:
        return None
    if packet.ip_protocol != "TCP":
        return None
    if packet.src_port != OPCUA_TCP_PORT and packet.dst_port != OPCUA_TCP_PORT:
        return None

    payload = packet.raw_bytes
    parser = CdeOpcuaParser()
    if not parser.can_parse(payload):
        return None

    ev = parser.parse(payload, packet.src_ip, packet.dst_ip)

    action_type: str | None = None
    if ev.action_type is not None:
        action_type = ev.action_type.value

    msg_type: OpcUaMessageType | None = None
    if ev.message_type and ev.message_type in ("HEL", "ACK", "OPN", "MSG", "CLO"):
        msg_type = ev.message_type

    return OpcUaEvent(
        timestamp=packet.timestamp,
        src_ip=packet.src_ip,
        src_port=packet.src_port,
        dst_ip=packet.dst_ip,
        dst_port=packet.dst_port,
        protocol=Protocol.OPCUA,
        message_type=msg_type,
        action_type=action_type,
        is_control=ev.is_control,
        safety_impact=ev.safety_impact,
        anonymous_access=getattr(ev, "anonymous_access", False),
    )


@dataclass(slots=True)
class OpcUaTcpParser(PacketParser):
    """
    OPC-UA/TCP parser integrating cyberdragon_edge deep semantic parsing.

    When cyberdragon_edge is available: detects HEL/ACK/OPN/MSG/CLO, Write/Read
    requests, SecurityMode None (anonymous_access). Falls back to shallow HEL/ACK
    detection when cyberdragon_edge is not installed.
    """

    def parse(self, packet: PacketMetadata) -> OpcUaEvent | None:
        if packet.ip_protocol != "TCP":
            return None
        if packet.src_port != OPCUA_TCP_PORT and packet.dst_port != OPCUA_TCP_PORT:
            return None

        if _CDE_OPCUA_AVAILABLE:
            ev = _deep_parse(packet)
        else:
            ev = _shallow_parse(packet)
        return ev
