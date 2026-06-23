from __future__ import annotations

from datetime import datetime, timezone

from edge.capture.interfaces import PacketMetadata
from edge.parsers.models import Protocol
from edge.parsers.opcua import OPCUA_TCP_PORT, OpcUaTcpParser


def _build_packet(payload: bytes, src_port: int, dst_port: int) -> PacketMetadata:
    return PacketMetadata(
        timestamp=datetime.now(timezone.utc),
        src_ip="172.16.0.10",
        src_port=src_port,
        dst_ip="172.16.0.20",
        dst_port=dst_port,
        ip_protocol="TCP",
        raw_bytes=payload,
    )


def test_opcua_parser_ignores_non_opcua_ports() -> None:
    parser = OpcUaTcpParser()
    payload = b"HELF" + b"\x1C\x00\x00\x00"
    packet = _build_packet(payload=payload, src_port=80, dst_port=8080)

    event = parser.parse(packet)

    assert event is None


def test_opcua_parser_detects_hello_message() -> None:
    parser = OpcUaTcpParser()
    payload = b"HELF" + b"\x1C\x00\x00\x00"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=OPCUA_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.protocol is Protocol.OPCUA
    assert event.message_type == "HEL"
    assert event.src_ip == "172.16.0.10"
    assert event.dst_ip == "172.16.0.20"


def test_opcua_parser_detects_ack_message() -> None:
    parser = OpcUaTcpParser()
    payload = b"ACKF" + b"\x1C\x00\x00\x00"
    packet = _build_packet(payload=payload, src_port=OPCUA_TCP_PORT, dst_port=12345)

    event = parser.parse(packet)

    assert event is not None
    assert event.protocol is Protocol.OPCUA
    assert event.message_type == "ACK"

