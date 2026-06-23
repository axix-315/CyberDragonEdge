from __future__ import annotations

from datetime import datetime, timezone

from edge.capture.interfaces import PacketMetadata
from edge.parsers.modbus import MODBUS_TCP_PORT, ModbusTcpParser
from edge.parsers.models import Protocol


def _build_packet(payload: bytes, src_port: int, dst_port: int) -> PacketMetadata:
    return PacketMetadata(
        timestamp=datetime.now(timezone.utc),
        src_ip="192.168.1.10",
        src_port=src_port,
        dst_ip="192.168.1.20",
        dst_port=dst_port,
        ip_protocol="TCP",
        raw_bytes=payload,
    )


def test_modbus_parser_ignores_non_modbus_ports() -> None:
    parser = ModbusTcpParser()
    payload = b"\x00" * 12
    packet = _build_packet(payload=payload, src_port=80, dst_port=8080)

    event = parser.parse(packet)

    assert event is None


def test_modbus_parser_extracts_function_code() -> None:
    parser = ModbusTcpParser()
    # Transaction id: 0x0001, protocol id: 0x0000, length: 0x0006,
    # unit id: 0x11, function code: 0x03 (Read Holding Registers).
    payload = b"\x00\x01\x00\x00\x00\x06\x11\x03"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=MODBUS_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.protocol is Protocol.MODBUS
    assert event.function_code == 3
    assert event.src_ip == "192.168.1.10"
    assert event.dst_ip == "192.168.1.20"


def test_modbus_parser_extracts_modbus_style_register() -> None:
    parser = ModbusTcpParser()
    # FC 0x03 Read Holding Registers, start addr 0 → 40001
    payload = b"\x00\x01\x00\x00\x00\x06\x11\x03\x00\x00\x00\x0A"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=MODBUS_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.object_reference == "40001"
    assert event.action_type == "READ"


def test_modbus_parser_extracts_exception_code() -> None:
    parser = ModbusTcpParser()
    # Exception response: FC 0x83 (0x03|0x80), exception code 0x02 (Illegal Data Address)
    payload = b"\x00\x01\x00\x00\x00\x03\x11\x83\x02"
    packet = _build_packet(payload=payload, src_port=12345, dst_port=MODBUS_TCP_PORT)

    event = parser.parse(packet)

    assert event is not None
    assert event.function_code == 0x83
    assert event.exception_code == 0x02
