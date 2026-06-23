"""Unit tests for Modbus TCP deep semantic parser."""

import struct

from cyberdragon_edge.models.semantic_event import ActionType
from cyberdragon_edge.parsers.modbus_parser import ModbusParser


def _modbus_mbap(trans_id: int, protocol_id: int, length: int, unit_id: int) -> bytes:
    return struct.pack(">HHHB", trans_id, protocol_id, length, unit_id)


def test_can_parse_valid_modbus():
    parser = ModbusParser()
    # MBAP(7) + FC 0x03 (1) + addr 0x0000 (2) + count 10 (2)
    mbap = _modbus_mbap(1, 0, 5, 1)
    pdu = struct.pack(">BHH", 0x03, 0x0000, 10)
    packet = mbap + pdu
    assert parser.can_parse(packet) is True


def test_can_parse_rejects_short():
    parser = ModbusParser()
    assert parser.can_parse(b"\x00" * 7) is False


def test_can_parse_rejects_wrong_protocol_id():
    parser = ModbusParser()
    mbap = _modbus_mbap(1, 1, 5, 1)  # protocol_id=1 (not Modbus)
    packet = mbap + b"\x03\x00\x00\x00\x0a"
    assert parser.can_parse(packet) is False


def test_read_coils_action_and_safety():
    parser = ModbusParser()
    mbap = _modbus_mbap(0, 0, 5, 1)
    packet = mbap + struct.pack(">BHH", 0x01, 0x0000, 16)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "MODBUS"
    assert event.function_code == 0x01
    assert event.action_type == ActionType.READ
    assert event.is_control is False
    assert event.safety_impact is False
    assert event.src_ip == "172.21.0.5"
    assert event.dst_ip == "172.21.0.10"


def test_read_holding_registers():
    parser = ModbusParser()
    mbap = _modbus_mbap(0, 0, 5, 1)
    packet = mbap + struct.pack(">BHH", 0x03, 0x0100, 8)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x03
    assert event.action_type == ActionType.READ
    assert event.is_control is False
    assert event.safety_impact is False
    assert event.object_reference == "0x0100"


def test_write_single_coil_control_and_safety():
    parser = ModbusParser()
    mbap = _modbus_mbap(0, 0, 5, 1)
    packet = mbap + struct.pack(">BHH", 0x05, 0x0020, 0xFF00)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x05
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    assert event.object_reference == "0x0020"


def test_write_single_register_control_and_safety():
    parser = ModbusParser()
    mbap = _modbus_mbap(0, 0, 5, 1)
    packet = mbap + struct.pack(">BHH", 0x06, 0x0000, 0x1234)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x06
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    assert event.object_reference == "0x0000"


def test_write_multiple_registers_control_and_safety():
    parser = ModbusParser()
    # Length: 1 (FC) + 2 (addr) + 2 (count) + 1 (byte count) + 4 (two regs)
    mbap = _modbus_mbap(0, 0, 10, 1)
    pdu = struct.pack(">BHHB", 0x10, 0x0000, 2, 4) + struct.pack(">HH", 0x1111, 0x2222)
    packet = mbap + pdu
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x10
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    assert event.object_reference == "0x0000"


def test_short_packet_returns_unknown_event():
    parser = ModbusParser()
    event = parser.parse(b"\x00" * 5, "10.0.0.1", "10.0.0.2")
    assert event.protocol == "MODBUS"
    assert event.function_code is None
    assert event.action_type is None
    assert event.is_control is False
    assert event.safety_impact is False
    assert event.raw_length == 5


def test_example_from_spec():
    parser = ModbusParser()
    mbap = _modbus_mbap(0, 0, 5, 1)
    packet = mbap + struct.pack(">BHH", 0x06, 0x0000, 0x1234)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "MODBUS"
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True


if __name__ == "__main__":
    import sys
    for name in dir():
        if name.startswith("test_"):
            func = globals()[name]
            if callable(func):
                try:
                    func()
                    print(f"  {name} OK")
                except Exception as e:
                    print(f"  {name} FAIL: {e}", file=sys.stderr)
                    sys.exit(1)
    print("All Modbus parser tests passed.")
