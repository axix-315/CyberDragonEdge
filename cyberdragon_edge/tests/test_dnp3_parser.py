"""Unit tests for DNP3 TCP deep semantic parser."""

from cyberdragon_edge.models.semantic_event import ActionType
from cyberdragon_edge.parsers.dnp3_parser import DNP3Parser, DNP3_START_BYTES


def _dnp3_packet_with_fc(function_code: int, min_len: int = 12) -> bytes:
    """Build minimal DNP3-like packet with given FC at offset 8 (first app byte)."""
    payload = bytearray(min_len)
    payload[0:2] = DNP3_START_BYTES
    payload[2] = min_len - 2
    payload[3] = 0x00
    payload[8] = function_code
    return bytes(payload)


def test_can_parse_valid_dnp3():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x01)
    assert parser.can_parse(packet) is True


def test_can_parse_rejects_short():
    parser = DNP3Parser()
    assert parser.can_parse(b"\x05\x64") is False
    assert parser.can_parse(b"\x05\x64\x00") is False


def test_can_parse_rejects_wrong_start():
    parser = DNP3Parser()
    assert parser.can_parse(b"\x06\x64\x0a\x00\x00\x00\x00\x00\x01") is False


def test_read_function_code_and_safety():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x01)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "DNP3"
    assert event.function_code == 0x01
    assert event.action_type == ActionType.READ
    assert event.is_control is False
    assert event.safety_impact is False


def test_write_control_and_safety():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x02)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x02
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True


def test_direct_operate_control_and_safety():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x05)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x05
    assert event.action_type == ActionType.OPERATE
    assert event.is_control is True
    assert event.safety_impact is True


def test_cold_restart_control_and_safety():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x0D)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.function_code == 0x0D
    assert event.action_type == ActionType.CONFIG
    assert event.is_control is True
    assert event.safety_impact is True


def test_unknown_fc_returns_no_control():
    parser = DNP3Parser()
    # Packet with no known FC in first 20 bytes
    packet = _dnp3_packet_with_fc(0x12)  # 0x12 not in FC table
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "DNP3"
    assert event.action_type is None
    assert event.is_control is False
    assert event.safety_impact is False


def test_invalid_start_bytes_returns_unknown_event():
    parser = DNP3Parser()
    packet = b"\x00\x00\x0a\x00\x00\x00\x00\x00\x02"
    event = parser.parse(packet, "10.0.0.1", "10.0.0.2")
    assert event.protocol == "DNP3"
    assert event.function_code is None
    assert event.is_control is False
    assert event.safety_impact is False
    assert event.raw_length == len(packet)


def test_assert_control_and_safety_for_write():
    parser = DNP3Parser()
    packet = _dnp3_packet_with_fc(0x02)
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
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
    print("All DNP3 parser tests passed.")
