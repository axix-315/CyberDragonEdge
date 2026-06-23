"""Unit tests for OPC-UA lightweight semantic parser."""

from cyberdragon_edge.models.semantic_event import ActionType
from cyberdragon_edge.parsers.opcua_parser import OPCUAParser


def test_can_parse_hello():
    parser = OPCUAParser()
    packet = b"\x00\x00\x00\x00HEL\x00\x00\x00"
    assert parser.can_parse(packet) is True


def test_can_parse_write_request():
    parser = OPCUAParser()
    packet = b"\x00\x00WriteRequest\x00\x00\x00"
    assert parser.can_parse(packet) is True


def test_can_parse_rejects_short():
    parser = OPCUAParser()
    assert parser.can_parse(b"\x00\x00\x00") is False


def test_write_request_control_and_safety():
    parser = OPCUAParser()
    packet = b"OPN\x00\x00\x00\x00WriteRequest\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "OPC-UA"
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True


def test_read_request_action():
    parser = OPCUAParser()
    packet = b"\x00\x00\x00ReadRequest\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.action_type == ActionType.READ
    assert event.is_control is False
    assert event.safety_impact is False


def test_browse_action():
    parser = OPCUAParser()
    packet = b"\x00\x00\x00Browse\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.action_type == ActionType.READ
    assert event.is_control is False


def test_hello_session():
    parser = OPCUAParser()
    packet = b"HEL\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "OPC-UA"
    assert event.action_type == ActionType.SESSION
    assert event.is_control is False


def test_open_secure_channel_session():
    parser = OPCUAParser()
    packet = b"OPN\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.action_type == ActionType.SESSION


def test_security_none_sets_safety_impact_and_anonymous_access():
    parser = OPCUAParser()
    packet = b"\x00\x00\x00\x00SecurityMode.None\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.safety_impact is True
    assert event.anonymous_access is True


def test_message_type_hel():
    parser = OPCUAParser()
    packet = b"HEL\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.message_type == "HEL"


def test_message_type_opn():
    parser = OPCUAParser()
    packet = b"OPN\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.message_type == "OPN"


def test_assert_control_and_safety_for_write_request():
    parser = OPCUAParser()
    packet = b"\x00\x00WriteRequest\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.is_control is True
    assert event.safety_impact is True


def test_raw_length_preserved():
    parser = OPCUAParser()
    packet = b"HEL\x00\x00\x00\x00\x00\x00\x00"
    event = parser.parse(packet, "1.2.3.4", "5.6.7.8")
    assert event.raw_length == len(packet)
    assert event.src_ip == "1.2.3.4"
    assert event.dst_ip == "5.6.7.8"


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
    print("All OPC-UA parser tests passed.")
