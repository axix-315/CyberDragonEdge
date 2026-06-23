#!/usr/bin/env python3
"""
CyberDragon Edge — OT Deep Parsing Test Script
Is script ko chala kar check karein ke Modbus, DNP3 aur OPC-UA parsing sahi kaam kar rahi hai.

RUN KAISE KAREIN (project root se):
  cd /home/axtech/Documents/CyberDragon
  PYTHONPATH=. python cyberdragon_edge/run_ot_parsing_test.py

Agar "Sab tests pass" dikhe to OT deep parsing theek chal rahi hai.
"""

import struct
import sys

# Package root (cyberdragon_edge ka parent) PYTHONPATH pe hona chahiye
from cyberdragon_edge.models.semantic_event import ActionType
from cyberdragon_edge.parsers import ModbusParser, DNP3Parser, OPCUAParser


def test_modbus():
    print("\n--- Modbus TCP ---")
    parser = ModbusParser()
    # Write Single Register (0x06) — control + safety
    mbap = struct.pack(">HHHB", 0, 0, 5, 1)
    pdu = struct.pack(">BHH", 0x06, 0x0000, 0x1234)
    packet = mbap + pdu
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "MODBUS"
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    print("  Write Single Reg: OK (is_control=True, safety_impact=True)")
    # Read Holding (0x03) — read only
    pdu_read = struct.pack(">BHH", 0x03, 0x0100, 8)
    event2 = parser.parse(mbap + pdu_read, "10.0.0.1", "10.0.0.2")
    assert event2.action_type == ActionType.READ
    assert event2.is_control is False
    print("  Read Holding Reg: OK (is_control=False)")
    print("  Modbus: PASSED")


def test_dnp3():
    print("\n--- DNP3 TCP ---")
    parser = DNP3Parser()
    # DNP3 start bytes 0x05 0x64, FC 0x02 = WRITE
    packet = bytes([0x05, 0x64, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02])
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "DNP3"
    assert event.function_code == 0x02
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    print("  WRITE (0x02): OK (is_control=True, safety_impact=True)")
    # FC 0x01 = READ
    packet_read = bytes([0x05, 0x64, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01])
    event2 = parser.parse(packet_read, "10.0.0.1", "10.0.0.2")
    assert event2.action_type == ActionType.READ
    assert event2.is_control is False
    print("  READ (0x01): OK (is_control=False)")
    print("  DNP3: PASSED")


def test_opcua():
    print("\n--- OPC-UA ---")
    parser = OPCUAParser()
    # WriteRequest → WRITE, control, safety
    packet = b"OPN\x00\x00\x00\x00WriteRequest\x00\x00"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10")
    assert event.protocol == "OPC-UA"
    assert event.action_type == ActionType.WRITE
    assert event.is_control is True
    assert event.safety_impact is True
    print("  WriteRequest: OK (is_control=True, safety_impact=True)")
    # ReadRequest → READ
    packet_read = b"\x00\x00ReadRequest\x00\x00\x00\x00\x00"
    event2 = parser.parse(packet_read, "10.0.0.1", "10.0.0.2")
    assert event2.action_type == ActionType.READ
    assert event2.is_control is False
    print("  ReadRequest: OK (is_control=False)")
    print("  OPC-UA: PASSED")


def main():
    print("=" * 50)
    print("CyberDragon Edge — OT Deep Parsing Test")
    print("=" * 50)
    try:
        test_modbus()
        test_dnp3()
        test_opcua()
        print("\n" + "=" * 50)
        print("Sab tests pass — OT deep parsing theek chal rahi hai.")
        print("=" * 50)
        return 0
    except AssertionError as e:
        print(f"\nFAIL: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
