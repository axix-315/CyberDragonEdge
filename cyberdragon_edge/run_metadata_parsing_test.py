#!/usr/bin/env python3
"""
Quick test of IT/IIoT metadata parsers without running the full Edge app.
Run: PYTHONPATH=. python cyberdragon_edge/run_metadata_parsing_test.py
"""

import struct
import sys

from cyberdragon_edge.metadata_parsers import create_default_dispatcher
from cyberdragon_edge.models.metadata_event import MetadataDomain


def main():
    dispatcher = create_default_dispatcher()
    tests = []

    # RDP
    pkt = b"\x00" * 8
    ev = dispatcher.parse(pkt, "192.168.1.50", "172.21.0.10", 54321, 3389)
    tests.append(("RDP", ev and ev.protocol == "RDP" and ev.action == "SESSION_START"))

    # SSH banner
    pkt = b"SSH-2.0-OpenSSH_8.2\r\n"
    ev = dispatcher.parse(pkt, "10.0.0.1", "10.0.0.2", 50000, 22)
    tests.append(("SSH", ev and ev.protocol == "SSH" and "OpenSSH" in (ev.user_hint or "")))

    # SMB
    pkt = bytes((0xFF, 0x53, 0x4D, 0x42)) + b"\x00" * 4
    ev = dispatcher.parse(pkt, "192.168.1.1", "172.21.0.5", 12345, 445)
    tests.append(("SMB", ev and ev.protocol == "SMB" and ev.action == "FILE_TRANSFER_ATTEMPT"))

    # DNS
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    pkt = header + b"\x04test\x00" + struct.pack(">HH", 1, 1)
    ev = dispatcher.parse(pkt, "172.21.0.5", "8.8.8.8", 40000, 53)
    tests.append(("DNS", ev and ev.protocol == "DNS" and ev.external_exposure is True))

    # MQTT CONNECT
    pkt = bytes([0x10, 0x00, 0x04])
    ev = dispatcher.parse(pkt, "172.21.0.5", "8.8.8.8", 40000, 1883)
    tests.append(("MQTT", ev and ev.protocol == "MQTT" and ev.external_exposure is True))

    # HTTP
    pkt = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    ev = dispatcher.parse(pkt, "10.0.0.1", "10.0.0.2", 40000, 80)
    tests.append(("HTTP", ev and ev.protocol == "HTTP" and ev.action == "HTTP_REQUEST"))

    # AMQP
    pkt = b"AMQP\x00\x01\x00\x00"
    ev = dispatcher.parse(pkt, "10.0.0.1", "10.0.0.2", 40000, 5672)
    tests.append(("AMQP", ev and ev.protocol == "AMQP" and ev.domain == MetadataDomain.CLOUD))

    print("Metadata parsers quick test:")
    ok = 0
    for name, passed in tests:
        status = "OK" if passed else "FAIL"
        print(f"  {name}: {status}")
        if passed:
            ok += 1
    print(f"\n{ok}/{len(tests)} passed.")
    return 0 if ok == len(tests) else 1


if __name__ == "__main__":
    sys.exit(main())
