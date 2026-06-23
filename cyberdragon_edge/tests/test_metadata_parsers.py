"""Unit tests for IT & IIoT metadata parsers."""

import struct

from cyberdragon_edge.models.metadata_event import MetadataDomain
from cyberdragon_edge.metadata_parsers import (
    RDPParser,
    SSHParser,
    SMBParser,
    DNSParser,
    NTPParser,
    HTTPParser,
    MQTTParser,
    AMQPParser,
    LDAPParser,
)


# ---- RDP ----
def test_rdp_session_detection():
    parser = RDPParser()
    packet = b"\x00" * 10
    assert parser.can_parse(packet, 3389) is True
    event = parser.parse(packet, "192.168.1.50", "172.21.0.10", 54321, 3389)
    assert event.protocol == "RDP"
    assert event.action == "SESSION_START"
    assert event.domain == MetadataDomain.IT
    assert event.dst_port == 3389


def test_rdp_user_hint_domain():
    parser = RDPParser()
    packet = b"\x00" * 4
    event = parser.parse(packet, "192.168.1.50", "172.21.0.10", 40000, 3389)
    assert event.user_hint == "domain_user"


# ---- SSH ----
def test_ssh_banner_detection():
    parser = SSHParser()
    packet = b"SSH-2.0-OpenSSH_8.2p1\r\n"
    assert parser.can_parse(packet, 22) is True
    event = parser.parse(packet, "10.0.0.1", "10.0.0.2", 50000, 22)
    assert event.protocol == "SSH"
    assert event.action == "SESSION_START"
    assert "OpenSSH" in (event.user_hint or "")


def test_ssh_rejects_non_banner():
    parser = SSHParser()
    assert parser.can_parse(b"GET /", 22) is False


# ---- SMB ----
def test_smb_header_detection():
    parser = SMBParser()
    packet = bytes((0xFF, 0x53, 0x4D, 0x42)) + b"\x00" * 10
    assert parser.can_parse(packet, 445) is True
    event = parser.parse(packet, "192.168.1.1", "172.21.0.5", 12345, 445)
    assert event.protocol == "SMB"
    assert event.action == "FILE_TRANSFER_ATTEMPT"
    assert event.domain == MetadataDomain.IT


# ---- DNS ----
def test_dns_query_extraction():
    parser = DNSParser()
    # Minimal DNS query: header (12) + label "test" (1+4) + null + QTYPE (2) + QCLASS (2)
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"\x04test\x00"
    qtype_qclass = struct.pack(">HH", 1, 1)  # A, IN
    packet = header + qname + qtype_qclass
    assert parser.can_parse(packet, 53) is True
    event = parser.parse(packet, "172.21.0.5", "8.8.8.8", 40000, 53)
    assert event.protocol == "DNS"
    assert event.action == "DNS_QUERY"
    assert event.user_hint is not None
    assert event.external_exposure is True


# ---- NTP ----
def test_ntp_time_sync():
    parser = NTPParser()
    packet = b"\x1b" + b"\x00" * 47
    assert parser.can_parse(packet, 123) is True
    event = parser.parse(packet, "172.21.0.1", "192.168.1.1", 50000, 123)
    assert event.protocol == "NTP"
    assert event.action == "TIME_SYNC"


# ---- HTTP / HTTPS ----
def test_http_request():
    parser = HTTPParser()
    packet = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    assert parser.can_parse(packet, 80) is True
    event = parser.parse(packet, "10.0.0.1", "10.0.0.2", 40000, 80)
    assert event.protocol == "HTTP"
    assert event.action == "HTTP_REQUEST"


def test_https_sni_extraction():
    parser = HTTPParser()
    # Build minimal TLS ClientHello with SNI "example.com"
    # Record: type=0x16, version=0x0301, length
    # Handshake: type=0x01, length(3), version, random(32), session_id_len, [sid],
    #   cipher_suites_len(2), cipher_suites, comp_len, comp, ext_len(2), extensions
    hostname = b"example.com"
    sni_list_len = 1 + 2 + len(hostname)  # type(1) + hostname_len(2) + hostname
    sni_ext_data = struct.pack(">H", sni_list_len) + bytes([0]) + struct.pack(">H", len(hostname)) + hostname
    sni_ext_len = len(sni_ext_data)
    ext_total = 4 + sni_ext_len  # type(2) + len(2) + data
    ext_len = ext_total
    comp_len = 1
    comp = b"\x00"
    cs_len = 2
    cs = b"\x00\x2f"
    sid_len = 0
    hs_body = (
        b"\x03\x03" + b"\x00" * 32
        + bytes([sid_len])
        + struct.pack(">H", cs_len) + cs
        + bytes([comp_len]) + comp
        + struct.pack(">H", ext_len)
        + struct.pack(">H", 0x0000) + struct.pack(">H", sni_ext_len) + sni_ext_data
    )
    rec_len = 1 + 3 + len(hs_body)
    payload = (
        bytes([0x16, 0x03, 0x01])
        + struct.pack(">H", rec_len)
        + bytes([0x01])
        + struct.pack(">I", len(hs_body))[1:]
        + hs_body
    )
    assert parser.can_parse(payload, 443) is True
    event = parser.parse(payload, "10.0.0.1", "93.184.216.34", 40000, 443)
    assert event.protocol == "HTTPS"
    assert event.action == "HTTPS_SNI"
    assert event.user_hint == "example.com"
    assert event.external_exposure is True


def test_websocket_upgrade():
    parser = HTTPParser()
    packet = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n"
    assert parser.can_parse(packet, 80) is True
    event = parser.parse(packet, "10.0.0.1", "10.0.0.2", 40000, 80)
    assert event.action == "WEBSOCKET_UPGRADE"


# ---- MQTT ----
def test_mqtt_connect_classification():
    parser = MQTTParser()
    packet = bytes([0x10]) + b"\x00\x20"  # CONNECT, remaining length
    assert parser.can_parse(packet, 1883) is True
    event = parser.parse(packet, "172.21.0.5", "8.8.8.8", 40000, 1883)
    assert event.protocol == "MQTT"
    assert event.action == "CONNECT"
    assert event.external_exposure is True
    assert event.domain == MetadataDomain.IIOT


def test_mqtt_publish_classification():
    parser = MQTTParser()
    packet = bytes([0x30]) + b"\x00\x10"
    event = parser.parse(packet, "172.21.0.5", "172.21.0.10", 40000, 1883)
    assert event.protocol == "MQTT"
    assert event.action == "TELEMETRY_PUBLISH"


def test_mqtt_subscribe_classification():
    parser = MQTTParser()
    packet = bytes([0x82]) + b"\x00\x05"
    event = parser.parse(packet, "172.21.0.5", "10.10.0.1", 40000, 8883)
    assert event.protocol == "MQTT"
    assert event.action == "SUBSCRIBE"


# ---- AMQP ----
def test_amqp_connect():
    parser = AMQPParser()
    packet = b"AMQP\x00\x01\x00\x00"
    assert parser.can_parse(packet, 5672) is True
    event = parser.parse(packet, "10.0.0.1", "10.0.0.2", 40000, 5672)
    assert event.protocol == "AMQP"
    assert event.action == "AMQP_CONNECT"
    assert event.domain == MetadataDomain.CLOUD


# ---- LDAP ----
def test_ldap_bind_detection():
    parser = LDAPParser()
    # LDAP: SEQUENCE { messageID, bindRequest(0x60) ... }
    packet = bytes([0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00])
    assert parser.can_parse(packet, 389) is True
    event = parser.parse(packet, "192.168.1.1", "172.21.0.10", 50000, 389)
    assert event.protocol == "LDAP"
    assert event.action == "LDAP_BIND"
    assert event.domain == MetadataDomain.IT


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
    print("All metadata parser tests passed.")
