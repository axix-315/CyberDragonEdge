"""HTTP/HTTPS metadata parser — HTTP_REQUEST, HTTPS SNI only; no decryption, no DPI."""

import struct
from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external

HTTP_PORT = 80
HTTPS_PORT = 443
TLS_RECORD_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
SNI_EXTENSION_TYPE = 0x0000
SNI_HOST_NAME = 0
# Trusted SNI list (example); replace with config later
_TRUSTED_SNI = frozenset(("localhost", "*.local", "*.internal"))


def _extract_sni_from_client_hello(payload: bytes) -> str | None:
    """Extract SNI hostname from TLS ClientHello. No decryption."""
    if len(payload) < 5:
        return None
    if payload[0] != TLS_RECORD_HANDSHAKE:
        return None
    rec_len = struct.unpack(">H", payload[3:5])[0]
    pos = 5
    if pos + 4 > len(payload):
        return None
    if payload[pos] != TLS_HANDSHAKE_CLIENT_HELLO:
        return None
    pos += 1
    hs_len = struct.unpack(">I", b"\x00" + payload[pos : pos + 3])[0]
    pos += 3
    pos += 2 + 32  # version, random
    if pos >= len(payload):
        return None
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return None
    cs_len = struct.unpack(">H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos >= len(payload):
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None
    ext_len = struct.unpack(">H", payload[pos : pos + 2])[0]
    pos += 2
    end_ext = pos + ext_len
    while pos + 4 <= end_ext:
        ext_type = struct.unpack(">H", payload[pos : pos + 2])[0]
        ext_len2 = struct.unpack(">H", payload[pos + 2 : pos + 4])[0]
        pos += 4
        if ext_type == SNI_EXTENSION_TYPE and ext_len2 >= 5:
            list_len = struct.unpack(">H", payload[pos : pos + 2])[0]
            if payload[pos + 2] == SNI_HOST_NAME:
                hn_len = struct.unpack(">H", payload[pos + 3 : pos + 5])[0]
                if 0 < hn_len <= list_len - 3 and pos + 5 + hn_len <= len(payload):
                    try:
                        return payload[pos + 5 : pos + 5 + hn_len].decode("ascii")
                    except Exception:
                        pass
        pos += ext_len2
    return None


def _is_http_request(payload: bytes) -> bool:
    """Heuristic: starts with GET/POST/PUT/HEAD/DELETE etc."""
    if len(payload) < 4:
        return False
    m = payload[:4].upper()
    return (
        m.startswith(b"GET ")
        or m.startswith(b"POST")
        or m.startswith(b"PUT ")
        or m.startswith(b"HEAD")
        or m.startswith(b"DELE")
        or m.startswith(b"PATC")
        or m.startswith(b"OPTI")
    )


def _has_websocket_upgrade(payload: bytes) -> bool:
    """Detect Upgrade: websocket in first 1KB."""
    chunk = payload[:1024]
    return b"upgrade: websocket" in chunk.lower() or b"upgrade:websocket" in chunk.lower()


def _telemetry_post_hint(payload: bytes) -> bool:
    """Heuristic: POST with small body, repeated telemetry candidate."""
    if not payload.upper().startswith(b"POST "):
        return False
    cl = None
    for line in payload[:1024].split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            try:
                cl = int(line.split(b":", 1)[1].strip())
                break
            except Exception:
                pass
    return cl is not None and 0 <= cl <= 2048


class HTTPParser(BaseMetadataParser):
    """HTTP_REQUEST / HTTPS_SNI / TELEMETRY_POST / WEBSOCKET_UPGRADE; no decryption."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        if dst_port not in (HTTP_PORT, HTTPS_PORT) or len(packet) < 5:
            return False
        if dst_port == HTTP_PORT:
            return _is_http_request(packet) or _has_websocket_upgrade(packet)
        if dst_port == HTTPS_PORT:
            return packet[0] == TLS_RECORD_HANDSHAKE
        return False

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        action = "HTTP_REQUEST"
        user_hint = None
        domain = MetadataDomain.IT
        ext = is_external(dst_ip)

        if dst_port == HTTPS_PORT:
            sni = _extract_sni_from_client_hello(packet)
            if sni:
                action = "HTTPS_SNI"
                user_hint = sni
                if sni not in _TRUSTED_SNI and not any(
                    s.startswith("*") and sni.endswith(s[2:]) for s in _TRUSTED_SNI
                ):
                    ext = True
        elif dst_port == HTTP_PORT:
            if _has_websocket_upgrade(packet):
                action = "WEBSOCKET_UPGRADE"
            elif _telemetry_post_hint(packet):
                action = "TELEMETRY_POST"
                domain = MetadataDomain.IIOT
            else:
                action = "HTTP_REQUEST"

        return MetadataEvent(
            protocol="HTTPS" if dst_port == HTTPS_PORT else "HTTP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action=action,
            user_hint=user_hint,
            domain=domain,
            external_exposure=ext,
            raw_length=raw_len,
        )
