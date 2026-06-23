"""LDAP metadata parser — port 389, bind request detection (lightweight ASN.1), no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external

LDAP_PORT = 389
# LDAP bind request: SEQUENCE, tag 0x60 (APPLICATION 0) for bindRequest
# Minimal: at least 2 bytes for tag + length
MIN_LEN = 10


def _looks_like_ldap_bind(payload: bytes) -> bool:
    """Heuristic: LDAP message starts with 0x30 (SEQUENCE), content contains bindRequest 0x60."""
    if len(payload) < 8:
        return False
    i = 0
    if payload[i] != 0x30:  # SEQUENCE
        return False
    i += 1
    if i >= len(payload):
        return False
    if payload[i] & 0x80:  # long form length
        nlen = payload[i] & 0x7F
        i += 1 + nlen
    else:
        seq_len = payload[i]
        i += 1
    # First element is usually messageID (0x02 0x01 0x01); second is bindRequest (0x60)
    end = min(i + seq_len, len(payload), i + 30)
    for j in range(i, end):
        if payload[j] == 0x60:
            return True
    return False


class LDAPParser(BaseMetadataParser):
    """Detect LDAP bind request; action LDAP_BIND."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return dst_port == LDAP_PORT and len(packet) >= MIN_LEN and _looks_like_ldap_bind(packet)

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        return MetadataEvent(
            protocol="LDAP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="LDAP_BIND",
            user_hint=None,
            domain=MetadataDomain.IT,
            external_exposure=is_external(dst_ip),
            raw_length=raw_len,
        )
