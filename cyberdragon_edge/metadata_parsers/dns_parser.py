"""DNS metadata parser — port 53, query type and domain extraction, no DPI."""

import struct
from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external, is_ot_subnet

DNS_PORT = 53
DNS_HEADER_LEN = 12
MIN_LEN = 13  # header + at least 1 label


def _dns_query_type(payload: bytes) -> str:
    """Extract query type from DNS header (bytes 2-3: flags, 4-5: QDCOUNT)."""
    if len(payload) < DNS_HEADER_LEN + 1:
        return "UNKNOWN"
    qdcount = struct.unpack(">H", payload[4:6])[0]
    if qdcount == 0:
        return "UNKNOWN"
    pos = DNS_HEADER_LEN
    while pos < len(payload) and payload[pos] != 0:
        label_len = payload[pos]
        if label_len & 0xC0:
            break
        pos += 1 + label_len
    if pos >= len(payload) - 2:
        return "UNKNOWN"
    pos += 1
    if pos + 2 <= len(payload):
        qtype = struct.unpack(">H", payload[pos : pos + 2])[0]
        types = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 2: "NS", 12: "PTR", 6: "SOA", 16: "TXT"}
        return types.get(qtype, f"Q{qtype}")
    return "UNKNOWN"


def _dns_domain_hint(payload: bytes) -> str | None:
    """Basic domain extraction: first label(s) as hint, max 64 chars."""
    if len(payload) < DNS_HEADER_LEN + 1:
        return None
    pos = DNS_HEADER_LEN
    parts = []
    total = 0
    while pos < len(payload) and total < 60:
        label_len = payload[pos]
        if label_len & 0xC0:
            break
        if label_len == 0:
            break
        pos += 1
        if pos + label_len > len(payload):
            break
        try:
            parts.append(payload[pos : pos + label_len].decode("ascii"))
        except Exception:
            break
        pos += label_len
        total += label_len + 1
    return ".".join(parts) if parts else None


class DNSParser(BaseMetadataParser):
    """Extract query type and domain hint; OT performing DNS → external_exposure."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return dst_port == DNS_PORT and len(packet) >= MIN_LEN

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        qtype = _dns_query_type(packet)
        domain_hint = _dns_domain_hint(packet)
        user_hint = domain_hint or qtype
        # OT device performing DNS → unusual, flag exposure
        ot_doing_dns = is_ot_subnet(src_ip)
        ext = is_external(dst_ip) or ot_doing_dns
        return MetadataEvent(
            protocol="DNS",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="DNS_QUERY",
            user_hint=user_hint,
            domain=MetadataDomain.IT,
            external_exposure=ext,
            raw_length=raw_len,
        )
