"""RDP metadata parser — port 3389, SESSION_START/SESSION_END, no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external, is_ot_subnet

RDP_PORT = 3389
MIN_LEN = 1


class RDPParser(BaseMetadataParser):
    """Detect RDP connection initiation; user_hint from IT subnet."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return len(packet) >= MIN_LEN and dst_port == RDP_PORT

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        # Connection initiation: TCP payload present on 3389 → SESSION_START
        # (TCP FIN/RST would be 0 payload; we don't parse TCP flags here, so treat as start)
        action = "SESSION_START" if raw_len >= 1 else "SESSION_END"
        user_hint = "domain_user" if is_ot_subnet(dst_ip) or is_ot_subnet(src_ip) else None
        return MetadataEvent(
            protocol="RDP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action=action,
            user_hint=user_hint,
            domain=MetadataDomain.IT,
            external_exposure=is_external(dst_ip) or is_external(src_ip),
            raw_length=raw_len,
        )
