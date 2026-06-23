"""NTP metadata parser — port 123, TIME_SYNC; OT syncing to external → exposure."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external, is_ot_subnet

NTP_PORT = 123
# NTP client request: first byte often 0x1B or 0xDB (version, mode=3 client)
MIN_LEN = 1


class NTPParser(BaseMetadataParser):
    """Detect NTP request; TIME_SYNC; OT device syncing to external IP → flag exposure."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return dst_port == NTP_PORT and len(packet) >= MIN_LEN

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        ot_syncing_external = is_ot_subnet(src_ip) and is_external(dst_ip)
        return MetadataEvent(
            protocol="NTP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="TIME_SYNC",
            user_hint=None,
            domain=MetadataDomain.IT,
            external_exposure=is_external(dst_ip) or ot_syncing_external,
            raw_length=raw_len,
        )
