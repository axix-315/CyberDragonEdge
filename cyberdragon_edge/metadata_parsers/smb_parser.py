"""SMB metadata parser — port 445, header detection, no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external, is_ot_subnet

SMB_PORT = 445
SMB_HEADER = bytes((0xFF, 0x53, 0x4D, 0x42))  # \\xfeSMB
MIN_LEN = 4


class SMBParser(BaseMetadataParser):
    """Detect SMB header; FILE_TRANSFER_ATTEMPT; high interest if dst is PLC subnet."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return (
            dst_port == SMB_PORT
            and len(packet) >= MIN_LEN
            and packet[:4] == SMB_HEADER
        )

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
            protocol="SMB",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="FILE_TRANSFER_ATTEMPT",
            user_hint=None,
            domain=MetadataDomain.IT,
            external_exposure=is_external(dst_ip) or (is_ot_subnet(dst_ip) and is_external(src_ip)),
            raw_length=raw_len,
        )
