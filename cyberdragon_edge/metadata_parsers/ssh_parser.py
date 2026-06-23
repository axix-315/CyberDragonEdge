"""SSH metadata parser — port 22, banner detection, no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external

SSH_PORT = 22
SSH_BANNER_PREFIX = b"SSH-"
MIN_LEN = 4


class SSHParser(BaseMetadataParser):
    """Detect SSH banner (SSH-); extract version as user_hint."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return dst_port == SSH_PORT and len(packet) >= MIN_LEN and packet[:4] == SSH_BANNER_PREFIX

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        raw_len = len(packet)
        user_hint = None
        if raw_len >= 4 and packet[:4] == SSH_BANNER_PREFIX:
            end = packet.find(b"\r\n", 4)
            if end == -1:
                end = packet.find(b"\n", 4)
            if end != -1:
                user_hint = packet[4:end].decode("ascii", errors="replace").strip()
            elif raw_len <= 80:
                user_hint = packet[4:min(4 + 60, raw_len)].decode("ascii", errors="replace").strip()
        return MetadataEvent(
            protocol="SSH",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="SESSION_START",
            user_hint=user_hint,
            domain=MetadataDomain.IT,
            external_exposure=is_external(dst_ip),
            raw_length=raw_len,
        )
