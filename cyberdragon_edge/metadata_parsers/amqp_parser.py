"""AMQP metadata parser — port 5672, protocol header detection, no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external

AMQP_PORT = 5672
AMQP_HEADER = b"AMQP"
MIN_LEN = 4


class AMQPParser(BaseMetadataParser):
    """Detect AMQP protocol header; action AMQP_CONNECT."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return (
            dst_port == AMQP_PORT
            and len(packet) >= MIN_LEN
            and packet[:4] == AMQP_HEADER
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
            protocol="AMQP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action="AMQP_CONNECT",
            user_hint=None,
            domain=MetadataDomain.CLOUD,
            external_exposure=is_external(dst_ip),
            raw_length=raw_len,
        )
