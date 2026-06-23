"""MQTT metadata parser — port 1883/8883; CONNECT, PUBLISH, SUBSCRIBE; no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.models.metadata_event import MetadataEvent, MetadataDomain
from cyberdragon_edge.utils.zone_helpers import is_external, is_ot_subnet

MQTT_PORT = 1883
MQTT_TLS_PORT = 8883
MIN_LEN = 1

# First byte: type (high nibble) + flags (low nibble)
MQTT_CONNECT = 0x10
MQTT_PUBLISH = 0x30
MQTT_SUBSCRIBE = 0x82


def _mqtt_action(first_byte: int) -> str:
    packet_type = (first_byte >> 4) & 0x0F
    if first_byte == MQTT_CONNECT or packet_type == 1:
        return "CONNECT"
    if first_byte == MQTT_PUBLISH or packet_type == 3:
        return "TELEMETRY_PUBLISH"
    if first_byte == MQTT_SUBSCRIBE or packet_type == 8:
        return "SUBSCRIBE"
    types = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 8: "SUBSCRIBE"}
    return types.get(packet_type, f"MQTT_{packet_type}")


class MQTTParser(BaseMetadataParser):
    """Detect MQTT CONNECT/PUBLISH/SUBSCRIBE; OT to external broker → external_exposure."""

    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        return (
            dst_port in (MQTT_PORT, MQTT_TLS_PORT)
            and len(packet) >= MIN_LEN
            and (packet[0] & 0xF0) in (0x10, 0x20, 0x30, 0x80, 0x90)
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
        action = _mqtt_action(packet[0])
        # OT IP publishing/subscribing to broker outside OT subnet
        ot_to_external = is_ot_subnet(src_ip) and is_external(dst_ip)
        return MetadataEvent(
            protocol="MQTT",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            action=action,
            user_hint=None,
            domain=MetadataDomain.IIOT,
            external_exposure=is_external(dst_ip) or ot_to_external,
            raw_length=raw_len,
        )
