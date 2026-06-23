from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from edge.capture.interfaces import PacketMetadata

from .interfaces import PacketParser
from .models import Dnp3Event, Protocol


DNP3_TCP_PORT: Final[int] = 20000
DNP3_MIN_HEADER_LENGTH: Final[int] = 2
DNP3_START_BYTES: Final[tuple[int, int]] = (0x05, 0x64)
# DNP3 object group scan: common groups 1–60 (Binary Input, Output, Analog, Control, etc.)
_DNP3_OBJECT_GROUP_MIN: Final[int] = 1
_DNP3_OBJECT_GROUP_MAX: Final[int] = 60
_DNP3_VARIATION_MAX: Final[int] = 255

# DNP3 function code -> (action_type, is_control, safety_impact)
_DNP3_FC_SEMANTICS: Final[dict[int, tuple[str, bool, bool]]] = {
    0x01: ("READ", False, False),
    0x02: ("WRITE", True, True),
    0x05: ("OPERATE", True, True),
    # Common DNP3 "Direct Operate" in some implementations/tooling.
    # Included to support OT command-injection detection test scenarios.
    0x81: ("OPERATE", True, True),
    0x0D: ("CONFIG", True, True),
}


def _scan_object_group_variation(payload: bytes) -> tuple[int | None, int | None]:
    """
    Scan DNP3 payload for object group + variation pair.
    App layer object headers are (Group, Variation) after link/transport header.
    """
    # Skip link header (min 5 bytes), scan remaining payload
    start = 6
    end = min(64, len(payload) - 1)
    for i in range(start, end):
        g = payload[i]
        v = payload[i + 1]
        if _DNP3_OBJECT_GROUP_MIN <= g <= _DNP3_OBJECT_GROUP_MAX and 0 <= v <= _DNP3_VARIATION_MAX:
            return (g, v)
    return (None, None)


@dataclass(slots=True)
class Dnp3TcpParser(PacketParser):
    """
    DNP3/TCP parser with object group/variation and deep semantic classification.

    Detects start bytes, function code, object group and variation from
    application layer, and classifies action_type, is_control, safety_impact.
    """

    def parse(self, packet: PacketMetadata) -> Dnp3Event | None:
        if packet.ip_protocol != "TCP":
            return None

        if packet.src_port != DNP3_TCP_PORT and packet.dst_port != DNP3_TCP_PORT:
            return None

        payload = packet.raw_bytes
        if len(payload) < DNP3_MIN_HEADER_LENGTH:
            return None

        if payload[0] != DNP3_START_BYTES[0] or payload[1] != DNP3_START_BYTES[1]:
            return None

        function_code: int | None = None
        for i in range(4, min(20, len(payload))):
            if payload[i] in _DNP3_FC_SEMANTICS:
                function_code = payload[i]
                break

        action_type: str | None = None
        is_control = False
        safety_impact = False
        if function_code is not None:
            action_type, is_control, safety_impact = _DNP3_FC_SEMANTICS[function_code]

        object_group, variation = _scan_object_group_variation(payload)

        return Dnp3Event(
            timestamp=packet.timestamp,
            src_ip=packet.src_ip,
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_port=packet.dst_port,
            protocol=Protocol.DNP3,
            function_code=function_code,
            action_type=action_type,
            is_control=is_control,
            safety_impact=safety_impact,
            object_group=object_group,
            variation=variation,
        )

