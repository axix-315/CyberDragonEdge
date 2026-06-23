"""DNP3 TCP deep semantic parser — start bytes + control/function, deterministic."""

from typing import Optional

from cyberdragon_edge.models.semantic_event import SemanticEvent, ActionType
from cyberdragon_edge.parsers.base_parser import BaseParser
from cyberdragon_edge.utils.protocol_constants import CONTROL_FUNCTION_CODES

# DNP3 start bytes (link layer)
DNP3_START_BYTES = bytes((0x05, 0x64))
DNP3_MIN_LEN = 5  # start(2) + len(1) + control(1) + dest(2) + src(2) + header(1) => at least control + FC

# Function code → (ActionType, is_control, safety_impact)
DNP3_FC_TABLE = {
    0x01: (ActionType.READ, False, False),   # READ
    0x02: (ActionType.WRITE, True, True),   # WRITE
    0x05: (ActionType.OPERATE, True, True), # DIRECT OPERATE
    0x0D: (ActionType.CONFIG, True, True),   # COLD RESTART
}


class DNP3Parser(BaseParser):
    """Stateless DNP3 parser. Detects start bytes and classifies by function code."""

    def can_parse(self, packet: bytes) -> bool:
        if len(packet) < DNP3_MIN_LEN:
            return False
        if packet[:2] != DNP3_START_BYTES:
            return False
        # Optional: check that byte 2 (length) is plausible
        return True

    def parse(self, packet: bytes, src_ip: str, dst_ip: str) -> SemanticEvent:
        raw_len = len(packet)
        if raw_len < DNP3_MIN_LEN or packet[:2] != DNP3_START_BYTES:
            return _unknown_event("DNP3", src_ip, dst_ip, raw_len)

        # Link header: 0x05 0x64 len ctrl [dest_lo dest_hi src_lo src_hi]
        # Transport header may follow. Application layer: CR (1) + FC (1).
        # Simplified: after start(2) + length(1) we have control(1). FC is often at offset 5 or in first app fragment.
        # DNP3 link: start(2), length(1), control(1), dest(2), src(2) = 8 bytes, then transport.
        # Transport: header 1 byte. So first application byte (function code) at index 9 in first link frame.
        # Many implementations put the request function code in the first application block. For a minimal parser
        # we look for a known FC in the first few bytes after the header.
        control_byte = packet[3] if raw_len > 3 else 0
        # Common: FC at offset 5 in some captures (after 05 64 len ctrl); or in transport payload.
        # Spec: Link layer 10 bytes (2+1+1+2+2+2), then transport. So FC is not at fixed 5.
        # We'll scan for a byte that matches a known FC in the first 20 bytes to be robust.
        function_code: Optional[int] = None
        for i in range(4, min(20, raw_len)):
            b = packet[i]
            if b in DNP3_FC_TABLE:
                function_code = b
                break

        if function_code is None:
            return SemanticEvent(
                protocol="DNP3",
                src_ip=src_ip,
                dst_ip=dst_ip,
                function_code=None,
                action_type=None,
                object_reference=None,
                is_control=False,
                safety_impact=False,
                raw_length=raw_len,
            )

        action_type, is_control, safety_impact = DNP3_FC_TABLE[function_code]
        return SemanticEvent(
            protocol="DNP3",
            src_ip=src_ip,
            dst_ip=dst_ip,
            function_code=function_code,
            action_type=action_type,
            object_reference=None,
            is_control=is_control,
            safety_impact=safety_impact,
            raw_length=raw_len,
        )


def _unknown_event(
    protocol: str, src_ip: str, dst_ip: str, raw_len: int
) -> SemanticEvent:
    return SemanticEvent(
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        function_code=None,
        action_type=None,
        object_reference=None,
        is_control=False,
        safety_impact=False,
        raw_length=raw_len,
    )
