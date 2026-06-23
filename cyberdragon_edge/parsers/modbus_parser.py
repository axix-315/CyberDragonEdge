"""Modbus TCP deep semantic parser — MBAP + PDU, deterministic, stateless."""

import struct
from typing import Optional

from cyberdragon_edge.models.semantic_event import SemanticEvent, ActionType
from cyberdragon_edge.parsers.base_parser import BaseParser
from cyberdragon_edge.utils.protocol_constants import CONTROL_FUNCTION_CODES

# MBAP header: 2 + 2 + 2 + 1 = 7 bytes (trans_id, protocol_id, length, unit_id)
# Min PDU: 1 byte function code => total min 8 bytes
MODBUS_MIN_LEN = 8
MODBUS_PROTOCOL_ID = 0

# Function code → (ActionType, is_control, safety_impact)
MODBUS_FC_TABLE = {
    0x01: (ActionType.READ, False, False),   # Read Coils
    0x03: (ActionType.READ, False, False),   # Read Holding Registers
    0x05: (ActionType.WRITE, True, True),    # Write Single Coil
    0x06: (ActionType.WRITE, True, True),   # Write Single Register
    0x10: (ActionType.WRITE, True, True),   # Write Multiple Registers
}


class ModbusParser(BaseParser):
    """Stateless Modbus TCP parser. No ML, no session storage."""

    def can_parse(self, packet: bytes) -> bool:
        if len(packet) < MODBUS_MIN_LEN:
            return False
        try:
            trans_id, protocol_id, length, unit_id, fc = struct.unpack(
                ">HHHBB", packet[:8]
            )
            return protocol_id == MODBUS_PROTOCOL_ID and fc in MODBUS_FC_TABLE
        except struct.error:
            return False

    def parse(self, packet: bytes, src_ip: str, dst_ip: str) -> SemanticEvent:
        raw_len = len(packet)
        if raw_len < MODBUS_MIN_LEN:
            return _unknown_event("MODBUS", src_ip, dst_ip, raw_len)

        try:
            trans_id, protocol_id, length, unit_id, fc = struct.unpack(
                ">HHHBB", packet[:8]
            )
        except struct.error:
            return _unknown_event("MODBUS", src_ip, dst_ip, raw_len)

        if protocol_id != MODBUS_PROTOCOL_ID:
            return _unknown_event("MODBUS", src_ip, dst_ip, raw_len)

        action_type, is_control, safety_impact = MODBUS_FC_TABLE.get(
            fc, (None, False, fc in CONTROL_FUNCTION_CODES["MODBUS"])
        )
        if action_type is None:
            # Unknown FC: treat as potential control if in control list
            safety_impact = fc in CONTROL_FUNCTION_CODES["MODBUS"]
            is_control = safety_impact

        object_ref: Optional[str] = None
        if raw_len >= 11 and fc in (0x03, 0x05, 0x06, 0x10):
            # Address at byte 9-10 (big-endian)
            addr = struct.unpack(">H", packet[8:10])[0]
            object_ref = f"0x{addr:04X}"

        return SemanticEvent(
            protocol="MODBUS",
            src_ip=src_ip,
            dst_ip=dst_ip,
            function_code=fc,
            action_type=action_type,
            object_reference=object_ref,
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
