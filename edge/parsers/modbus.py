from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

from edge.capture.interfaces import PacketMetadata

from .interfaces import PacketParser
from .models import ModbusEvent, Protocol


MODBUS_TCP_PORT: Final[int] = 502
MODBUS_MIN_APDU_LENGTH: Final[int] = 8
MODBUS_EXCEPTION_FC_MASK: Final[int] = 0x80

# Base function code -> (action_type, register_offset for Modbus-style numbering)
# Offset: 40001=holding, 30001=input reg, 10001=discrete input, 1=coil
_MODBUS_FC_SEMANTICS: Final[dict[int, tuple[str, bool, bool, int | None]]] = {
    0x01: ("READ", False, False, 1),       # coils
    0x03: ("READ", False, False, 40001),   # holding registers
    0x04: ("READ", False, False, 30001),   # input registers
    0x05: ("WRITE", True, True, 1),        # single coil
    0x06: ("WRITE", True, True, 40001),    # single holding register
    0x10: ("WRITE", True, True, 40001),    # multiple holding registers
}


def _addr_to_modbus_register(addr: int, offset: int) -> int:
    """Convert 0-based address to Modbus-style register number (e.g. 40001)."""
    return offset + addr


@dataclass(slots=True)
class ModbusTcpParser(PacketParser):
    """
    Modbus/TCP parser with deep semantic classification.

    Extracts function code, exception codes, Modbus-style register numbers
    (e.g. 40001 for holding registers), and classifies action_type, is_control, safety_impact.
    """

    def parse(self, packet: PacketMetadata) -> ModbusEvent | None:
        if packet.ip_protocol != "TCP":
            return None

        if packet.src_port != MODBUS_TCP_PORT and packet.dst_port != MODBUS_TCP_PORT:
            return None

        payload = packet.raw_bytes
        if len(payload) < MODBUS_MIN_APDU_LENGTH:
            return None

        function_code = payload[7]
        is_exception = (function_code & MODBUS_EXCEPTION_FC_MASK) != 0
        base_fc = function_code & 0x7F

        entry = _MODBUS_FC_SEMANTICS.get(base_fc)
        if entry:
            action_type, is_control, safety_impact, reg_offset = entry
        else:
            action_type = None
            is_control = base_fc in (0x05, 0x06, 0x10)
            safety_impact = is_control
            reg_offset = 40001 if base_fc in (0x03, 0x06, 0x10) else 1

        exception_code: int | None = None
        if is_exception and len(payload) >= 9:
            exception_code = payload[8]

        object_reference: str | None = None
        if len(payload) >= 11 and base_fc in (0x03, 0x04, 0x05, 0x06, 0x10):
            addr = struct.unpack(">H", payload[8:10])[0]
            if reg_offset is not None:
                object_reference = str(_addr_to_modbus_register(addr, reg_offset))
            else:
                object_reference = f"0x{addr:04X}"

        return ModbusEvent(
            timestamp=packet.timestamp,
            src_ip=packet.src_ip,
            src_port=packet.src_port,
            dst_ip=packet.dst_ip,
            dst_port=packet.dst_port,
            protocol=Protocol.MODBUS,
            function_code=function_code,
            action_type=action_type,
            is_control=is_control,
            safety_impact=safety_impact,
            object_reference=object_reference,
            exception_code=exception_code,
        )

