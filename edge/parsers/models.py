from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Literal


# OPC-UA message types: HEL/ACK (handshake), OPN (OpenSecureChannel), MSG, CLO (Close)
OpcUaMessageType = Literal["HEL", "ACK", "OPN", "MSG", "CLO"]


class Protocol(str, Enum):
    """Supported ICS protocols."""

    MODBUS = "MODBUS"
    DNP3 = "DNP3"
    OPCUA = "OPCUA"
    ETHERNET_IP = "ETHERNET_IP"
    IEC104 = "IEC104"
    S7 = "S7"
    BACNET = "BACNET"
    PROFINET = "PROFINET"


@dataclass(slots=True, frozen=True)
class BaseEvent:
    """
    Common fields for all protocol events.

    These correlate directly with captured packet metadata.
    """

    timestamp: datetime
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: Protocol


@dataclass(slots=True, frozen=True)
class ModbusEvent(BaseEvent):
    """Modbus/TCP event with deep semantic classification."""

    function_code: int
    src_mac: str | None = None
    dst_mac: str | None = None
    # Deep semantic (OT parsing)
    action_type: str | None = None
    is_control: bool = False
    safety_impact: bool = False
    object_reference: str | None = None  # Modbus-style e.g. 40001, 30001
    exception_code: int | None = None  # Present when response has exception (FC high bit set)


@dataclass(slots=True, frozen=True)
class Dnp3Event(BaseEvent):
    """DNP3/TCP event with object group/variation and deep semantic classification."""

    is_master_to_outstation: bool | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    # Deep semantic (OT parsing)
    function_code: int | None = None
    action_type: str | None = None
    is_control: bool = False
    safety_impact: bool = False
    object_group: int | None = None  # DNP3 object group (1–60 common)
    variation: int | None = None  # DNP3 variation


@dataclass(slots=True, frozen=True)
class OpcUaEvent(BaseEvent):
    """OPC-UA/TCP event with message/session metadata and deep semantic classification."""

    message_type: OpcUaMessageType | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    # Deep semantic (OT parsing)
    action_type: str | None = None
    is_control: bool = False
    safety_impact: bool = False
    anonymous_access: bool = False  # True when SecurityMode None detected


@dataclass(slots=True, frozen=True)
class GenericIcsEvent(BaseEvent):
    """Generic event for protocol families with lightweight parser coverage."""

    message_type: str | None = None
    action_type: str | None = None


ProtocolEvent = ModbusEvent | Dnp3Event | OpcUaEvent | GenericIcsEvent
