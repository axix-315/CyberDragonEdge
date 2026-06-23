"""OPC-UA lightweight semantic parser — message type detection only (no full ASN.1)."""

from typing import Optional

from cyberdragon_edge.models.semantic_event import SemanticEvent, ActionType
from cyberdragon_edge.parsers.base_parser import BaseParser

# OPC-UA SecureConversation message types (simplified; often in first bytes or after TLS)
# HEL = Hello, ACK = Acknowledge, OPN = OpenSecureChannel, MSG = Message, CLO = Close
HEL_MARKER = b"HEL"
ACK_MARKER = b"ACK"
OPN_MARKER = b"OPN"
MSG_MARKER = b"MSG"
CLO_MARKER = b"CLO"

# Service / request type hints (string search — lightweight)
WRITE_REQUEST_MARKERS = (b"WriteRequest", b"Write\0", b"WRITE")
BROWSE_READ_MARKERS = (b"Browse", b"ReadRequest", b"Read\0", b"READ")
# SecurityMode None / missing encryption hint
SECURITY_NONE_MARKERS = (b"None", b"None\0", b"SecurityMode.None")

MIN_PACKET_LEN = 8


class OPCUAParser(BaseParser):
    """Lightweight OPC-UA detection. No full ASN.1; classifies by message/request markers."""

    def can_parse(self, packet: bytes) -> bool:
        if len(packet) < MIN_PACKET_LEN:
            return False
        return (
            HEL_MARKER in packet[:64]
            or ACK_MARKER in packet[:8]
            or OPN_MARKER in packet[:64]
            or MSG_MARKER in packet[:64]
            or CLO_MARKER in packet[:64]
            or any(m in packet[:256] for m in WRITE_REQUEST_MARKERS)
            or any(m in packet[:256] for m in BROWSE_READ_MARKERS)
        )

    def parse(self, packet: bytes, src_ip: str, dst_ip: str) -> SemanticEvent:
        raw_len = len(packet)
        action_type: Optional[ActionType] = None
        is_control = False
        safety_impact = False
        message_type: Optional[str] = None
        anonymous_access = False

        head = packet[:256]
        head64 = packet[:64]

        # Detect message type (HEL, ACK, OPN, MSG, CLO)
        if HEL_MARKER in head64:
            message_type = "HEL"
        elif ACK_MARKER in packet[:8]:
            message_type = "ACK"
        elif OPN_MARKER in head64:
            message_type = "OPN"
        elif MSG_MARKER in head64:
            message_type = "MSG"
        elif CLO_MARKER in head64:
            message_type = "CLO"

        # SecurityMode == None → anonymous/unencrypted, safety concern
        if any(m in head for m in SECURITY_NONE_MARKERS):
            anonymous_access = True
            safety_impact = True

        # WriteRequest → WRITE, control, safety
        if any(m in head for m in WRITE_REQUEST_MARKERS):
            action_type = ActionType.WRITE
            is_control = True
            safety_impact = True
        # Browse/Read → READ
        elif any(m in head for m in BROWSE_READ_MARKERS):
            action_type = ActionType.READ
            is_control = False
            if not safety_impact:
                safety_impact = False

        # Session / channel lifecycle (HEL, ACK, OPN, CLO)
        if HEL_MARKER in head64 or OPN_MARKER in head64 or CLO_MARKER in head64:
            if action_type is None:
                action_type = ActionType.SESSION
        if ACK_MARKER in packet[:8] and action_type is None:
            action_type = ActionType.SESSION

        return SemanticEvent(
            protocol="OPC-UA",
            src_ip=src_ip,
            dst_ip=dst_ip,
            function_code=None,
            action_type=action_type,
            object_reference=None,
            is_control=is_control,
            safety_impact=safety_impact,
            raw_length=raw_len,
            message_type=message_type,
            anonymous_access=anonymous_access,
        )
