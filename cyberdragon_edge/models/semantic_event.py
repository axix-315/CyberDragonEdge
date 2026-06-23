"""OT Deep Semantic Event model — structured output of protocol parsing."""

from dataclasses import dataclass
from typing import Optional
from enum import Enum


class Domain(Enum):
    OT = "OT"


class ActionType(Enum):
    READ = "READ"
    WRITE = "WRITE"
    OPERATE = "OPERATE"
    CONFIG = "CONFIG"
    SESSION = "SESSION"


@dataclass
class SemanticEvent:
    protocol: str
    src_ip: str
    dst_ip: str
    function_code: Optional[int]
    action_type: Optional[ActionType]
    object_reference: Optional[str]
    is_control: bool
    safety_impact: bool
    raw_length: int
    # OPC-UA specific (optional for other protocols)
    message_type: Optional[str] = None  # HEL, ACK, OPN, MSG, CLO
    anonymous_access: bool = False