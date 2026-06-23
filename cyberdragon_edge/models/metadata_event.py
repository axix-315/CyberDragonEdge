"""IT & IIoT metadata event model — no DPI, no payload storage."""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class MetadataDomain(Enum):
    IT = "IT"
    IIOT = "IIOT"
    CLOUD = "CLOUD"


@dataclass
class MetadataEvent:
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    action: str
    user_hint: Optional[str]
    domain: MetadataDomain
    external_exposure: bool
    raw_length: int
