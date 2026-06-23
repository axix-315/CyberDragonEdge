"""Abstract base for OT protocol parsers — raw packet → SemanticEvent."""

from abc import ABC, abstractmethod

from cyberdragon_edge.models.semantic_event import SemanticEvent


class BaseParser(ABC):
    @abstractmethod
    def can_parse(self, packet: bytes) -> bool:
        pass

    @abstractmethod
    def parse(self, packet: bytes, src_ip: str, dst_ip: str) -> SemanticEvent:
        pass
