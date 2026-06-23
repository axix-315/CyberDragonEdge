"""Base interface for IT/IIoT metadata parsers — packet to MetadataEvent only."""

from abc import ABC, abstractmethod

from cyberdragon_edge.models.metadata_event import MetadataEvent


class BaseMetadataParser(ABC):
    @abstractmethod
    def can_parse(self, packet: bytes, dst_port: int) -> bool:
        pass

    @abstractmethod
    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent:
        pass
