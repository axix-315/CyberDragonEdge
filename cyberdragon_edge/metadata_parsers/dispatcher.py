"""Plugin-ready dispatcher: try parsers in order, return first matching MetadataEvent."""

from __future__ import annotations

from typing import Sequence

from cyberdragon_edge.models.metadata_event import MetadataEvent
from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser


class MetadataParserDispatcher:
    """
    Stateless dispatcher. Tries each parser in order; first can_parse() wins.
    Register additional parsers for plugin support.
    """

    def __init__(self, parsers: Sequence[BaseMetadataParser] | None = None):
        self._parsers = list(parsers) if parsers else []

    def register(self, parser: BaseMetadataParser) -> None:
        self._parsers.append(parser)

    def parse(
        self,
        packet: bytes,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
    ) -> MetadataEvent | None:
        for parser in self._parsers:
            if parser.can_parse(packet, dst_port):
                return parser.parse(packet, src_ip, dst_ip, src_port, dst_port)
        return None
