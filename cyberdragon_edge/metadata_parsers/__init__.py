"""IT & IIoT metadata parsers — lightweight, no DPI."""

from cyberdragon_edge.metadata_parsers.base_metadata_parser import BaseMetadataParser
from cyberdragon_edge.metadata_parsers.dispatcher import MetadataParserDispatcher
from cyberdragon_edge.metadata_parsers.rdp_parser import RDPParser
from cyberdragon_edge.metadata_parsers.ssh_parser import SSHParser
from cyberdragon_edge.metadata_parsers.smb_parser import SMBParser
from cyberdragon_edge.metadata_parsers.ldap_parser import LDAPParser
from cyberdragon_edge.metadata_parsers.dns_parser import DNSParser
from cyberdragon_edge.metadata_parsers.ntp_parser import NTPParser
from cyberdragon_edge.metadata_parsers.http_parser import HTTPParser
from cyberdragon_edge.metadata_parsers.mqtt_parser import MQTTParser
from cyberdragon_edge.metadata_parsers.amqp_parser import AMQPParser

# Default set for IT + IIoT + Cloud awareness
DEFAULT_METADATA_PARSERS = [
    RDPParser(),
    SSHParser(),
    SMBParser(),
    LDAPParser(),
    DNSParser(),
    NTPParser(),
    HTTPParser(),
    MQTTParser(),
    AMQPParser(),
]


def create_default_dispatcher() -> MetadataParserDispatcher:
    return MetadataParserDispatcher(DEFAULT_METADATA_PARSERS)


__all__ = [
    "BaseMetadataParser",
    "MetadataParserDispatcher",
    "create_default_dispatcher",
    "DEFAULT_METADATA_PARSERS",
    "RDPParser",
    "SSHParser",
    "SMBParser",
    "LDAPParser",
    "DNSParser",
    "NTPParser",
    "HTTPParser",
    "MQTTParser",
    "AMQPParser",
]
