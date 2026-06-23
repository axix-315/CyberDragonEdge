from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from .models import PurdueLevel

# Default mapping: protocol name -> Purdue level (deterministic).
# PLC/RTU protocols -> L1; HMI/SCADA-style -> L2; server-style -> L3.
DEFAULT_PROTOCOL_LEVELS: Final[dict[str, PurdueLevel]] = {
    "MODBUS": PurdueLevel.LEVEL_1,
    "DNP3": PurdueLevel.LEVEL_1,
    "OPCUA": PurdueLevel.LEVEL_3,
}


@dataclass(slots=True, frozen=True)
class PurdueInferrerConfig:
    """
    Configuration for Purdue level inference.

    protocol_levels: map from protocol name (e.g. MODBUS) to PurdueLevel.
    When an asset has multiple protocols, the highest level is used.
    """

    protocol_levels: dict[str, PurdueLevel]

    @classmethod
    def default(cls) -> PurdueInferrerConfig:
        """Return config with default protocol -> level mapping."""
        return cls(protocol_levels=dict(DEFAULT_PROTOCOL_LEVELS))
