from __future__ import annotations

from edge.fingerprint.models import Asset

from .config import PurdueInferrerConfig
from .models import PurdueLevel


class PurdueInferrer:
    """
    Deterministic Purdue level inference from asset fingerprints.

    Uses only observed protocols and a configurable protocol -> level map.
    No network I/O; idempotent for the same asset and config.
    """

    def __init__(self, config: PurdueInferrerConfig) -> None:
        self._config = config

    def infer(self, asset: Asset) -> PurdueLevel:
        """
        Infer Purdue level for an asset from its observed protocols.

        When multiple protocols are present, returns the highest
        configured level (e.g. MODBUS+L1 and OPCUA+L3 -> L3).
        Returns UNKNOWN if the asset has no protocols or none are mapped.
        """
        if not asset.protocols:
            return PurdueLevel.UNKNOWN

        levels: list[PurdueLevel] = []
        for protocol in asset.protocols:
            level = self._config.protocol_levels.get(protocol)
            if level is not None:
                levels.append(level)

        if not levels:
            return PurdueLevel.UNKNOWN
        return max(levels)
