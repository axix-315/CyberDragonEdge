from __future__ import annotations

from enum import IntEnum


class PurdueLevel(IntEnum):
    """
    Purdue model levels used for inference.

    Level 1: Field/controllers (PLCs, RTUs).
    Level 2: Area supervisory (HMIs, local SCADA).
    Level 3: Site operations (servers, historians).
    """

    UNKNOWN = 0
    LEVEL_1 = 1
    LEVEL_2 = 2
    LEVEL_3 = 3
