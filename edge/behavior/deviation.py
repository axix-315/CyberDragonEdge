from __future__ import annotations

import math


def zscore(observed: float, mean: float, var: float) -> float:
    std = math.sqrt(max(var, 1e-6))
    return abs(observed - mean) / std
