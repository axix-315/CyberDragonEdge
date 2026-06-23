from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta


@dataclass(slots=True)
class BaselineState:
    ewma_mean: float = 0.0
    ewma_var: float = 1.0
    sample_count: int = 0


@dataclass(slots=True)
class EWMABaseline:
    """Tracks EWMA baseline for sessions-per-minute per communication pair."""

    alpha: float = 0.1
    window: timedelta = timedelta(minutes=1)
    _states: dict[str, BaselineState] = field(default_factory=dict)
    _timestamps: dict[str, deque[datetime]] = field(default_factory=lambda: defaultdict(deque))

    def get_state(self, key: str) -> BaselineState | None:
        state = self._states.get(key)
        if state is None:
            return None
        return BaselineState(
            ewma_mean=state.ewma_mean,
            ewma_var=state.ewma_var,
            sample_count=state.sample_count,
        )

    def summary(self) -> dict[str, dict[str, float | int]]:
        return {
            key: {
                "ewma_mean": state.ewma_mean,
                "ewma_var": state.ewma_var,
                "sample_count": state.sample_count,
                "window_count": len(self._timestamps.get(key, ())),
            }
            for key, state in self._states.items()
        }

    def observe_sessions_per_minute(self, key: str, ts: datetime) -> tuple[float, BaselineState]:
        q = self._timestamps[key]
        q.append(ts)
        cutoff = ts - self.window
        while q and q[0] < cutoff:
            q.popleft()
        observed = float(len(q))

        state = self._states.get(key)
        if state is None:
            state = BaselineState(ewma_mean=observed, ewma_var=1.0, sample_count=1)
            self._states[key] = state
            return observed, state

        prev_mean = state.ewma_mean
        new_mean = self.alpha * observed + (1.0 - self.alpha) * prev_mean
        diff = observed - prev_mean
        new_var = self.alpha * (diff * diff) + (1.0 - self.alpha) * state.ewma_var

        state.ewma_mean = new_mean
        state.ewma_var = max(new_var, 1e-6)
        state.sample_count += 1
        return observed, state
