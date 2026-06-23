from __future__ import annotations

from typing import Sequence

from .interfaces import ProtocolEventSink
from .models import ProtocolEvent


class MultiEventSink(ProtocolEventSink):
    """Fan-out sink: forwards each event to multiple sinks."""

    def __init__(self, sinks: Sequence[ProtocolEventSink]) -> None:
        self._sinks = sinks

    def handle_event(self, event: ProtocolEvent) -> None:
        for sink in self._sinks:
            try:
                sink.handle_event(event)
            except Exception:
                pass
