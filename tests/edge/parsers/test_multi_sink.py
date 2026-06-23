from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List

from edge.parsers.models import ModbusEvent, Protocol, ProtocolEvent
from edge.parsers.multi_sink import MultiEventSink


@dataclass(slots=True)
class _CollectingSink:
    events: List[ProtocolEvent]

    def handle_event(self, event: ProtocolEvent) -> None:
        self.events.append(event)


def test_multi_sink_fans_out_to_all_sinks() -> None:
    sink_a = _CollectingSink(events=[])
    sink_b = _CollectingSink(events=[])
    multi = MultiEventSink(sinks=[sink_a, sink_b])

    ts = datetime.now(timezone.utc)
    event = ModbusEvent(
        timestamp=ts, src_ip="1.1.1.1", src_port=502, dst_ip="2.2.2.2",
        dst_port=12345, protocol=Protocol.MODBUS, function_code=3,
    )
    multi.handle_event(event)

    assert len(sink_a.events) == 1
    assert len(sink_b.events) == 1
    assert sink_a.events[0] is sink_b.events[0]
