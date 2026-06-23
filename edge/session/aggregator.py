from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import uuid4

from edge.parsers.models import Dnp3Event, ModbusEvent, OpcUaEvent, ProtocolEvent

from .models import SessionKey, SessionSnapshot, SessionState


TCP_IDLE_TIMEOUT_SECONDS = 30
UDP_IDLE_TIMEOUT_SECONDS = 5


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _estimate_event_bytes(event: ProtocolEvent) -> int:
    """
    Rough event-size estimate for session byte counters.

    Protocol events do not currently carry raw packet length, so this gives a
    conservative deterministic approximation until raw length is propagated.
    """
    if isinstance(event, ModbusEvent):
        return 12 if event.object_reference else 8
    if isinstance(event, Dnp3Event):
        return 10
    if isinstance(event, OpcUaEvent):
        return 8
    return 1


def _protocol_detail_and_fields(
    event: ProtocolEvent,
) -> tuple[str, str | None, int | None, int | None, list[str]]:
    flags: list[str] = []
    if isinstance(event, ModbusEvent):
        op = event.action_type
        reg_addr = _safe_int(event.object_reference)
        detail = f"MODBUS_{op}" if op else "MODBUS"
        if event.exception_code is not None:
            flags.append("EXCEPTION")
        return detail, op, event.function_code, reg_addr, flags

    if isinstance(event, Dnp3Event):
        op = event.action_type
        detail = f"DNP3_{op}" if op else "DNP3"
        if event.object_group is not None:
            flags.append(f"OBJ_{event.object_group}")
        if event.variation is not None:
            flags.append(f"VAR_{event.variation}")
        return detail, op, event.function_code, None, flags

    op = event.action_type
    detail = f"OPCUA_{op}" if op else "OPCUA"
    if event.message_type:
        flags.append(f"MSG_{event.message_type}")
    if event.anonymous_access:
        flags.append("ANONYMOUS_ACCESS")
    return detail, op, None, None, flags


@dataclass(slots=True)
class SessionAggregator:
    """
    Aggregates parsed protocol events into session state.

    `consume` updates or creates a session and returns a fresh snapshot.
    `expire_idle` returns closed snapshots that exceeded idle timeout.
    """

    tcp_idle_timeout: timedelta = timedelta(seconds=TCP_IDLE_TIMEOUT_SECONDS)
    udp_idle_timeout: timedelta = timedelta(seconds=UDP_IDLE_TIMEOUT_SECONDS)
    _sessions: dict[SessionKey, SessionState] = field(default_factory=dict)

    def consume(self, event: ProtocolEvent) -> SessionSnapshot:
        key = SessionKey(
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            src_port=event.src_port,
            dst_port=event.dst_port,
            protocol=event.protocol,
        )
        detail, operation, function_code, register_addr, flags = _protocol_detail_and_fields(event)
        est_bytes = _estimate_event_bytes(event)

        state = self._sessions.get(key)
        if state is None:
            state = SessionState(
                session_id=str(uuid4()),
                key=key,
                protocol_detail=detail,
                operation=operation,
                function_code=function_code,
                register_addr=register_addr,
                packet_count=1,
                byte_count=est_bytes,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                flags=flags.copy(),
            )
            self._sessions[key] = state
            return self._to_snapshot(state)

        state.packet_count += 1
        state.byte_count += est_bytes
        state.last_seen = event.timestamp
        state.protocol_detail = detail
        if operation is not None:
            state.operation = operation
        if function_code is not None:
            state.function_code = function_code
        if register_addr is not None:
            state.register_addr = register_addr
        for flag in flags:
            if flag not in state.flags:
                state.flags.append(flag)
        return self._to_snapshot(state)

    def expire_idle(self, now: datetime) -> list[SessionSnapshot]:
        expired: list[SessionSnapshot] = []
        keys_to_delete: list[SessionKey] = []

        for key, state in self._sessions.items():
            timeout = self._timeout_for_ports(key.src_port, key.dst_port)
            if now - state.last_seen >= timeout:
                expired.append(self._to_snapshot(state))
                keys_to_delete.append(key)

        for key in keys_to_delete:
            del self._sessions[key]

        return expired

    def active_count(self) -> int:
        return len(self._sessions)

    def active_snapshots(self, limit: int = 100) -> list[SessionSnapshot]:
        snapshots = [self._to_snapshot(state) for state in self._sessions.values()]
        snapshots.sort(key=lambda s: s.last_seen, reverse=True)
        return snapshots[: max(0, limit)]

    def _timeout_for_ports(self, src_port: int, dst_port: int) -> timedelta:
        # Current collector events are TCP-based; keep UDP timeout available
        # for future UDP industrial protocol parsers.
        if src_port == 0 or dst_port == 0:
            return self.udp_idle_timeout
        return self.tcp_idle_timeout

    @staticmethod
    def _to_snapshot(state: SessionState) -> SessionSnapshot:
        return SessionSnapshot(
            session_id=state.session_id,
            src_ip=state.key.src_ip,
            dst_ip=state.key.dst_ip,
            src_port=state.key.src_port,
            dst_port=state.key.dst_port,
            protocol=state.key.protocol,
            protocol_detail=state.protocol_detail,
            operation=state.operation,
            function_code=state.function_code,
            register_addr=state.register_addr,
            packet_count=state.packet_count,
            byte_count=state.byte_count,
            first_seen=state.first_seen,
            last_seen=state.last_seen,
            duration_seconds=max((state.last_seen - state.first_seen).total_seconds(), 0.0),
            flags=tuple(state.flags),
        )
