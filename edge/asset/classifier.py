from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from edge.parsers.models import Protocol
from edge.session.models import SessionSnapshot

CriticalityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@dataclass(slots=True)
class EndpointSignals:
    modbus_server_hits: int = 0
    dnp3_server_hits: int = 0
    opcua_server_hits: int = 0
    ics_client_hits: int = 0
    write_origin_hits: int = 0
    total_observations: int = 0
    observed_protocols: set[str] = field(default_factory=set)


@dataclass(slots=True)
class AssetRoleClassifier:
    """
    Minimal role inference used by early deterministic rules.

    This starts with conservative heuristics and can be expanded later with
    protocol behavior history and inventory data.
    """

    _signals_by_ip: dict[str, EndpointSignals] = field(default_factory=dict)

    def infer_destination_role(self, session: SessionSnapshot) -> str:
        # Session-level multi-signal inference (operation + port + protocol).
        if session.protocol is Protocol.MODBUS and session.dst_port == 502:
            if (session.operation or "").upper() == "WRITE":
                return "PLC"
            return "PLC"
        if session.protocol is Protocol.DNP3 and session.dst_port == 20000:
            return "RTU"
        if session.protocol is Protocol.OPCUA and session.dst_port == 4840:
            return "SCADA"
        return "UNKNOWN"

    def infer_destination_confidence(self, session: SessionSnapshot) -> float:
        if session.protocol is Protocol.MODBUS and session.dst_port == 502:
            if (session.operation or "").upper() == "WRITE":
                return 0.97
            return 0.95
        if session.protocol is Protocol.DNP3 and session.dst_port == 20000:
            return 0.9
        if session.protocol is Protocol.OPCUA and session.dst_port == 4840:
            return 0.85
        return 0.4

    def observe_endpoint(
        self,
        *,
        ip: str,
        protocol_name: str,
        observed_port: int,
        is_destination: bool,
        operation: str | None = None,
    ) -> None:
        state = self._signals_by_ip.setdefault(ip, EndpointSignals())
        state.total_observations += 1
        proto = protocol_name.upper()
        state.observed_protocols.add(proto)
        if is_destination:
            if proto == "MODBUS" and observed_port == 502:
                state.modbus_server_hits += 1
            elif proto == "DNP3" and observed_port == 20000:
                state.dnp3_server_hits += 1
            elif proto == "OPCUA" and observed_port == 4840:
                state.opcua_server_hits += 1
        else:
            if proto in {"MODBUS", "DNP3", "OPCUA"} and observed_port > 1024:
                state.ics_client_hits += 1
            if proto == "MODBUS" and (operation or "").upper() == "WRITE":
                state.write_origin_hits += 1

    def infer_role_for_endpoint(self, ip: str) -> tuple[str, float]:
        s = self._signals_by_ip.get(ip)
        if s is None:
            return "UNKNOWN", 0.4
        stability_bonus = min(0.04, 0.005 * float(s.total_observations))
        if s.modbus_server_hits >= 2:
            return "PLC", min(0.99, 0.95 + stability_bonus)
        if s.dnp3_server_hits >= 2:
            return "RTU", min(0.95, 0.9 + stability_bonus)
        if s.opcua_server_hits >= 2:
            return "SCADA", min(0.9, 0.86 + stability_bonus)
        if s.write_origin_hits >= 1 and s.ics_client_hits >= 1:
            return "ENG_WORKSTATION", min(0.85, 0.76 + stability_bonus)
        if s.ics_client_hits >= 1:
            return "HMI", min(0.75, 0.65 + stability_bonus)
        return "UNKNOWN", 0.4

    @staticmethod
    def criticality_for_role(role: str) -> CriticalityLevel:
        if role in {"PLC", "RTU"}:
            return "CRITICAL"
        if role in {"SCADA", "HMI", "ENG_WORKSTATION"}:
            return "HIGH"
        if role in {"IOT_GATEWAY"}:
            return "MEDIUM"
        return "LOW"
