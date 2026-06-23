from __future__ import annotations

import os
from dataclasses import dataclass

from .interfaces import PacketSink
from .scapy_capture import ScapyCaptureConfig, ScapyPacketCapture


@dataclass(slots=True, frozen=True)
class CaptureRuntimeProfile:
    backend: str
    af_packet_zero_copy_requested: bool
    hardware_timestamping_requested: bool


def capture_runtime_profile_from_env() -> CaptureRuntimeProfile:
    backend = os.environ.get("EDGE_CAPTURE_BACKEND", "scapy").strip().lower() or "scapy"
    zero_copy = os.environ.get("EDGE_CAPTURE_AF_PACKET_ZERO_COPY", "").strip().lower() in {"1", "true", "yes"}
    hw_ts = os.environ.get("EDGE_CAPTURE_HW_TIMESTAMPING", "").strip().lower() in {"1", "true", "yes"}
    return CaptureRuntimeProfile(
        backend=backend,
        af_packet_zero_copy_requested=zero_copy,
        hardware_timestamping_requested=hw_ts,
    )


def create_capture(interface: str, sink: PacketSink):
    profile = capture_runtime_profile_from_env()
    # Current implementation keeps Scapy runtime but exposes AF_PACKET/hw-timestamping
    # intent flags for operator validation and future backend swaps.
    return ScapyPacketCapture(config=ScapyCaptureConfig(interface=interface), sink=sink), profile
