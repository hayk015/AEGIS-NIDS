"""
Real-Time Detection Engine, Telemetry, Packet Capture, Explanations, and Alert Management.
"""
from .predictor import Predictor
from .alert_manager import AlertManager
from .explainability import ModelExplainer
from .packet_capture import PacketCapture
from .traffic_simulator import TrafficSimulator
from .system_monitor import (
    get_open_system_windows,
    get_active_system_ports,
    get_network_interfaces_info,
)

__all__ = [
    "Predictor",
    "AlertManager",
    "ModelExplainer",
    "PacketCapture",
    "TrafficSimulator",
    "get_open_system_windows",
    "get_active_system_ports",
    "get_network_interfaces_info",
]
