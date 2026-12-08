"""
AEGIS-NIDS Core Source Package.
Organized into:
  - pipeline: Data preprocessing, feature engineering, and flow aggregation
  - models: Ensemble model training (RF, AdaBoost, XGBoost) and evaluation benchmarks
  - engine: Real-time inference, alert dispatching, SHAP XAI, traffic simulation, and system telemetry
"""

# Re-export key components for clean top-level imports
from .pipeline import (
    DataPreprocessor,
    FeatureExtractor,
    select_features,
    Flow,
    FlowBuilder,
)
from .models import (
    train_random_forest,
    train_adaboost,
    train_xgboost,
    compare_models,
)
from .engine import (
    Predictor,
    AlertManager,
    ModelExplainer,
    PacketCapture,
    TrafficSimulator,
    get_open_system_windows,
    get_active_system_ports,
    get_network_interfaces_info,
)

__all__ = [
    "DataPreprocessor",
    "FeatureExtractor",
    "select_features",
    "Flow",
    "FlowBuilder",
    "train_random_forest",
    "train_adaboost",
    "train_xgboost",
    "compare_models",
    "Predictor",
    "AlertManager",
    "ModelExplainer",
    "PacketCapture",
    "TrafficSimulator",
    "get_open_system_windows",
    "get_active_system_ports",
    "get_network_interfaces_info",
]
