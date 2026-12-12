"""ML detection interfaces and types.

Defines the contract for ML anomaly detectors used by the detection engine.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Protocol


class MLModelType(str, Enum):
    """Types of ML models supported."""

    ISOLATION_FOREST = "isolation_forest"
    LOCAL_OUTLIER_FACTOR = "local_outlier_factor"
    ONE_CLASS_SVM = "one_class_svm"
    DBSCAN = "dbscan"
    RANDOM_FOREST = "random_forest"
    XGBOOST = "xgboost"


class MLDetectorInterface(Protocol):
    """Protocol for ML anomaly detectors.

    Implementations must provide train() and detect() methods.
    """

    model_id: str
    model_version: str
    model_type: MLModelType

    def is_trained(self) -> bool: ...
    def train(self, feature_vectors: list[Any]) -> None: ...
    def detect(self, alert: Any) -> list[Any]: ...


__all__ = [
    "MLModelType",
    "MLDetectorInterface",
]
