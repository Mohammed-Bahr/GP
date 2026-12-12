"""ML anomaly detection module.

Provides optional machine learning-based anomaly detection for the detection engine.
Models include Isolation Forest, Local Outlier Factor, One-Class SVM, DBSCAN,
Random Forest (supervised), and XGBoost (supervised, if available).

An anomaly score never automatically means an attack - it is a signal for
investigation. All feature extraction and model execution is handled by Python.
"""

from autonomous_soc.detection.ml.interfaces import MLDetectorInterface, MLModelType
from autonomous_soc.detection.ml.ml_detectors import (
    BaseMLDetector,
    DBSCANDetector,
    FeatureVector,
    IsolationForestDetector,
    LocalOutlierFactorDetector,
    OneClassSVMDetector,
    RandomForestDetector,
    XGBoostDetector,
    HAS_NUMPY,
    HAS_SKLEARN,
    HAS_XGBOOST,
)

__all__ = [
    "MLDetectorInterface",
    "MLModelType",
    "BaseMLDetector",
    "IsolationForestDetector",
    "LocalOutlierFactorDetector",
    "OneClassSVMDetector",
    "DBSCANDetector",
    "RandomForestDetector",
    "XGBoostDetector",
    "FeatureVector",
    "HAS_NUMPY",
    "HAS_SKLEARN",
    "HAS_XGBOOST",
]
