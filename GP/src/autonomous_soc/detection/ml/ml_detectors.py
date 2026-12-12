"""ML anomaly detection interfaces.

Provides optional machine learning-based anomaly detection. Models include:
- Isolation Forest
- Local Outlier Factor
- One-Class SVM
- DBSCAN
- Random Forest (supervised)
- XGBoost (supervised, if available)

An anomaly score never automatically means an attack - it's a signal for
investigation. All feature extraction and model execution is handled by Python.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, DetectorType, Signal
from autonomous_soc.detection.ml.interfaces import MLDetectorInterface, MLModelType

logger = get_logger(__name__)

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False
    logger.warning("numpy not available - ML detection disabled")

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.svm import OneClassSVM
    from sklearn.cluster import DBSCAN
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    logger.warning("scikit-learn not available - ML detection disabled")

try:
    import xgboost as xgb
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False
    logger.info("xgboost not available - XGBoost model disabled")


@dataclass
class FeatureVector:
    """A feature vector extracted from an alert for ML detection."""

    alert_id: str
    features: dict[str, float]
    feature_names: list[str]
    timestamp: str


class BaseMLDetector(MLDetectorInterface):
    """Base class for ML anomaly detectors."""

    def __init__(
        self,
        model_type: MLModelType,
        model_id: str = "ml-default",
        model_version: str = "1.0.0",
        anomaly_threshold: float = 0.7,
        confidence: float = 0.6,
        mitre_techniques: list[str] | None = None,
    ) -> None:
        self.model_type = model_type
        self.model_id = model_id
        self.model_version = model_version
        self.anomaly_threshold = anomaly_threshold
        self.confidence = confidence
        self.mitre_techniques = mitre_techniques or []
        self._is_trained = False
        self._feature_names: list[str] = []

    def is_trained(self) -> bool:
        return self._is_trained

    def train(self, feature_vectors: list[FeatureVector]) -> None:
        """Train the model on feature vectors. Subclasses implement."""
        raise NotImplementedError

    def detect(self, alert: AlertEvent) -> list[Signal]:
        """Detect anomalies in an alert. Returns signals if anomalous."""
        if not self._is_trained:
            logger.warning(
                "ML detector not trained, skipping",
                extra={"model_id": self.model_id},
            )
            return []

        features = self._extract_features(alert)
        if features is None:
            return []

        anomaly_score = self._score(features)
        if anomaly_score < self.anomaly_threshold:
            return []

        # Anomaly score does NOT automatically mean an attack
        explanation = (
            f"ML anomaly detected (score: {anomaly_score:.3f}, "
            f"threshold: {self.anomaly_threshold:.3f}). "
            f"This is an anomaly, not necessarily an attack."
        )

        signal = Signal(
            detector_id=f"ml:{self.model_type.value}:{self.model_id}",
            detector_type=DetectorType.ML,
            alert_ids=[alert.alert_id],
            rule_id=self.model_id,
            severity="medium",
            score=anomaly_score,
            confidence=self.confidence,
            explanation=explanation,
            mitre_techniques=list(self.mitre_techniques),
            evidence_refs=[str(alert.raw_id)] if alert.raw_id else [],
            model_id=self.model_id,
            model_version=self.model_version,
            feature_snapshot=features,
        )
        return [signal]

    def _extract_features(self, alert: AlertEvent) -> dict[str, float] | None:
        """Extract numerical features from an alert. Subclasses can override."""
        features: dict[str, float] = {}

        # Basic numeric features
        features["source_port"] = float(alert.source_port or 0)
        features["destination_port"] = float(alert.destination_port or 0)

        # Categorical encoded simply
        features["is_auth_failure"] = 1.0 if (
            alert.category.value == "authentication" and
            alert.outcome.value == "failure"
        ) else 0.0

        features["is_success"] = 1.0 if alert.outcome.value == "success" else 0.0
        features["is_network"] = 1.0 if alert.category.value == "network" else 0.0
        features["is_process"] = 1.0 if alert.category.value == "process" else 0.0

        # Hour of day
        if alert.event_ts:
            features["hour_of_day"] = float(alert.event_ts.hour)
        else:
            features["hour_of_day"] = -1.0

        # IP presence
        features["has_source_ip"] = 1.0 if alert.source_ip else 0.0
        features["has_destination_ip"] = 1.0 if alert.destination_ip else 0.0

        self._feature_names = list(features.keys())
        return features

    def _score(self, features: dict[str, float]) -> float:
        """Score features for anomaly. Returns 0.0-1.0 (higher = more anomalous)."""
        raise NotImplementedError


class IsolationForestDetector(BaseMLDetector):
    """Isolation Forest anomaly detector.

    Isolates anomalies by randomly selecting features and split values.
    Anomalies are easier to isolate and have shorter paths in the trees.
    """

    def __init__(
        self,
        contamination: float = 0.1,
        n_estimators: int = 100,
        **kwargs: Any,
    ) -> None:
        super().__init__(model_type=MLModelType.ISOLATION_FOREST, **kwargs)
        self.contamination = contamination
        self.n_estimators = n_estimators
        self._model: Any = None

    def train(self, feature_vectors: list[FeatureVector]) -> None:
        if not HAS_SKLEARN:
            logger.error("scikit-learn not available for Isolation Forest")
            return
        if not feature_vectors:
            return

        import numpy as np

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])

        self._model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=42,
        )
        self._model.fit(X)
        self._is_trained = True
        logger.info(
            "Isolation Forest trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_SKLEARN:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        # Isolation Forest decision_function: higher = more normal, lower = more anomalous
        # Convert to anomaly score: 0.0 = normal, 1.0 = anomalous
        score = self._model.decision_function(X)[0]
        # Normalize roughly: scores typically range from -0.5 to 0.5
        anomaly_score = max(0.0, min(1.0, (0.5 - score) / 1.0))
        return anomaly_score


class LocalOutlierFactorDetector(BaseMLDetector):
    """Local Outlier Factor detector.

    Compares local density of a point to its neighbors. Points with much
    lower density than neighbors are outliers.
    """

    def __init__(
        self,
        n_neighbors: int = 20,
        contamination: float = 0.1,
        **kwargs: Any,
    ) -> None:
        super().__init__(model_type=MLModelType.LOCAL_OUTLIER_FACTOR, **kwargs)
        self.n_neighbors = n_neighbors
        self.contamination = contamination
        self._model: Any = None
        self._training_X: Any = None

    def train(self, feature_vectors: list[FeatureVector]) -> None:
        if not HAS_SKLEARN:
            logger.error("scikit-learn not available for LOF")
            return
        if not feature_vectors:
            return

        import numpy as np

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])

        self._training_X = X
        # LOF is typically used for outlier detection on the training set itself
        self._model = LocalOutlierFactor(
            n_neighbors=min(self.n_neighbors, len(X)),
            contamination=self.contamination,
            novelty=True,
        )
        self._model.fit(X)
        self._is_trained = True
        logger.info(
            "LOF trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_SKLEARN:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        # LOF decision_function: higher = more normal, lower = more anomalous
        score = self._model.decision_function(X)[0]
        anomaly_score = max(0.0, min(1.0, (0.0 - score) / 1.0))
        return anomaly_score


class OneClassSVMDetector(BaseMLDetector):
    """One-Class SVM anomaly detector.

    Learns a boundary around normal data; points outside are anomalies.
    """

    def __init__(
        self,
        nu: float = 0.1,
        kernel: str = "rbf",
        gamma: str = "scale",
        **kwargs: Any,
    ) -> None:
        super().__init__(model_type=MLModelType.ONE_CLASS_SVM, **kwargs)
        self.nu = nu
        self.kernel = kernel
        self.gamma = gamma
        self._model: Any = None

    def train(self, feature_vectors: list[FeatureVector]) -> None:
        if not HAS_SKLEARN:
            logger.error("scikit-learn not available for One-Class SVM")
            return
        if not feature_vectors:
            return

        import numpy as np

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])

        self._model = OneClassSVM(
            nu=self.nu,
            kernel=self.kernel,
            gamma=self.gamma,
        )
        self._model.fit(X)
        self._is_trained = True
        logger.info(
            "One-Class SVM trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_SKLEARN:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        # One-Class SVM decision_function: higher = more normal, lower = anomalous
        score = self._model.decision_function(X)[0]
        anomaly_score = max(0.0, min(1.0, (0.0 - score) / 1.0))
        return anomaly_score


class DBSCANDetector(BaseMLDetector):
    """DBSCAN density-based clustering detector.

    Points in low-density regions (noise points, label -1) are anomalies.
    """

    def __init__(
        self,
        eps: float = 0.5,
        min_samples: int = 5,
        **kwargs: Any,
    ) -> None:
        super().__init__(model_type=MLModelType.DBSCAN, **kwargs)
        self.eps = eps
        self.min_samples = min_samples
        self._model: Any = None
        self._training_X: Any = None

    def train(self, feature_vectors: list[FeatureVector]) -> None:
        if not HAS_SKLEARN:
            logger.error("scikit-learn not available for DBSCAN")
            return
        if not feature_vectors:
            return

        import numpy as np

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])

        self._training_X = X
        self._model = DBSCAN(eps=self.eps, min_samples=self.min_samples)
        self._model.fit(X)
        self._is_trained = True
        logger.info(
            "DBSCAN trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_SKLEARN:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        # Predict cluster label; -1 means noise/anomaly
        labels = self._model.fit_predict(X)
        if labels[0] == -1:
            return 1.0  # Anomaly
        return 0.2  # Low anomaly score for clustered point


class RandomForestDetector(BaseMLDetector):
    """Supervised Random Forest classifier for known attack patterns.

    Requires labeled training data. Only use when labeled datasets are available.
    """

    def __init__(
        self,
        n_estimators: int = 100,
        **kwargs: Any,
    ) -> None:
        super().__init__(model_type=MLModelType.RANDOM_FOREST, **kwargs)
        self.n_estimators = n_estimators
        self._model: Any = None
        self._labels: list[Any] = []

    def train(
        self,
        feature_vectors: list[FeatureVector],
        labels: list[int],
    ) -> None:
        """Train with labeled data (0=normal, 1=anomalous/malicious)."""
        if not HAS_SKLEARN:
            logger.error("scikit-learn not available for Random Forest")
            return
        if not feature_vectors or not labels:
            return

        import numpy as np

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])
        y = np.array(labels)

        self._model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            random_state=42,
        )
        self._model.fit(X, y)
        self._labels = labels
        self._is_trained = True
        logger.info(
            "Random Forest trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_SKLEARN:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        # Probability of class 1 (anomalous/malicious)
        probs = self._model.predict_proba(X)[0]
        # Find index of class 1
        classes = list(self._model.classes_)
        if 1 in classes:
            idx = classes.index(1)
            return float(probs[idx])
        # Fallback: max probability
        return float(max(probs))


class XGBoostDetector(BaseMLDetector):
    """Supervised XGBoost classifier for known attack patterns.

    Requires labeled training data and xgboost package. Only use when labeled
    datasets are available.
    """

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(model_type=MLModelType.XGBOOST, **kwargs)
        self._model: Any = None

    def train(
        self,
        feature_vectors: list[FeatureVector],
        labels: list[int],
    ) -> None:
        if not HAS_XGBOOST:
            logger.error("xgboost not available for XGBoost detector")
            return
        if not feature_vectors or not labels:
            return

        import numpy as np
        import xgboost as xgb

        self._feature_names = list(feature_vectors[0].features.keys())
        X = np.array([
            [fv.features.get(name, 0.0) for name in self._feature_names]
            for fv in feature_vectors
        ])
        y = np.array(labels)

        self._model = xgb.XGBClassifier(
            n_estimators=100,
            random_state=42,
            eval_metric="logloss",
        )
        self._model.fit(X, y)
        self._is_trained = True
        logger.info(
            "XGBoost trained",
            extra={"samples": len(feature_vectors), "features": len(self._feature_names)},
        )

    def _score(self, features: dict[str, float]) -> float:
        if self._model is None or not HAS_XGBOOST:
            return 0.0

        import numpy as np

        X = np.array([[
            features.get(name, 0.0) for name in self._feature_names
        ]])

        probs = self._model.predict_proba(X)[0]
        classes = list(self._model.classes_)
        if 1 in classes:
            idx = classes.index(1)
            return float(probs[idx])
        return float(max(probs))


__all__ = [
    "MLModelType",
    "MLDetectorInterface",
    "FeatureVector",
    "BaseMLDetector",
    "IsolationForestDetector",
    "LocalOutlierFactorDetector",
    "OneClassSVMDetector",
    "DBSCANDetector",
    "RandomForestDetector",
    "XGBoostDetector",
    "HAS_NUMPY",
    "HAS_SKLEARN",
    "HAS_XGBOOST",
]
