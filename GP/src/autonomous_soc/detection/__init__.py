"""Detection engine for the Autonomous SOC platform.

Provides rule-based detection (Sigma, Wazuh, custom Python rules) and optional
ML anomaly detection. Every detection contains a detection ID, source event IDs,
rule/model identifier, timestamp, severity, confidence, explanation, supporting
evidence, and recommended investigation steps.

The LLM never replaces detection rules - detection is deterministic Python.
"""

from autonomous_soc.detection.custom import CustomPythonRule, ThresholdRule
from autonomous_soc.detection.engine import DetectionEngine
from autonomous_soc.detection.mitre import (
    ATTACKTechnique,
    ATTACKMapping,
    MitreMapper,
    ATTACK_KNOWLEDGE_BASE,
    TACTIC_IDS,
)
from autonomous_soc.detection.rules import (
    DetectionRule,
    RuleEngine,
    RuleSeverity,
    RuleType,
)
from autonomous_soc.detection.sigma import SigmaRule
from autonomous_soc.detection.wazuh import WazuhRule

# Detection categories
from autonomous_soc.detection.detections.auth import build_all_auth_rules
from autonomous_soc.detection.detections.endpoint import build_all_endpoint_rules
from autonomous_soc.detection.detections.network import build_all_network_rules
from autonomous_soc.detection.detections.database import build_all_database_rules
from autonomous_soc.detection.detections.cloud import build_all_cloud_rules

# ML detection (optional)
from autonomous_soc.detection.ml import (
    MLDetectorInterface,
    MLModelType,
    BaseMLDetector,
    IsolationForestDetector,
    LocalOutlierFactorDetector,
    OneClassSVMDetector,
    DBSCANDetector,
    RandomForestDetector,
    XGBoostDetector,
    FeatureVector,
    HAS_NUMPY,
    HAS_SKLEARN,
    HAS_XGBOOST,
)


def build_default_detection_engine(
    ml_enabled: bool = False,
    ml_detector: MLDetectorInterface | None = None,
) -> DetectionEngine:
    """Build a detection engine with all default rules loaded.

    Loads detection rules from all categories: authentication, endpoint,
    network, database, and cloud.
    """
    engine = DetectionEngine(ml_enabled=ml_enabled, ml_detector=ml_detector)

    # Load all rule categories
    for rules in (
        build_all_auth_rules(),
        build_all_endpoint_rules(),
        build_all_network_rules(),
        build_all_database_rules(),
        build_all_cloud_rules(),
    ):
        for rule in rules:
            engine.add_rule(rule)

    return engine


__all__ = [
    # Engine
    "DetectionEngine",
    "build_default_detection_engine",
    # Rules
    "DetectionRule",
    "RuleEngine",
    "RuleSeverity",
    "RuleType",
    "CustomPythonRule",
    "ThresholdRule",
    "SigmaRule",
    "WazuhRule",
    # MITRE
    "ATTACKTechnique",
    "ATTACKMapping",
    "MitreMapper",
    "ATTACK_KNOWLEDGE_BASE",
    "TACTIC_IDS",
    # ML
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
