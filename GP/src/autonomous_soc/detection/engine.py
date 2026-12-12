"""Detection engine orchestrator.

Coordinates rule-based detection (Sigma, Wazuh, custom Python) and optional ML
anomaly detection. Every detection is deterministic, versioned, and auditable.
The LLM never replaces detection rules.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import (
    AlertEvent,
    DetectorType,
    IncidentStatus,
    Signal,
)
from autonomous_soc.detection.ml.interfaces import MLDetectorInterface
from autonomous_soc.detection.rules import (
    DetectionRule,
    RuleEngine,
)
from autonomous_soc.detection.sigma import SigmaRule
from autonomous_soc.detection.wazuh import WazuhRule

logger = get_logger(__name__)


class DetectionEngine:
    """Main detection engine.

    Evaluates AlertEvents through rule-based detectors and optional ML detectors,
    producing Signal objects with full provenance.
    """

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        ml_detector: MLDetectorInterface | None = None,
        ml_enabled: bool = False,
    ) -> None:
        self.rule_engine = rule_engine or RuleEngine()
        self.ml_detector = ml_detector
        self.ml_enabled = ml_enabled
        self._detection_count = 0

    def detect(self, alert: AlertEvent) -> list[Signal]:
        """Run all detectors against an alert and return signals.

        Each signal contains:
          - detection_id
          - source event IDs
          - rule or model identifier
          - detection timestamp
          - severity
          - confidence
          - explanation
          - supporting evidence
          - recommended next investigation steps
        """
        signals: list[Signal] = []

        # Rule-based detection (deterministic Python)
        rule_signals = self.rule_engine.evaluate(alert)
        signals.extend(rule_signals)

        # Optional ML anomaly detection
        if self.ml_enabled and self.ml_detector is not None:
            try:
                ml_signals = self.ml_detector.detect(alert)
                signals.extend(ml_signals)
            except Exception as exc:  # noqa: BLE001 - ML must not crash pipeline
                logger.warning(
                    "ML detection failed",
                    extra={"alert_id": str(alert.alert_id), "error": str(exc)},
                )

        self._detection_count += len(signals)
        logger.debug(
            "Detection complete",
            extra={
                "alert_id": str(alert.alert_id),
                "signal_count": len(signals),
                "rule_signals": len(rule_signals),
            },
        )

        return signals

    def add_rule(self, rule: DetectionRule) -> None:
        """Add a detection rule to the engine."""
        self.rule_engine.add_rule(rule)

    def load_rules_from_directory(self, rules_dir: str) -> int:
        """Load detection rules from a directory of YAML/JSON files.

        Returns the number of rules loaded.
        """
        count = self.rule_engine.load_from_directory(rules_dir)
        logger.info("Rules loaded", extra={"rules_dir": rules_dir, "count": count})
        return count

    def get_detection_count(self) -> int:
        """Return the total number of signals produced."""
        return self._detection_count

    def set_ml_detector(self, detector: MLDetectorInterface, enabled: bool = True) -> None:
        """Set the ML detector and optionally enable it."""
        self.ml_detector = detector
        self.ml_enabled = enabled


__all__ = ["DetectionEngine"]
