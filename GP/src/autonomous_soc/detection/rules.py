"""Rule-based detection framework.

Provides DetectionRule, RuleEngine, SigmaRule, and WazuhRule classes.
Every rule carries versioning, severity, confidence, MITRE ATT&CK references,
and configurable thresholds. The LLM never replaces detection rules.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, DetectorType, Signal
from autonomous_soc.core.models import AlertEvent, Signal

logger = get_logger(__name__)


class RuleSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleType(str, Enum):
    SIGMA = "sigma"
    WAZUH = "wazuh"
    CUSTOM = "custom"
    THRESHOLD = "threshold"
    CORRELATION = "correlation"


class DetectionRule:
    """A detection rule with versioning, severity, confidence, and MITRE mapping."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        rule_type: RuleType,
        version: str = "1.0.0",
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        confidence: float = 0.8,
        mitre_techniques: list[str] | None = None,
        threshold: dict[str, Any] | None = None,
        enabled: bool = True,
        tags: list[str] | None = None,
        recommended_actions: list[str] | None = None,
    ) -> None:
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.rule_type = rule_type
        self.version = version
        self.severity = severity
        self.confidence = max(0.0, min(1.0, confidence))
        self.mitre_techniques = mitre_techniques or []
        self.threshold = threshold or {}
        self.enabled = enabled
        self.tags = tags or []
        self.recommended_actions = recommended_actions or []
        self._compiled_patterns: dict[str, re.Pattern] = {}

    def evaluate(self, alert: AlertEvent) -> Signal | None:
        """Evaluate the rule against an alert. Returns a Signal if matched."""
        if not self.enabled:
            return None

        matched, evidence, explanation = self._matches(alert)
        if not matched:
            return None

        # Check thresholds
        if not self._check_thresholds(alert, evidence):
            return None

        self._increment_trigger_count()
        return self._build_signal(alert, evidence, explanation)

    def _matches(self, alert: AlertEvent) -> tuple[bool, dict, str]:
        """Subclasses implement matching logic."""
        raise NotImplementedError

    def _check_thresholds(self, alert: AlertEvent, evidence: dict) -> bool:
        """Check rule-specific thresholds (count, time window, ratio, etc.)."""
        if not self.threshold:
            return True

        # Count-based threshold over a time window
        if "min_count" in self.threshold:
            count = evidence.get("event_count", 1)
            if count < self.threshold["min_count"]:
                return False

        # Ratio threshold (e.g., failed/success ratio)
        if "min_ratio" in self.threshold:
            ratio = evidence.get("ratio", 0.0)
            if ratio < self.threshold["min_ratio"]:
                return False

        # Time window check
        if "time_window_minutes" in self.threshold:
            # Evidence should contain timestamps
            timestamps = evidence.get("timestamps", [])
            if timestamps and len(timestamps) >= 2:
                try:
                    ts_list = [datetime.fromisoformat(str(t)) for t in timestamps]
                    span = (max(ts_list) - min(ts_list)).total_seconds() / 60.0
                    if span > self.threshold["time_window_minutes"]:
                        return False
                except (ValueError, TypeError):
                    pass

        return True

    def _build_signal(
        self, alert: AlertEvent, evidence: dict, explanation: str
    ) -> Signal:
        severity_val = self.severity
        if hasattr(severity_val, "value"):
            severity_val = severity_val.value
        return Signal(
            detector_id=f"{self.rule_type.value}:{self.rule_id}",
            detector_type=DetectorType.DETERMINISTIC,
            alert_ids=[alert.alert_id],
            rule_id=self.rule_id,
            severity=severity_val,
            score=self.confidence,
            confidence=self.confidence,
            explanation=explanation,
            mitre_techniques=list(self.mitre_techniques),
            evidence_refs=[str(alert.raw_id)] if alert.raw_id else [],
            model_id=None,
            model_version=None,
            feature_snapshot={
                "rule_version": self.version,
                "rule_type": self.rule_type.value,
                "trigger_count": self.trigger_count,
            },
        )

    def _increment_trigger_count(self) -> None:
        self.trigger_count = getattr(self, "trigger_count", 0) + 1

    def to_dict(self) -> dict:
        severity_val = self.severity
        if hasattr(severity_val, "value"):
            severity_val = severity_val.value
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type.value,
            "version": self.version,
            "severity": severity_val,
            "confidence": self.confidence,
            "mitre_techniques": self.mitre_techniques,
            "threshold": self.threshold,
            "enabled": self.enabled,
            "tags": self.tags,
            "recommended_actions": self.recommended_actions,
            "trigger_count": getattr(self, "trigger_count", 0),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DetectionRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            rule_type=RuleType(data.get("rule_type", "custom")),
            version=data.get("version", "1.0.0"),
            severity=RuleSeverity(data.get("severity", "medium")),
            confidence=data.get("confidence", 0.8),
            mitre_techniques=data.get("mitre_techniques", []),
            threshold=data.get("threshold", {}),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            recommended_actions=data.get("recommended_actions", []),
        )


class RuleEngine:
    """Evaluates multiple detection rules against alerts."""

    def __init__(self) -> None:
        self._rules: dict[str, DetectionRule] = {}
        self._rules_by_type: dict[RuleType, list[DetectionRule]] = {}

    def add_rule(self, rule: DetectionRule) -> None:
        self._rules[rule.rule_id] = rule
        self._rules_by_type.setdefault(rule.rule_type, []).append(rule)
        logger.debug("Rule registered", extra={"rule_id": rule.rule_id, "type": rule.rule_type.value})

    def remove_rule(self, rule_id: str) -> bool:
        rule = self._rules.pop(rule_id, None)
        if rule is None:
            return False
        self._rules_by_type[rule.rule_type] = [
            r for r in self._rules_by_type.get(rule.rule_type, []) if r.rule_id != rule_id
        ]
        return True

    def get_rule(self, rule_id: str) -> DetectionRule | None:
        return self._rules.get(rule_id)

    def list_rules(self, rule_type: RuleType | None = None) -> list[DetectionRule]:
        if rule_type is None:
            return list(self._rules.values())
        return list(self._rules_by_type.get(rule_type, []))

    def evaluate(self, alert: AlertEvent) -> list[Signal]:
        """Evaluate all enabled rules against an alert."""
        signals: list[Signal] = []
        for rule in self._rules.values():
            if not rule.enabled:
                continue
            try:
                signal = rule.evaluate(alert)
                if signal is not None:
                    signals.append(signal)
            except Exception as exc:  # noqa: BLE001 - rule must not crash pipeline
                logger.warning(
                    "Rule evaluation failed",
                    extra={"rule_id": rule.rule_id, "error": str(exc)},
                )
        return signals

    def load_from_directory(self, rules_dir: str) -> int:
        """Load rules from YAML/JSON files in a directory."""
        count = 0
        path = Path(rules_dir)
        if not path.is_dir():
            logger.warning("Rules directory not found", extra={"path": rules_dir})
            return 0

        for rule_file in path.glob("*.yaml") + path.glob("*.yml") + path.glob("*.json"):
            try:
                with rule_file.open("r", encoding="utf-8") as fh:
                    if rule_file.suffix == ".json":
                        data = json.load(fh)
                    else:
                        data = yaml.safe_load(fh)
                if isinstance(data, list):
                    for item in data:
                        rule = DetectionRule.from_dict(item)
                        self.add_rule(rule)
                        count += 1
                elif isinstance(data, dict):
                    rule = DetectionRule.from_dict(data)
                    self.add_rule(rule)
                    count += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Failed to load rule file",
                    extra={"file": str(rule_file), "error": str(exc)},
                )
        return count

    def get_stats(self) -> dict:
        return {
            "total_rules": len(self._rules),
            "enabled_rules": sum(1 for r in self._rules.values() if r.enabled),
            "rules_by_type": {
                t.value: len(rules) for t, rules in self._rules_by_type.items()
            },
            "total_triggers": sum(getattr(r, "trigger_count", 0) for r in self._rules.values()),
        }


__all__ = [
    "RuleSeverity",
    "RuleType",
    "DetectionRule",
    "RuleEngine",
]
