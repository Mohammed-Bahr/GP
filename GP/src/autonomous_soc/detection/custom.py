"""Custom Python detection rules.

Allows users to define detection logic as Python callables. Each custom rule
wraps a callable that receives an AlertEvent and returns an optional detection
result dict. Rules are versioned, have severity/confidence/MITRE mapping, and
produce Signals with full provenance.
"""

from __future__ import annotations

from typing import Any, Callable

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.detection.rules import DetectionRule, RuleSeverity, RuleType

logger = get_logger(__name__)


class CustomPythonRule(DetectionRule):
    """A detection rule backed by a Python callable.

    The callable signature is:
        func(alert: AlertEvent) -> dict | None

    If it returns None, no detection. If it returns a dict, it should contain:
        - matched: bool
        - evidence: dict (optional)
        - explanation: str (optional)
        - severity: str (optional, overrides rule severity)
        - confidence: float (optional, overrides rule confidence)
        - mitre_techniques: list[str] (optional, overrides rule MITRE)
        - recommended_actions: list[str] (optional)
    """

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        detection_fn: Callable[[AlertEvent], dict | None],
        version: str = "1.0.0",
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        confidence: float = 0.8,
        mitre_techniques: list[str] | None = None,
        threshold: dict[str, Any] | None = None,
        enabled: bool = True,
        tags: list[str] | None = None,
        recommended_actions: list[str] | None = None,
    ) -> None:
        super().__init__(
            rule_id=rule_id,
            name=name,
            description=description,
            rule_type=RuleType.CUSTOM,
            version=version,
            severity=severity,
            confidence=confidence,
            mitre_techniques=mitre_techniques or [],
            threshold=threshold or {},
            enabled=enabled,
            tags=tags or [],
            recommended_actions=recommended_actions or [],
        )
        self.detection_fn = detection_fn

    def _matches(self, alert: AlertEvent) -> tuple[bool, dict, str]:
        """Invoke the custom detection function."""
        try:
            result = self.detection_fn(alert)
        except Exception as exc:  # noqa: BLE001 - custom rule must not crash
            logger.warning(
                "Custom rule raised exception",
                extra={"rule_id": self.rule_id, "error": str(exc)},
            )
            return False, {}, f"Custom rule error: {exc}"

        if not result or not isinstance(result, dict):
            return False, {}, ""

        matched = result.get("matched", False)
        evidence = result.get("evidence", {})
        explanation = result.get(
            "explanation", f"Custom rule '{self.name}' matched"
        )

        # Allow per-evaluation overrides
        if "severity" in result and result["severity"]:
            self.severity = RuleSeverity(result["severity"])
        if "confidence" in result and result["confidence"] is not None:
            self.confidence = max(0.0, min(1.0, float(result["confidence"])))
        if "mitre_techniques" in result and result["mitre_techniques"]:
            self.mitre_techniques = list(result["mitre_techniques"])
        if "recommended_actions" in result and result["recommended_actions"]:
            self.recommended_actions = list(result["recommended_actions"])

        return matched, evidence, explanation

    def _build_signal(
        self, alert: AlertEvent, evidence: dict, explanation: str
    ) -> Signal:
        # Use potentially overridden severity/confidence/MITRE from the last eval
        signal = super()._build_signal(alert, evidence, explanation)
        # Override with per-evaluation values if set during _matches
        # (severity/confidence/mitre already set on self by _matches)
        return signal

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["detection_fn"] = "<custom_python_callable>"
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "CustomPythonRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            detection_fn=lambda alert: None,
            version=data.get("version", "1.0.0"),
            severity=RuleSeverity(data.get("severity", "medium")),
            confidence=data.get("confidence", 0.8),
            mitre_techniques=data.get("mitre_techniques", []),
            threshold=data.get("threshold", {}),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            recommended_actions=data.get("recommended_actions", []),
        )


class ThresholdRule(DetectionRule):
    """A threshold-based detection rule that fires when events exceed a
    configured count within a time window."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        count_threshold: int,
        time_window_seconds: int,
        group_by_fields: list[str] | None = None,
        version: str = "1.0.0",
        severity: RuleSeverity = RuleSeverity.MEDIUM,
        confidence: float = 0.8,
        mitre_techniques: list[str] | None = None,
        enabled: bool = True,
        tags: list[str] | None = None,
        recommended_actions: list[str] | None = None,
    ) -> None:
        super().__init__(
            rule_id=rule_id,
            name=name,
            description=description,
            rule_type=RuleType.THRESHOLD,
            version=version,
            severity=severity,
            confidence=confidence,
            mitre_techniques=mitre_techniques or [],
            threshold={
                "count_threshold": count_threshold,
                "time_window_seconds": time_window_seconds,
                "group_by_fields": group_by_fields or [],
            },
            enabled=enabled,
            tags=tags or [],
            recommended_actions=recommended_actions or [],
        )
        self.count_threshold = count_threshold
        self.time_window_seconds = time_window_seconds
        self.group_by_fields = group_by_fields or []
        self._event_cache: dict[str, list[dict]] = {}

    def _matches(self, alert: AlertEvent) -> tuple[bool, dict, str]:
        """Check if event count exceeds threshold within time window."""
        from datetime import UTC, datetime

        # Build group key
        group_values = []
        for field in self.group_by_fields:
            val = getattr(alert, field, None)
            group_values.append(str(val) if val is not None else "null")
        group_key = "|".join(group_values)

        now = datetime.now(UTC)
        cutoff = now.timestamp() - self.time_window_seconds

        # Get or create event cache for this group
        if group_key not in self._event_cache:
            self._event_cache[group_key] = []

        # Add current event
        self._event_cache[group_key].append({
            "timestamp": now.timestamp(),
            "alert_id": str(alert.alert_id),
        })

        # Evict old events
        self._event_cache[group_key] = [
            e for e in self._event_cache[group_key]
            if e["timestamp"] >= cutoff
        ]

        event_count = len(self._event_cache[group_key])
        matched = event_count >= self.count_threshold

        evidence = {
            "group_key": group_key,
            "group_by_fields": self.group_by_fields,
            "event_count": event_count,
            "count_threshold": self.count_threshold,
            "time_window_seconds": self.time_window_seconds,
            "recent_event_ids": [e["alert_id"] for e in self._event_cache[group_key]],
        }

        if matched:
            explanation = (
                f"Threshold exceeded: {event_count} events in "
                f"{self.time_window_seconds}s window (threshold: {self.count_threshold})"
            )
        else:
            explanation = (
                f"Below threshold: {event_count} events in "
                f"{self.time_window_seconds}s window (threshold: {self.count_threshold})"
            )

        return matched, evidence, explanation

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["count_threshold"] = self.count_threshold
        data["time_window_seconds"] = self.time_window_seconds
        data["group_by_fields"] = self.group_by_fields
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ThresholdRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            count_threshold=data.get("count_threshold", 5),
            time_window_seconds=data.get("time_window_seconds", 600),
            group_by_fields=data.get("group_by_fields", []),
            version=data.get("version", "1.0.0"),
            severity=RuleSeverity(data.get("severity", "medium")),
            confidence=data.get("confidence", 0.8),
            mitre_techniques=data.get("mitre_techniques", []),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            recommended_actions=data.get("recommended_actions", []),
        )


__all__ = ["CustomPythonRule", "ThresholdRule"]
