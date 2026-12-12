"""Sigma rule support for the detection engine.

Sigma is a generic signature format for SIEM systems. This module provides
parsing and evaluation of Sigma rules without depending on the Sigma Python
library (to keep dependencies minimal and offline-capable).
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent
from autonomous_soc.detection.rules import DetectionRule, RuleSeverity, RuleType

logger = get_logger(__name__)


class SigmaRule(DetectionRule):
    """A Sigma detection rule adapted to the DetectionRule framework.

    Supports a subset of Sigma fields: title, description, detection (selection
    and condition), level, tags, references.
    """

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        detection_logic: dict[str, Any],
        condition: str = "selection",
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
            rule_type=RuleType.SIGMA,
            version=version,
            severity=severity,
            confidence=confidence,
            mitre_techniques=mitre_techniques or [],
            enabled=enabled,
            tags=tags or [],
            recommended_actions=recommended_actions or [],
        )
        self.detection_logic = detection_logic
        self.condition = condition
        self._compiled_selections: dict[str, list[tuple[str, str, Any]]] = {}

    def _matches(self, alert: AlertEvent) -> tuple[bool, dict, str]:
        """Evaluate Sigma detection logic against an alert."""
        evidence: dict = {}
        matched = False
        explanation_parts: list[str] = []

        # Evaluate each selection block
        selections = self.detection_logic.get("selection", {})
        if not isinstance(selections, dict):
            selections = {}

        selection_results: dict[str, bool] = {}
        for selection_name, selection_fields in selections.items():
            if not isinstance(selection_fields, dict):
                continue
            field_matches = []
            for field_name, field_value in selection_fields.items():
                alert_value = self._get_alert_field(alert, field_name)
                match = self._sigma_field_match(alert_value, field_value)
                field_matches.append((field_name, alert_value, field_value, match))
                if match:
                    evidence[f"{selection_name}.{field_name}"] = alert_value

            all_match = all(m[3] for m in field_matches) if field_matches else False
            selection_results[selection_name] = all_match

            if all_match:
                matched_fields = [m[0] for m in field_matches if m[3]]
                explanation_parts.append(
                    f"selection '{selection_name}' matched: {', '.join(matched_fields)}"
                )

        # Evaluate condition (simple AND/OR of selection names)
        matched = self._evaluate_condition(selection_results, self.condition)

        if matched:
            explanation = "; ".join(explanation_parts) if explanation_parts else "Sigma rule matched"
        else:
            explanation = "Sigma rule did not match"

        return matched, evidence, explanation

    def _get_alert_field(self, alert: AlertEvent, field_name: str) -> Any:
        """Extract a field value from an AlertEvent using Sigma-style field mapping."""
        # Direct attribute access
        field_map = {
            "event.category": alert.category.value,
            "event.action": alert.action,
            "event.severity": alert.severity,
            "event.outcome": alert.outcome.value,
            "source.ip": alert.source_ip,
            "destination.ip": alert.destination_ip,
            "source.port": alert.source_port,
            "destination.port": alert.destination_port,
            "network.protocol": alert.protocol,
            "user.name": alert.username,
            "host.name": alert.hostname,
            "process.name": alert.process_name,
            "process.command_line": alert.command_line,
            "file.path": alert.file_path,
            "event.authentication_status": alert.authentication_status,
            "event.network_status": alert.network_status,
        }
        if field_name in field_map:
            return field_map[field_name]

        # Check nested dicts
        if field_name.startswith("host."):
            key = field_name.split(".", 1)[1]
            return alert.host.get(key)
        if field_name.startswith("user."):
            key = field_name.split(".", 1)[1]
            return alert.user.get(key)
        if field_name.startswith("process."):
            key = field_name.split(".", 1)[1]
            return alert.process.get(key)
        if field_name.startswith("network."):
            key = field_name.split(".", 1)[1]
            return alert.network.get(key)
        if field_name.startswith("file."):
            key = field_name.split(".", 1)[1]
            return alert.file.get(key)

        # Check enrichment and labels
        if field_name in alert.enrichment:
            return alert.enrichment[field_name]
        if field_name in alert.labels:
            return alert.labels[field_name]

        return None

    @staticmethod
    def _sigma_field_match(alert_value: Any, sigma_value: Any) -> bool:
        """Match a Sigma field value against an alert value.

        Supports:
        - Exact match
        - Glob/wildcard match (* and ?)
        - Contains (|contains)
        - Startswith (|startswith)
        - Endswith (|endswith)
        - Regex (|regex)
        - In list
        - Greater/less than (|> , |< )
        """
        if isinstance(sigma_value, dict):
            # Modifier-based match
            for modifier, mod_value in sigma_value.items():
                if modifier == "contains":
                    return str(alert_value).find(str(mod_value)) != -1
                if modifier == "startswith":
                    return str(alert_value).startswith(str(mod_value))
                if modifier == "endswith":
                    return str(alert_value).endswith(str(mod_value))
                if modifier == "regex":
                    try:
                        return re.search(str(mod_value), str(alert_value or "")) is not None
                    except re.error:
                        return False
                if modifier == ">":
                    try:
                        return float(alert_value) > float(mod_value)
                    except (ValueError, TypeError):
                        return False
                if modifier == "<":
                    try:
                        return float(alert_value) < float(mod_value)
                    except (ValueError, TypeError):
                        return False
                if modifier == ">=":
                    try:
                        return float(alert_value) >= float(mod_value)
                    except (ValueError, TypeError):
                        return False
                if modifier == "<=":
                    try:
                        return float(alert_value) <= float(mod_value)
                    except (ValueError, TypeError):
                        return False
                return False
            return False

        if isinstance(sigma_value, list):
            # IN list match
            return alert_value in sigma_value

        # Direct match or glob match
        if isinstance(sigma_value, str) and ("*" in sigma_value or "?" in sigma_value):
            if alert_value is None:
                return False
            return fnmatch.fnmatch(str(alert_value), sigma_value)

        return alert_value == sigma_value

    @staticmethod
    def _evaluate_condition(results: dict[str, bool], condition: str) -> bool:
        """Evaluate a simple condition string like 'selection' or '1 of them'."""
        if not results:
            return False

        condition = condition.strip()

        # Single selection reference
        if condition in results:
            return results[condition]

        # "1 of them", "all of them", etc.
        if "of them" in condition:
            try:
                count = int(condition.split()[0])
            except (ValueError, IndexError):
                count = 1
            matched_count = sum(1 for v in results.values() if v)
            total = len(results)
            if count == 1 and total > 0:
                return matched_count >= 1
            return matched_count >= count

        # Simple AND/OR
        if " and " in condition:
            parts = [p.strip() for p in condition.split(" and ")]
            return all(results.get(p, False) for p in parts)
        if " or " in condition:
            parts = [p.strip() for p in condition.split(" or ")]
            return any(results.get(p, False) for p in parts)

        # Default: all must match
        return all(results.values())

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["detection_logic"] = self.detection_logic
        data["condition"] = self.condition
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "SigmaRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            detection_logic=data.get("detection_logic", {}),
            condition=data.get("condition", "selection"),
            version=data.get("version", "1.0.0"),
            severity=RuleSeverity(data.get("severity", "medium")),
            confidence=data.get("confidence", 0.8),
            mitre_techniques=data.get("mitre_techniques", []),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            recommended_actions=data.get("recommended_actions", []),
        )


__all__ = ["SigmaRule"]
