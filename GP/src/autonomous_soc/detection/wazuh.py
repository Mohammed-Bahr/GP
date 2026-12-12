"""Wazuh rule and alert metadata support.

Wazuh rules use XML-based rule definitions with rule ID, level, groups, and
detection patterns. This module parses Wazuh rules and matches them against
AlertEvents, preserving Wazuh alert metadata (rule ID, rule groups, agent info).
"""

from __future__ import annotations

import re
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent
from autonomous_soc.detection.rules import DetectionRule, RuleSeverity, RuleType

logger = get_logger(__name__)


class WazuhRule(DetectionRule):
    """A Wazuh detection rule adapted to the DetectionRule framework.

    Supports Wazuh rule fields: id, level, description, groups, match, regex,
    decode_field, and condition.
    """

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        level: int,
        groups: list[str] | None = None,
        match_patterns: list[str] | None = None,
        regex_patterns: list[str] | None = None,
        decode_field: str | None = None,
        version: str = "1.0.0",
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
            rule_type=RuleType.WAZUH,
            version=version,
            severity=self._level_to_severity(level),
            confidence=confidence,
            mitre_techniques=mitre_techniques or [],
            threshold={"wazuh_level": level},
            enabled=enabled,
            tags=tags or [],
            recommended_actions=recommended_actions or [],
        )
        self.level = level
        self.groups = groups or []
        self.match_patterns = match_patterns or []
        self.regex_patterns = regex_patterns or []
        self.decode_field = decode_field
        self._compiled_regex: list[re.Pattern] = []
        for pattern in self.regex_patterns:
            try:
                self._compiled_regex.append(re.compile(pattern))
            except re.error as exc:
                logger.warning(
                    "Invalid Wazuh regex pattern",
                    extra={"rule_id": rule_id, "pattern": pattern, "error": str(exc)},
                )

    @staticmethod
    def _level_to_severity(level: int) -> RuleSeverity:
        """Map Wazuh rule level (0-15+) to RuleSeverity."""
        if level >= 13:
            return RuleSeverity.CRITICAL
        if level >= 10:
            return RuleSeverity.HIGH
        if level >= 7:
            return RuleSeverity.MEDIUM
        if level >= 4:
            return RuleSeverity.LOW
        return RuleSeverity.INFO

    def _matches(self, alert: AlertEvent) -> tuple[bool, dict, str]:
        """Evaluate Wazuh rule against an alert."""
        evidence: dict = {
            "wazuh_rule_id": self.rule_id,
            "wazuh_level": self.level,
            "wazuh_groups": list(self.groups),
        }
        explanation_parts: list[str] = []
        matched = False

        # Determine which field to match against
        target_value = None
        if self.decode_field:
            target_value = self._get_decoded_field(alert, self.decode_field)
            evidence["decode_field"] = self.decode_field
            evidence["decode_field_value"] = target_value

        # Match against match patterns (substring match)
        if self.match_patterns:
            match_hits = []
            for pattern in self.match_patterns:
                search_text = str(target_value) if target_value is not None else ""
                # Also search across all alert string fields
                for field_name in ("action", "username", "hostname", "process_name",
                                   "command_line", "file_path", "authentication_status",
                                   "network_status", "source", "source_type"):
                    field_val = getattr(alert, field_name, None)
                    if field_val and pattern.lower() in str(field_val).lower():
                        match_hits.append(f"{field_name}:{field_val}")
                        break
                else:
                    if pattern.lower() in search_text.lower():
                        match_hits.append(f"decode_field:{target_value}")

            if match_hits:
                matched = True
                explanation_parts.append(f"match patterns hit: {', '.join(match_hits[:5])}")
                evidence["match_hits"] = match_hits

        # Match against regex patterns
        if self._compiled_regex:
            regex_hits = []
            search_text = str(target_value) if target_value is not None else ""
            all_text = " ".join(
                str(getattr(alert, f, None) or "")
                for f in ("action", "username", "hostname", "process_name",
                          "command_line", "file_path", "authentication_status",
                          "network_status")
            )
            combined_text = f"{search_text} {all_text}".strip()
            for regex in self._compiled_regex:
                m = regex.search(combined_text)
                if m:
                    regex_hits.append(regex.pattern)
                    matched = True

            if regex_hits:
                explanation_parts.append(f"regex patterns hit: {', '.join(regex_hits[:5])}")
                evidence["regex_hits"] = regex_hits

        # Check Wazuh level threshold (already in self.threshold)
        if matched:
            evidence["rule_level_met"] = True
            explanation = "; ".join(explanation_parts)
        else:
            explanation = f"Wazuh rule {self.rule_id} (level {self.level}) did not match"

        return matched, evidence, explanation

    def _get_decoded_field(self, alert: AlertEvent, field_name: str) -> Any:
        """Get a decoded field value from the alert."""
        field_map = {
            "srcip": alert.source_ip,
            "dstip": alert.destination_ip,
            "srcport": alert.source_port,
            "dstport": alert.destination_port,
            "proto": alert.protocol,
            "user": alert.username,
            "hostname": alert.hostname,
            "process": alert.process_name,
            "command": alert.command_line,
            "file": alert.file_path,
            "status": alert.authentication_status,
        }
        return field_map.get(field_name)

    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update({
            "level": self.level,
            "groups": self.groups,
            "match_patterns": self.match_patterns,
            "regex_patterns": self.regex_patterns,
            "decode_field": self.decode_field,
        })
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "WazuhRule":
        return cls(
            rule_id=data["rule_id"],
            name=data["name"],
            description=data.get("description", ""),
            level=data.get("level", 5),
            groups=data.get("groups", []),
            match_patterns=data.get("match_patterns", []),
            regex_patterns=data.get("regex_patterns", []),
            decode_field=data.get("decode_field"),
            version=data.get("version", "1.0.0"),
            severity=RuleSeverity(data.get("severity", "medium")),
            confidence=data.get("confidence", 0.8),
            mitre_techniques=data.get("mitre_techniques", []),
            enabled=data.get("enabled", True),
            tags=data.get("tags", []),
            recommended_actions=data.get("recommended_actions", []),
        )


__all__ = ["WazuhRule"]
