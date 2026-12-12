"""False-positive pattern detection for Tier 1 triage.

Detects known false-positive patterns in alerts so that benign activity can be
distinguished from genuine security events. Patterns are configurable and can
be extended without modifying core logic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from autonomous_soc.core.models import AlertEvent


@dataclass
class FPMatch:
    """Result of matching a false-positive pattern."""

    pattern_name: str
    description: str
    confidence: float = 0.0  # 0.0-1.0 confidence that this is a false positive
    matched_field: str | None = None
    matched_value: str | None = None


class FPMatcher:
    """Matches alerts against known false-positive patterns.

    Patterns are grouped by category and can be enabled/disabled individually.
    Matching is based on alert fields, enrichment data, and command-line content.
    """

    def __init__(
        self,
        patterns: dict[str, list[dict[str, Any]]] | None = None,
        enabled_categories: set[str] | None = None,
    ) -> None:
        self.patterns = patterns or self._default_patterns()
        self.enabled_categories = enabled_categories or set(self.patterns.keys())

    def _default_patterns(self) -> dict[str, list[dict[str, Any]]]:
        """Default false-positive patterns for common benign activity."""
        return {
            "authentication": [
                {
                    "name": "scheduled_task_auth",
                    "description": "Scheduled task authentication",
                    "field": "command_line",
                    "patterns": ["schtasks", "task scheduler"],
                    "confidence": 0.7,
                },
                {
                    "name": "service_account_auth",
                    "description": "Service account authentication",
                    "field": "username",
                    "patterns": [
                        "svc_",
                        "service_",
                        "system$",
                        "local$",
                        "network$",
                    ],
                    "confidence": 0.8,
                },
                {
                    "name": "kerberos_renewal",
                    "description": "Kerberos ticket renewal",
                    "field": "action",
                    "patterns": ["tgs_req", "ticket_renew", "kerberos_renew"],
                    "confidence": 0.7,
                },
            ],
            "process": [
                {
                    "name": "windows_update",
                    "description": "Windows update process",
                    "field": "process_name",
                    "patterns": ["wuauclt.exe", "usoclient.exe", "sihost.exe"],
                    "confidence": 0.8,
                },
                {
                    "name": "system_process",
                    "description": "Legitimate system process",
                    "field": "process_name",
                    "patterns": [
                        "svchost.exe",
                        "lsass.exe",
                        "services.exe",
                        "winlogon.exe",
                        "explorer.exe",
                    ],
                    "confidence": 0.6,
                },
                {
                    "name": "administrative_tool",
                    "description": "Legitimate administrative tool usage",
                    "field": "command_line",
                    "patterns": [
                        "mmc.exe",
                        "eventvwr.msc",
                        "services.msc",
                        "compmgmt.msc",
                    ],
                    "confidence": 0.6,
                },
            ],
            "network": [
                {
                    "name": "dns_query_legitimate",
                    "description": "Legitimate DNS query to known resolver",
                    "field": "destination_ip",
                    "patterns": [
                        "8.8.8.8",
                        "8.8.4.4",
                        "1.1.1.1",
                        "1.0.0.1",
                    ],
                    "confidence": 0.5,
                },
                {
                    "name": "windows_update_traffic",
                    "description": "Windows update traffic",
                    "field": "destination_ip",
                    "patterns": ["windowsupdate.com", "microsoft.com"],
                    "confidence": 0.6,
                },
            ],
            "database": [
                {
                    "name": "scheduled_backup",
                    "description": "Scheduled database backup",
                    "field": "command_line",
                    "patterns": ["backup", "dump", "pg_dump", "mysqldump"],
                    "confidence": 0.5,
                },
                {
                    "name": "readonly_query",
                    "description": "Read-only database query",
                    "field": "command_line",
                    "patterns": ["^select ", "^show ", "describe "],
                    "confidence": 0.4,
                },
            ],
            "cloud": [
                {
                    "name": "cloudformation_stack",
                    "description": "CloudFormation stack operation",
                    "field": "action",
                    "patterns": ["create_stack", "update_stack", "delete_stack"],
                    "confidence": 0.5,
                },
                {
                    "name": "autoscaling_event",
                    "description": "Autoscaling group event",
                    "field": "action",
                    "patterns": ["scale_out", "scale_in", "launch_configuration"],
                    "confidence": 0.5,
                },
            ],
        }

    def match(
        self,
        alert: AlertEvent,
        category: str | None = None,
    ) -> list[FPMatch]:
        """Match an alert against false-positive patterns.

        Args:
            alert: The normalized alert event.
            category: Optional category filter (e.g., "authentication", "process").

        Returns:
            List of FPMatch objects for patterns that matched.
        """
        matches: list[FPMatch] = []

        categories_to_check = [category] if category else list(self.enabled_categories)

        for cat in categories_to_check:
            if cat not in self.enabled_categories or cat not in self.patterns:
                continue
            for pattern in self.patterns[cat]:
                match = self._match_single(alert, pattern)
                if match:
                    matches.append(match)

        return matches

    def _match_single(
        self,
        alert: AlertEvent,
        pattern: dict[str, Any],
    ) -> FPMatch | None:
        """Match a single FP pattern against an alert."""
        field_name = pattern.get("field", "")
        field_value = self._get_field_value(alert, field_name)
        if field_value is None:
            return None

        patterns = pattern.get("patterns", [])
        field_lower = str(field_value).lower()

        for pat in patterns:
            if pat.lower() in field_lower:
                return FPMatch(
                    pattern_name=pattern["name"],
                    description=pattern.get("description", ""),
                    confidence=pattern.get("confidence", 0.5),
                    matched_field=field_name,
                    matched_value=str(field_value),
                )

        return None

    @staticmethod
    def _get_field_value(alert: AlertEvent, field_name: str) -> str | None:
        """Get a field value from an alert, supporting nested fields."""
        if field_name == "command_line":
            return alert.command_line
        if field_name == "process_name":
            return alert.process_name
        if field_name == "username":
            return alert.username
        if field_name == "hostname":
            return alert.hostname
        if field_name == "source_ip":
            return alert.source_ip
        if field_name == "destination_ip":
            return alert.destination_ip
        if field_name == "action":
            return alert.action
        if field_name == "category":
            return alert.category.value
        # Check enrichment
        if alert.enrichment and field_name in alert.enrichment:
            val = alert.enrichment[field_name]
            return str(val) if val is not None else None
        # Check labels
        if alert.labels and field_name in alert.labels:
            return alert.labels[field_name]
        return None

    def is_likely_false_positive(
        self,
        alert: AlertEvent,
        confidence_threshold: float = 0.7,
    ) -> tuple[bool, list[FPMatch]]:
        """Determine if an alert is likely a false positive based on patterns.

        Args:
            alert: The normalized alert event.
            confidence_threshold: Minimum confidence to consider a match significant.

        Returns:
            Tuple of (is_likely_fp, matches) where matches are the FP patterns
            that exceeded the confidence threshold.
        """
        matches = self.match(alert)
        significant_matches = [m for m in matches if m.confidence >= confidence_threshold]
        return len(significant_matches) > 0, significant_matches


__all__ = ["FPMatcher", "FPMatch"]
