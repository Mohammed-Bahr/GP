"""Detection rule relationship correlation strategy.

Correlates events that triggered the same detection rule or related rules
(e.g., rules in the same MITRE technique family).
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class RuleRelationshipStrategy(CorrelationStrategy):
    """Correlates events triggered by the same or related detection rules."""

    name = "rule_relationship"
    reason = CorrelationReason.RULE_RELATIONSHIP

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        signals = signals or []
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Group signals by rule_id
        rule_groups: dict[str, list[str]] = {}
        for signal in signals:
            if signal.rule_id:
                rule_groups.setdefault(signal.rule_id, []).extend(
                    str(aid) for aid in signal.alert_ids
                )

        # Also group alerts by their detection rule if stored in enrichment
        for alert in alerts:
            rule_id = alert.enrichment.get("detection_rule_id")
            if rule_id:
                rule_groups.setdefault(str(rule_id), []).append(str(alert.alert_id))

        # Create relationships within each rule group
        for rule_id, alert_ids in rule_groups.items():
            unique_ids = list(set(alert_ids))
            if len(unique_ids) > 1:
                for i in range(len(unique_ids)):
                    for j in range(i + 1, len(unique_ids)):
                        relationships.append(
                            (unique_ids[i], self.reason, unique_ids[j])
                        )

        return relationships


__all__ = ["RuleRelationshipStrategy"]
