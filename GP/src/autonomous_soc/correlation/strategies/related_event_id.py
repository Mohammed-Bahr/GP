"""Related event ID correlation strategy.

Correlates events that explicitly reference other event IDs in their
enrichment, labels, or raw event data. This preserves explicit
event-to-event references from the source system.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class RelatedEventIdStrategy(CorrelationStrategy):
    """Correlates events that reference each other by event ID."""

    name = "related_event_id"
    reason = CorrelationReason.RELATED_EVENT_ID

    def _get_related_ids(self, alert: AlertEvent) -> list[str]:
        related = []
        # Check enrichment for related event IDs
        for key in ("related_event_id", "parent_event_id", "child_event_id",
                    "cause_event_id", "effect_event_id"):
            val = alert.enrichment.get(key)
            if val:
                if isinstance(val, list):
                    related.extend(str(v) for v in val)
                else:
                    related.append(str(val))
        # Check labels
        for key in ("related_event_id", "parent_event_id"):
            val = alert.labels.get(key)
            if val:
                related.append(str(val))
        return related

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Build index of alert_id -> alert
        alert_by_id: dict[str, AlertEvent] = {
            str(a.alert_id): a for a in alerts
        }

        for alert in alerts:
            related_ids = self._get_related_ids(alert)
            for rid in related_ids:
                if rid in alert_by_id and rid != str(alert.alert_id):
                    relationships.append(
                        (str(alert.alert_id), self.reason, rid)
                    )

        return relationships


__all__ = ["RelatedEventIdStrategy"]
