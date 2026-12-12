"""Shared session correlation strategy.

Correlates events that share the same session identifier.
Session identifiers may be found in event labels, enrichment, or network fields.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class SharedSessionStrategy(CorrelationStrategy):
    """Correlates events sharing the same session identifier."""

    name = "shared_session"
    reason = CorrelationReason.SAME_SESSION

    def _get_session_id(self, alert: AlertEvent) -> str | None:
        # Check enrichment first
        session_id = alert.enrichment.get("session_id")
        if session_id:
            return str(session_id)
        # Check labels
        session_id = alert.labels.get("session_id")
        if session_id:
            return str(session_id)
        # Check network details
        session_id = alert.network.get("session_id")
        if session_id:
            return str(session_id)
        return None

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        session_groups: dict[str, list[str]] = {}
        for alert in alerts:
            sid = self._get_session_id(alert)
            if sid:
                session_groups.setdefault(sid, []).append(str(alert.alert_id))

        for sid, alert_ids in session_groups.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        return relationships


__all__ = ["SharedSessionStrategy"]
