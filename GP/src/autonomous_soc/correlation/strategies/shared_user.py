"""Shared user correlation strategy.

Correlates events that share the same username.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class SharedUserStrategy(CorrelationStrategy):
    """Correlates events sharing the same username."""

    name = "shared_user"
    reason = CorrelationReason.SAME_USER

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Group alerts by username
        user_groups: dict[str, list[str]] = {}
        for alert in alerts:
            username = alert.username
            if username:
                user_groups.setdefault(username, []).append(str(alert.alert_id))

        # Create relationships within each group
        for username, alert_ids in user_groups.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        return relationships


__all__ = ["SharedUserStrategy"]
