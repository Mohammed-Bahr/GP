"""Time window correlation strategy.

Correlates events that occur within a configurable time window.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class TimeWindowStrategy(CorrelationStrategy):
    """Correlates events within a configurable time window."""

    name = "time_window"
    reason = CorrelationReason.TIME_WINDOW

    def __init__(self, window_minutes: int = 60) -> None:
        self.window_minutes = window_minutes

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Sort alerts by timestamp
        sorted_alerts = sorted(
            alerts, key=lambda a: a.event_ts or datetime.now(UTC)
        )

        window_delta = timedelta(minutes=self.window_minutes)

        for i, a1 in enumerate(sorted_alerts):
            t1 = a1.event_ts or datetime.now(UTC)
            for a2 in sorted_alerts[i + 1 :]:
                t2 = a2.event_ts or datetime.now(UTC)
                if (t2 - t1) > window_delta:
                    break  # Since sorted, no more will be in window
                if a1.alert_id != a2.alert_id:
                    relationships.append(
                        (str(a1.alert_id), self.reason, str(a2.alert_id))
                    )

        return relationships


__all__ = ["TimeWindowStrategy"]
