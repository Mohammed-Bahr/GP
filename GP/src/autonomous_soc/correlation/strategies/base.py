"""Correlation strategy base class and registry.

Each strategy finds relationships between events based on a specific
correlation dimension (time window, shared user, shared host, etc.).
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason


class CorrelationStrategy:
    """Base class for correlation strategies.

    Subclasses implement find_relationships() to discover connections
    between alert events based on a specific dimension.
    """

    name: str = "base"
    reason: CorrelationReason = CorrelationReason.TIME_WINDOW

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        """Find relationships between alerts.

        Returns a list of (alert_id_1, reason, alert_id_2) tuples indicating
        that alert_id_1 and alert_id_2 are related by this strategy's reason.
        """
        signals = signals or []
        raise NotImplementedError


__all__ = ["CorrelationStrategy"]
