"""Shared destination IP correlation strategy.

Correlates events that share the same destination IP address.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class SharedDestinationIpStrategy(CorrelationStrategy):
    """Correlates events sharing the same destination IP."""

    name = "shared_destination_ip"
    reason = CorrelationReason.SAME_DESTINATION_IP

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        ip_groups: dict[str, list[str]] = {}
        for alert in alerts:
            ip = alert.destination_ip
            if ip:
                ip_groups.setdefault(ip, []).append(str(alert.alert_id))

        for ip, alert_ids in ip_groups.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        return relationships


__all__ = ["SharedDestinationIpStrategy"]
