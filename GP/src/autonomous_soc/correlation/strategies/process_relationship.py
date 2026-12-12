"""Process relationship correlation strategy.

Correlates events where one process spawned another (parent-child
relationship), or where the same process executable is involved.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class ProcessRelationshipStrategy(CorrelationStrategy):
    """Correlates events with process parent-child or same-process relationships."""

    name = "process_relationship"
    reason = CorrelationReason.PROCESS_RELATIONSHIP

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Group by process name
        process_groups: dict[str, list[str]] = {}
        # Parent-child relationships: (parent_pid, child_pid) -> alert_ids
        parent_child: dict[tuple[str, str], list[str]] = {}

        for alert in alerts:
            pid = None
            ppid = None
            if alert.process:
                pid = alert.process.get("pid")
                ppid = alert.process.get("ppid")
            pname = alert.process_name

            alert_id = str(alert.alert_id)

            if pname:
                process_groups.setdefault(pname, []).append(alert_id)

            if pid and ppid:
                parent_child.setdefault((str(ppid), str(pid)), []).append(alert_id)

        # Same process name relationships
        for pname, alert_ids in process_groups.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        # Parent-child relationships
        for (ppid, pid), alert_ids in parent_child.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        return relationships


__all__ = ["ProcessRelationshipStrategy"]
