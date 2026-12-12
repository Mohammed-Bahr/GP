"""Incident grouping engine.

Groups related events into incident candidates using the relationship graph
produced by correlation strategies. Uses connected components analysis to
find groups of events that are transitively related.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import (
    CorrelationReason,
    CorrelatedEvent,
    IncidentCandidate,
)


class GroupingEngine:
    """Groups correlated events into incident candidates."""

    def __init__(self, min_correlation_strength: float = 0.0) -> None:
        self.min_correlation_strength = min_correlation_strength

    def group(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal],
        relationship_graph: dict[str, list[tuple[str, CorrelationReason, str]]],
    ) -> list[IncidentCandidate]:
        """Group events into incident candidates using connected components.

        Args:
            alerts: List of alert events
            signals: List of detection signals
            relationship_graph: Graph from correlation strategies

        Returns:
            List of incident candidates
        """
        if not alerts:
            return []

        # Build adjacency list
        adj: dict[str, set[str]] = defaultdict(set)
        edge_reasons: dict[tuple[str, str], list[CorrelationReason]] = defaultdict(list)

        for alert_id, edges in relationship_graph.items():
            for related_id, reason, strategy_name in edges:
                adj[alert_id].add(related_id)
                adj[related_id].add(alert_id)
                edge_reasons[(alert_id, related_id)].append(reason)
                edge_reasons[(related_id, alert_id)].append(reason)

        # Find connected components using BFS
        visited: set[str] = set()
        components: list[set[str]] = []

        all_alert_ids = {str(a.alert_id) for a in alerts}

        for alert_id in all_alert_ids:
            if alert_id in visited:
                continue
            # BFS
            component: set[str] = set()
            queue = deque([alert_id])
            visited.add(alert_id)
            while queue:
                node = queue.popleft()
                component.add(node)
                for neighbor in adj.get(node, set()):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append(neighbor)
            components.append(component)

        # Build candidates from components
        alert_by_id: dict[str, AlertEvent] = {
            str(a.alert_id): a for a in alerts
        }

        candidates: list[IncidentCandidate] = []

        for component in components:
            candidate = IncidentCandidate()
            component_sorted = sorted(
                component,
                key=lambda aid: alert_by_id[aid].event_ts if aid in alert_by_id else datetime.min.replace(tzinfo=UTC),
            )

            for alert_id in component_sorted:
                alert = alert_by_id.get(alert_id)
                if not alert:
                    continue

                # Collect correlation reasons for this event
                reasons: list[CorrelationReason] = []
                matched_by = None
                for other_id in component:
                    if other_id == alert_id:
                        continue
                    edge_key = (alert_id, other_id)
                    if edge_key in edge_reasons:
                        reasons.extend(edge_reasons[edge_key])
                        matched_by = "correlation_strategy"
                        break

                # Deduplicate reasons
                reasons = list(set(reasons))

                candidate.add_event(
                    alert_id=alert.alert_id,
                    source=alert.source,
                    source_type=alert.source_type,
                    event_ts=alert.event_ts,
                    category=alert.category.value,
                    severity=alert.severity,
                    correlation_reasons=reasons,
                    action=alert.action,
                    source_ip=alert.source_ip,
                    destination_ip=alert.destination_ip,
                    username=alert.username,
                    hostname=alert.hostname,
                    process_name=alert.process_name,
                    command_line=alert.command_line,
                    matched_by=matched_by,
                    raw_event_ref={
                        "action": alert.action,
                        "outcome": alert.outcome.value if alert.outcome else None,
                        "command_line": alert.command_line,
                        "file_path": alert.file_path,
                        "username": alert.username,
                        "hostname": alert.hostname,
                        "process_name": alert.process_name,
                        "source_ip": alert.source_ip,
                        "destination_ip": alert.destination_ip,
                        "source_port": alert.source_port,
                        "destination_port": alert.destination_port,
                        "protocol": alert.protocol,
                        "authentication_status": alert.authentication_status,
                        "network_status": alert.network_status,
                        "host": alert.host,
                        "user": alert.user,
                        "process": alert.process,
                        "network": alert.network,
                        "file": alert.file,
                        "labels": alert.labels,
                        "enrichment": alert.enrichment,
                    },
                )

                # Add signal IDs for this alert
                for signal in signals:
                    if alert.alert_id in signal.alert_ids:
                        candidate.add_signal(signal.signal_id)
                        # Add MITRE techniques from signal
                        for tid in signal.mitre_techniques:
                            candidate.add_mitre_technique(tid)

            # Only create candidate if it has events
            if candidate.event_count() > 0:
                candidates.append(candidate)

        return candidates


__all__ = ["GroupingEngine"]
