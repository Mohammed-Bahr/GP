"""Timeline reconstruction for Tier 2 investigation.

Reconstructs incident timelines from correlated alerts and events, ordering
them chronologically and identifying key moments in the attack chain.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import AlertEvent
from autonomous_soc.investigation.models import TimelineEntry


class TimelineReconstructor:
    """Reconstructs incident timelines from correlated alerts and events.

    Builds a chronological sequence of events that tells the story of the
    incident from initial access through to impact or containment.
    """

    def __init__(self) -> None:
        self.entries: list[TimelineEntry] = []

    def reconstruct(
        self,
        alerts: list[AlertEvent],
        additional_events: list[dict[str, Any]] | None = None,
    ) -> list[TimelineEntry]:
        """Reconstruct a timeline from alerts and optional additional events.

        Args:
            alerts: Normalized alert events from detection.
            additional_events: Additional raw events from investigation.

        Returns:
            Chronologically ordered timeline entries.
        """
        entries: list[TimelineEntry] = []

        # Process alerts into timeline entries
        for alert in alerts:
            entry = self._alert_to_timeline_entry(alert)
            entries.append(entry)

        # Process additional events
        if additional_events:
            for event in additional_events:
                entry = self._event_to_timeline_entry(event)
                entries.append(entry)

        # Sort by timestamp
        entries.sort(key=lambda e: e.timestamp)

        self.entries = entries
        return entries

    def _alert_to_timeline_entry(self, alert: AlertEvent) -> TimelineEntry:
        """Convert an alert to a timeline entry."""
        # Determine significance based on severity and category
        significance = self._determine_significance(alert)

        # Build description
        description = self._build_alert_description(alert)

        # Extract entities
        entities = self._extract_entities(alert)

        return TimelineEntry(
            timestamp=alert.event_ts,
            source_connector=alert.source_type,
            event_id=alert.alert_id,
            event_type=f"{alert.category.value}:{alert.action or 'unknown'}",
            description=description,
            entities=entities,
            evidence_id=alert.raw_id,
            significance=significance,
        )

    def _event_to_timeline_entry(self, event: dict[str, Any]) -> TimelineEntry:
        """Convert an additional event dict to a timeline entry."""
        timestamp_str = event.get("timestamp", "")
        try:
            timestamp = datetime.fromisoformat(str(timestamp_str).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            timestamp = datetime.now(UTC)

        return TimelineEntry(
            timestamp=timestamp,
            source_connector=event.get("source_connector", "unknown"),
            event_id=event.get("event_id"),
            event_type=event.get("event_type", "unknown"),
            description=event.get("description", ""),
            entities=event.get("entities", []),
            evidence_id=event.get("evidence_id"),
            significance=event.get("significance", "low"),
        )

    def _determine_significance(self, alert: AlertEvent) -> str:
        """Determine the significance of an alert for the timeline."""
        severity = alert.severity.lower()
        category = alert.category.value

        if severity == "critical":
            return "critical"
        if severity == "high":
            return "high"
        if severity == "medium":
            return "medium"
        if category in ("authentication", "process", "network"):
            return "medium"
        return "low"

    def _build_alert_description(self, alert: AlertEvent) -> str:
        """Build a human-readable description for the timeline entry."""
        parts = [f"{alert.category.value} event"]

        if alert.action:
            parts.append(f"action: {alert.action}")

        if alert.username:
            parts.append(f"user: {alert.username}")

        if alert.hostname:
            parts.append(f"host: {alert.hostname}")

        if alert.source_ip:
            parts.append(f"source_ip: {alert.source_ip}")

        if alert.outcome:
            parts.append(f"outcome: {alert.outcome.value}")

        if alert.process_name:
            parts.append(f"process: {alert.process_name}")

        if alert.command_line:
            parts.append(f"command: {alert.command_line[:100]}")

        return "; ".join(parts)

    def _extract_entities(self, alert: AlertEvent) -> list[str]:
        """Extract relevant entities from an alert."""
        entities: list[str] = []

        if alert.username:
            entities.append(f"user:{alert.username}")

        if alert.hostname:
            entities.append(f"host:{alert.hostname}")

        if alert.source_ip:
            entities.append(f"ip:{alert.source_ip}")

        if alert.destination_ip:
            entities.append(f"ip:{alert.destination_ip}")

        if alert.process_name:
            entities.append(f"process:{alert.process_name}")

        return entities

    def get_timeline_summary(self) -> dict:
        """Get a summary of the reconstructed timeline."""
        if not self.entries:
            return {
                "total_entries": 0,
                "time_range": None,
                "significance_distribution": {},
                "source_connectors": [],
            }

        timestamps = [e.timestamp for e in self.entries]
        significance_counts: dict[str, int] = {}
        connectors: set[str] = set()

        for entry in self.entries:
            sig = entry.significance
            significance_counts[sig] = significance_counts.get(sig, 0) + 1
            connectors.add(entry.source_connector)

        return {
            "total_entries": len(self.entries),
            "time_range": {
                "start": min(timestamps).isoformat(),
                "end": max(timestamps).isoformat(),
            },
            "significance_distribution": significance_counts,
            "source_connectors": sorted(connectors),
        }

    def get_critical_path(self) -> list[TimelineEntry]:
        """Get the critical path of high-significance events.

        Returns entries with high or critical significance in chronological order.
        """
        return [e for e in self.entries if e.significance in ("high", "critical")]


__all__ = ["TimelineReconstructor"]
