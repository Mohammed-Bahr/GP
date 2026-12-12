"""Authentication sequence correlation strategy.

Correlates authentication events that form sequences: repeated failed
logins followed by successful login, privileged access, etc.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class AuthSequenceStrategy(CorrelationStrategy):
    """Correlates authentication events that form attack sequences."""

    name = "auth_sequence"
    reason = CorrelationReason.AUTH_SEQUENCE

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        # Group auth events by username
        auth_groups: dict[str, list] = {}
        for alert in alerts:
            if alert.category != EventCategory.AUTHENTICATION:
                continue
            username = alert.username or "unknown"
            auth_groups.setdefault(username, []).append(alert)

        for username, events in auth_groups.items():
            # Sort by timestamp
            events.sort(key=lambda a: a.event_ts or __import__("datetime").datetime.now(__import__("datetime").UTC))

            # Find failed login followed by successful login from same user
            failed_events = [e for e in events if e.outcome == EventOutcome.FAILURE]
            success_events = [e for e in events if e.outcome == EventOutcome.SUCCESS]

            for fe in failed_events:
                for se in success_events:
                    if se.event_ts >= fe.event_ts:
                        relationships.append(
                            (str(fe.alert_id), self.reason, str(se.alert_id))
                        )

        return relationships


__all__ = ["AuthSequenceStrategy"]
