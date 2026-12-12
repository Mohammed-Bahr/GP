"""Tier 1 alert triage foundation.

Implements categorization, severity assignment, FP detection, and escalation.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import EvidenceSelector
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, EvidenceBundle, Incident

logger = get_logger(__name__)


class TriageEngine:
    """Tier 1 triage engine (foundation stub)."""

    def __init__(self, evidence_selector: EvidenceSelector | None = None) -> None:
        self.evidence_selector = evidence_selector

    def triage(self, alert: AlertEvent) -> tuple[str, str, bool]:
        """Return (category, severity, escalate). Foundation stub."""
        category = alert.category.value
        severity = "info"
        escalate = False
        if alert.outcome.value == "failure":
            severity = "high"
            escalate = True
        logger.info(
            "Triage evaluated",
            extra={"alert_id": str(alert.alert_id), "category": category, "severity": severity, "escalate": escalate},
        )
        return category, severity, escalate

    def initial_evidence(self, incident: Incident) -> EvidenceBundle | None:
        if self.evidence_selector is None:
            return None
        return self.evidence_selector.select(incident)


__all__ = ["TriageEngine"]
