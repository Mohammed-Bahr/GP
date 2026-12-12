"""Incident reporting foundation.

Builds evidence-based reports. Implements the ``Reporter`` port.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import Reporter
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import EvidenceBundle, Incident

logger = get_logger(__name__)


class Reporter(Reporter):  # type: ignore[misc] - implements the port
    """Foundation reporter: builds a structured report dict from evidence."""

    def build(self, incident: Incident, bundle: EvidenceBundle) -> dict:
        logger.info("Building report", extra={"incident_id": str(incident.incident_id)})
        return {
            "incident_id": str(incident.incident_id),
            "title": incident.title,
            "status": incident.status.value,
            "severity": incident.severity,
            "evidence_count": len(bundle.items),
            "sections": ["summary", "timeline", "evidence", "recommendations"],
        }


__all__ = ["Reporter"]
