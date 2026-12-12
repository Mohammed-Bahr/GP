"""Evidence management foundation.

Selects and bounds evidence for an incident. Implements the ``EvidenceSelector`` port.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import EvidenceSelector
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import EvidenceBundle, EvidenceItem, Incident

logger = get_logger(__name__)


class EvidenceSelectorAdapter(EvidenceSelector):  # type: ignore[misc] - implements the port
    """Deterministic evidence selector with context-size limits."""

    def __init__(self, max_tokens: int = 4096) -> None:
        self.max_tokens = max_tokens

    def select(self, incident: Incident) -> EvidenceBundle:
        logger.debug("Selecting evidence", extra={"incident_id": str(incident.incident_id)})
        items = [
            EvidenceItem(kind="signal", summary=str(sig), token_estimate=len(str(sig)))
            for sig in incident.signals
        ]
        bundle = EvidenceBundle(
            incident_id=incident.incident_id,
            items=items,
            max_tokens=self.max_tokens,
        )
        return bundle


__all__ = ["EvidenceSelectorAdapter"]
