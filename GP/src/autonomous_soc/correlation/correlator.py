"""Correlation engine foundation.

Groups signals into incidents. Implements the ``Correlator`` port.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import Correlator
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import Incident, IncidentStatus, Signal

logger = get_logger(__name__)


class Correlator(Correlator):  # type: ignore[misc] - implements the port
    """Foundation correlator: groups signals into a single incident stub."""

    def correlate(self, signals: list[Signal]) -> list[Incident]:
        logger.debug("Correlating signals", extra={"signal_count": len(signals)})
        if not signals:
            return []
        incident = Incident(
            title="Correlated incident",
            status=IncidentStatus.NEW,
            severity="info",
            signals=[s.signal_id for s in signals],
        )
        return [incident]


__all__ = ["Correlator"]
