"""MITRE ATT&CK mapping foundation.

Implements the ``MitreMapper`` port using a bundled local knowledge base snapshot.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import MitreMapper
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import Signal

logger = get_logger(__name__)


class MitreMapper(MitreMapper):  # type: ignore[misc] - implements the port
    """Foundation MITRE mapper: empty technique mapping until KB is loaded."""

    def map_behavior(self, signal: Signal) -> list[str]:
        logger.debug("MITRE mapping", extra={"signal_id": str(signal.signal_id)})
        return []


__all__ = ["MitreMapper"]
