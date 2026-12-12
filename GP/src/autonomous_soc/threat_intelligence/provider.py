"""Threat intelligence foundation.

Implements the ``ThreatIntelProvider`` port with a local, offline-capable adapter.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import ThreatIntelProvider
from autonomous_soc.core.logging import get_logger

logger = get_logger(__name__)


class LocalThreatIntelProvider(ThreatIntelProvider):
    """Offline IOC lookup using a local dictionary."""

    def __init__(self, iocs: dict[str, list[dict]] | None = None) -> None:
        self.iocs = iocs or {}

    def lookup(self, indicator: str) -> list[dict]:
        matches = self.iocs.get(indicator, [])
        logger.debug("Intel lookup", extra={"indicator": indicator, "matches": len(matches)})
        return matches


__all__ = ["LocalThreatIntelProvider"]
