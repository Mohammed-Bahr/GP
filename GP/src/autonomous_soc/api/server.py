"""Optional HTTP API foundation (Phase 11).

Thin surface for approvals and incident status; delegates to services.
"""

from __future__ import annotations

from autonomous_soc.core.logging import get_logger

logger = get_logger(__name__)


class APIServer:
    """Optional API server (foundation stub)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080) -> None:
        self.host = host
        self.port = port

    def start(self) -> None:
        logger.info("API server would start", extra={"host": self.host, "port": self.port})


__all__ = ["APIServer"]
