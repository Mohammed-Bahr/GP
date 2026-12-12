"""Analyst feedback foundation.

Captures analyst verdicts and corrections. Implements the ``FeedbackStore`` port.
"""

from __future__ import annotations

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import Feedback, Verdict

logger = get_logger(__name__)


class FeedbackStore:
    """Foundation feedback store (in-memory)."""

    def __init__(self) -> None:
        self._feedback: list[Feedback] = []

    def record(self, verdict: Feedback) -> None:
        self._feedback.append(verdict)
        logger.info("Feedback recorded", extra={"incident_id": str(verdict.incident_id), "verdict": verdict.verdict.value})

    def list(self) -> list[Feedback]:
        return list(self._feedback)


__all__ = ["FeedbackStore", "Verdict"]
