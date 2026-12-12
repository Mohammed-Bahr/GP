"""Decision and policy engine foundation.

Decides whether proposed actions may execute. Implements the ``ApprovalPolicy`` port.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import ApprovalPolicy
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import ApprovalDecision, ProposedAction

logger = get_logger(__name__)


class PolicyEngine(ApprovalPolicy):  # type: ignore[misc] - implements the port
    """Foundation policy engine: require-human by default."""

    def __init__(self, auto_approve_types: set[str] | None = None) -> None:
        self.auto_approve_types = auto_approve_types or set()

    def decide(self, action: ProposedAction) -> ApprovalDecision:
        if action.action_type in self.auto_approve_types:
            decision = "approved"
            mode = "auto"
        else:
            decision = "denied"
            mode = "human"
        logger.info(
            "Policy decision",
            extra={"action_id": str(action.action_id), "action_type": action.action_type, "decision": decision, "mode": mode},
        )
        return ApprovalDecision(
            action_id=action.action_id,
            policy_id="default",
            mode=mode,
            decision=decision,
            reason="default policy",
        )


__all__ = ["PolicyEngine"]
