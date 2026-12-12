"""Integrations foundation.

External tool adapters (firewall, EDR, IAM, ticketing) behind the ``ResponseAction``
port. Dry-run by default.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import ResponseAction
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import ActionResult, AgentFinding, Incident, ProposedAction

logger = get_logger(__name__)


class DryRunAdapter(ResponseAction):
    """Dry-run response adapter: no side effects."""

    action_type = "dry-run"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(incident_id=incident.incident_id, action_type=self.action_type, target="dry-run")

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        logger.info("Dry-run adapter", extra={"action_id": str(action.action_id), "approved": approved})
        return ActionResult(action_id=action.action_id, status="success", output_ref="dry-run")


__all__ = ["DryRunAdapter"]
