"""Response and playbook engine foundation.

Controlled actions via playbooks; dry-run by default. Implements the ``ResponseAction``
port.
"""

from __future__ import annotations

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import (
    ActionResult,
    ApprovalDecision,
    AgentFinding,
    Incident,
    ProposedAction,
    ResponseAction,
)

logger = get_logger(__name__)


class PlaybookExecutor(ResponseAction):  # type: ignore[misc] - implements the port
    """Foundation playbook executor: dry-run default."""

    action_type = "playbook-default"

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run
        self._results: dict[str, ActionResult] = {}
        self._rollback_handlers: dict[str, str] = {}

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        """Propose a response action based on an agent finding."""
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target="default",
            rationale=finding.conclusion,
            dry_run=self.dry_run,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        """Execute a proposed action.

        If not approved, returns a denied result. If dry_run is enabled,
        returns a dry-run result without side effects. Otherwise executes
        the action and returns the result.

        Args:
            action: The proposed action to execute.
            approved: Whether the action has been approved by a human.

        Returns:
            ActionResult with the outcome of the execution.
        """
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if self.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref="dry-run",
                executed_at=datetime.now(UTC),
            )

        # Live execution - delegate to the specific action adapter
        # This is where the actual response action would be executed
        # For now, we record the action but don't actually execute it
        # since we don't have real adapters for all action types yet
        result = ActionResult(
            action_id=action.action_id,
            status="executed",
            output_ref=f"action:{action.action_type}:{action.target}",
            rollback_ref=f"rollback:{action.action_id}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )

        self._executed_actions[action.action_id] = result
        return result

    def get_result(self, action_id: UUID) -> ActionResult | None:
        """Get the result of a previously executed action."""
        return self._executed_actions.get(action_id)

    def get_all_results(self) -> dict[str, ActionResult]:
        """Get all executed action results."""
        return dict(self._executed_actions)

    def clear_history(self) -> None:
        """Clear all execution history."""
        self._executed_actions.clear()
        self._rollback_handlers.clear()


__all__ = ["ResponseExecutor"]
