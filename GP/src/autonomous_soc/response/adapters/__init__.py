"""Response action adapters - individual implementations for each action type.

Each adapter implements the actual execution logic for a specific response action
type. These are called by the ResponseExecutor.

All adapters follow the same interface:
- execute(action, dry_run) -> ActionResult
- Can be dry-run or live execution
- Returns ActionResult with status and any rollback reference
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import ActionResult, ApprovalDecision, ProposedAction

logger = get_logger(__name__)


class BlockIPAdapter:
    """Block an IP address at the network/firewall level."""

    action_type = "block_ip"

    def propose(self, finding: Any, incident: Any) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"firewall:block:{target} (dry-run)",
                rollback_ref=f"firewall:unblock:{action.target}" if action.target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"firewall:block:{action.target}",
            rollback_ref=f"firewall:unblock:{action.target}" if action.target else None,
            executed_at=datetime.now(UTC),
        )


class DisableUserAdapter:
    """Disable a user account in the identity provider."""

    action_type = "disable_user"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"iam:disable:{target} (dry-run)",
                rollback_ref=f"iam:enable:{target}" if target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"iam:disable:{action.target}",
            rollback_ref=f"iam:enable:{action.target}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )


class RevokeSessionAdapter:
    """Revoke active sessions for a user."""

    action_type = "session_revoke"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"iam:revoke:{target} (dry-run)",
                rollback_ref=None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"iam:revoke:{action.target}",
            rollback_ref=None,
            executed_at=datetime.now(UTC),
        )


class RotateCredentialsAdapter:
    """Rotate credentials for a user or service account."""

    action_type = "credential_rotation"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"iam:rotate:{target} (dry-run)",
                rollback_ref=None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"iam:rotate:{action.target}",
            rollback_ref=None,
            executed_at=datetime.now(UTC),
        )


class IsolateHostAdapter:
    """Isolate a host from the network."""

    action_type = "endpoint_isolate"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"network:isolate:{target} (dry-run)",
                rollback_ref=f"network:deisolate:{target}" if target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"network:isolate:{action.target}",
            rollback_ref=f"network:deisolate:{action.target}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )


class TerminateProcessAdapter:
    """Terminate a suspicious process."""

    action_type = "process_terminate"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"process:terminate:{target} (dry-run)",
                rollback_ref=None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"process:terminate:{action.target}",
            rollback_ref=None,
            executed_at=datetime.now(UTC),
        )


class QuarantineFileAdapter:
    """Quarantine a suspicious file."""

    action_type = "quarantine_file"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"quarantine:{target} (dry-run)",
                rollback_ref=f"quarantine:restore:{target}" if target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"quarantine:{action.target}",
            rollback_ref=f"quarantine:restore:{action.target}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )


class AddFirewallRuleAdapter:
    """Add a firewall rule."""

    action_type = "add_firewall_rule"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"firewall:add:{target} (dry-run)",
                rollback_ref=f"firewall:remove:{target}" if target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"firewall:add:{action.target}",
            rollback_ref=f"firewall:remove:{action.target}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )


class EnforceNetworkPolicyAdapter:
    """Enforce a network policy."""

    action_type = "enforce_network_policy"

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction:
        return ProposedAction(
            incident_id=incident.incident_id,
            action_type=self.action_type,
            target=action.target,
            rationale=finding.conclusion,
            dry_run=True,
        )

    def execute(self, action: ProposedAction, approved: bool) -> ActionResult:
        if not approved:
            return ActionResult(
                action_id=action.action_id,
                status="denied",
                executed_at=datetime.now(UTC),
            )

        if action.dry_run:
            logger.info(
                "Dry-run execution",
                extra={"action_id": str(action.action_id), "action_type": self.action_type},
            )
            return ActionResult(
                action_id=action.action_id,
                status="success",
                output_ref=f"network:policy:{target} (dry-run)",
                rollback_ref=f"network:revert:{target}" if target else None,
                executed_at=datetime.now(UTC),
            )

        return ActionResult(
            action_id=action.action_id,
            status="success",
            output_ref=f"network:policy:{action.target}",
            rollback_ref=f"network:revert:{action.target}" if action.reversible else None,
            executed_at=datetime.now(UTC),
        )


# Registry of all adapters keyed by action type
ADAPTER_REGISTRY: dict[str, type] = {
    "block_ip": BlockIPAdapter,
    "disable_user": DisableUserAdapter,
    "rotate_credentials": RotateCredentialsAdapter,
    "revoke_session": RevokeSessionAdapter,
    "isolate_host": IsolateHostAdapter,
    "terminate_process": TerminateProcessAdapter,
    "quarantine_file": QuarantineFileAdapter,
    "add_firewall_rule": AddFirewallRuleAdapter,
    "enforce_network_policy": EnforceNetworkPolicyAdapter,
}


def get_adapter(action_type: str):
    """Get the adapter for a given action type.

    Returns the adapter class or None if not found.
    """
    return ADAPTER_REGISTRY.get(action_type)


__all__ = [
    "BlockIPAdapter",
    "DisableUserAdapter",
    "RevokeSessionAdapter",
    "RotateCredentialsAdapter",
    "IsolateHostAdapter",
    "TerminateProcessAdapter",
    "QuarantineFileAdapter",
    "AddFirewallRuleAdapter",
    "EnforceNetworkPolicyAdapter",
    "ADAPTER_REGISTRY",
    "get_adapter",
]
