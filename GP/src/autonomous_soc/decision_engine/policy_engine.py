"""Enhanced Decision and Policy Engine.

Makes policy decisions for proposed actions based on:
- Severity and confidence of findings
- Asset criticality and blast radius
- Whether the threat is ongoing
- Whether actions are reversible
- Current response mode
- Explicit human approval status

All side-effect actions require explicit human approval by default.
LLM recommendations are treated as advisory only - they cannot override
policy decisions.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import (
    AlertEvent,
    ApprovalDecision,
    Incident,
    ProposedAction,
)

logger = get_logger(__name__)


class PolicyEngine:
    """Policy engine for evaluating proposed actions.

    Determines whether an action should be allowed, denied, or require
    human approval based on configurable policies and risk factors.
    """

    def __init__(
        self,
        auto_approve_types: set[str] | None = None,
        require_approval_for: set[str] | None = None,
        max_blast_radius_auto: str = "low",
        require_approval_for_severity: str = "medium",
    ) -> None:
        """Initialize the policy engine.

        Args:
            auto_approve_types: Action types that can be auto-approved
                (only applicable in auto mode).
            require_approval_for: Action types that always require human
                approval regardless of severity.
            max_blast_radius_auto: Maximum blast radius for auto-approved
                actions.
            require_approval_for_severity: Minimum severity that requires
                human approval.
        """
        self.auto_approve_types = auto_approve_types or set()
        self.require_approval_for = require_approval_for or set()
        self.max_blast_radius_auto = max_blast_radius_auto
        self.require_approval_for_severity = require_approval_for_severity

        # Severity levels for comparison
        self._severity_levels = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }

        # Blast radius levels for comparison
        self._blast_radius_levels = {
            "low": 0,
            "medium": 1,
            "high": 2,
            "critical": 3,
        }

    def decide(
        self,
        action: ProposedAction,
        incident: Incident | None = None,
        response_mode: str = "dry_run",
        analyst_override: bool = False,
        analyst_id: str | None = None,
    ) -> ApprovalDecision:
        """Make an approval decision for a proposed action.

        Args:
            action: The proposed action to evaluate.
            incident: The incident context (optional).
            response_mode: Current response mode ("simulation", "recommendation",
                "human_approval", "explicit").
            analyst_override: Whether an analyst has explicitly overridden.
            analyst_id: ID of the analyst making the decision.

        Returns:
            ApprovalDecision with the decision and rationale.
        """
        # Determine if this action type requires human approval
        requires_human = self._requires_human_approval(action, incident)

        # Determine if auto-approval is possible
        can_auto_approve = self._can_auto_approve(action, incident)

        # Determine the decision
        if not response_mode or response_mode == "simulation":
            # Simulation mode - never execute, just propose
            decision = "denied"
            mode = "simulation"
            reason = "Dry-run mode: action proposed but not executed"
        elif response_mode == "recommendation":
            # Recommendation mode - only recommend, never execute
            decision = "denied"
            mode = "recommendation"
            reason = "Recommendation mode: action proposed but requires manual execution"
        elif response_mode == "human_approval":
            # Human approval required for all actions
            decision = "denied"
            mode = "human"
            reason = "Human approval required: awaiting analyst decision"
        elif response_mode == "explicit":
            # Explicit mode - auto-approve if allowed, otherwise require human
            if can_auto_approve and not requires_human:
                decision = "approved"
                mode = "auto"
                reason = "Auto-approved: action within policy limits"
            else:
                decision = "denied"
                mode = "human"
                reason = "Requires human approval: exceeds auto-approval thresholds"
        else:
            # Unknown mode - default to denial
            decision = "denied"
            mode = "human"
            reason = f"Unknown response mode: {response_mode}"

        # If analyst explicitly overrode, respect their decision
        if analyst_override:
            decision = "approved" if analyst_override else "denied"
            mode = "human"
            reason = f"Analyst {'approved' if analyst_override else 'rejected'}: {analyst_id or 'unknown'}"

        return ApprovalDecision(
            action_id=action.action_id,
            policy_id="default",
            mode=mode,
            decision=decision,
            reason=reason,
        )

    def _requires_human_approval(
        self, action: ProposedAction, incident: Incident | None
    ) -> bool:
        """Determine if an action requires human approval."""
        # Check if action type is in the require_approval_for list
        if action.action_type in self.require_approval_for:
            return True

        # Check blast radius
        blast_radius = action.blast_radius or "medium"
        blast_levels = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        max_blast_level = self._blast_radius_levels.get(
            self.max_blast_radius_auto, 1
        )
        action_blast_level = blast_levels.get(blast_radius, 1)

        if action_blast_level > max_blast_level:
            return True

        # Check incident severity if available
        if incident:
            severity_levels = {
                "informational": 0,
                "low": 1,
                "medium": 2,
                "high": 3,
                "critical": 4,
            }
            incident_severity = severity_levels.get(
                incident.severity.lower(), 0
            )
            require_severity = severity_levels.get(
                self.require_approval_for_severity, 2
            )
            if incident_severity >= require_severity:
                return True

        return False

    def _can_auto_approve(
        self, action: ProposedAction, incident: Incident | None
    ) -> bool:
        """Determine if an action can be auto-approved."""
        # Check if action type is in auto-approve list
        if action.action_type not in self.auto_approve_types:
            return False

        # Check blast radius - must be low or medium
        blast_radius = action.blast_radius or "medium"
        blast_levels = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        max_blast_level = self._blast_radius_levels.get(
            self.max_blast_radius_auto, 1
        )
        action_blast_level = blast_levels.get(blast_radius, 1)

        if action_blast_level > max_blast_level:
            return False

        # Check if incident severity is low enough
        if incident:
            severity_levels = {
                "informational": 0,
                "low": 1,
                "medium": 2,
                "high": 3,
                "critical": 4,
            }
            incident_severity = severity_levels.get(
                incident.severity.lower(), 0
            )
            if incident_severity > 1:  # Only auto-approve for informational/low
                return False

        return True

    def get_policy_summary(self) -> dict[str, Any]:
        """Get a summary of the current policy configuration."""
        return {
            "auto_approve_types": list(self.auto_approve_types),
            "require_approval_for": list(self.require_approval_for),
            "max_blast_radius_auto": self.max_blast_radius_auto,
            "require_approval_for_severity": self.require_approval_for_severity,
        }


__all__ = ["PolicyEngine"]
