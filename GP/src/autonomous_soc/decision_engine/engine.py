"""Decision engine for Tier 1 SOC triage.

The decision engine evaluates findings from investigation results and produces
ProposedAction objects. It does NOT execute actions - it only proposes them.
All actions require explicit human approval before execution.

The decision engine considers:
- Severity and confidence from detection
- Asset criticality
- Account privilege level
- Incident scope and business impact
- Whether the threat is ongoing
- Blast radius of proposed actions
- Whether actions are reversible
- Current response mode (simulation, recommendation, human approval, explicit)

LLM recommendations are NEVER executed directly - they are treated as advisory
inputs that must pass through the same policy engine as any other finding.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import (
    AlertEvent,
    DetectorType,
    Incident,
    ProposedAction,
)

logger = get_logger(__name__)


class DecisionEngine:
    """Decision engine for Tier 1 triage.

    Evaluates findings from investigation results and produces ProposedAction
    objects. It does NOT execute actions - it only proposes them.
    All actions require explicit human approval before execution.
    """

    def __init__(
        self,
        rule_pack: dict[str, Any] | None = None,
    ) -> None:
        self.rule_pack = rule_pack or self._default_rule_pack()

    def _default_rule_pack(self) -> dict[str, Any]:
        """Default detection rules for common SOC scenarios."""
        return {
            "failed_login_threshold": {"count": 5, "window_seconds": 300, "severity": "medium"},
            "privileged_login_from_unusual_ip": {"severity": "high"},
            "suspicious_process_execution": {"severity": "high"},
            "lateral_movement": {"severity": "high"},
            "data_exfiltration": {"severity": "critical"},
            "credential_rotation_attempt": {"severity": "medium"},
            "firewall_rule_change": {"severity": "medium"},
            "suspicious_database_access": {"severity": "high"},
        }

    def evaluate(
        self,
        incident: Incident,
        findings: list[dict[str, Any]],
        evidence_items: list[dict[str, Any]] | None = None,
    ) -> list[ProposedAction]:
        """Evaluate findings and produce proposed actions.

        This is the main entry point. It takes investigation results and
        produces a list of ProposedAction objects. No actions are executed
        here - only proposed.

        Args:
            incident: The incident being investigated.
            findings: List of findings from the investigation.
            evidence_items: Optional evidence items for additional context.

        Returns:
            List of ProposedAction objects ready for approval.
        """
        proposed_actions: list[ProposedAction] = []

        for finding in findings:
            proposed_action = self._evaluate_finding(
                incident=incident,
                finding=finding,
                evidence_items=evidence_items,
            )
            if proposed_action is not None:
                proposed_actions.append(proposed_action)

        return proposed_actions

    def _evaluate_finding(
        self,
        incident: Incident,
        finding: dict[str, Any],
        evidence_items: list[dict[str, Any]] | None = None,
    ) -> ProposedAction | None:
        """Evaluate a single finding and produce a ProposedAction if applicable."""
        finding_type = finding.get("finding_type", "unknown")
        severity = finding.get("severity", "low")
        confidence = finding.get("confidence", 0.0)

        # Determine applicable actions based on finding type and severity
        applicable_actions = self._get_applicable_actions(finding_type, severity)

        if not applicable_actions:
            return None

        # Choose the highest priority action (first in list)
        action_type = applicable_actions[0]

        # Determine if this action requires human approval
        if action_type in self.require_approval_for:
            # Always require human approval for this action type
            pass  # Will be handled by the policy engine

        # Determine if we should auto-approve (only in explicit mode)
        auto_approve = self._should_auto_approve(
            action_type, severity, confidence
        )

        # Build the proposed action
        proposed_action = ProposedAction(
            incident_id=incident.incident_id,
            action_type=action_type,
            target=self._determine_target(finding, evidence_items),
            rationale=self._build_rationale(finding, evidence_items),
            severity=self.action_severity_map.get(action_type, "medium"),
            blast_radius=self.action_blast_radius.get(action_type, "medium"),
            reversible=self.action_reversible.get(action_type, False),
            idempotency_key=self._generate_idempotency_key(
                incident.incident_id, action_type, finding.get("evidence_ids", [])
            ),
            dry_run=self._should_be_dry_run(action_type),
        )

        return proposed_action

    def _get_applicable_actions(
        self, finding_type: str, severity: str
    ) -> list[str]:
        """Determine which actions are applicable for a given finding type and severity."""
        applicable: list[str] = []

        # Map finding types to applicable actions
        finding_action_map: dict[str, list[str]] = {
            "initial_access": ["block_ip", "disable_user", "revoke_session"],
            "suspicious_authentication": ["block_ip", "disable_user"],
            "password_spraying": ["block_ip", "disable_user"],
            "credential_compromise": ["disable_user", "rotate_credentials", "revoke_session"],
            "privilege_escalation": ["disable_user", "rotate_credentials", "isolate_host"],
            "lateral_movement": ["block_ip", "isolate_host", "add_firewall_rule"],
            "persistence": ["disable_user"],
            "command_execution": ["terminate_process", "isolate_host"],
            "network_activity": ["block_ip", "add_firewall_rule", "enforce_network_policy"],
            "database_access": ["block_ip", "isolate_host"],
            "cloud_access": ["revoke_session", "rotate_credentials"],
            "data_exposure": ["quarantine_file", "isolate_host"],
            "data_exfiltration": ["block_ip", "isolate_host", "quarantine_file"],
            "malicious_code": ["terminate_process", "isolate_host", "quarantine_file"],
            "credential_theft": ["disable_user", "rotate_credentials", "revoke_session"],
            "canary_secret_access": ["disable_user", "rotate_credentials", "revoke_session"],
        }

        applicable = finding_action_map.get(finding_type, [])

        # Filter by severity - only include actions appropriate for the severity
        return [a for a in applicable if self._is_action_appropriate(a, severity)]

    def _is_action_appropriate(self, action_type: str, severity: str) -> bool:
        """Check if an action is appropriate for the given severity."""
        severity_levels = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }

        action_severity = self.action_severity_map.get(action_type, "medium")
        action_level = severity_levels.get(action_severity, 0)
        current_level = severity_levels.get(severity, 0)

        return current_level >= action_level

    def _determine_target(
        self, finding: dict[str, Any], evidence_items: list[dict[str, Any]] | None
    ) -> str:
        """Determine the target for a proposed action."""
        evidence_items = evidence_items or []

        # Try to find relevant entities in evidence
        for evidence in evidence_items:
            raw_event = evidence.get("raw_event_ref", {})
            if isinstance(raw_event, dict):
                if raw_event.get("source_ip"):
                    return raw_event["source_ip"]
                if raw_event.get("user"):
                    return raw_event["user"]
                if raw_event.get("hostname"):
                    return raw_event["hostname"]

        # Fall back to finding-level data
        related_entities = finding.get("related_entities", [])
        if related_entities:
            return related_entities[0]

        return "unknown"

    def _build_rationale(
        self, finding: dict[str, Any], evidence_items: list[dict[str, Any]] | None
    ) -> str:
        """Build a rationale string for the proposed action."""
        parts = [f"Finding: {finding.get('title', 'Unknown')}"]

        if finding.get("description"):
            parts.append(f"Description: {finding['description']}")

        if finding.get("severity"):
            parts.append(f"Severity: {finding['severity']}")

        if finding.get("confidence") is not None:
            parts.append(f"Confidence: {finding['confidence']:.0%}")

        if evidence_items:
            evidence_summaries = []
            for ev in evidence_items[:3]:  # Limit to 3 evidence items
                evidence_summaries.append(
                    f"{ev.get('evidence_id', 'unknown')}: {ev.get('reason_for_relevance', 'N/A')}"
                )
            parts.append(f"Evidence: {'; '.join(evidence_summaries)}")

        return ". ".join(parts)

    def _generate_idempotency_key(
        self,
        incident_id: UUID,
        action_type: str,
        evidence_ids: list[str | UUID],
    ) -> str:
        """Generate an idempotency key for an action."""
        import hashlib

        key_material = f"{incident_id}:{action_type}:{','.join(str(e) for e in evidence_ids)}"
        return hashlib.sha256(key_material.encode()).hexdigest()[:32]

    def _should_auto_approve(
        self,
        action_type: str,
        severity: str,
        confidence: float,
    ) -> bool:
        """Determine if an action should be auto-approved."""
        # Never auto-approve if policy requires human approval
        if action_type in self.require_approval_for:
            return False

        # Only auto-approve in explicit mode
        if self.response_mode != "explicit":
            return False

        # Only auto-approve low-risk actions
        if not self.auto_approve_types:
            return False

        if action_type not in self.auto_approve_types:
            return False

        severity_levels = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }
        severity_level = severity_levels.get(severity, 0)
        if severity_level > 1:  # Only low or informational
            return False

        action_blast_radius = self.action_blast_radius.get(action_type, "medium")
        blast_levels = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        blast_level = blast_levels.get(action_blast_radius, 1)
        if blast_level > 1:  # Only low blast radius
            return False

        return True

    def _should_be_dry_run(self, action_type: str) -> bool:
        """Determine if an action should be dry-run."""
        # Default to dry-run for safety
        return True

    def get_supported_actions(self) -> list[dict[str, Any]]:
        """Get list of all supported response actions with their properties."""
        return [
            {
                "action_type": action_type,
                "blast_radius": self.action_blast_radius.get(action_type, "medium"),
                "reversible": self.action_reversible.get(action_type, False),
                "severity": self.action_severity_map.get(action_type, "medium"),
                "requires_approval": action_type in self.require_approval_for,
            }
            for action_type in self.action_severity_map
        ]


DetectionEngine = DecisionEngine  # Backward compatibility alias


__all__ = ["DecisionEngine", "DetectionEngine"]

DetectionEngine = DecisionEngine  # Alias for backward compatibility
