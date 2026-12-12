"""Escalation decision logic for Tier 1 triage.

Determines whether an alert should be:
- Closed as false positive
- Marked as inconclusive
- Continued with basic investigation
- Escalated to Tier 2
- Recommended for immediate controlled response

Every decision includes supporting evidence IDs and rationale.
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.triage.fp_patterns import FPMatch
from autonomous_soc.triage.models import (
    AlertValidationResult,
    EscalationDecision,
    SeverityLevel,
    Tier1Outcome,
)


class EscalationEngine:
    """Makes escalation decisions for Tier 1 triage alerts.

    Decisions are based on:
    - Alert validation result (TP/FP/Inconclusive/NeedsInvestigation)
    - Severity and priority assessment
    - False-positive pattern matches
    - Whether suspicious activity is ongoing
    - Asset criticality and account privilege
    - MITRE ATT&CK techniques observed
    """

    def __init__(
        self,
        immediate_response_severities: set[str] | None = None,
        tier2_escalation_severities: set[str] | None = None,
        auto_close_fp: bool = True,
        immediate_response_deadline_minutes: int = 15,
        tier2_deadline_minutes: int = 60,
    ) -> None:
        self.immediate_response_severities = immediate_response_severities or {
            SeverityLevel.CRITICAL.value,
            SeverityLevel.HIGH.value,
        }
        self.tier2_escalation_severities = tier2_escalation_severities or {
            SeverityLevel.HIGH.value,
            SeverityLevel.MEDIUM.value,
        }
        self.auto_close_fp = auto_close_fp
        self.immediate_response_deadline_minutes = immediate_response_deadline_minutes
        self.tier2_deadline_minutes = tier2_deadline_minutes

    def decide(
        self,
        alert: AlertEvent,
        validation_result: AlertValidationResult,
        severity: SeverityLevel,
        fp_matches: list[FPMatch],
        severity_score: float = 0.0,
        evidence_ids: list[str] | None = None,
        ongoing_activity: bool = False,
        mitre_techniques: list[str] | None = None,
    ) -> EscalationDecision:
        """Decide the Tier 1 disposition for an alert.

        Args:
            alert: The normalized alert event.
            validation_result: Result from alert validation.
            severity: Assessed severity level.
            fp_matches: False-positive pattern matches.
            severity_score: Weighted severity score (0.0-1.0).
            evidence_ids: Supporting evidence IDs.
            ongoing_activity: Whether suspicious activity is ongoing.
            mitre_techniques: MITRE ATT&CK techniques observed.

        Returns:
            EscalationDecision with escalation flags, reason, and evidence IDs.
        """
        evidence_ids = evidence_ids or []
        mitre_techniques = mitre_techniques or []

        # Rule 1: Clear false positive -> close
        if validation_result == AlertValidationResult.FALSE_POSITIVE:
            return EscalationDecision(
                escalate=False,
                escalate_to_tier2=False,
                recommend_immediate_response=False,
                reason=(
                    "Alert validated as false positive. "
                    f"Matched FP patterns: {[m.pattern_name for m in fp_matches]}"
                ),
                evidence_ids=list(evidence_ids),
            )

        # Rule 2: Inconclusive with low severity -> mark inconclusive
        if validation_result == AlertValidationResult.INCONCLUSIVE:
            if severity in (SeverityLevel.INFORMATIONAL, SeverityLevel.LOW):
                return EscalationDecision(
                    escalate=False,
                    escalate_to_tier2=False,
                    recommend_immediate_response=False,
                    reason=(
                        "Alert validation inconclusive at low severity. "
                        "No immediate action required."
                    ),
                    evidence_ids=list(evidence_ids),
                )
            # Inconclusive at medium+ -> Tier 2 for review
            return EscalationDecision(
                escalate=True,
                escalate_to_tier2=True,
                recommend_immediate_response=False,
                reason=(
                    "Alert validation inconclusive at medium+ severity. "
                    "Escalating to Tier 2 for investigation."
                ),
                evidence_ids=list(evidence_ids),
                response_deadline_minutes=self.tier2_deadline_minutes,
            )

        # Rule 3: Needs investigation -> Tier 2
        if validation_result == AlertValidationResult.NEEDS_INVESTIGATION:
            return EscalationDecision(
                escalate=True,
                escalate_to_tier2=True,
                recommend_immediate_response=False,
                reason="Alert requires additional investigation. Escalating to Tier 2.",
                evidence_ids=list(evidence_ids),
                response_deadline_minutes=self.tier2_deadline_minutes,
            )

        # Rule 4: True Positive - determine response based on severity
        if validation_result == AlertValidationResult.TRUE_POSITIVE:
            # Immediate response for critical/high severity true positives
            if severity.value in self.immediate_response_severities:
                return self._immediate_response_decision(
                    alert, evidence_ids, ongoing_activity, mitre_techniques
                )

            # Tier 2 escalation for medium severity true positives
            if severity.value in self.tier2_escalation_severities:
                return EscalationDecision(
                    escalate=True,
                    escalate_to_tier2=True,
                    recommend_immediate_response=False,
                    reason=(
                        f"True positive at {severity.value} severity. "
                        f"Escalating to Tier 2 for containment and investigation."
                    ),
                    evidence_ids=list(evidence_ids),
                    response_deadline_minutes=self.tier2_deadline_minutes,
                )

            # Low/informational true positive -> continue investigation at Tier 1
            return EscalationDecision(
                escalate=False,
                escalate_to_tier2=False,
                recommend_immediate_response=False,
                reason=(
                    f"True positive at {severity.value} severity. "
                    "Continuing Tier 1 investigation."
                ),
                evidence_ids=list(evidence_ids),
            )

        # Default: continue investigation
        return EscalationDecision(
            escalate=False,
            escalate_to_tier2=False,
            recommend_immediate_response=False,
            reason="Unable to determine escalation path. Continuing Tier 1 investigation.",
            evidence_ids=list(evidence_ids),
        )

    def _immediate_response_decision(
        self,
        alert: AlertEvent,
        evidence_ids: list[str],
        ongoing_activity: bool,
        mitre_techniques: list[str],
    ) -> EscalationDecision:
        """Build an immediate response decision for critical/high alerts."""
        suggested_actions: list[str] = []

        # Determine suggested actions based on alert category and techniques
        if alert.category == EventCategory.AUTHENTICATION:
            suggested_actions.extend([
                "Disable affected account",
                "Force password reset",
                "Review authentication logs",
            ])
        if alert.category == EventCategory.PROCESS:
            suggested_actions.extend([
                "Isolate affected host",
                "Terminate suspicious process",
                "Collect process memory dump",
            ])
        if alert.category == EventCategory.NETWORK:
            suggested_actions.extend([
                "Block destination IP at firewall",
                "Isolate affected host",
                "Capture network traffic",
            ])
        if alert.category == EventCategory.DATABASE:
            suggested_actions.extend([
                "Revoke database access",
                "Review database audit logs",
                "Snapshot affected database",
            ])
        if alert.category == EventCategory.CLOUD:
            suggested_actions.extend([
                "Revoke cloud credentials",
                "Remove excessive IAM permissions",
                "Snapshot affected resources",
            ])

        # Add technique-specific actions
        if any("t1078" in t.lower() for t in mitre_techniques):
            suggested_actions.append("Review privileged account access")
        if any("t1059" in t.lower() for t in mitre_techniques):
            suggested_actions.append("Block script execution")
        if any("t1543" in t.lower() for t in mitre_techniques):
            suggested_actions.append("Remove unauthorized services")

        # Deduplicate while preserving order
        seen: set[str] = set()
        unique_actions = []
        for action in suggested_actions:
            if action not in seen:
                seen.add(action)
                unique_actions.append(action)

        ongoing_suffix = (
            " Ongoing activity detected - immediate response required."
            if ongoing_activity
            else ""
        )

        return EscalationDecision(
            escalate=True,
            escalate_to_tier2=True,
            recommend_immediate_response=True,
            reason=(
                f"Critical/high severity true positive detected. "
                f"Immediate response recommended.{ongoing_suffix}"
            ),
            evidence_ids=list(evidence_ids),
            suggested_response_actions=unique_actions,
            response_deadline_minutes=self.immediate_response_deadline_minutes,
        )

    def decide_tier1_outcome(
        self,
        validation_result: AlertValidationResult,
        escalation: EscalationDecision,
    ) -> Tier1Outcome:
        """Map escalation decision to a Tier 1 outcome."""
        if validation_result == AlertValidationResult.FALSE_POSITIVE:
            return Tier1Outcome.CLOSE_FALSE_POSITIVE
        if escalation.recommend_immediate_response:
            return Tier1Outcome.RECOMMEND_IMMEDIATE_RESPONSE
        if escalation.escalate_to_tier2:
            return Tier1Outcome.ESCALATE_TO_TIER2
        if validation_result == AlertValidationResult.INCONCLUSIVE:
            return Tier1Outcome.MARK_INCONCLUSIVE
        if validation_result == AlertValidationResult.NEEDS_INVESTIGATION:
            return Tier1Outcome.CONTINUE_INVESTIGATION
        return Tier1Outcome.CONTINUE_INVESTIGATION


__all__ = ["EscalationEngine"]
