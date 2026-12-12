"""Tier 1 triage engine - main orchestrator.

The Tier 1 triage engine is the first operational decision-making layer of the
Autonomous SOC. For every incoming alert, it performs:

1. Alert validation (TP/FP/Inconclusive/NeedsInvestigation)
2. Source identification
3. Duplicate detection
4. Evidence context retrieval
5. Asset and user identification
6. Alert enrichment
7. Detection rule reliability evaluation
8. False-positive pattern checking
9. Severity and priority assessment
10. Escalation decision
11. Structured triage result generation

Every decision includes supporting evidence IDs for traceability.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent
from autonomous_soc.triage.escalation import EscalationEngine
from autonomous_soc.triage.fp_patterns import FPMatcher
from autonomous_soc.triage.models import (
    AlertValidationResult,
    BenchmarkLabel,
    EvidenceRef,
    SeverityLevel,
    TriageResult,
    ValidationDetail,
)
from autonomous_soc.triage.severity import SeverityAssessor


class TriageEngine:
    """Main Tier 1 triage engine.

    Orchestrates alert validation, severity/priority assessment, false-positive
    pattern detection, and escalation decisions. Produces structured triage
    results with full evidence traceability.
    """

    def __init__(
        self,
        validator: Any | None = None,
        severity_assessor: Any | None = None,
        fp_matcher: Any | None = None,
        escalation_engine: Any | None = None,
        duplicate_window_minutes: int = 5,
    ) -> None:
        self.validator = validator or self._create_default_validator()
        self.severity_assessor = severity_assessor or SeverityAssessor()
        self.fp_matcher = fp_matcher or FPMatcher()
        self.escalation_engine = escalation_engine or EscalationEngine()
        self.duplicate_window_minutes = duplicate_window_minutes
        self._recent_alerts: list[tuple[str, float]] = []  # (alert_id, timestamp)

    def _create_default_validator(self) -> Any:
        """Create a default AlertValidator instance."""
        from autonomous_soc.triage.validator import AlertValidator

        return AlertValidator()

    def triage(
        self,
        alert: AlertEvent,
        evidence_refs: list[EvidenceRef] | None = None,
        detection_confidence: float | None = None,
        benchmark_label: BenchmarkLabel | None = None,
        threat_context_score: float = 0.0,
        incident_scope_score: float = 0.0,
        ongoing_activity: bool = False,
        asset_criticality: float | None = None,
        business_impact: float | None = None,
        skip_duplicate_check: bool = False,
    ) -> TriageResult:
        """Run the complete Tier 1 triage workflow for a single alert.

        Args:
            alert: The normalized alert event to triage.
            evidence_refs: Supporting evidence references.
            detection_confidence: Detection engine confidence (0.0-1.0).
            benchmark_label: Benchmark label for offline evaluation (TN/FN require
                ground-truth knowledge).
            threat_context_score: Threat intelligence context score (0.0-1.0).
            incident_scope_score: Estimated incident scope (0.0-1.0).
            ongoing_activity: Whether suspicious activity is ongoing.
            asset_criticality: Override asset criticality score.
            business_impact: Override business impact score.
            skip_duplicate_check: Skip duplicate detection (for testing).

        Returns:
            TriageResult with validation, severity assessment, escalation decision,
            and outcome.
        """
        evidence_refs = evidence_refs or []
        evidence_ids = [ref.evidence_id for ref in evidence_refs]

        # Step 1: Check for duplicates (same alert_id within time window)
        is_duplicate = self._check_duplicate(str(alert.alert_id))
        if is_duplicate and not skip_duplicate_check:
            return self._build_duplicate_result(alert, evidence_ids)

        # Step 2: Validate the alert
        validation = self.validator.validate(
            alert,
            evidence_refs=evidence_refs,
            detection_confidence=detection_confidence,
            ground_truth=benchmark_label,
        )

        # Step 3: Match false-positive patterns
        fp_matches = self.fp_matcher.match(alert)

        # Step 4: Assess severity and priority
        severity_assessment = self.severity_assessor.assess(
            alert,
            validation_confidence=validation.confidence,
            detection_confidence=detection_confidence or 0.0,
            threat_context_score=threat_context_score,
            incident_scope_score=incident_scope_score,
            ongoing_activity=ongoing_activity,
            asset_criticality=asset_criticality,
            business_impact=business_impact,
        )

        # Step 5: Make escalation decision
        escalation = self.escalation_engine.decide(
            alert,
            validation_result=validation.result,
            severity=severity_assessment.severity,
            fp_matches=fp_matches,
            severity_score=severity_assessment.score,
            evidence_ids=evidence_ids,
            ongoing_activity=ongoing_activity,
            mitre_techniques=alert.enrichment.get("mitre_techniques", [])
            if alert.enrichment
            else [],
        )

        # Step 6: Determine Tier 1 outcome
        outcome = self.escalation_engine.decide_tier1_outcome(
            validation.result, escalation
        )

        # Step 7: Build recommended next steps
        next_steps = self._build_next_steps(
            outcome, escalation, validation, severity_assessment
        )

        # Step 8: Determine if human review is required
        requires_human_review = self._requires_human_review(
            outcome, severity_assessment, validation
        )

        # Step 9: Set review deadline
        review_deadline = self._compute_review_deadline(outcome, escalation)

        # Register this alert for duplicate detection
        self._register_alert(str(alert.alert_id))

        return TriageResult(
            alert_id=alert.alert_id,
            source=alert.source,
            source_type=alert.source_type,
            validation=validation,
            severity_assessment=severity_assessment,
            outcome=outcome,
            outcome_reason=escalation.reason,
            escalation=escalation,
            evidence_ids=evidence_ids,
            benchmark_label=benchmark_label,
            recommended_next_steps=next_steps,
            requires_human_review=requires_human_review,
            review_deadline_minutes=review_deadline,
        )

    def _check_duplicate(self, alert_id: str) -> bool:
        """Check if an alert was recently seen (duplicate detection)."""
        import time

        now = time.time()
        cutoff = now - (self.duplicate_window_minutes * 60)

        # Clean old entries
        self._recent_alerts = [
            (aid, ts) for aid, ts in self._recent_alerts if ts > cutoff
        ]

        # Check if this alert_id was seen recently
        return any(aid == alert_id for aid, _ in self._recent_alerts)

    def _register_alert(self, alert_id: str) -> None:
        """Register an alert for duplicate detection."""
        import time

        self._recent_alerts.append((alert_id, time.time()))

    def _build_duplicate_result(
        self, alert: AlertEvent, evidence_ids: list
    ) -> TriageResult:
        """Build a triage result for a duplicate alert."""
        from autonomous_soc.triage.models import (
            EscalationDecision,
            SeverityAssessment,
            ValidationDetail,
        )

        return TriageResult(
            alert_id=alert.alert_id,
            source=alert.source,
            source_type=alert.source_type,
            validation=ValidationDetail(
                result=AlertValidationResult.FALSE_POSITIVE,
                confidence=1.0,
                reasoning="Duplicate alert - already processed",
                evidence_ids=evidence_ids,
            ),
            severity_assessment=SeverityAssessment(
                severity=SeverityLevel.INFORMATIONAL,
                priority="p5_info",
            ),
            outcome="close_false_positive",
            outcome_reason="Duplicate alert",
            escalation=EscalationDecision(
                escalate=False,
                escalate_to_tier2=False,
                recommend_immediate_response=False,
                reason="Duplicate alert - no action required",
                evidence_ids=evidence_ids,
            ),
            evidence_ids=evidence_ids,
        )

    def _build_next_steps(
        self,
        outcome,
        escalation,
        validation,
        severity_assessment,
    ) -> list[str]:
        """Build recommended next steps based on triage outcome."""
        steps: list[str] = []

        if outcome.value == "close_false_positive":
            steps.append("Document false positive rationale")
            steps.append("Update detection rule if needed")
        elif outcome.value == "mark_inconclusive":
            steps.append("Gather additional evidence")
            steps.append("Re-evaluate after evidence collection")
        elif outcome.value == "continue_investigation":
            steps.append("Collect additional context from related alerts")
            steps.append("Validate findings with asset owner")
        elif outcome.value == "escalate_to_tier2":
            steps.append("Transfer case to Tier 2 analyst")
            steps.append("Provide full evidence package")
            steps.append("Document initial findings")
        elif outcome.value == "recommend_immediate_response":
            steps.append("Initiate immediate containment actions")
            steps.append("Notify incident response team")
            steps.append("Preserve evidence for forensics")

        # Add escalation-specific actions
        if escalation.suggested_response_actions:
            steps.extend(escalation.suggested_response_actions)

        return steps

    def _requires_human_review(
        self,
        outcome,
        severity_assessment,
        validation,
    ) -> bool:
        """Determine if human review is required."""
        # Always require human review for escalation or immediate response
        if outcome.value in ("escalate_to_tier2", "recommend_immediate_response"):
            return True
        # Require human review for critical/high severity inconclusive
        if (
            validation.result == AlertValidationResult.INCONCLUSIVE
            and severity_assessment.severity
            in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
        ):
            return True
        # Require human review for true positives at medium+
        if (
            validation.result == AlertValidationResult.TRUE_POSITIVE
            and severity_assessment.severity
            in (SeverityLevel.CRITICAL, SeverityLevel.HIGH, SeverityLevel.MEDIUM)
        ):
            return True
        return False

    def _compute_review_deadline(
        self,
        outcome,
        escalation,
    ) -> int | None:
        """Compute review deadline in minutes based on outcome."""
        if escalation.response_deadline_minutes is not None:
            return escalation.response_deadline_minutes
        if outcome.value == "mark_inconclusive":
            return 240  # 4 hours
        if outcome.value == "continue_investigation":
            return 480  # 8 hours
        return None


__all__ = ["TriageEngine"]
