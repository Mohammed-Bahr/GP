"""Tier 1 triage models.

Defines the data structures for alert validation, severity/priority assessment,
false-positive pattern matching, escalation decisions, and structured triage
results. Every decision includes supporting evidence IDs so that analysts can
trace each conclusion back to its source data.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class AlertValidationResult(str, Enum):
    """Alert validation outcome taxonomy.

    These values describe whether the alert is supported by evidence:
    - TRUE_POSITIVE: Evidence supports the detected behavior.
    - FALSE_POSITIVE: Alert not supported / benign / incorrect detection.
    - INCONCLUSIVE: Evidence insufficient to decide.
    - NEEDS_INVESTIGATION: Additional analysis required before a verdict.
    """

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"
    NEEDS_INVESTIGATION = "needs_investigation"


class BenchmarkLabel(str, Enum):
    """Ground-truth benchmark labels for offline evaluation.

    TN and FN require ground-truth knowledge of the underlying activity. They are
    NOT inferred from the absence of an alert.
    """

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    TRUE_NEGATIVE = "true_negative"
    FALSE_NEGATIVE = "false_negative"


class SeverityLevel(str, Enum):
    """Configurable severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class PriorityLevel(str, Enum):
    """Triage priority levels."""

    P1_CRITICAL = "p1_critical"
    P2_HIGH = "p2_high"
    P3_MEDIUM = "p3_medium"
    P4_LOW = "p4_low"
    P5_INFO = "p5_info"


class Tier1Outcome(str, Enum):
    """Tier 1 triage disposition outcomes."""

    CLOSE_FALSE_POSITIVE = "close_false_positive"
    MARK_INCONCLUSIVE = "mark_inconclusive"
    CONTINUE_INVESTIGATION = "continue_investigation"
    ESCALATE_TO_TIER2 = "escalate_to_tier2"
    RECOMMEND_IMMEDIATE_RESPONSE = "recommend_immediate_response"


class EvidenceRef(BaseModel):
    """A reference to a piece of supporting evidence."""

    model_config = ConfigDict(frozen=True)

    evidence_id: UUID
    source: str
    source_type: str
    description: str
    relevance_score: float = Field(default=0.0, ge=0.0, le=1.0)


class ValidationDetail(BaseModel):
    """Detailed validation reasoning for an alert."""

    model_config = ConfigDict(frozen=True)

    result: AlertValidationResult
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    reasoning: str = ""
    evidence_ids: list[UUID] = Field(default_factory=list)
    matched_fp_patterns: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)


class SeverityAssessment(BaseModel):
    """Severity and priority assessment with rationale."""

    model_config = ConfigDict(frozen=True)

    severity: SeverityLevel
    priority: PriorityLevel
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    asset_criticality: float = Field(default=0.0, ge=0.0, le=1.0)
    account_privilege: float = Field(default=0.0, ge=0.0, le=1.0)
    business_impact: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    threat_context: float = Field(default=0.0, ge=0.0, le=1.0)
    incident_scope: float = Field(default=0.0, ge=0.0, le=1.0)
    ongoing_activity: bool = False
    rationale: str = ""


class EscalationDecision(BaseModel):
    """Escalation decision with supporting rationale."""

    model_config = ConfigDict(frozen=True)

    escalate: bool
    escalate_to_tier2: bool
    recommend_immediate_response: bool
    reason: str = ""
    evidence_ids: list[UUID] = Field(default_factory=list)
    suggested_response_actions: list[str] = Field(default_factory=list)
    response_deadline_minutes: int | None = None


class TriageResult(BaseModel):
    """Complete Tier 1 triage result for a single alert.

    Every field that represents a decision includes supporting evidence IDs so
    that analysts and auditors can trace each conclusion to its source data.
    """

    model_config = ConfigDict(frozen=False)

    triage_id: UUID = Field(default_factory=uuid4)
    alert_id: UUID
    source: str
    source_type: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Validation
    validation: ValidationDetail

    # Severity / Priority
    severity_assessment: SeverityAssessment

    # Tier 1 outcome
    outcome: Tier1Outcome
    outcome_reason: str = ""

    # Escalation
    escalation: EscalationDecision

    # Evidence references supporting all decisions
    evidence_ids: list[UUID] = Field(default_factory=list)

    # Benchmark label (set only during offline evaluation with ground truth)
    benchmark_label: BenchmarkLabel | None = None

    # Follow-up
    recommended_next_steps: list[str] = Field(default_factory=list)
    requires_human_review: bool = False
    review_deadline_minutes: int | None = None

    def to_summary(self) -> dict:
        """Return a summary dict for dashboards and reporting."""
        return {
            "triage_id": str(self.triage_id),
            "alert_id": str(self.alert_id),
            "source": self.source,
            "source_type": self.source_type,
            "validation_result": self.validation.result.value,
            "validation_confidence": self.validation.confidence,
            "severity": self.severity_assessment.severity.value,
            "priority": self.severity_assessment.priority.value,
            "outcome": self.outcome.value,
            "escalate_to_tier2": self.escalation.escalate_to_tier2,
            "recommend_immediate_response": self.escalation.recommend_immediate_response,
            "requires_human_review": self.requires_human_review,
            "evidence_count": len(self.evidence_ids),
            "created_at": self.created_at.isoformat(),
        }


__all__ = [
    "AlertValidationResult",
    "BenchmarkLabel",
    "SeverityLevel",
    "PriorityLevel",
    "Tier1Outcome",
    "EvidenceRef",
    "ValidationDetail",
    "SeverityAssessment",
    "EscalationDecision",
    "TriageResult",
]
