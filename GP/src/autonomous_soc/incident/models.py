"""Incident domain model with lifecycle states and transitions.

Implements a state machine for incident lifecycle management with strict
transition validation. States:

NEW -> TRIAGE -> UNDER_INVESTIGATION -> ESCALATED -> CONFIRMED -> CONTAINED
                                                      -> REMEDIATED -> RESOLVED -> CLOSED
                                                            -> INCONCLUSIVE

Transitions only allowed when preconditions are met.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any


class IncidentStatus(str, Enum):
    """Incident lifecycle states."""

    NEW = "new"
    TRIAGE = "triage"
    UNDER_INVESTIGATION = "under_investigation"
    ESCALATED = "escalated"
    CONFIRMED = "confirmed"
    CONTAINED = "contained"
    REMEDIATED = "remediated"
    RESOLVED = "resolved"
    CLOSED = "closed"
    INCONCLUSIVE = "inconclusive"


class IncidentPriority(str, Enum):
    """Incident priority levels."""

    P1_CRITICAL = "p1_critical"
    P2_HIGH = "p2_high"
    P3_MEDIUM = "p3_medium"
    P4_LOW = "p4_low"
    P5_INFO = "p5_info"


class IncidentSeverity(str, Enum):
    """Incident severity levels."""

    INFO = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentSource(str, Enum):
    """Source type of an incident."""

    ALERT = "alert"
    MANUAL = "manual"
    AUTOMATED = "automated"
    THREAT_INTEL = "threat_intel"
    ANALYST_REPORT = "analyst_report"


# Valid state transitions: current_state -> set of allowed next states
INCIDENT_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.NEW: {
        IncidentStatus.TRIAGE,
        IncidentStatus.INCONCLUSIVE,
    },
    IncidentStatus.TRIAGE: {
        IncidentStatus.UNDER_INVESTIGATION,
        IncidentStatus.INCONCLUSIVE,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.UNDER_INVESTIGATION: {
        IncidentStatus.ESCALATED,
        IncidentStatus.CONFIRMED,
        IncidentStatus.INCONCLUSIVE,
    },
    IncidentStatus.ESCALATED: {
        IncidentStatus.CONFIRMED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.INCONCLUSIVE,
    },
    IncidentStatus.CONFIRMED: {
        IncidentStatus.CONTAINED,
        IncidentStatus.INCONCLUSIVE,
    },
    IncidentStatus.CONTAINED: {
        IncidentStatus.REMEDIATED,
        IncidentStatus.INCONCLUSIVE,
    },
    IncidentStatus.REMEDIATED: {
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.RESOLVED: {
        IncidentStatus.CLOSED,
    },
    IncidentStatus.REOPENED: {
        IncidentStatus.INVESTIGATING,
    },
}

# Required conditions for each transition
TRANSITION_REQUIREMENTS: dict[tuple[IncidentStatus, IncidentStatus], list[str]] = {
    # New -> Triage: requires initial triage assessment
    (IncidentStatus.NEW, IncidentStatus.TRIAGE): ["triage_assessment"],
    # New -> Inconclusive: immediately dismissible
    (IncidentStatus.NEW, IncidentStatus.INCONCLUSIVE): ["false_positive_reason"],
    # New -> Closed: immediate close without investigation
    (IncidentStatus.NEW, IncidentStatus.CLOSED): ["false_positive_reason"],
    # Triage -> Under Investigation: requires evidence collection started
    (IncidentStatus.TRIAGE, IncidentStatus.UNDER_INVESTIGATION): ["evidence_collected"],
    # Triage -> Inconclusive: insufficient evidence
    (IncidentStatus.TRIAGE, IncidentStatus.INCONCLUSIVE): ["insufficient_evidence_reason"],
    # Triage -> Closed: false positive closed at triage
    (IncidentStatus.TRIAGE, IncidentStatus.CLOSED): ["false_positive_reason"],
    # Under Investigation -> Escalated: requires senior analyst approval
    (IncidentStatus.UNDER_INVESTIGATION, IncidentStatus.ESCALATED): ["escalation_approval"],
    # Under Investigation -> Confirmed: requires confirmed IOC match
    (IncidentStatus.UNDER_INVESTIGATION, IncidentStatus.CONFIRMED): ["confirmed_ioc_match"],
    # Under Investigation -> Inconclusive: insufficient evidence after investigation
    (IncidentStatus.UNDER_INVESTIGATION, IncidentStatus.INCONCLUSIVE): ["insufficient_evidence_reason"],
    # Escalated -> Correlated: range correlation confirmed
    (IncidentStatus.ESCALATED, IncidentStatus.INVESTIGATING): ["range_correlation_confirmed"],
    # Escalated -> Confirmed: range-verified incident
    (IncidentStatus.ESCALATED, IncidentStatus.CONFIRMED): ["range_confirmation"],
    # Escalated -> Inconclusive: range analysis inconclusive
    (IncidentStatus.ESCALATED, IncidentStatus.INCONCLUSIVE): ["inconclusive_evidence"],
    # Confirmed -> Contained: containment actions completed
    (IncidentStatus.CONFIRMED, IncidentStatus.CONTAINED): ["containment_actions_completed"],
    # Confirmed -> Inconclusive: false positive after investigation
    (IncidentStatus.CONFIRMED, IncidentStatus.INCONCLUSIVE): ["false_positive_reason"],
    # Contained -> Remediated: remediation actions completed
    (IncidentStatus.CONTAINED, IncidentStatus.REMEDIATED): ["remediation_actions_completed"],
    # Contained -> Inconclusive: containment failed, re-investigate
    (IncidentStatus.CONTAINED, IncidentStatus.INCONCLUSIVE): ["containment_failure_reason"],
    # Remediated -> Resolved: remediation verified
    (IncidentStatus.REMEDIATED, IncidentStatus.RESOLVED): ["remediation_verified"],
    # Resolved -> Closed: post-incident review complete
    (IncidentStatus.RESOLVED, IncidentStatus.CLOSED): ["post_incident_review_complete"],
    # Reopened -> Investigating: new evidence found
    (IncidentStatus.REOPENED, IncidentStatus.INVESTIGATING): ["new_evidence_available"],
}

# Required evidence types per incident severity
SEVERITY_EVIDENCE_REQUIREMENTS: dict[IncidentSeverity, list[str]] = {
    IncidentSeverity.INFORMATIONAL: [],
    IncidentSeverity.LOW: ["at least one corroborating signal"],
    IncidentSeverity.MEDIUM: ["at least two correlated signals", "at least one IOC match"],
    IncidentSeverity.HIGH: [
        "at least three correlated signals",
        "at least two IOC matches",
        "timeline reconstruction",
    ],
    IncidentSeverity.CRITICAL: [
        "at least five correlated signals",
        "at least three IOC matches",
        "full timeline reconstruction",
        "threat actor attribution",
        "impact assessment",
    ],
}


def is_transition_allowed(
    current_status: IncidentStatus,
    target_status: IncidentStatus,
) -> bool:
    """Check if a state transition is allowed.

    Args:
        current_status: Current incident status
        target_status: Target incident status

    Returns:
        True if the transition is allowed, False otherwise
    """
    return target_status in INCIDENT_TRANSITIONS.get(current_status, set())


def get_transition_requirements(
    from_status: IncidentStatus,
    to_status: IncidentStatus,
) -> list[str]:
    """Get required conditions for a transition.

    Args:
        from_status: Current incident status
        to_status: Target incident status

    Returns:
        List of requirement descriptions
    """
    return TRANSITION_REQUIREMENTS.get((from_status, to_status), [])


class SeverityAssessment:
    """Severity assessment for an incident."""

    def __init__(
        self,
        severity: IncidentSeverity,
        confidence: float,
        factors: dict[str, Any] | None = None,
    ) -> None:
        self.severity = severity
        self.confidence = confidence
        self.factors = factors or {}
        self.assessed_at = datetime.now(UTC)


class IncidentEvidence:
    """A piece of evidence associated with an incident."""

    def __init__(
        self,
        evidence_id: str,
        source: str,
        source_type: str,
        timestamp: datetime,
        summary: str,
        evidence_type: str,
        related_entities: list[str] | None = None,
        raw_event_ref: dict[str, Any] | None = None,
    ) -> None:
        self.evidence_id = evidence_id
        self.source = source
        self.source_type = source_type
        self.timestamp = timestamp
        self.summary = summary
        self.evidence_type = evidence_type
        self.related_entities = related_entities or []
        self.raw_event_ref = raw_event_ref or {}
        self.collected_at = datetime.now(UTC)


class InvestigationFinding:
    """A finding from an investigation."""

    def __init__(
        self,
        finding_id: str,
        incident_id: str,
        finding_type: str,
        severity: IncidentSeverity,
        confidence: float,
        title: str,
        description: str,
        evidence_ids: list[str] | None = None,
        related_entities: list[str] | None = None,
        mitre_techniques: list[str] | None = None,
        recommended_actions: list[str] | None = None,
    ) -> None:
        self.finding_id = finding_id
        self.incident_id = incident_id
        self.finding_type = finding_type
        self.severity = severity
        self.confidence = confidence
        self.title = title
        self.description = description
        self.evidence_ids = evidence_ids or []
        self.related_entities = related_entities or []
        self.mitre_techniques = mitre_techniques or []
        self.recommended_actions = recommended_actions or []
        self.created_at = datetime.now(UTC)


class TimelineEntry:
    """A single entry in the incident timeline."""

    def __init__(
        self,
        entry_id: str,
        timestamp: datetime,
        source: str,
        event_type: str,
        description: str,
        entities: list[str] | None = None,
        evidence_id: str | None = None,
        significance: str = "low",
    ) -> None:
        self.entry_id = entry_id
        self.timestamp = timestamp
        self.source = source
        self.event_type = event_type
        self.description = description
        self.entities = entities or []
        self.evidence_id = evidence_id
        self.significance = significance


class IncidentProvenance:
    """Provenance tracking for an incident."""

    def __init__(
        self,
        source: str,
        source_type: str,
        created_by: str | None = None,
        automated: bool = False,
    ) -> None:
        self.source = source
        self.source_type = source_type
        self.created_by = created_by
        self.automated = automated
        self.created_at = datetime.now(UTC)


__all__ = [
    "IncidentStatus",
    "InvestigationConclusion",
    "FindingSeverity",
    "FindingType",
    "EvidenceType",
    "FindingConfidence",
    "InvestigationEvidence",
    "InvestigationFinding",
    "TimelineEntry",
    "ThreatIntelMatch",
    "MitreTechniqueMapping",
    "InvestigationResult",
    "IncidentStatus",
    "IncidentSeverity",
    "IncidentSource",
    "INCIDENT_TRANSITIONS",
    "TRANSITION_REQUIREMENTS",
    "is_transition_allowed",
    "get_transition_requirements",
    "EvidenceRef",
    "ValidationDetail",
    "SeverityAssessment",
    "EscalationDecision",
    "TriageResult",
    "IncidentEvidence",
    "InvestigationFinding",
    "TimelineEntry",
    "ThreatIntelMatch",
    "MitreTechniqueMapping",
    "InvestigationResult",
    "IncidentProvenance",
]


__all__ = [
    "IncidentStatus",
    "IncidentSeverity",
    "IncidentSource",
    "INCIDENT_TRANSITIONS",
    "TRANSITION_REQUIREMENTS",
    "is_transition_allowed",
    "get_transition_requirements",
    "InvestigationEvidence",
    "InvestigationFinding",
    "TimelineEntry",
    "ThreatIntelMatch",
    "MitreTechniqueMapping",
    "InvestigationResult",
    "IncidentProvenance",
]

