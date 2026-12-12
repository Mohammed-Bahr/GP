"""Tier 2 investigation models.

Defines data structures for investigation findings, evidence, timeline entries,
MITRE ATT&CK mappings, threat intelligence matches, and investigation results.

Every finding includes supporting evidence IDs so analysts can trace conclusions
back to source data. No attack step is fabricated without supporting evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class InvestigationStatus(str, Enum):
    """Investigation lifecycle status."""

    NEW = "new"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CLOSED = "closed"


class InvestigationConclusion(str, Enum):
    """Final investigation conclusion."""

    CONFIRMED = "confirmed"      # Malicious activity confirmed with evidence
    SUSPECTED = "suspected"      # Suspicious but not fully confirmed
    BENIGN = "benign"            # Determined to be benign activity
    INCONCLUSIVE = "inconclusive"  # Cannot determine with available evidence


class FindingSeverity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FindingType(str, Enum):
    """Types of investigation findings."""

    INITIAL_ACCESS = "initial_access"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    COMMAND_EXECUTION = "command_execution"
    NETWORK_ACTIVITY = "network_activity"
    DATABASE_ACCESS = "database_access"
    CLOUD_ACCESS = "cloud_access"
    DATA_EXPOSURE = "data_exposure"
    DATA_EXFILTRATION = "data_exfiltration"
    MALICIOUS_CODE = "malicious_code"
    CREDENTIAL_COMPROMISE = "credential_compromise"
    OTHER = "other"


class EvidenceType(str, Enum):
    """Types of evidence collected during investigation."""

    EVENT = "event"
    SIGNAL = "signal"
    IOC_MATCH = "ioc_match"
    MITRE_MATCH = "mitre_match"
    TIMELINE_ENTRY = "timeline_entry"
    THREAT_INTEL = "threat_intel"
    ANALYST_NOTE = "analyst_note"


class FindingConfidence(str, Enum):
    """Confidence levels for investigation findings."""

    HIGH = "high"      # Strong supporting evidence
    MEDIUM = "medium"  # Moderate supporting evidence
    LOW = "low"        # Weak supporting evidence
    UNCONFIRMED = "unconfirmed"  # No direct supporting evidence


class InvestigationEvidence(BaseModel):
    """A piece of evidence collected during investigation.

    Every finding must reference evidence IDs so analysts can trace conclusions
    back to source data. No attack step is claimed without supporting evidence.
    """

    model_config = ConfigDict(frozen=True)

    evidence_id: UUID = Field(default_factory=uuid4)
    source_connector: str  # e.g., "windows_event_log", "syslog", "cloudtrail"
    source_type: str  # e.g., "authentication", "process", "network"
    timestamp: datetime
    relevant_fields: dict[str, Any] = Field(default_factory=dict)
    reason_for_relevance: str
    confidence: FindingConfidence = FindingConfidence.MEDIUM
    related_entities: list[str] = Field(default_factory=list)  # user, host, IP, etc.
    supports_findings: list[UUID] = Field(default_factory=list)  # finding IDs this supports
    contradicts_findings: list[UUID] = Field(default_factory=list)  # finding IDs this contradicts
    raw_event_ref: dict[str, Any] = Field(default_factory=dict)  # Original event preserved


class InvestigationFinding(BaseModel):
    """A single investigation finding.

    Findings are based on observed evidence only. No attack step is fabricated
    or claimed without supporting evidence IDs.
    """

    model_config = ConfigDict(frozen=False)

    finding_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    finding_type: FindingType
    severity: FindingSeverity
    confidence: FindingConfidence
    title: str
    description: str
    evidence_ids: list[UUID] = Field(default_factory=list)  # Must reference InvestigationEvidence
    related_entities: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)  # Must be validated
    mitre_validation_status: str = "pending"  # pending, validated, rejected
    supports_finding_ids: list[UUID] = Field(default_factory=list)
    contradicted_by_finding_ids: list[UUID] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TimelineEntry(BaseModel):
    """A single entry in the reconstructed incident timeline."""

    model_config = ConfigDict(frozen=True)

    entry_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime
    source_connector: str
    event_id: UUID | None = None
    event_type: str
    description: str
    entities: list[str] = Field(default_factory=list)
    evidence_id: UUID | None = None
    significance: str = "low"  # low, medium, high, critical


class ThreatIntelMatch(BaseModel):
    """A threat intelligence IOC match.

    IOC matches are investigative leads, not proof of compromise.
    """

    model_config = ConfigDict(frozen=True)

    match_id: UUID = Field(default_factory=uuid4)
    indicator_type: str  # ip, domain, hash, url, email
    indicator_value: str
    source: str  # e.g., "local_ioc_db", "misp", "opencti"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    matched_field: str  # which field in the event matched
    is_confirmed: bool = False  # Set to True only after investigation confirms
    tags: list[str] = Field(default_factory=list)


class MitreTechniqueMapping(BaseModel):
    """A validated MITRE ATT&CK technique mapping.

    Techniques are mapped based on actual observed behavior. Python validation
    must confirm the technique ID exists and that evidence supports the mapping.
    LLM suggestions are advisory only.
    """

    model_config = ConfigDict(frozen=True)

    technique_id: str  # e.g., "T1078"
    technique_name: str
    tactic: str  # e.g., "credential_access"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence_ids: list[UUID] = Field(default_factory=list)
    validated: bool = False  # Set to True only after Python validation confirms
    validation_reason: str = ""


class InvestigationResult(BaseModel):
    """Complete investigation result for an incident.

    Contains all findings, evidence, timeline, MITRE mappings, threat intel
    matches, and the final investigation conclusion.
    """

    model_config = ConfigDict(frozen=False)

    investigation_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    status: InvestigationStatus = InvestigationStatus.NEW
    conclusion: InvestigationConclusion | None = None

    # Core investigation data
    findings: list[InvestigationFinding] = Field(default_factory=list)
    evidence: list[InvestigationEvidence] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    threat_intel_matches: list[ThreatIntelMatch] = Field(default_factory=list)
    mitre_mappings: list[MitreTechniqueMapping] = Field(default_factory=list)

    # Investigation summary
    affected_users: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    affected_ips: list[str] = Field(default_factory=list)
    affected_assets: list[str] = Field(default_factory=list)

    # Scope and impact
    estimated_scope: str = ""  # e.g., "single_host", "network_segment", "organization"
    business_impact: str = ""  # e.g., "minimal", "moderate", "severe", "critical"
    missing_evidence: list[str] = Field(default_factory=list)  # What evidence is needed
    contradictory_evidence: list[str] = Field(default_factory=list)  # Contradictions found

    # Containment and remediation recommendations
    containment_recommendations: list[str] = Field(default_factory=list)
    remediation_recommendations: list[str] = Field(default_factory=list)

    # Timestamps
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None

    schema_version: str = "1.0"

    def to_summary(self) -> dict:
        """Return a summary dict for dashboards and reporting."""
        return {
            "investigation_id": str(self.investigation_id),
            "incident_id": str(self.incident_id),
            "status": self.status.value,
            "conclusion": self.conclusion.value if self.conclusion else None,
            "finding_count": len(self.findings),
            "evidence_count": len(self.evidence),
            "timeline_entries": len(self.timeline),
            "threat_intel_matches": len(self.threat_intel_matches),
            "mitre_mappings": len(self.mitre_mappings),
            "affected_users": self.affected_users,
            "affected_hosts": self.affected_hosts,
            "affected_ips": self.affected_ips,
            "estimated_scope": self.estimated_scope,
            "business_impact": self.business_impact,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }


__all__ = [
    "InvestigationStatus",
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
]
