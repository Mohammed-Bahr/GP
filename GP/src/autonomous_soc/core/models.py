"""Event and incident data models.

All models are versioned, provenance-carrying, and validated with pydantic.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator, validator


class EventCategory(str, Enum):
    AUTHENTICATION = "authentication"
    PROCESS = "process"
    NETWORK = "network"
    FILE = "file"
    DATABASE = "database"
    CLOUD = "cloud"
    OTHER = "other"


class EventOutcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class DetectorType(str, Enum):
    DETERMINISTIC = "deterministic"
    ML = "ml"


class IncidentStatus(str, Enum):
    NEW = "new"
    TRIAGE = "triage"
    INVESTIGATING = "investigating"
    CORRELATING = "correlating"
    EVIDENCE_VALIDATED = "evidence_validated"
    AGENT_REASONING = "agent_reasoning"
    DECISION_PENDING = "decision_pending"
    AWAITING_APPROVAL = "awaiting_approval"
    AUTO_APPROVED = "auto_approved"
    EXECUTING = "executing"
    EXECUTED = "executed"
    REPORTING = "reporting"
    CLOSED_RESOLVED = "closed_resolved"
    REOPENED = "reopened"


class Verdict(str, Enum):
    TP = "tp"
    FP = "fp"
    FN = "fn"


class Provenance(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str = "system"
    parser: str | None = None
    normalizer: str | None = None
    module_version: str = "0.1.0"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ConnectorStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    DISCONNECTED = "disconnected"


class RawEvent(BaseModel):
    """Immutable raw event as received from a source.

    Preserves the original event and its provenance with all required metadata:
    source_id, source_type, source_name, original_event_id, ingestion_timestamp,
    source_timestamp, raw_event, connector_status.
    """

    model_config = ConfigDict(frozen=True)

    raw_id: UUID = Field(default_factory=uuid4)
    source_id: str = "unknown"
    source_type: str = "unknown"
    source_name: str = "unknown"
    original_event_id: str | None = None
    ingestion_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_timestamp: datetime | None = None
    raw_event: dict[str, Any] | str | bytes | None = None
    connector_status: ConnectorStatus = ConnectorStatus.HEALTHY
    payload_ref: str | None = None
    payload_hash: str | None = None
    content_type: str = "application/json"
    schema_version: str = "1.0"
    provenance: Provenance = Field(default_factory=Provenance)

    @model_validator(mode="before")
    @classmethod
    def _compute_payload_hash(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("payload_hash") is None:
            raw = data.get("raw_event")
            if isinstance(raw, (dict, list)):
                payload_str = json.dumps(raw, sort_keys=True, default=str)
            elif isinstance(raw, bytes):
                payload_str = raw.decode("utf-8", errors="replace")
            else:
                payload_str = str(raw) if raw is not None else ""
            data["payload_hash"] = "sha256:" + hashlib.sha256(payload_str.encode()).hexdigest()
        return data


class AlertEvent(BaseModel):
    """Canonical normalized alert event.

    Unified event schema inspired by ECS/OCSF. All fields are optional except
    ``source`` and ``source_type``; missing values are never invented.
    """

    model_config = ConfigDict(frozen=True)

    alert_id: UUID = Field(default_factory=uuid4)
    raw_id: UUID | None = None
    source: str
    source_type: str
    event_ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    ingest_ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    category: EventCategory = EventCategory.OTHER
    action: str | None = None
    severity: str = "info"
    outcome: EventOutcome = EventOutcome.UNKNOWN
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    hostname: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    authentication_status: str | None = None
    network_status: str | None = None
    host: dict[str, Any] = Field(default_factory=dict)
    user: dict[str, Any] = Field(default_factory=dict)
    process: dict[str, Any] = Field(default_factory=dict)
    network: dict[str, Any] = Field(default_factory=dict)
    file: dict[str, Any] = Field(default_factory=dict)
    labels: dict[str, str] = Field(default_factory=dict)
    enrichment: dict[str, Any] = Field(default_factory=dict)
    provenance: Provenance = Field(default_factory=Provenance)
    dedup_fingerprint: str | None = None
    schema_version: str = "1.0"


class Signal(BaseModel):
    """Output of a detection evaluation."""

    signal_id: UUID = Field(default_factory=uuid4)
    detector_id: str
    detector_type: DetectorType
    alert_ids: list[UUID] = Field(default_factory=list)
    rule_id: str | None = None
    severity: str = "info"
    score: float = 0.0
    confidence: float = 0.0
    explanation: str = ""
    mitre_techniques: list[str] = Field(default_factory=list)
    evidence_refs: list[UUID] = Field(default_factory=list)
    model_id: str | None = None
    model_version: str | None = None
    feature_snapshot: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    schema_version: str = "1.0"


class Incident(BaseModel):
    """Incident grouping one or more signals."""

    incident_id: UUID = Field(default_factory=uuid4)
    title: str = ""
    status: IncidentStatus = IncidentStatus.NEW
    severity: str = "info"
    signals: list[UUID] = Field(default_factory=list)
    entities: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    intel_matches: list[dict[str, Any]] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    assignee: str | None = None
    sla: str | None = None
    provenance: Provenance = Field(default_factory=Provenance)
    schema_version: str = "1.0"

    def transition(self, status: IncidentStatus) -> None:
        self.status = status


class EvidenceItem(BaseModel):
    evidence_id: UUID = Field(default_factory=uuid4)
    kind: str  # event | signal | intel | mitre | timeline | action
    summary: str
    redacted_fields: list[str] = Field(default_factory=list)
    token_estimate: int = 0


class EvidenceBundle(BaseModel):
    """The only object permitted to cross the LLM boundary."""

    bundle_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    items: list[EvidenceItem] = Field(default_factory=list)
    max_tokens: int = 4096
    used_tokens: int = 0
    truncated: bool = False


class AgentFinding(BaseModel):
    finding_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    role: str
    provider_alias: str
    model_alias: str
    conclusion: str
    confidence: float = 0.0
    cited_evidence_ids: list[UUID] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    token_usage: int = 0
    latency_ms: float = 0.0
    prompt_version: str = "1.0"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ResponseAction(BaseModel):
    """Base class for response actions."""
    action_type: str
    target: str
    rationale: str = ""
    dry_run: bool = True
    idempotency_key: str = ""
    reversible: bool = True


class ProposedAction(BaseModel):
    action_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    action_type: str
    target: str
    params: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""
    severity: str = "low"
    blast_radius: str = "low"
    reversible: bool = True
    idempotency_key: str = ""
    dry_run: bool = True
    approval_status: str | None = None
    approver: str | None = None
    executed_at: datetime | None = None
    rollback_info: dict[str, Any] | None = None
    decision_id: UUID = Field(default_factory=uuid4)
    action_id: UUID
    policy_id: str
    mode: str  # auto | human
    decision: str  # approved | denied
    approver: str | None = None
    reason: str = ""
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ActionResult(BaseModel):
    result_id: UUID = Field(default_factory=uuid4)
    action_id: UUID
    status: str  # pending | success | failed | rolled_back
    output_ref: str | None = None
    rollback_ref: str | None = None
    executed_at: datetime | None = None


class Feedback(BaseModel):
    feedback_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    signal_id: UUID | None = None
    verdict: Verdict
    severity_adjust: str | None = None
    comment: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


__all__ = [
    "EventCategory",
    "EventOutcome",
    "DetectorType",
    "IncidentStatus",
    "Verdict",
    "ConnectorStatus",
    "Provenance",
    "RawEvent",
    "AlertEvent",
    "Signal",
    "Incident",
    "EvidenceItem",
    "EvidenceBundle",
    "AgentFinding",
    "ProposedAction",
    "ApprovalDecision",
    "ActionResult",
    "Feedback",
]
