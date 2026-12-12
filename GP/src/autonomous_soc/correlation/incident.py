"""Correlated incident candidate model.

An IncidentCandidate represents a grouped set of related events/signals that
may constitute a security incident. It is a candidate - not a final incident -
and requires human review before escalation.

Key design principles:
- Maintains complete original event references (never loses raw event data)
- Correlated across multiple assets (Windows, Linux, AD, REST APIs, databases,
  cloud services, network sensors, Wazuh)
- Supports deduplication and suppression that preserves distinct security events
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class IncidentCandidateStatus(str, Enum):
    """Lifecycle status of an incident candidate."""

    NEW = "new"
    CORRELATING = "correlating"
    READY_FOR_REVIEW = "ready_for_review"
    IN_REVIEW = "in_review"
    PROMOTED = "promoted"  # Promoted to a full Incident
    DISMISSED = "dismissed"
    MERGED = "merged"  # Merged into another candidate


class CorrelationReason(str, Enum):
    """Reason why events were correlated."""

    SAME_USER = "same_user"
    SAME_HOST = "same_host"
    SAME_SOURCE_IP = "same_source_ip"
    SAME_DESTINATION_IP = "same_destination_ip"
    SAME_SESSION = "same_session"
    PROCESS_RELATIONSHIP = "process_relationship"
    TIME_WINDOW = "time_window"
    AUTH_SEQUENCE = "auth_sequence"
    ASSET_RELATIONSHIP = "asset_relationship"
    RULE_RELATIONSHIP = "rule_relationship"
    RELATED_EVENT_ID = "related_event_id"
    ATTACK_SEQUENCE = "attack_sequence"


class CorrelatedEvent(BaseModel):
    """An original event preserved within a correlation candidate."""

    model_config = ConfigDict(frozen=True)

    alert_id: UUID
    source: str
    source_type: str
    event_ts: datetime
    category: str
    action: str | None = None
    severity: str
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    hostname: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    correlation_reasons: list[CorrelationReason] = Field(default_factory=list)
    matched_by: str | None = None  # Which strategy/rule matched this event
    raw_event_ref: dict[str, Any] = Field(default_factory=dict)  # Original raw event


class AttackSequenceStep(BaseModel):
    """A single step within a detected attack sequence."""

    model_config = ConfigDict(frozen=True)

    step_name: str
    step_order: int
    matched_event_ids: list[UUID] = Field(default_factory=list)
    signal_ids: list[UUID] = Field(default_factory=list)
    timestamp: datetime | None = None
    evidence_summary: str = ""


class IncidentCandidate(BaseModel):
    """A candidate incident formed by correlating related events across assets.

    This is NOT a final Incident - it is a candidate that requires human
    review before promotion. All original events are preserved with full
    provenance so that no security context is lost during correlation.
    """

    model_config = ConfigDict(frozen=False)

    candidate_id: UUID = Field(default_factory=uuid4)
    title: str = ""
    description: str = ""
    status: IncidentCandidateStatus = IncidentCandidateStatus.NEW
    severity: str = "info"
    confidence: float = 0.0

    # All correlated events - complete original references preserved
    correlated_events: list[CorrelatedEvent] = Field(default_factory=list)

    # Signals that contributed to this candidate
    signal_ids: list[UUID] = Field(default_factory=list)

    # Entities observed across the correlation
    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    destination_ips: list[str] = Field(default_factory=list)
    processes: list[str] = Field(default_factory=list)
    sessions: list[str] = Field(default_factory=list)

    # Correlation metadata
    correlation_reasons: list[CorrelationReason] = Field(default_factory=list)
    correlation_strategies_used: list[str] = Field(default_factory=list)

    # Attack sequence detection
    attack_sequences: list[AttackSequenceStep] = Field(default_factory=list)
    sequence_confidence: float = 0.0

    # MITRE ATT&CK techniques observed across correlated events
    mitre_techniques: list[str] = Field(default_factory=list)

    # Timestamps
    first_event_ts: datetime | None = None
    last_event_ts: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Source asset types observed (Windows, Linux, AD, REST API, DB, Cloud, Network, Wazuh)
    source_types: list[str] = Field(default_factory=list)

    # Provenance
    provenance: dict[str, Any] = Field(default_factory=dict)

    # Deduplication/suppression metadata
    dedup_key: str | None = None
    suppressed_duplicate_ids: list[UUID] = Field(
        default_factory=list,
        description="Event IDs suppressed as duplicates of this candidate",
    )
    merge_target_id: UUID | None = None  # If merged, points to target candidate

    schema_version: str = "1.0"

    def add_event(
        self,
        alert_id: UUID,
        source: str,
        source_type: str,
        event_ts: datetime,
        category: str,
        severity: str,
        correlation_reasons: list[CorrelationReason] | list[str] = None,
        action: str | None = None,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        username: str | None = None,
        hostname: str | None = None,
        process_name: str | None = None,
        command_line: str | None = None,
        matched_by: str | None = None,
        raw_event_ref: dict[str, Any] | None = None,
    ) -> None:
        """Add a correlated event, preserving all original references."""
        # Normalize correlation_reasons to CorrelationReason enums
        normalized_reasons: list[CorrelationReason] = []
        if correlation_reasons:
            for r in correlation_reasons:
                if isinstance(r, CorrelationReason):
                    normalized_reasons.append(r)
                elif isinstance(r, str):
                    try:
                        normalized_reasons.append(CorrelationReason(r))
                    except ValueError:
                        pass  # Skip invalid reason strings

        event = CorrelatedEvent(
            alert_id=alert_id,
            source=source,
            source_type=source_type,
            event_ts=event_ts,
            category=category,
            action=action,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            username=username,
            hostname=hostname,
            process_name=process_name,
            command_line=command_line,
            correlation_reasons=normalized_reasons,
            matched_by=matched_by,
            raw_event_ref=raw_event_ref or {},
        )
        self.correlated_events.append(event)

        # Update entity tracking
        if username and username not in self.users:
            self.users.append(username)
        if hostname and hostname not in self.hosts:
            self.hosts.append(hostname)
        if source_ip and source_ip not in self.source_ips:
            self.source_ips.append(source_ip)
        if destination_ip and destination_ip not in self.destination_ips:
            self.destination_ips.append(destination_ip)
        if process_name and process_name not in self.processes:
            self.processes.append(process_name)

        # Update time range
        if self.first_event_ts is None or event_ts < self.first_event_ts:
            self.first_event_ts = event_ts
        if self.last_event_ts is None or event_ts > self.last_event_ts:
            self.last_event_ts = event_ts

        # Update source types
        if source_type and source_type not in self.source_types:
            self.source_types.append(source_type)

        # Add correlation reasons
        for reason in correlation_reasons:
            if reason not in self.correlation_reasons:
                self.correlation_reasons.append(reason)

    def add_signal(self, signal_id: UUID) -> None:
        """Add a signal ID to this candidate."""
        if signal_id not in self.signal_ids:
            self.signal_ids.append(signal_id)

    def add_mitre_technique(self, technique_id: str) -> None:
        """Add a MITRE ATT&CK technique observed across correlated events."""
        if technique_id and technique_id not in self.mitre_techniques:
            self.mitre_techniques.append(technique_id)

    def add_attack_sequence_step(
        self,
        step_name: str,
        step_order: int,
        event_ids: list[UUID],
        signal_ids: list[UUID] | None = None,
        timestamp: datetime | None = None,
        evidence_summary: str = "",
    ) -> None:
        """Add a step to a detected attack sequence."""
        step = AttackSequenceStep(
            step_name=step_name,
            step_order=step_order,
            matched_event_ids=list(event_ids),
            signal_ids=list(signal_ids or []),
            timestamp=timestamp,
            evidence_summary=evidence_summary,
        )
        self.attack_sequences.append(step)

    def suppress_duplicate(self, alert_id: UUID) -> None:
        """Record an event ID as suppressed (duplicate of this candidate)."""
        if alert_id not in self.suppressed_duplicate_ids:
            self.suppressed_duplicate_ids.append(alert_id)

    def event_count(self) -> int:
        """Return total events including suppressed duplicates."""
        return len(self.correlated_events) + len(self.suppressed_duplicate_ids)

    def to_summary(self) -> dict[str, Any]:
        """Return a summary dict for review/display."""
        return {
            "candidate_id": str(self.candidate_id),
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity,
            "confidence": self.confidence,
            "event_count": self.event_count(),
            "correlated_events": len(self.correlated_events),
            "suppressed_duplicates": len(self.suppressed_duplicate_ids),
            "users": self.users,
            "hosts": self.hosts,
            "source_ips": self.source_ips,
            "destination_ips": self.destination_ips,
            "source_types": self.source_types,
            "correlation_reasons": [r.value for r in self.correlation_reasons],
            "attack_sequences": len(self.attack_sequences),
            "sequence_confidence": self.sequence_confidence,
            "mitre_techniques": self.mitre_techniques,
            "first_event_ts": self.first_event_ts.isoformat() if self.first_event_ts else None,
            "last_event_ts": self.last_event_ts.isoformat() if self.last_event_ts else None,
        }


__all__ = [
    "IncidentCandidateStatus",
    "CorrelationReason",
    "CorrelatedEvent",
    "AttackSequenceStep",
    "IncidentCandidate",
]
