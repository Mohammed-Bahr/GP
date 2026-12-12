"""Evidence collection and correlation for Tier 2 investigation.

Collects evidence from correlated alerts, signals, and related events.
Each piece of evidence preserves original event references and includes
reasoning for why it's relevant to the investigation.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.investigation.models import (
    EvidenceType,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationResult,
)


class EvidenceCollector:
    """Collects and correlates evidence for an investigation.

    Evidence is collected from alerts, signals, and related events. Each
    piece of evidence preserves original event references and includes
    reasoning for why it's relevant to the investigation.

    Evidence supports or contradicts findings - never fabricated.
    """

    def __init__(self) -> None:
        self.evidence: dict[UUID, InvestigationEvidence] = {}
        self._evidence_to_findings: dict[UUID, set[UUID]] = {}  # evidence_id -> finding_ids

    def collect_from_alert(
        self,
        alert: AlertEvent,
        investigation_id: UUID,
        reason: str,
        confidence: str = "medium",
    ) -> InvestigationEvidence:
        """Collect evidence from a single alert.

        Args:
            alert: The normalized alert event.
            investigation_id: The investigation this evidence belongs to.
            reason: Why this evidence is relevant to the investigation.
            confidence: Confidence level for this evidence.

        Returns:
            The created InvestigationEvidence.
        """
        evidence = InvestigationEvidence(
            investigation_id=investigation_id,
            source_connector=alert.source_type,
            source_type=alert.category.value,
            timestamp=alert.event_ts,
            relevant_fields=self._extract_relevant_fields(alert),
            reason_for_relevance=reason,
            confidence=confidence,
            related_entities=self._extract_entities(alert),
            raw_event_ref={
                "alert_id": str(alert.alert_id),
                "source": alert.source,
                "source_type": alert.source_type,
                "event_ts": alert.event_ts.isoformat() if alert.event_ts else None,
                "category": alert.category.value,
                "action": alert.action,
                "outcome": alert.outcome.value if alert.outcome else None,
                "severity": alert.severity,
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "source_port": alert.source_port,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "username": alert.username,
                "hostname": alert.hostname,
                "process_name": alert.process_name,
                "command_line": alert.command_line,
                "file_path": alert.file_path,
                "authentication_status": alert.authentication_status,
                "network_status": alert.network_status,
                "host": alert.host,
                "user": alert.user,
                "process": alert.process,
                "network": alert.network,
                "file": alert.file,
                "labels": alert.labels,
                "enrichment": alert.enrichment,
            },
        )

        self.evidence[evidence.evidence_id] = evidence
        return evidence

    def collect_from_signal(
        self,
        signal: Signal,
        investigation_id: UUID,
        reason: str,
        confidence: str = "medium",
    ) -> InvestigationEvidence:
        """Collect evidence from a detection signal.

        Args:
            signal: The detection signal.
            investigation_id: The investigation this evidence belongs to.
            reason: Why this evidence is relevant.
            confidence: Confidence level for this evidence.

        Returns:
            The created InvestigationEvidence.
        """
        evidence = InvestigationEvidence(
            investigation_id=investigation_id,
            source_connector=signal.detector_id,
            source_type="detection_signal",
            timestamp=signal.created_at,
            relevant_fields={
                "signal_id": str(signal.signal_id),
                "detector_id": signal.detector_id,
                "detector_type": signal.detector_type.value,
                "rule_id": signal.rule_id,
                "severity": signal.severity,
                "score": signal.score,
                "confidence": signal.confidence,
                "explanation": signal.explanation,
                "mitre_techniques": signal.mitre_techniques,
            },
            reason_for_relevance=reason,
            confidence=confidence,
            related_entities=[],
            raw_event_ref={
                "signal_id": str(signal.signal_id),
                "alert_ids": [str(aid) for aid in signal.alert_ids],
                "detector_id": signal.detector_id,
                "rule_id": signal.rule_id,
                "severity": signal.severity,
                "score": signal.score,
                "confidence": signal.confidence,
                "explanation": signal.explanation,
                "mitre_techniques": signal.mitre_techniques,
                "evidence_refs": [str(ref) for ref in signal.evidence_refs],
                "model_id": signal.model_id,
                "model_version": signal.model_version,
            },
        )

        self.evidence[evidence.evidence_id] = evidence
        return evidence

    def link_evidence_to_finding(
        self,
        evidence_id: UUID,
        finding_id: UUID,
        supports: bool = True,
    ) -> None:
        """Link evidence to a finding as supporting or contradicting.

        Args:
            evidence_id: The evidence ID.
            finding_id: The finding ID.
            supports: True if evidence supports the finding, False if it contradicts.
        """
        if evidence_id not in self.evidence:
            raise ValueError(f"Evidence ID {evidence_id} not found")

        evidence = self.evidence[evidence_id]
        if supports:
            if finding_id not in evidence.supports_findings:
                evidence.supports_findings.append(finding_id)
        else:
            if finding_id not in evidence.contradicts_findings:
                evidence.contradicts_findings.append(finding_id)

        # Update reverse index
        if evidence_id not in self._evidence_to_findings:
            self._evidence_to_findings[evidence_id] = set()
        self._evidence_to_findings[evidence_id].add(finding_id)

    def get_evidence_for_finding(self, finding_id: UUID) -> list[InvestigationEvidence]:
        """Get all evidence linked to a finding."""
        result: list[InvestigationEvidence] = []
        for evidence in self.evidence.values():
            if finding_id in evidence.supports_findings or finding_id in evidence.contradicts_findings:
                result.append(evidence)
        return result

    def get_supporting_evidence(self, finding_id: UUID) -> list[InvestigationEvidence]:
        """Get evidence that supports a finding."""
        return [
            e for e in self.evidence.values()
            if finding_id in e.supports_findings
        ]

    def get_contradicting_evidence(self, finding_id: UUID) -> list[InvestigationEvidence]:
        """Get evidence that contradicts a finding."""
        return [
            e for e in self.evidence.values()
            if finding_id in e.contradicts_findings
        ]

    def _extract_relevant_fields(self, alert: AlertEvent) -> dict[str, Any]:
        """Extract relevant fields from an alert for evidence."""
        return {
            "alert_id": str(alert.alert_id),
            "source": alert.source,
            "source_type": alert.source_type,
            "category": alert.category.value,
            "action": alert.action,
            "outcome": alert.outcome.value if alert.outcome else None,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "source_port": alert.source_port,
            "destination_port": alert.destination_port,
            "protocol": alert.protocol,
            "username": alert.username,
            "hostname": alert.hostname,
            "process_name": alert.process_name,
            "command_line": alert.command_line,
            "file_path": alert.file_path,
            "authentication_status": alert.authentication_status,
            "network_status": alert.network_status,
            "dedup_fingerprint": alert.dedup_fingerprint,
        }

    def _extract_entities(self, alert: AlertEvent) -> list[str]:
        """Extract relevant entities from an alert."""
        entities: list[str] = []

        if alert.username:
            entities.append(f"user:{alert.username}")

        if alert.hostname:
            entities.append(f"host:{alert.hostname}")

        if alert.source_ip:
            entities.append(f"ip:{alert.source_ip}")

        if alert.destination_ip:
            entities.append(f"ip:{alert.destination_ip}")

        if alert.process_name:
            entities.append(f"process:{alert.process_name}")

        return entities

    def get_evidence_count(self) -> int:
        """Get the total number of evidence items collected."""
        return len(self.evidence)

    def get_evidence_by_source(self, source_connector: str) -> list[InvestigationEvidence]:
        """Get all evidence from a specific source connector."""
        return [
            e for e in self.evidence.values()
            if e.source_connector == source_connector
        ]

    def get_evidence_by_type(self, source_type: str) -> list[InvestigationEvidence]:
        """Get all evidence of a specific source type."""
        return [
            e for e in self.evidence.values()
            if e.source_type == source_type
        ]


__all__ = ["EvidenceCollector"]
