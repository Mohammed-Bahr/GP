"""Incident Investigation Engine.

The InvestigationEngine manages the full lifecycle of incident investigation:
- Incident creation from alerts or manual entry
- Evidence collection and association
- Timeline reconstruction
- Threat intelligence correlation
- MITRE ATT&CK mapping
- Investigation findings and conclusion
- Report generation
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.investigation.models import (
    InvestigationConclusion,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationResult,
    InvestigationStatus,
    MitreTechniqueMapping,
    ThreatIntelMatch,
    TimelineEntry,
    IncidentSeverity,
    IncidentSource,
    IncidentProvenance,
)
from autonomous_soc.investigation.timeline import TimelineReconstructor


class InvestigationEngine:
    """Tier 2 investigation engine.

    Coordinates investigation of incidents from detection through resolution.
    Supports evidence collection, timeline reconstruction, threat intelligence
    correlation, MITRE ATT&CK mapping, and investigation reporting.

    Every finding is evidence-based - no attack step is claimed without
    supporting evidence IDs.
    """

    def __init__(self) -> None:
        self._investigations: dict[str, InvestigationResult] = {}
        self._incident_to_investigation: dict[str, str] = {}  # incident_id -> investigation_id

    def investigate(
        self,
        incident_id: str,
        alerts: list[AlertEvent] | None = None,
        evidence_items: list[InvestigationEvidence] | None = None,
        existing_timeline: list[TimelineEntry] | None = None,
    ) -> InvestigationResult:
        """Investigate an incident.

        Args:
            incident_id: Unique incident identifier
            alerts: Raw alerts associated with the incident
            evidence_items: Pre-collected evidence items
            existing_timeline: Existing timeline entries (optional)

        Returns:
            InvestigationResult with findings, evidence, timeline, etc.
        """
        investigation_id = f"inv-{uuid4().hex[:8]}"

        result = InvestigationResult(
            investigation_id=investigation_id,
            incident_id=incident_id,
            status=InvestigationStatus.IN_PROGRESS,
        )

        # Process alerts into evidence
        if alerts:
            for alert in alerts:
                evidence = self._alert_to_evidence(alert, investigation_id)
                result.evidence.append(evidence)

        # Add any pre-collected evidence
        if evidence_items:
            result.evidence.extend(evidence_items)

        # Build timeline
        if existing_timeline:
            result.timeline = existing_timeline
        else:
            result.timeline = self._build_timeline(result.evidence)

        # Extract findings from alerts
        result.findings = self._build_findings(
            result.evidence, result.investigation_id
        )

        # Extract entities
        result.affected_users, result.affected_hosts, result.affected_ips = \
            self._extract_entities(result.evidence)

        # Estimate scope and impact
        result.estimated_scope, result.business_impact = \
            self._estimate_scope_and_impact(result)

        # Identify missing evidence
        result.missing_evidence = self._identify_missing_evidence(result)

        # Determine conclusion
        result.conclusion = self._determine_conclusion(result)

        # Mark complete
        result.status = InvestigationStatus.COMPLETED
        result.completed_at = datetime.now(UTC)

        self._investigations[investigation_id] = result

        return result

    def _alert_to_evidence(
        self,
        alert: AlertEvent,
        investigation_id: str,
    ) -> InvestigationEvidence:
        """Convert an alert to investigation evidence."""
        return InvestigationEvidence(
            evidence_id=f"ev-{uuid4().hex[:8]}",
            source=alert.source,
            source_type=alert.source_type,
            timestamp=alert.event_ts,
            category=alert.category.value,
            action=alert.action,
            outcome=alert.outcome.value if alert.outcome else None,
            severity=alert.severity,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            source_port=alert.source_port,
            destination_port=alert.destination_port,
            protocol=alert.protocol,
            username=alert.username,
            hostname=alert.hostname,
            process_name=alert.process_name,
            command_line=alert.command_line,
            file_path=alert.file_path,
            authentication_status=alert.authentication_status,
            network_status=alert.network_status,
            host=alert.host,
            user=alert.user,
            process=alert.process,
            network=alert.network,
            file=alert.file,
            labels=alert.labels,
            enrichment=alert.enrichment,
            provenance=alert.provenance,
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

    def _build_timeline(
        self,
        evidence_items: list[InvestigationEvidence],
    ) -> list[TimelineEntry]:
        """Build chronological timeline from evidence items."""
        entries: list[TimelineEntry] = []

        # Sort evidence by timestamp
        sorted_evidence = sorted(
            evidence_items,
            key=lambda e: e.timestamp if e.timestamp else datetime.min.replace(tzinfo=UTC),
        )

        for evidence in sorted_evidence:
            entry = TimelineEntry(
                entry_id=f"tl-{evidence.evidence_id}",
                timestamp=evidence.timestamp or datetime.now(UTC),
                source=evidence.source_connector,
                event_id=evidence.evidence_id,
                event_type=f"{evidence.source_type}:{evidence.action or 'unknown'}",
                description=evidence.summary,
                entities=evidence.related_entities,
                evidence_id=evidence.evidence_id,
                significance=self._determine_significance(evidence),
            )
            entries.append(entry)

        return entries

    def _determine_significance(self, evidence: InvestigationEvidence) -> str:
        """Determine significance level of evidence item."""
        severity = (evidence.severity or "").lower()
        severity_map = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "informational": "low",
        }
        return severity_map.get(severity, "low")

    def _build_findings(
        self,
        evidence_items: list[InvestigationEvidence],
        investigation_id: str,
    ) -> list[InvestigationFinding]:
        """Build investigation findings from evidence."""
        findings: list[InvestigationFinding] = []

        # Group evidence by source type for analysis
        by_source: dict[str, list[InvestigationEvidence]] = {}
        for ev in evidence_items:
            by_source.setdefault(ev.source_type, []).append(ev)

        # Create findings based on evidence patterns
        for source_type, evs in by_source.items():
            # Count by severity
            high_severity = sum(1 for e in evs if (e.severity or "").lower() in ("high", "critical"))
            medium_severity = sum(1 for e in evs if (e.severity or "").lower() == "medium")

            if high_severity > 0:
                finding = InvestigationFinding(
                    finding_id=f"finding-{uuid4().hex[:8]}",
                    investigation_id=investigation_id,
                    finding_type="suspicious_activity",
                    severity=EvidenceSeverity.HIGH,
                    confidence=0.8,
                    title=f"Multiple {evs[0].source_type} events from {evs[0].source_connector}",
                    description=f"Multiple {len(evs)} {evs[0].source_type} events from {evs[0].source_connector} "
                               f"with {high_severity} high/critical severity events",
                    evidence_ids=[e.evidence_id for e in evs],
                    related_entities=list(set(
                        e for ev in evs for e in (ev.related_entities or [])
                    )),
                    mitre_techniques=[],
                    recommended_actions=["Investigate affected entities", "Review authentication logs"],
                )
                findings.append(finding)

            if medium_severity > 0 and not high_severity:
                finding = InvestigationFinding(
                    finding_id=f"finding-{uuid4().hex[:8]}",
                    investigation_id=investigation_id,
                    finding_type="suspicious_activity",
                    severity=EvidenceSeverity.MEDIUM,
                    confidence=0.6,
                    title=f"Multiple {evs[0].source_type} events from {evs[0].source_connector}",
                    description=f"Multiple {len(evs)} {evs[0].source_type} events from {evs[0].source_connector}",
                    evidence_ids=[e.evidence_id for e in evs],
                    related_entities=list(set(
                        e for ev in evs for e in (ev.related_entities or [])
                    )),
                    mitre_techniques=[],
                    recommended_actions=["Investigate affected entities"],
                )
                findings.append(finding)

        return findings

    def _extract_entities(
        self,
        evidence_items: list[InvestigationEvidence],
    ) -> tuple[list[str], list[str], list[str]]:
        """Extract users, hosts, and IPs from evidence."""
        users: set[str] = set()
        hosts: set[str] = set()
        ips: set[str] = set()

        for ev in evidence_items:
            if ev.username:
                users.add(ev.username)
            if evidence.hostname:
                hosts.add(evidence.hostname)
            if evidence.source_ip:
                ips.add(evidence.source_ip)
            if evidence.destination_ip:
                ips.add(evidence.destination_ip)

        return sorted(users), sorted(hosts), sorted(ips)

    def _estimate_scope_and_impact(
        self,
        result: InvestigationResult,
    ) -> tuple[str, str]:
        """Estimate incident scope and business impact."""
        entity_count = len(result.affected_users) + len(result.affected_hosts) + len(result.affected_ips)
        high_sev_count = sum(
            1 for f in result.findings
            if f.severity.value in ("high", "critical")
        )

        # Scope estimation
        if entity_count == 0:
            scope = "unknown"
        elif entity_count <= 2:
            scope = "single_entity"
        elif entity_count <= 10:
            scope = "limited"
        elif entity_count <= 50:
            scope = "network_segment"
        else:
            scope = "organization_wide"

        # Impact estimation
        if high_sev_count >= 3:
            impact = "critical"
        elif high_sev_count >= 1:
            impact = "severe"
        elif len(result.findings) > 5:
            impact = "moderate"
        elif result.findings:
            impact = "minimal"
        else:
            impact = "minimal"

        return scope, impact

    def _identify_missing_evidence(
        self,
        result: InvestigationResult,
    ) -> list[str]:
        """Identify missing evidence types."""
        missing: list[str] = []

        # Check for missing entity coverage
        if not result.affected_users:
            missing.append("User attribution evidence")
        if not result.affected_hosts:
            missing.append("Host identification evidence")
        if not result.affected_ips:
            missing.append("Network evidence (source/destination IPs)")

        # Check for missing finding types
        finding_types = {f.finding_type for f in result.findings}
        expected_types = {
            "initial_access",
            "privilege_escalation",
            "lateral_movement",
            "command_execution",
            "data_exfiltration",
        }
        missing_types = expected_types - finding_types
        if missing_types:
            missing.append(
                f"No evidence for: {', '.join(sorted(missing_types))}"
            )

        return missing

    def _determine_conclusion(
        self,
        result: InvestigationResult,
    ) -> InvestigationConclusion:
        """Determine investigation conclusion based on evidence."""
        # Check for contradictory evidence first
        if result.contradictory_evidence:
            return InvestigationConclusion.INCONCLUSIVE

        # Check for confirmed findings
        high_confidence_findings = [
            f for f in result.findings
            if f.confidence.value == "high"
        ]
        medium_confidence_findings = [
            f for f in result.findings
            if f.confidence.value == "medium"
        ]

        if high_confidence_findings:
            return InvestigationConclusion.CONFIRMED

        if medium_confidence_findings or result.threat_intel_matches:
            return InvestigationConclusion.SUSPECTED

        # Check for benign indicators
        fp_findings = [
            f for f in result.findings
            if f.confidence.value == "low"
        ]
        if fp_findings and not high_confidence_findings and not medium_confidence_findings:
            return InvestigationConclusion.BENIGN

        return InvestigationConclusion.INCONCLUSIVE

    def get_investigation(self, investigation_id: str) -> InvestigationResult | None:
        """Get investigation result by ID."""
        return self._investigations.get(investigation_id)

    def get_all_investigations(self) -> list[InvestigationResult]:
        """Get all investigations."""
        return list(self._investigations.values())


__all__ = ["InvestigationEngine"]