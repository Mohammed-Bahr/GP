"""Tier 2 Investigation Engine - Main orchestrator.

The Tier 2 investigation engine performs deeper investigation of incidents
escalated from Tier 1. It:

1. Retrieves incident context from correlated alerts and signals
2. Reconstructs incident timelines
3. Correlates evidence across all available sources
4. Investigates affected users, hosts, IPs, and processes
5. Identifies initial access, privilege escalation, lateral movement,
   persistence, command execution, suspicious network activity,
   database and cloud access
6. Identifies potential data exposure
7. Searches threat intelligence sources
8. Maps observed behavior to MITRE ATT&CK (with Python validation)
9. Estimates scope and business impact
10. Identifies missing and contradictory evidence
11. Determines investigation conclusion (confirmed, suspected, benign,
    inconclusive)
12. Recommends containment and remediation
13. Produces a detailed investigation report

Every finding includes supporting evidence IDs. No attack step is claimed
without supporting evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import (
    AlertEvent,
    EventCategory,
    EventOutcome,
    Signal,
)
from autonomous_soc.investigation.evidence import EvidenceCollector
from autonomous_soc.investigation.models import (
    InvestigationConclusion,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationResult,
    InvestigationStatus,
    FindingSeverity,
    FindingConfidence,
    FindingType,
    MitreTechniqueMapping,
    ThreatIntelMatch,
    TimelineEntry,
)
from autonomous_soc.investigation.mitre import MitreAttackKnowledgeBase, MitreMapper
from autonomous_soc.investigation.report import InvestigationReport
from autonomous_soc.investigation.threat_intel import ThreatIntelEngine
from autonomous_soc.investigation.timeline import TimelineReconstructor


class InvestigationEngine:
    """Tier 2 investigation engine.

    Coordinates the full investigation workflow: evidence collection,
    timeline reconstruction, threat intelligence lookup, MITRE ATT&CK
    mapping, scope and impact estimation, and investigation report
    generation.

    All findings are evidence-based - no attack step is claimed without
    supporting evidence IDs. MITRE ATT&CK mappings are validated by Python
    (technique ID must exist in knowledge base, evidence must support the
    mapping).
    """

    def __init__(
        self,
        threat_intel_engine: ThreatIntelEngine | None = None,
        mitre_kb: MitreAttackKnowledgeBase | None = None,
    ) -> None:
        self.evidence_collector = EvidenceCollector()
        self.timeline_reconstructor = TimelineReconstructor()
        self.mitre_mapper = MitreMapper(mitre_kb or MitreAttackKnowledgeBase())
        self.threat_intel = threat_intel_engine or ThreatIntelEngine()
        self._investigations: dict[UUID, InvestigationResult] = {}

    def investigate(
        self,
        incident_id: UUID,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
        additional_events: list[dict[str, Any]] | None = None,
        investigate_iocs: bool = True,
        map_mitre: bool = True,
    ) -> InvestigationResult:
        """Run a complete Tier 2 investigation.

        Args:
            incident_id: The incident ID to investigate.
            alerts: Normalized alert events from detection/Tier 1.
            signals: Detection signals associated with the alerts.
            additional_events: Additional raw events discovered during
                investigation.
            investigate_iocs: Whether to check indicators against threat
                intelligence sources.
            map_mitre: Whether to map observed behaviors to MITRE ATT&CK.

        Returns:
            InvestigationResult with findings, evidence, timeline,
            MITRE mappings, threat intel matches, and conclusion.
        """
        signals = signals or []
        additional_events = additional_events or []

        result = InvestigationResult(
            investigation_id=self._generate_investigation_id(),
            incident_id=incident_id,
            status=InvestigationStatus.IN_PROGRESS,
        )

        # Step 1: Collect evidence from all alerts
        for alert in alerts:
            evidence = self.evidence_collector.collect_from_alert(
                alert,
                result.investigation_id,
                reason="Alert from detection pipeline",
                confidence="medium",
            )
            result.evidence.append(evidence)

        # Step 2: Collect evidence from signals
        for signal in signals:
            evidence = self.evidence_collector.collect_from_signal(
                signal,
                result.investigation_id,
                reason="Detection signal from rules engine",
                confidence="high",
            )
            result.evidence.append(evidence)

        # Step 3: Collect evidence from additional events
        for event in additional_events:
            evidence = self._collect_from_additional_event(
                event, result.investigation_id
            )
            if evidence:
                result.evidence.append(evidence)

        # Step 4: Build timeline
        timeline_entries = self.timeline_reconstructor.reconstruct(
            alerts, additional_events
        )
        result.timeline = timeline_entries

        # Step 5: Threat intelligence lookup
        if investigate_iocs:
            result.threat_intel_matches = self._run_threat_intel(
                alerts, additional_events
            )

        # Step 6: MITRE ATT&CK mapping (with Python validation)
        if map_mitre:
            result.mitre_mappings = self._map_mitre_techniques(
                alerts, signals, result.evidence
            )

        # Step 7: Build findings from evidence and signals
        result.findings = self._build_findings(
            result, alerts, signals
        )

        # Step 8: Extract affected entities
        result.affected_users, result.affected_hosts, result.affected_ips = \
            self._extract_affected_entities(result)

        # Step 9: Estimate scope and impact
        result.estimated_scope, result.business_impact = \
            self._estimate_scope_and_impact(result)

        # Step 10: Identify missing and contradictory evidence
        result.missing_evidence = self._identify_missing_evidence(result)
        result.contradictory_evidence = self._identify_contradictory_evidence(result)

        # Step 11: Determine investigation conclusion
        result.conclusion = self._determine_conclusion(result)

        # Step 12: Generate containment and remediation recommendations
        result.containment_recommendations = \
            self._generate_containment_recommendations(result)
        result.remediation_recommendations = \
            self._generate_remediation_recommendations(result)

        # Mark complete
        result.status = InvestigationStatus.COMPLETED
        result.completed_at = datetime.now(UTC)

        # Store result
        self._investigations[result.investigation_id] = result

        return result

    def _generate_investigation_id(self) -> UUID:
        """Generate a unique investigation ID."""
        from uuid import uuid4
        return uuid4()

    def _collect_from_additional_event(
        self,
        event: dict[str, Any],
        investigation_id: UUID,
    ) -> InvestigationEvidence | None:
        """Collect evidence from an additional event dict."""
        if not event:
            return None

        evidence = InvestigationEvidence(
            investigation_id=investigation_id,
            source_connector=event.get("source_connector", "unknown"),
            source_type=event.get("source_type", "additional_event"),
            timestamp=datetime.now(UTC),
            relevant_fields=event,
            reason_for_relevance="Additional event from investigation",
            confidence="medium",
            related_entities=event.get("entities", []),
            raw_event_ref=event,
        )

        self.evidence_collector.evidence[evidence.evidence_id] = evidence
        return evidence

    def _run_threat_intel(
        self,
        alerts: list[AlertEvent],
        additional_events: list[dict[str, Any]],
    ) -> list[ThreatIntelMatch]:
        """Run threat intelligence lookups on alert indicators.

        IOC matches are investigative leads, not proof of compromise.
        """
        matches: list[ThreatIntelMatch] = []

        # Collect all indicators from alerts
        indicators: list[tuple[str, str]] = []  # (type, value)

        for alert in alerts:
            if alert.source_ip:
                indicators.append(("ip", alert.source_ip))
            if alert.destination_ip:
                indicators.append(("ip", alert.destination_ip))
            if alert.hostname:
                indicators.append(("domain", alert.hostname))
            if alert.process_name:
                indicators.append(("process", alert.process_name))
            if alert.command_line:
                # Extract potential hashes or domains from command line
                pass

        for event in additional_events:
            if event.get("source_ip"):
                indicators.append(("ip", event["source_ip"]))
            if event.get("destination_ip"):
                indicators.append(("ip", event["destination_ip"]))
            if event.get("hostname"):
                indicators.append(("domain", event["hostname"]))
            if event.get("file_hash"):
                indicators.append(("hash", event["file_hash"]))

        # Look up each indicator
        for indicator_type, indicator_value in indicators:
            matches = self.threat_intel.match_indicator_against_all(
                indicator_type, indicator_value, include_remote=False
            )
            for ioc_match in matches:
                threat_match = ThreatIntelMatch(
                    indicator_type=ioc_match.indicator_type,
                    indicator_value=ioc_match.indicator_value,
                    source=ioc_match.source,
                    confidence=ioc_match.confidence,
                    matched_field=indicator_type,
                    tags=ioc_match.tags,
                    is_confirmed=False,  # Not confirmed until investigation
                )
                matches.append(threat_match)

        return matches

    def _map_mitre_techniques(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal],
        evidence: list[InvestigationEvidence],
    ) -> list[MitreTechniqueMapping]:
        """Map observed behaviors to MITRE ATT&CK techniques.

        Python validation ensures technique IDs exist and evidence supports
        the mapping. LLM suggestions are advisory only.
        """
        mappings: list[MitreTechniqueMapping] = []
        seen_techniques: set[str] = set()

        # Map based on alert categories and actions
        for alert in alerts:
            technique_id = self._alert_to_mitre_technique(alert)
            if technique_id and technique_id not in seen_techniques:
                seen_techniques.add(technique_id)
                try:
                    mapping = self.mitre_mapper.map_technique(
                        technique_id,
                        evidence_ids=[str(alert.alert_id)],
                        confidence=0.7,
                        suggested_by_llm=False,
                    )
                    mappings.append(mapping)
                except ValueError:
                    # Technique doesn't exist - skip
                    pass

        # Map based on signals
        for signal in signals:
            for technique_id in signal.mitre_techniques:
                if technique_id not in seen_techniques:
                    seen_techniques.add(technique_id)
                    try:
                        mapping = self.mitre_mapper.map_technique(
                            technique_id,
                            evidence_ids=[str(aid) for aid in signal.alert_ids],
                            confidence=signal.confidence,
                            suggested_by_llm=False,
                        )
                        mappings.append(mapping)
                    except ValueError:
                        pass

        # Validate all mappings
        validated_mappings = []
        for mapping in mappings:
            validated_mapping = self.mitre_mapper.validate_existing_mapping(mapping)
            validated_mappings.append(validated_mapping)

        return validated_mappings

    def _alert_to_mitre_technique(self, alert: AlertEvent) -> str | None:
        """Map an alert to a MITRE ATT&CK technique based on its characteristics.

        This is a heuristic mapping - final validation is done by MitreMapper.
        """
        category = alert.category.value
        action = (alert.action or "").lower()

        # Authentication-based techniques
        if category == EventCategory.AUTHENTICATION:
            if alert.outcome == EventOutcome.FAILURE:
                return "T1110.001"  # Password Guessing
            if alert.outcome == EventOutcome.SUCCESS:
                return "T1078"  # Valid Accounts

        # Process-based techniques
        if category == EventCategory.PROCESS:
            if alert.action == "create":
                return "T1059.001"  # PowerShell / Command Shell
            if alert.action in ("inject", "load"):
                return "T1055"  # Process Injection

        # Network-based techniques
        if category == EventCategory.NETWORK:
            if alert.action == "connection":
                return "T1071"  # Application Layer Protocol

        # Process creation with suspicious commands
        if alert.command_line:
            cmd_lower = alert.command_line.lower()
            if "mimikatz" in cmd_lower:
                return "T1003.001"  # LSASS Memory
            if "powershell" in cmd_lower and "-enc" in cmd_lower:
                return "T1059.001"  # PowerShell with encoded command
            if "curl" in cmd_lower or "wget" in cmd_lower:
                return "T1105"  # Inbound File Transfer

        return None

    def _build_findings(
        self,
        result: InvestigationResult,
        alerts: list[AlertEvent],
        signals: list[Signal],
    ) -> list[InvestigationFinding]:
        """Build investigation findings from evidence and signals.

        Each finding is based on evidence IDs only - no findings without
        supporting evidence.
        """
        findings: list[InvestigationFinding] = []

        # Group evidence by evidence_id to find related findings
        evidence_by_finding: dict[UUID, list[InvestigationEvidence]] = {}
        for evidence in result.evidence:
            for finding_id in evidence.supports_findings:
                evidence_by_finding.setdefault(finding_id, []).append(evidence)

        # Create findings from signals that have MITRE techniques
        for signal in signals:
            if signal.mitre_techniques:
                finding = InvestigationFinding(
                    investigation_id=result.investigation_id,
                    finding_type=FindingType.OTHER,
                    severity=FindingSeverity(signal.severity),
                    confidence=FindingConfidence(
                        "high" if signal.confidence > 0.7 else "medium"
                        if signal.confidence > 0.4 else "low"
                    ),
                    title=f"Detection: {signal.rule_id or signal.detector_id}",
                    description=signal.explanation or "Detection signal",
                    evidence_ids=list(signal.alert_ids),
                    related_entities=[],
                    mitre_techniques=list(signal.mitre_techniques),
                    mitre_validation_status="pending",
                    recommended_actions=[],
                )
                findings.append(finding)
                result.findings.append(finding)

        # Create findings from high-severity alerts without signals
        for alert in alerts:
            if alert.severity in ("critical", "high"):
                finding_type = self._alert_to_finding_type(alert)
                finding = InvestigationFinding(
                    investigation_id=result.investigation_id,
                    finding_type=finding_type,
                    severity=FindingSeverity(alert.severity),
                    confidence=FindingConfidence.MEDIUM,
                    title=f"Alert: {alert.action or 'unknown'}",
                    description=f"{alert.category.value} event: {alert.action}",
                    evidence_ids=[alert.alert_id],
                    related_entities=[],
                    mitre_techniques=[],
                    mitre_validation_status="pending",
                    recommended_actions=[],
                )
                findings.append(finding)
                result.findings.append(finding)

        # Link evidence to findings
        for evidence in result.evidence:
            for finding_id in evidence.supports_findings:
                # Find the finding and add evidence reference
                for finding in result.findings:
                    if finding.finding_id == finding_id:
                        if evidence.evidence_id not in finding.evidence_ids:
                            finding.evidence_ids.append(evidence.evidence_id)
                        break

        return findings

    def _alert_to_finding_type(self, alert: AlertEvent) -> FindingType:
        """Map an alert to a finding type."""
        category = alert.category.value
        action = (alert.action or "").lower()

        if category == EventCategory.AUTHENTICATION:
            return FindingType.INITIAL_ACCESS
        if category == EventCategory.PROCESS:
            if "privilege" in action or "escalat" in action:
                return FindingType.PRIVILEGE_ESCALATION
            return FindingType.COMMAND_EXECUTION
        if category == EventCategory.NETWORK:
            return FindingType.NETWORK_ACTIVITY
        if category == EventCategory.DATABASE:
            return FindingType.DATABASE_ACCESS
        if category == EventCategory.CLOUD:
            return FindingType.CLOUD_ACCESS
        if category == EventCategory.FILE:
            return FindingType.DATA_EXPOSURE
        return FindingType.OTHER

    def _extract_affected_entities(
        self,
        result: InvestigationResult,
    ) -> tuple[list[str], list[str], list[str]]:
        """Extract affected users, hosts, and IPs from evidence and findings."""
        users: set[str] = set()
        hosts: set[str] = set()
        ips: set[str] = set()

        for evidence in result.evidence:
            for entity in evidence.related_entities:
                if entity.startswith("user:"):
                    users.add(entity[5:])
                elif entity.startswith("host:"):
                    hosts.add(entity[5:])
                elif entity.startswith("ip:"):
                    ips.add(entity[3:])

        return sorted(users), sorted(hosts), sorted(ips)

    def _estimate_scope_and_impact(
        self,
        result: InvestigationResult,
    ) -> tuple[str, str]:
        """Estimate incident scope and business impact."""
        host_count = len(result.affected_hosts)
        user_count = len(result.affected_users)
        ip_count = len(result.affected_ips)

        # Determine scope
        if host_count == 0 and user_count == 0:
            scope = "unknown"
        elif host_count == 1 and user_count <= 1:
            scope = "single_host"
        elif host_count <= 5:
            scope = "limited"
        elif host_count <= 20:
            scope = "network_segment"
        else:
            scope = "organization"

        # Determine impact
        high_severity_count = sum(
            1 for f in result.findings
            if f.severity.value in ("critical", "high")
        )
        if high_severity_count > 5 or ip_count > 50:
            impact = "critical"
        elif high_severity_count > 2 or ip_count > 10:
            impact = "severe"
        elif high_severity_count > 0 or ip_count > 1:
            impact = "moderate"
        else:
            impact = "minimal"

        return scope, impact

    def _identify_missing_evidence(
        self,
        result: InvestigationResult,
    ) -> list[str]:
        """Identify evidence gaps in the investigation."""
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
            FindingType.INITIAL_ACCESS,
            FindingType.PRIVILEGE_ESCALATION,
            FindingType.LATERAL_MOVEMENT,
            FindingType.COMMAND_EXECUTION,
        }
        missing_types = expected_types - finding_types
        if missing_types:
            missing.append(
                f"No evidence for: {', '.join(t.value for t in missing_types)}"
            )

        return missing

    def _identify_contradictory_evidence(
        self,
        result: InvestigationResult,
    ) -> list[str]:
        """Identify contradictory evidence in the investigation."""
        contradictions: list[str] = []

        # Check for findings with contradicting evidence
        for finding in result.findings:
            contradicting = self.evidence_collector.get_contradicting_evidence(
                finding.finding_id
            )
            if contradicting:
                contradictions.append(
                    f"Finding '{finding.title}' contradicted by "
                    f"{len(contradicting)} evidence item(s)"
                )

        return contradictions

    def _determine_conclusion(
        self,
        result: InvestigationResult,
    ) -> InvestigationConclusion:
        """Determine investigation conclusion based on evidence.

        - CONFIRMED: High-confidence findings with supporting evidence
        - SUSPECTED: Suspicious activity but insufficient confirmation
        - BENIGN: Evidence indicates benign activity
        - INCONCLUSIVE: Cannot determine
        """
        high_confidence_findings = [
            f for f in result.findings
            if f.confidence.value == "high"
        ]
        medium_confidence_findings = [
            f for f in result.findings
            if f.confidence.value == "medium"
        ]

        # Check for contradictory evidence
        if result.contradictory_evidence:
            return InvestigationConclusion.INCONCLUSIVE

        # Check for confirmed malicious activity
        if high_confidence_findings:
            return InvestigationConclusion.CONFIRMED

        # Check for suspicious activity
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

    def _generate_containment_recommendations(
        self,
        result: InvestigationResult,
    ) -> list[str]:
        """Generate containment recommendations based on findings."""
        recommendations: list[str] = []

        if result.conclusion == InvestigationConclusion.CONFIRMED:
            recommendations.append("Isolate affected hosts from network")
            recommendations.append("Disable compromised user accounts")
            recommendations.append("Block identified malicious IPs at firewall")

        if any(f.finding_type == FindingType.PRIVILEGE_ESCALATION
               for f in result.findings):
            recommendations.append("Review and revoke elevated privileges")

        if any(f.finding_type == FindingType.LATERAL_MOVEMENT
               for f in result.findings):
            recommendations.append("Segment affected network segments")

        if result.affected_ips:
            recommendations.append(
                f"Block IPs: {', '.join(result.affected_ips[:5])}"
            )

        return recommendations

    def _generate_remediation_recommendations(
        self,
        result: InvestigationResult,
    ) -> list[str]:
        """Generate remediation recommendations based on findings."""
        recommendations: list[str] = []

        if any(f.finding_type == FindingType.INITIAL_ACCESS
               for f in result.findings):
            recommendations.append(
                "Implement multi-factor authentication for all accounts"
            )
            recommendations.append("Review and harden authentication policies")

        if any(f.finding_type == FindingType.PRIVILEGE_ESCALATION
               for f in result.findings):
            recommendations.append(
                "Review and restrict administrative privileges"
            )
            recommendations.append("Implement just-in-time access")

        if any(f.finding_type == FindingType.PERSISTENCE
               for f in result.findings):
            recommendations.append("Remove unauthorized persistence mechanisms")
            recommendations.append("Audit scheduled tasks and services")

        if any(f.finding_type == FindingType.DATA_EXFILTRATION
               for f in result.findings):
            recommendations.append("Implement data loss prevention controls")
            recommendations.append("Encrypt sensitive data at rest and in transit")

        if result.mitre_mappings:
            mitre_ids = [m.technique_id for m in result.mitre_mappings
                        if m.validated]
            if mitre_ids:
                recommendations.append(
                    f"Implement mitigations for MITRE techniques: "
                    f"{', '.join(mitre_ids)}"
                )

        return recommendations

    def get_investigation(self, investigation_id: UUID) -> InvestigationResult | None:
        """Get a stored investigation result by ID."""
        return self._investigations.get(investigation_id)

    def generate_report(
        self,
        investigation_id: UUID,
    ) -> dict[str, Any] | None:
        """Generate a full investigation report for an investigation.

        Returns None if the investigation ID is not found.
        """
        result = self._investigations.get(investigation_id)
        if not result:
            return None

        report_builder = InvestigationReport(result)
        return report_builder.generate()

    def generate_report_markdown(
        self,
        investigation_id: UUID,
    ) -> str | None:
        """Generate a Markdown-formatted investigation report."""
        result = self._investigations.get(investigation_id)
        if not result:
            return None

        report_builder = InvestigationReport(result)
        return report_builder.to_markdown()


__all__ = ["InvestigationEngine"]
