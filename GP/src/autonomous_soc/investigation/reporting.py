"""Incident reporting module.

Generates structured incident reports including:
- Initial Tier 1 triage report
- Detailed Tier 2 investigation report
- Incident timeline report
- Evidence report
- Remediation report
- Final incident report

Supports Markdown, JSON, HTML, and PDF export formats.
Every report distinguishes facts, hypotheses, and recommendations.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


class InvestigationReport:
    """Builds structured investigation reports from investigation results."""

    def __init__(self, result: 'InvestigationResult') -> None:
        self.result = result

    def generate(self, format: str = "md") -> str:
        """Generate incident report in specified format.

        Args:
            format: Report format ("md", "json", "html", "pdf")

        Returns:
            Report content as string
        """
        if format == "json":
            return self._generate_json()
        elif format == "md":
            return self._generate_markdown()
        elif format == "html":
            return self._generate_html()
        elif format == "pdf":
            return self._generate_pdf_placeholder()
        else:
            raise ValueError(f"Unsupported report format: {format}")

    def _generate_json(self) -> str:
        """Generate JSON incident report."""
        import json

        report = {
            "report_header": self._header_section(),
            "executive_summary": self._executive_summary_section(),
            "incident_overview": self._overview_section(),
            "findings": self._findings_section(),
            "evidence": self._evidence_section(),
            "timeline": self._timeline_section(),
            "threat_intelligence": self._threat_intel_section(),
            "mitre_attck_mapping": self._mitre_section(),
            "scope_and_impact": self._scope_impact_section(),
            "missing_and_contradictory_evidence": self._missing_contradictory_section(),
            "containment_and_remediation": self._remediation_section(),
            "conclusion": self._conclusion_section(),
        }
        return __import__("json").dumps(report, indent=2, default=str)

    def _header_section(self) -> dict:
        """Build report header section."""
        return {
            "report_type": "incident_investigation",
            "investigation_id": self.result.investigation_id,
            "incident_id": str(self.result.incident_id),
            "generated_at": datetime.now(UTC).isoformat(),
            "schema_version": "1.0",
        }

    def _executive_summary_section(self) -> dict:
        """Build executive summary section."""
        conclusion = self.result.conclusion or InvestigationConclusion.INCONCLUSIVE
        return {
            "investigation_id": str(self.result.investigation_id),
            "incident_id": str(self.result.incident_id),
            "conclusion": conclusion.value,
            "total_findings": len(self.result.findings),
            "evidence_count": len(self.result.evidence),
            "timeline_entries": len(self.result.timeline),
            "threat_intel_matches": len(self.result.threat_intel_matches),
            "mitre_mappings": len(self.result.mitre_mappings),
            "affected_users": self.result.affected_users,
            "affected_hosts": self.result.affected_hosts,
            "affected_ips": self.result.affected_ips,
            "estimated_scope": self.result.estimated_scope,
            "business_impact": self.result.business_impact,
            "key_takeaway": self._generate_key_takeaway(),
        }

    def _generate_key_takeaway(self) -> str:
        """Generate one-sentence key takeaway from investigation."""
        conclusion = self.result.conclusion or InvestigationConclusion.INCONCLUSIVE
        if conclusion == InvestigationConclusion.CONFIRMED:
            return (
                f"Confirmed security incident affecting "
                f"{len(self.result.affected_hosts)} host(s) and "
                f"{len(self.result.affected_users)} user(s). "
                f"Immediate containment recommended."
            )
        if conclusion == InvestigationConclusion.SUSPECTED:
            return (
                f"Suspicious activity detected across "
                f"{len(self.result.affected_hosts)} host(s). "
                f"Further investigation recommended."
            )
        if conclusion == InvestigationConclusion.BENIGN:
            return "Activity determined to be benign. No further action required."
        if conclusion == InvestigationConclusion.INCONCLUSIVE:
            return "Investigation inconclusive. Additional evidence required."
        return "Investigation in progress."

    def _overview_section(self) -> dict:
        """Build investigation overview section."""
        return {
            "investigation_id": str(self.result.investigation_id),
            "incident_id": str(self.result.incident_id),
            "status": self.result.status.value,
            "started_at": self.result.started_at.isoformat(),
            "completed_at": (
                self.result.completed_at.isoformat()
                if self.result.completed_at
                else None
            ),
            "affected_entities": {
                "users": self.result.affected_users,
                "hosts": self.result.affected_hosts,
                "ips": self.result.affected_ips,
                "assets": self.result.affected_assets,
            },
            "total_evidence_items": len(self.result.evidence),
            "total_findings": len(self.result.findings),
        }

    def _findings_section(self) -> list[dict]:
        """Build findings section."""
        findings_list = []
        for finding in self.result.findings:
            findings_list.append({
                "finding_id": str(finding.finding_id),
                "finding_type": finding.finding_type,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "title": finding.title,
                "description": finding.description,
                "evidence_ids": [str(e) for e in finding.evidence_ids],
                "related_entities": finding.related_entities,
                "mitre_techniques": finding.mitre_techniques,
                "recommended_actions": finding.recommended_actions,
                "created_at": finding.created_at.isoformat(),
            })
        return findings_list

    def _evidence_section(self) -> dict:
        """Build evidence section."""
        evidence_list = []
        for evidence in self.result.evidence:
            evidence_list.append({
                "evidence_id": str(evidence.evidence_id),
                "source_connector": evidence.source_connector,
                "source_type": evidence.source_type,
                "timestamp": evidence.timestamp.isoformat() if evidence.timestamp else None,
                "summary": evidence.summary,
                "redacted_fields": evidence.redacted_fields,
                "confidence": evidence.confidence.value,
                "related_entities": evidence.related_entities,
                "supports_finding_ids": [str(e) for e in evidence.supports_findings],
                "contradicts_finding_ids": [str(e) for e in evidence.contradicts_findings],
            })
        return evidence_list

    def _timeline_section(self) -> dict:
        """Build timeline section."""
        timeline_list = []
        for entry in self.result.timeline:
            timeline_list.append({
                "entry_id": str(entry.entry_id),
                "timestamp": entry.timestamp.isoformat() if entry.timestamp else None,
                "source_connector": entry.source_connector,
                "event_id": str(entry.event_id) if entry.event_id else None,
                "event_type": entry.event_type,
                "description": entry.description,
                "entities": entry.entities,
                "evidence_id": str(entry.evidence_id) if entry.evidence_id else None,
                "significance": entry.significance,
            })
        return timeline_list

    def _threat_intel_section(self) -> dict:
        """Build threat intelligence section."""
        matches_list = []
        for match in self.result.threat_intel_matches:
            matches_list.append({
                "match_id": str(match.match_id),
                "indicator_type": match.indicator_type,
                "indicator_value": match.indicator_value,
                "source": match.source,
                "confidence": match.confidence,
                "matched_field": match.matched_field,
                "is_confirmed": match.is_confirmed,
                "tags": match.tags,
            })
        return matches_list

    def _mitre_section(self) -> dict:
        """Build MITRE ATT&CK mapping section."""
        mappings_list = []
        validated_count = 0
        for mapping in self.result.mitre_matches:
            mappings_list.append({
                "technique_id": mapping.technique_id,
                "technique_name": mapping.technique_name,
                "tactic": mapping.tactic,
                "confidence": mapping.confidence,
                "validated": mapping.validated,
                "validation_reason": mapping.validation_reason,
                "evidence_ids": [str(e) for e in mapping.evidence_ids],
            })
            if mapping.validated:
                validated_count += 1
        return {
            "total_mappings": len(mappings_list),
            "validated_mappings": validated_count,
            "unvalidated_mappings": len(mappings_list) - validated_count,
            "mappings": mappings_list,
        }

    def _scope_impact_section(self) -> dict:
        """Build scope and impact section."""
        return {
            "estimated_scope": self.result.estimated_scope,
            "business_impact": self.result.business_impact,
            "affected_hosts_count": len(self.result.affected_hosts),
            "affected_users_count": len(self.result.affected_users),
            "affected_ips_count": len(self.result.affected_ips),
        }

    def _missing_contradictory_section(self) -> dict:
        """Build missing and contradictory evidence section."""
        return {
            "missing_evidence": self.result.missing_evidence,
            "contradictory_evidence": self.result.contradictory_evidence,
            "missing_count": len(self.result.missing_evidence),
            "contradictory_count": len(self.result.contradictory_evidence),
        }

    def _remediation_section(self) -> dict:
        """Build containment and remediation section."""
        return {
            "containment_recommendations": self.result.containment_recommendations,
            "remediation_recommendations": self.result.remediation_recommendations,
        }

    def _conclusion_section(self) -> dict:
        """Build conclusion section."""
        return {
            "investigation_id": str(self.result.investigation_id),
            "conclusion": self.result.conclusion.value
            if self.result.conclusion
            else "investigation_in_progress",
            "conclusion_rationale": self._generate_conclusion_rationale(),
            "next_steps": self._generate_next_steps(),
        }

    def _generate_conclusion_rationale(self) -> str:
        """Generate rationale for investigation conclusion."""
        if self.result.conclusion == InvestigationConclusion.CONFIRMED:
            return (
                "Multiple high-confidence findings with supporting evidence "
                "confirm malicious activity."
            )
        if self.result.conclusion == InvestigationConclusion.SUSPECTED:
            return (
                "Suspicious activity detected but insufficient evidence "
                "for definitive confirmation."
            )
        if self.result.conclusion == InvestigationConclusion.BENIGN:
            return "Investigation determined activity to be benign."
        if self.result.conclusion == InvestigationConclusion.INCONCLUSIVE:
            return "Available evidence is insufficient to reach a conclusion."
        return "Investigation in progress."

    def _generate_next_steps(self) -> list[str]:
        """Generate recommended next steps based on investigation conclusion."""
        steps: list[str] = []

        if self.result.conclusion == InvestigationConclusion.CONFIRMED:
            steps.extend(self.result.containment_recommendations)
            steps.extend(self.result.remediation_recommendations)
            steps.append("Schedule post-incident review")
        if self.result.conclusion == InvestigationConclusion.SUSPECTED:
            steps.append("Collect additional evidence")
            steps.append("Expand investigation scope")
        if self.result.conclusion == InvestigationConclusion.INCONCLUSIVE:
            steps.extend(self.result.missing_evidence)
            steps.append("Re-evaluate after additional evidence collection")

        return steps

    def _generate_markdown(self) -> str:
        """Generate Markdown-formatted incident report."""
        report = self.generate()
        lines: list[str] = []

        # Header
        h = report["report_header"]
        lines.append("# Incident Investigation Report")
        lines.append("")
        lines.append(f"- **Incident ID:** {h['incident_id']}")
        lines.append(f"- **Investigation ID:** {h['investigation_id']}")
        lines.append(f"- **Generated:** {h['generated_at']}")
        lines.append(f"- **Schema Version:** {h['schema_version']}")
        lines.append("")

        # Executive Summary
        es = report["executive_summary"]
        lines.append("## Executive Summary")
        lines.append(f"- **Conclusion:** {es['conclusion']}")
        lines.append(f"- **Total Findings:** {es['total_findings']}")
        lines.append(f"- **High Severity Findings:** {es['high_severity_findings']}")
        lines.append(f"- **Evidence Coverage:** {es['evidence_coverage']}")
        lines.append(f"- **Estimated Scope:** {es['estimated_scope']}")
        lines.append(f"- **Business Impact:** {es['business_impact']}")
        lines.append(f"- **Key Takeaway:** {es['key_takeaway']}")
        lines.append("")

        # Findings
        lines.append("## Findings")
        for f in report["findings"]:
            lines.append(f"### {f['title']}")
            lines.append(f"- **Finding ID:** {f['finding_id']}")
            lines.append(f"- **Type:** {f['finding_type']}")
            lines.append(f"- **Severity:** {f['severity']}")
            lines.append(f"- **Confidence:** {f['confidence']}")
            lines.append(f"- **Description:** {f['description']}")
            lines.append(f"- **MITRE Techniques:** {', '.join(f['mitre_techniques'])}")
            lines.append(f"- **Validation Status:** {f['mitre_validation_status']}")
            lines.append(f"- **Recommended Actions:** {', '.join(f['recommended_actions'])}")
            lines.append("")

        # Evidence
        lines.append("## Evidence")
        for e in report["evidence"]["evidence_items"]:
            lines.append(f"### Evidence {e['evidence_id']}")
            lines.append(f"- **Source:** {e['source_connector']} ({e['source_type']})")
            lines.append(f"- **Reason:** {e['reason_for_relevance']}")
            lines.append(f"- **Confidence:** {e['confidence']}")
            lines.append("")

        # MITRE
        lines.append("## MITRE ATT&CK Mapping")
        for m in report["mitre_attck_mapping"]["mappings"]:
            status = "Validated" if m["validated"] else "Unvalidated"
            lines.append(f"- **{m['technique_id']}** - {m['technique_name']} ({m['tactic']})")
            lines.append(f"  - Confidence: {m['confidence']}")
            lines.append(f"  - Status: {status}")
        lines.append("")

        # Conclusion
        lines.append("## Conclusion")
        c = report["conclusion"]
        lines.append(f"- **Conclusion:** {c['conclusion']}")
        lines.append(f"- **Rationale:** {c['conclusion_rationale']}")
        lines.append(f"- **Next Steps:**")
        for step in c["next_steps"]:
            lines.append(f"  - {step}")

        return "\n".join(lines)


__all__ = ["InvestigationReport"]
