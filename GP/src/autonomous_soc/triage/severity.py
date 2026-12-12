"""Severity and priority assessment for Tier 1 triage.

Severity levels: Critical, High, Medium, Low, Informational.
Priority levels: P1-Critical, P2-High, P3-Medium, P4-Low, P5-Info.

Priority considers more than the detection score:
- Asset criticality
- Account privilege
- Potential business impact
- Evidence confidence
- Threat context
- Incident scope
- Whether suspicious activity is ongoing
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory
from autonomous_soc.triage.models import (
    PriorityLevel,
    SeverityAssessment,
    SeverityLevel,
)

# Weighted factors for severity scoring
_WEIGHTS = {
    "asset_criticality": 0.20,
    "account_privilege": 0.20,
    "business_impact": 0.20,
    "evidence_confidence": 0.15,
    "threat_context": 0.15,
    "incident_scope": 0.10,
}


def _score_to_severity(score: float) -> SeverityLevel:
    """Convert a 0.0-1.0 score to a severity level."""
    if score >= 0.8:
        return SeverityLevel.CRITICAL
    if score >= 0.6:
        return SeverityLevel.HIGH
    if score >= 0.4:
        return SeverityLevel.MEDIUM
    if score >= 0.2:
        return SeverityLevel.LOW
    return SeverityLevel.INFORMATIONAL


def _severity_to_priority(severity: SeverityLevel) -> PriorityLevel:
    """Map severity to priority level."""
    mapping = {
        SeverityLevel.CRITICAL: PriorityLevel.P1_CRITICAL,
        SeverityLevel.HIGH: PriorityLevel.P2_HIGH,
        SeverityLevel.MEDIUM: PriorityLevel.P3_MEDIUM,
        SeverityLevel.LOW: PriorityLevel.P4_LOW,
        SeverityLevel.INFORMATIONAL: PriorityLevel.P5_INFO,
    }
    return mapping[severity]


def _is_privileged_account(username: str | None) -> bool:
    """Check if a username indicates a privileged account."""
    if not username:
        return False
    username_lower = username.lower()
    privileged_keywords = [
        "admin",
        "administrator",
        "root",
        "sa",
        "domain admin",
        "enterprise admin",
        "superuser",
        "privileged",
        "system",
        "service",
    ]
    return any(kw in username_lower for kw in privileged_keywords)


class SeverityAssessor:
    """Assesses severity and priority for alerts using multiple factors.

    Priority is computed from a weighted combination of:
    - Asset criticality (0.0-1.0)
    - Account privilege (0.0-1.0)
    - Business impact (0.0-1.0)
    - Evidence confidence (0.0-1.0)
    - Threat context (0.0-1.0)
    - Incident scope (0.0-1.0)

    Plus an ongoing_activity flag that can boost priority.
    """

    def __init__(
        self,
        asset_criticality_map: dict[str, float] | None = None,
        privileged_accounts: list[str] | None = None,
        sensitive_hostnames: list[str] | None = None,
        default_asset_criticality: float = 0.5,
    ) -> None:
        self.asset_criticality_map = asset_criticality_map or {}
        self.privileged_accounts = privileged_accounts or []
        self.sensitive_hostnames = sensitive_hostnames or []
        self.default_asset_criticality = default_asset_criticality

    def assess(
        self,
        alert: AlertEvent,
        validation_confidence: float = 0.0,
        detection_confidence: float = 0.0,
        threat_context_score: float = 0.0,
        incident_scope_score: float = 0.0,
        ongoing_activity: bool = False,
        asset_criticality: float | None = None,
        business_impact: float | None = None,
    ) -> SeverityAssessment:
        """Assess severity and priority for an alert.

        Args:
            alert: The normalized alert event.
            validation_confidence: Confidence from alert validation (0.0-1.0).
            detection_confidence: Confidence from detection engine (0.0-1.0).
            threat_context_score: Threat intelligence context score (0.0-1.0).
            incident_scope_score: Estimated incident scope (0.0-1.0).
            ongoing_activity: Whether suspicious activity is ongoing.
            asset_criticality: Override asset criticality score (0.0-1.0).
            business_impact: Override business impact score (0.0-1.0).

        Returns:
            SeverityAssessment with severity, priority, and component scores.
        """
        # Asset criticality
        if asset_criticality is None:
            asset_criticality = self._compute_asset_criticality(alert)

        # Account privilege
        account_privilege = self._compute_account_privilege(alert)

        # Business impact
        if business_impact is None:
            business_impact = self._compute_business_impact(alert)

        # Evidence confidence (combine validation and detection confidence)
        evidence_confidence = max(validation_confidence, detection_confidence)

        # Compute weighted score
        score = (
            _WEIGHTS["asset_criticality"] * asset_criticality
            + _WEIGHTS["account_privilege"] * account_privilege
            + _WEIGHTS["business_impact"] * business_impact
            + _WEIGHTS["evidence_confidence"] * evidence_confidence
            + _WEIGHTS["threat_context"] * threat_context_score
            + _WEIGHTS["incident_scope"] * incident_scope_score
        )

        severity = _score_to_severity(score)
        priority = _severity_to_priority(severity)

        # Boost priority if ongoing activity
        if ongoing_activity and priority in (
            PriorityLevel.P2_HIGH,
            PriorityLevel.P3_MEDIUM,
            PriorityLevel.P4_LOW,
            PriorityLevel.P5_INFO,
        ):
            priority = PriorityLevel(
                list(PriorityLevel)[list(PriorityLevel).index(priority) - 1]
            )

        rationale = self._build_rationale(
            severity,
            priority,
            asset_criticality,
            account_privilege,
            business_impact,
            evidence_confidence,
            threat_context_score,
            incident_scope_score,
            ongoing_activity,
        )

        return SeverityAssessment(
            severity=severity,
            priority=priority,
            score=round(score, 4),
            asset_criticality=round(asset_criticality, 4),
            account_privilege=round(account_privilege, 4),
            business_impact=round(business_impact, 4),
            evidence_confidence=round(evidence_confidence, 4),
            threat_context=round(threat_context_score, 4),
            incident_scope=round(incident_scope_score, 4),
            ongoing_activity=ongoing_activity,
            rationale=rationale,
        )

    def _compute_asset_criticality(self, alert: AlertEvent) -> float:
        """Compute asset criticality from hostname, IP, or enrichment data."""
        # Check explicit criticality mapping by hostname
        if alert.hostname and alert.hostname in self.asset_criticality_map:
            return self.asset_criticality_map[alert.hostname]

        # Check sensitive hostnames
        if alert.hostname:
            hostname_lower = alert.hostname.lower()
            for sensitive in self.sensitive_hostnames:
                if sensitive.lower() in hostname_lower:
                    return 0.9

        # Check enrichment for criticality
        if alert.enrichment:
            crit = alert.enrichment.get("asset_criticality")
            if crit is not None:
                try:
                    return float(crit)
                except (ValueError, TypeError):
                    pass

        # Default based on source type
        source_criticality = {
            "domain_controller": 0.9,
            "database": 0.8,
            "server": 0.7,
            "workstation": 0.5,
            "endpoint": 0.4,
        }
        return source_criticality.get(alert.source_type, self.default_asset_criticality)

    def _compute_account_privilege(self, alert: AlertEvent) -> float:
        """Compute account privilege score from username and enrichment."""
        username = alert.username or ""
        if _is_privileged_account(username):
            return 0.9

        # Check enrichment for privilege level
        if alert.enrichment:
            privilege = alert.enrichment.get("privilege_level")
            if privilege:
                privilege_str = str(privilege).lower()
                if privilege_str in ("admin", "administrator", "root", "superuser"):
                    return 0.9
                if privilege_str in ("power_user", "operator"):
                    return 0.7
                if privilege_str == "standard_user":
                    return 0.4
                if privilege_str == "guest":
                    return 0.1

        # Default: standard user
        return 0.4

    def _compute_business_impact(self, alert: AlertEvent) -> float:
        """Compute business impact from alert category, action, and enrichment."""
        # High-impact categories
        high_impact_categories = {
            EventCategory.DATABASE: 0.8,
            EventCategory.CLOUD: 0.8,
            EventCategory.AUTHENTICATION: 0.7,
        }

        # High-impact actions
        high_impact_actions = {
            "data_exfiltration",
            "data_export",
            "bulk_access",
            "credential_dumping",
            "lateral_movement",
            "privilege_escalation",
            "account_creation",
            "account_deletion",
            "password_change",
        }

        impact = 0.5  # Default moderate impact

        if alert.category in high_impact_categories:
            impact = max(impact, high_impact_categories[alert.category])

        if alert.action and alert.action.lower() in high_impact_actions:
            impact = max(impact, 0.9)

        # Check enrichment
        if alert.enrichment:
            impact_override = alert.enrichment.get("business_impact")
            if impact_override is not None:
                try:
                    return float(impact_override)
                except (ValueError, TypeError):
                    pass

        return impact

    def _build_rationale(
        self,
        severity: SeverityLevel,
        priority: PriorityLevel,
        asset_criticality: float,
        account_privilege: float,
        business_impact: float,
        evidence_confidence: float,
        threat_context_score: float,
        incident_scope_score: float,
        ongoing_activity: bool,
    ) -> str:
        """Build a human-readable rationale for the severity/priority assessment."""
        parts = [
            f"Severity: {severity.value} (score-based)",
            f"Priority: {priority.value}",
            f"Asset criticality: {asset_criticality:.2f}",
            f"Account privilege: {account_privilege:.2f}",
            f"Business impact: {business_impact:.2f}",
            f"Evidence confidence: {evidence_confidence:.2f}",
            f"Threat context: {threat_context_score:.2f}",
            f"Incident scope: {incident_scope_score:.2f}",
        ]
        if ongoing_activity:
            parts.append("Ongoing activity detected - priority boosted")
        return "; ".join(parts)


__all__ = ["SeverityAssessor"]
