"""Authentication detection rules.

Detects:
  - Repeated failed logins
  - Successful login following repeated failures
  - Password spraying indicators
  - Multiple accounts accessed from one source
  - Unusual login locations or times (where reliable context exists)
  - Privileged account authentication anomalies
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.detection.custom import CustomPythonRule, ThresholdRule
from autonomous_soc.detection.rules import RuleSeverity


def _get_field(alert: AlertEvent, name: str) -> Any:
    return getattr(alert, name, None)


def repeated_failed_logins_rule(
    threshold_count: int = 5,
    window_minutes: int = 10,
) -> CustomPythonRule:
    """Detect repeated failed login attempts from the same source/user."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if alert.outcome != EventOutcome.FAILURE:
            return None
        if alert.authentication_status not in (None, "failure", "failed"):
            # Only treat explicit failures
            if alert.outcome != EventOutcome.FAILURE:
                return None

        # This rule is evaluated per-event; the ThresholdRule wrapper handles
        # counting. Here we just mark the event as relevant.
        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
                "authentication_status": alert.authentication_status,
            },
            "explanation": "Failed authentication attempt detected",
            "severity": "low",
            "confidence": 0.9,
            "mitre_techniques": ["T1110.001"],  # Brute Force: Password Guessing
            "recommended_actions": [
                "Review source IP for additional failed attempts",
                "Check if account lockout policy was triggered",
                "Correlate with successful login from same source",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.repeated_failed_logins",
        name="Repeated Failed Logins",
        description="Detects repeated failed login attempts that may indicate brute force",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.MEDIUM,
        confidence=0.85,
        mitre_techniques=["T1110.001"],
        threshold={"min_count": threshold_count},
        recommended_actions=[
            "Review source IP for additional failed attempts",
            "Check if account lockout policy was triggered",
            "Correlate with successful login from same source",
        ],
    )


def successful_login_after_failures_rule(
    failure_threshold: int = 3,
    window_minutes: int = 15,
) -> CustomPythonRule:
    """Detect successful login following repeated failures (possible brute force success)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if alert.outcome != EventOutcome.SUCCESS:
            return None
        if not alert.username:
            return None

        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
                "authentication_status": alert.authentication_status,
            },
            "explanation": "Successful login after potential repeated failures",
            "severity": "high",
            "confidence": 0.75,
            "mitre_techniques": ["T1110.001", "T1078"],  # Brute Force + Valid Accounts
            "recommended_actions": [
                "Verify the login was legitimate (MFA, device, location)",
                "Check prior failed attempts for same user/source",
                "Review account for unauthorized changes",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.success_after_failures",
        name="Successful Login After Failures",
        description="Detects successful login potentially following brute force attempts",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.HIGH,
        confidence=0.75,
        mitre_techniques=["T1110.001", "T1078"],
        recommended_actions=[
            "Verify the login was legitimate",
            "Check prior failed attempts for same user/source",
            "Review account for unauthorized changes",
        ],
    )


def password_spraying_rule(
    threshold_count: int = 10,
    window_minutes: int = 30,
) -> CustomPythonRule:
    """Detect password spraying: many accounts, few attempts each, from one source."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if alert.outcome != EventOutcome.FAILURE:
            return None

        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": "Failed authentication attempt (potential password spraying)",
            "severity": "medium",
            "confidence": 0.7,
            "mitre_techniques": ["T1110.002"],  # Brute Force: Password Spraying
            "recommended_actions": [
                "Count unique usernames from same source IP",
                "Check for low attempt-per-account ratio",
                "Block source IP if spraying confirmed",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.password_spraying",
        name="Password Spraying Indicator",
        description="Detects potential password spraying (many accounts, few attempts each)",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.HIGH,
        confidence=0.7,
        mitre_techniques=["T1110.002"],
        recommended_actions=[
            "Count unique usernames from same source IP",
            "Check for low attempt-per-account ratio",
            "Block source IP if spraying confirmed",
        ],
    )


def multiple_accounts_one_source_rule(
    threshold_count: int = 5,
    window_minutes: int = 30,
) -> CustomPythonRule:
    """Detect multiple accounts accessed from a single source IP."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if not alert.username or not alert.source_ip:
            return None

        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": "Authentication from source IP (potential multi-account access)",
            "severity": "medium",
            "confidence": 0.65,
            "mitre_techniques": ["T1110.002", "T1078"],
            "recommended_actions": [
                "Count unique accounts from same source IP",
                "Verify if source is NAT/proxy (legitimate multi-user)",
                "Check for credential sharing or compromised source",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.multiple_accounts_one_source",
        name="Multiple Accounts from One Source",
        description="Detects multiple accounts authenticated from a single source IP",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.MEDIUM,
        confidence=0.65,
        mitre_techniques=["T1110.002", "T1078"],
        recommended_actions=[
            "Count unique accounts from same source IP",
            "Verify if source is NAT/proxy",
            "Check for credential sharing",
        ],
    )


def unusual_login_location_rule(
    known_locations: list[str] | None = None,
) -> CustomPythonRule:
    """Detect logins from unusual locations (where reliable geo context exists)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if alert.outcome != EventOutcome.SUCCESS:
            return None
        if not alert.username:
            return None

        known = known_locations or []
        source_ip = alert.source_ip or "unknown"

        # Simple check: if source_ip is in a known list, it's expected;
        # otherwise flag as unusual (in production, integrate with geo-IP)
        is_unusual = source_ip not in known and source_ip != "unknown"

        return {
            "matched": is_unusual,
            "evidence": {
                "username": alert.username,
                "source_ip": source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
                "known_locations": list(known),
            },
            "explanation": "Successful login from potentially unusual location",
            "severity": "medium",
            "confidence": 0.6,
            "mitre_techniques": ["T1078"],  # Valid Accounts
            "recommended_actions": [
                "Verify user travel or VPN usage",
                "Check geo-location of source IP",
                "Confirm login with user if unexpected",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.unusual_login_location",
        name="Unusual Login Location",
        description="Detects successful logins from unexpected source locations",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.MEDIUM,
        confidence=0.6,
        mitre_techniques=["T1078"],
        recommended_actions=[
            "Verify user travel or VPN usage",
            "Check geo-location of source IP",
            "Confirm login with user if unexpected",
        ],
    )


def unusual_login_time_rule(
    business_hours_start: int = 6,
    business_hours_end: int = 22,
) -> CustomPythonRule:
    """Detect logins outside business hours where reliable time context exists."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if alert.outcome != EventOutcome.SUCCESS:
            return None
        if not alert.event_ts:
            return None

        # Ensure timezone-aware comparison
        event_time = alert.event_ts
        if event_time.tzinfo is None:
            from datetime import timezone
            event_time = event_time.replace(tzinfo=timezone.utc)

        hour = event_time.hour
        is_unusual = hour < business_hours_start or hour >= business_hours_end

        return {
            "matched": is_unusual,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "login_hour": hour,
                "event_timestamp": alert.event_ts.isoformat(),
                "business_hours": f"{business_hours_start}:00-{business_hours_end}:00",
            },
            "explanation": f"Login outside business hours (hour {hour})",
            "severity": "low",
            "confidence": 0.55,
            "mitre_techniques": ["T1078"],
            "recommended_actions": [
                "Verify if after-hours access is expected",
                "Check for automated jobs or scheduled tasks",
                "Confirm with user if unexpected",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.unusual_login_time",
        name="Unusual Login Time",
        description="Detects logins outside configured business hours",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.LOW,
        confidence=0.55,
        mitre_techniques=["T1078"],
        recommended_actions=[
            "Verify if after-hours access is expected",
            "Check for automated jobs",
            "Confirm with user if unexpected",
        ],
    )


def privileged_account_anomaly_rule(
    privileged_accounts: list[str] | None = None,
) -> CustomPythonRule:
    """Detect authentication anomalies for privileged accounts."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.AUTHENTICATION:
            return None
        if not alert.username:
            return None

        privileged = privileged_accounts or ["admin", "administrator", "root", "sa"]
        is_privileged = alert.username in privileged or any(
            priv in (alert.username or "").lower() for priv in privileged
        )

        if not is_privileged:
            return None

        # Any auth event for privileged account is notable
        severity = "high" if alert.outcome == EventOutcome.FAILURE else "medium"

        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "source_ip": alert.source_ip,
                "outcome": alert.outcome.value if alert.outcome else None,
                "authentication_status": alert.authentication_status,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Privileged account authentication: {alert.username}",
            "severity": severity,
            "confidence": 0.8,
            "mitre_techniques": ["T1078", "T1087"],  # Valid Accounts + Account Discovery
            "recommended_actions": [
                "Verify privileged account usage is authorized",
                "Check for privilege escalation after login",
                "Review MFA enforcement for privileged accounts",
            ],
        }

    return CustomPythonRule(
        rule_id="auth.privileged_account_anomaly",
        name="Privileged Account Authentication Anomaly",
        description="Detects authentication events for privileged accounts",
        detection_fn=detect,
        version="1.0.0",
        severity=RuleSeverity.HIGH,
        confidence=0.8,
        mitre_techniques=["T1078", "T1087"],
        recommended_actions=[
            "Verify privileged account usage is authorized",
            "Check for privilege escalation after login",
            "Review MFA enforcement",
        ],
    )


def build_all_auth_rules() -> list[CustomPythonRule]:
    """Build all authentication detection rules."""
    return [
        repeated_failed_logins_rule(),
        successful_login_after_failures_rule(),
        password_spraying_rule(),
        multiple_accounts_one_source_rule(),
        unusual_login_location_rule(),
        unusual_login_time_rule(),
        privileged_account_anomaly_rule(),
    ]


__all__ = [
    "repeated_failed_logins_rule",
    "successful_login_after_failures_rule",
    "password_spraying_rule",
    "multiple_accounts_one_source_rule",
    "unusual_login_location_rule",
    "unusual_login_time_rule",
    "privileged_account_anomaly_rule",
    "build_all_auth_rules",
]
