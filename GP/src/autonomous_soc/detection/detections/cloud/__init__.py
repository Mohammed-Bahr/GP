"""Cloud detection rules.

Detects:
  - Unexpected IAM changes
  - Privilege escalation indicators
  - Unusual resource exposure
  - Suspicious cloud API activity
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.detection.custom import CustomPythonRule
from autonomous_soc.detection.rules import RuleSeverity

SUSPICIOUS_IAM_ACTIONS = [
    "createuser", "createuserwithpath", "attachuserpolicy",
    "putuserpolicy", "updateassumerolepolicy", "createaccesskey",
    "updateaccesskey", "deleteaccesskey", "createpolicy",
    "attachrolepolicy", "putrolepolicy",
]

RESOURCE_EXPOSURE_ACTIONS = [
    "putbucketacl", "putbucketpolicy", "authorizesecuritygroupingress",
    "modifysecuritygrouprules", "createbucket", "putobjectacl",
]

SUSPICIOUS_CLOUD_API_PATTERNS = [
    "describe*", "list*", "get*", "scan*", "query*",
]


def unexpected_iam_change_rule() -> CustomPythonRule:
    """Detect unexpected IAM changes (user creation, policy attachment)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.CLOUD:
            return None

        action = (alert.action or "").lower()
        matched_action = None
        for susp in SUSPICIOUS_IAM_ACTIONS:
            if susp in action:
                matched_action = susp
                break

        if not matched_action:
            return None

        return {
            "matched": True,
            "evidence": {
                "action": alert.action,
                "username": alert.username,
                "source_ip": alert.source_ip,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
                "matched_action": matched_action,
            },
            "explanation": f"IAM change detected: {alert.action}",
            "severity": "high",
            "confidence": 0.85,
            "mitre_techniques": ["T1078", "T1098"],
            "recommended_actions": [
                "Verify the IAM change was authorized",
                "Check who made the change and from where",
                "Review the new permissions for excessive access",
                "Check for account creation outside normal process",
            ],
        }

    return CustomPythonRule(
        rule_id="cloud.unexpected_iam_change",
        name="Unexpected IAM Change",
        description="Detects unexpected IAM changes (user creation, policy changes)",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.85,
        mitre_techniques=["T1078", "T1098"],
        recommended_actions=[
            "Verify the IAM change was authorized",
            "Check who made the change and from where",
            "Review the new permissions for excessive access",
        ],
    )


def privilege_escalation_indicator_rule() -> CustomPythonRule:
    """Detect cloud privilege escalation indicators."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.CLOUD:
            return None

        action = (alert.action or "").lower()
        command_line = alert.command_line or ""

        escalation_patterns = [
            "assumerole", "getfederationtoken", "getsessiontoken",
            "createloginprofile", "updateconsolepassword",
            "sts:assumerole", "sts:getfederationtoken",
        ]

        matched = []
        for pattern in escalation_patterns:
            if pattern in action or pattern in command_line.lower():
                matched.append(pattern)

        if not matched:
            return None

        return {
            "matched": True,
            "evidence": {
                "action": alert.action,
                "username": alert.username,
                "source_ip": alert.source_ip,
                "command_line": command_line[:1000] if command_line else None,
                "matched_patterns": matched,
            },
            "explanation": f"Privilege escalation indicator: {', '.join(matched)}",
            "severity": "high",
            "confidence": 0.8,
            "mitre_techniques": ["T1078", "T1098", "T1548"],
            "recommended_actions": [
                "Verify the privilege escalation was authorized",
                "Check what new permissions were obtained",
                "Review CloudTrail for the source of the escalation",
                "Confirm MFA was required for the escalation",
            ],
        }

    return CustomPythonRule(
        rule_id="cloud.privilege_escalation",
        name="Privilege Escalation Indicator",
        description="Detects potential cloud privilege escalation",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.8,
        mitre_techniques=["T1078", "T1098", "T1548"],
        recommended_actions=[
            "Verify the privilege escalation was authorized",
            "Check what new permissions were obtained",
            "Review CloudTrail for the source",
        ],
    )


def unusual_resource_exposure_rule() -> CustomPythonRule:
    """Detect unusual resource exposure (public S3 buckets, open security groups)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.CLOUD:
            return None

        action = (alert.action or "").lower()
        matched_action = None
        for susp in RESOURCE_EXPOSURE_ACTIONS:
            if susp in action:
                matched_action = susp
                break

        if not matched_action:
            return None

        # Check for public exposure indicators
        command_line = alert.command_line or ""
        is_public = any(
            term in command_line.lower()
            for term in ["public-read", "public-read-write", "0.0.0.0/0", "::/0"]
        )

        return {
            "matched": True,
            "evidence": {
                "action": alert.action,
                "username": alert.username,
                "source_ip": alert.source_ip,
                "command_line": command_line[:1000] if command_line else None,
                "matched_action": matched_action,
                "is_public_exposure": is_public,
            },
            "explanation": f"Resource exposure change: {alert.action}",
            "severity": "critical" if is_public else "medium",
            "confidence": 0.85 if is_public else 0.65,
            "mitre_techniques": ["T1071", "T1530"],
            "recommended_actions": [
                "Verify the exposure change was authorized",
                "Check if resources are now publicly accessible",
                "Review bucket/security group policies",
                "Immediately restrict access if unintended",
            ],
        }

    return CustomPythonRule(
        rule_id="cloud.unusual_resource_exposure",
        name="Unusual Resource Exposure",
        description="Detects unusual cloud resource exposure (public buckets, open groups)",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.7,
        mitre_techniques=["T1071", "T1530"],
        recommended_actions=[
            "Verify the exposure change was authorized",
            "Check if resources are now publicly accessible",
            "Review bucket/security group policies",
        ],
    )


def suspicious_cloud_api_activity_rule() -> CustomPythonRule:
    """Detect suspicious cloud API activity."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.CLOUD:
            return None

        source_ip = alert.source_ip
        action = alert.action or ""

        # Check for API activity from unusual sources
        if not source_ip:
            return None

        # Check for high-frequency API patterns
        import re
        matched_api_patterns = []
        for pattern in SUSPICIOUS_CLOUD_API_PATTERNS:
            if re.search(pattern, action, re.IGNORECASE):
                matched_api_patterns.append(pattern)

        if not matched_api_patterns:
            return None

        return {
            "matched": True,
            "evidence": {
                "action": alert.action,
                "username": alert.username,
                "source_ip": source_ip,
                "matched_api_patterns": matched_api_patterns,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Suspicious cloud API activity: {alert.action}",
            "severity": "medium",
            "confidence": 0.65,
            "mitre_techniques": ["T1071", "T1041"],
            "recommended_actions": [
                "Verify the API activity was authorized",
                "Check source IP reputation",
                "Review CloudTrail for the user's activity",
                "Block source IP if unauthorized",
            ],
        }

    return CustomPythonRule(
        rule_id="cloud.suspicious_api_activity",
        name="Suspicious Cloud API Activity",
        description="Detects suspicious cloud API activity patterns",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.65,
        mitre_techniques=["T1071", "T1041"],
        recommended_actions=[
            "Verify the API activity was authorized",
            "Check source IP reputation",
            "Review CloudTrail for the user's activity",
        ],
    )


def build_all_cloud_rules() -> list[CustomPythonRule]:
    """Build all cloud detection rules."""
    return [
        unexpected_iam_change_rule(),
        privilege_escalation_indicator_rule(),
        unusual_resource_exposure_rule(),
        suspicious_cloud_api_activity_rule(),
    ]


__all__ = [
    "unexpected_iam_change_rule",
    "privilege_escalation_indicator_rule",
    "unusual_resource_exposure_rule",
    "suspicious_cloud_api_activity_rule",
    "build_all_cloud_rules",
    "SUSPICIOUS_IAM_ACTIONS",
    "RESOURCE_EXPOSURE_ACTIONS",
]
