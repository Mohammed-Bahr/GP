"""Database detection rules.

Detects:
  - Repeated authentication failures
  - Unexpected administrative queries
  - Unusual access patterns
  - Suspicious bulk data access
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.detection.custom import CustomPythonRule
from autonomous_soc.detection.rules import RuleSeverity

ADMINISTRATIVE_QUERY_KEYWORDS = [
    "drop table", "truncate", "alter table", "create user", "drop user",
    "grant ", "revoke ", "backup database", "restore database",
    "sp_configure", "xp_cmdshell", "exec ", "execute ",
]

BULK_ACCESS_KEYWORDS = [
    "select *", "select count(*)", "into outfile", "into dumpfile",
    "union select", "load data",
]

SUSPICIOUS_DB_PATTERNS = [
    "or 1=1", "or '1'='1", "'--", ";--", "exec(", "execute(",
    "information_schema", "sys.tables", "pg_class", "mysql.user",
]


def database_auth_failure_rule(
    threshold_count: int = 5,
    window_minutes: int = 10,
) -> CustomPythonRule:
    """Detect repeated database authentication failures."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.DATABASE:
            return None
        if alert.outcome != EventOutcome.FAILURE:
            return None

        return {
            "matched": True,
            "evidence": {
                "database": alert.database if hasattr(alert, 'database') else None,
                "user": alert.username,
                "source_ip": alert.source_ip,
                "authentication_status": alert.authentication_status,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": "Database authentication failure",
            "severity": "medium",
            "confidence": 0.8,
            "mitre_techniques": ["T1110.003"],  # Brute Force: Password Guessing (DB)
            "recommended_actions": [
                "Count failed attempts from same source",
                "Check if database account lockout is enabled",
                "Review source IP for reconnaissance activity",
            ],
        }

    return CustomPythonRule(
        rule_id="db.repeated_auth_failures",
        name="Repeated Database Authentication Failures",
        description="Detects repeated database login failures",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.8,
        mitre_techniques=["T1110.003"],
        threshold={"min_count": threshold_count},
        recommended_actions=[
            "Count failed attempts from same source",
            "Check if database account lockout is enabled",
            "Review source IP for reconnaissance activity",
        ],
    )


def unexpected_admin_query_rule() -> CustomPythonRule:
    """Detect unexpected administrative database queries."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.DATABASE:
            return None

        command_line = alert.command_line or ""
        query = (alert.process.get("query") if alert.process else None) or command_line

        if not query:
            return None

        query_lower = query.lower()
        matched_keywords = []
        for kw in ADMINISTRATIVE_QUERY_KEYWORDS:
            if kw in query_lower:
                matched_keywords.append(kw)

        if not matched_keywords:
            return None

        return {
            "matched": True,
            "evidence": {
                "query": query[:1000],
                "username": alert.username,
                "source_ip": alert.source_ip,
                "database": alert.database if hasattr(alert, 'database') else None,
                "matched_keywords": matched_keywords,
            },
            "explanation": f"Administrative database query: {len(matched_keywords)} keyword(s)",
            "severity": "high",
            "confidence": 0.8,
            "mitre_techniques": ["T1071", "T1059"],
            "recommended_actions": [
                "Verify the query was authorized",
                "Check who executed the query and from where",
                "Review database audit logs for changes",
                "Confirm no data was modified or exfiltrated",
            ],
        }

    return CustomPythonRule(
        rule_id="db.unexpected_admin_query",
        name="Unexpected Administrative Query",
        description="Detects unexpected administrative database queries",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.8,
        mitre_techniques=["T1071", "T1059"],
        recommended_actions=[
            "Verify the query was authorized",
            "Check who executed the query and from where",
            "Review database audit logs for changes",
        ],
    )


def unusual_access_pattern_rule() -> CustomPythonRule:
    """Detect unusual database access patterns."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.DATABASE:
            return None

        # Unusual patterns: access at odd hours, from new sources, to new tables
        command_line = alert.command_line or ""
        query = (alert.process.get("query") if alert.process else None) or command_line

        indicators = []

        # Check for access to system tables
        system_tables = ["information_schema", "sys.tables", "pg_class", "mysql.user",
                         "sys.databases", "pg_user"]
        for table in system_tables:
            if table in query.lower():
                indicators.append(f"system_table_access:{table}")

        # Check for off-hours access (simple time check)
        if alert.event_ts:
            hour = alert.event_ts.hour
            if hour < 6 or hour >= 22:
                indicators.append(f"off_hours_access:{hour}")

        if not indicators:
            return None

        return {
            "matched": True,
            "evidence": {
                "query": query[:1000] if query else None,
                "username": alert.username,
                "source_ip": alert.source_ip,
                "indicators": indicators,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Unusual database access pattern: {', '.join(indicators)}",
            "severity": "medium",
            "confidence": 0.65,
            "mitre_techniques": ["T1071", "T1087"],
            "recommended_actions": [
                "Verify if the access pattern is expected",
                "Check if the account is compromised",
                "Review database schema access permissions",
            ],
        }

    return CustomPythonRule(
        rule_id="db.unusual_access_pattern",
        name="Unusual Database Access Pattern",
        description="Detects unusual database access patterns",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.65,
        mitre_techniques=["T1071", "T1087"],
        recommended_actions=[
            "Verify if the access pattern is expected",
            "Check if the account is compromised",
            "Review database schema access permissions",
        ],
    )


def suspicious_bulk_data_access_rule(
    threshold_rows: int = 10000,
) -> CustomPythonRule:
    """Detect suspicious bulk data access (potential data exfiltration)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.DATABASE:
            return None

        command_line = alert.command_line or ""
        query = (alert.process.get("query") if alert.process else None) or command_line

        if not query:
            return None

        query_lower = query.lower()
        matched_patterns = []
        for kw in BULK_ACCESS_KEYWORDS:
            if kw in query_lower:
                matched_patterns.append(kw)

        # Check for large row counts
        rows_returned = None
        if alert.process and isinstance(alert.process, dict):
            rows_returned = alert.process.get("rows_returned") or alert.process.get("rows_affected")

        is_bulk = bool(matched_patterns) or (rows_returned is not None and int(rows_returned) >= threshold_rows)

        if not is_bulk:
            return None

        return {
            "matched": True,
            "evidence": {
                "query": query[:1000] if query else None,
                "username": alert.username,
                "source_ip": alert.source_ip,
                "rows_returned": rows_returned,
                "threshold_rows": threshold_rows,
                "matched_patterns": matched_patterns,
            },
            "explanation": f"Suspicious bulk data access: {len(matched_patterns)} pattern(s)",
            "severity": "high",
            "confidence": 0.75,
            "mitre_techniques": ["T1041", "T1530"],
            "recommended_actions": [
                "Verify if the data access was authorized",
                "Check destination of the exported data",
                "Review database audit logs for the query",
                "Apply DLP controls if needed",
            ],
        }

    return CustomPythonRule(
        rule_id="db.suspicious_bulk_data_access",
        name="Suspicious Bulk Data Access",
        description="Detects suspicious bulk database data access",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.75,
        mitre_techniques=["T1041", "T1530"],
        recommended_actions=[
            "Verify if the data access was authorized",
            "Check destination of the exported data",
            "Review database audit logs for the query",
        ],
    )


def build_all_database_rules() -> list[CustomPythonRule]:
    """Build all database detection rules."""
    return [
        database_auth_failure_rule(),
        unexpected_admin_query_rule(),
        unusual_access_pattern_rule(),
        suspicious_bulk_data_access_rule(),
    ]


__all__ = [
    "database_auth_failure_rule",
    "unexpected_admin_query_rule",
    "unusual_access_pattern_rule",
    "suspicious_bulk_data_access_rule",
    "build_all_database_rules",
    "ADMINISTRATIVE_QUERY_KEYWORDS",
    "BULK_ACCESS_KEYWORDS",
    "SUSPICIOUS_DB_PATTERNS",
]
