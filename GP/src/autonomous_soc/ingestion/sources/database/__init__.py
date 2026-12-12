"""Database layer connectors.

Sources:
  - PostgreSQL
  - MySQL
  - Authentication failures
  - Query activity
  - Administrative operations
  - Database access and audit logs
"""

from __future__ import annotations

from datetime import UTC, datetime

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class PostgreSQLConnector(EventSourceAdapter):
    """Connector for PostgreSQL telemetry (auth, queries, admin ops, audit logs)."""

    def __init__(self, source_id: str = "postgresql", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="postgresql",
            source_name="postgresql-database",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "pg-syn-1",
                "event_type": "auth_failure",
                "database": "app_db",
                "user": "app_user",
                "source_ip": "10.0.0.88",
                "reason": "password_auth_failed",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="pg-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class MySQLConnector(EventSourceAdapter):
    """Connector for MySQL telemetry (auth, queries, admin ops, audit logs)."""

    def __init__(self, source_id: str = "mysql", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="mysql",
            source_name="mysql-database",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "mysql-syn-1",
                "event_type": "query",
                "database": "ecommerce",
                "user": "readonly_user",
                "query": "SELECT * FROM customers",
                "rows_returned": 10000,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="mysql-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class DatabaseAuthFailureConnector(EventSourceAdapter):
    """Connector for database authentication failure events."""

    def __init__(self, source_id: str = "db_auth_fail", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="database_auth_failure",
            source_name="database-authentication-failures",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "db-authfail-syn-1",
                "database": "production",
                "user": "hacker",
                "source_ip": "185.220.101.42",
                "reason": "access_denied",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="db-authfail-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class DatabaseQueryConnector(EventSourceAdapter):
    """Connector for database query activity events."""

    def __init__(self, source_id: str = "db_query", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="database_query",
            source_name="database-query-activity",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "db-query-syn-1",
                "database": "finance",
                "user": "analyst",
                "query_type": "SELECT",
                "tables": ["transactions"],
                "duration_ms": 250,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="db-query-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class DatabaseAdminOperationConnector(EventSourceAdapter):
    """Connector for database administrative operations."""

    def __init__(self, source_id: str = "db_admin", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="database_admin_operation",
            source_name="database-administrative-operations",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "db-admin-syn-1",
                "operation": "DROP TABLE",
                "database": "legacy",
                "user": "dba",
                "target_table": "old_logs",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="db-admin-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
