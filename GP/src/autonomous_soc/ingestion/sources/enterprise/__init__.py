"""Enterprise application layer connectors.

Sources:
  - REST APIs
  - OWASP Juice Shop
  - HTTP access logs
  - API authentication events
  - API authorization failures
  - Application errors
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class RESTAPIConnector(EventSourceAdapter):
    """Connector for generic REST API telemetry.

    Collects events from REST API endpoints via polling. Authenticated by default
    (bearer token or API key from configuration).
    """

    def __init__(self, source_id: str = "rest_api", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="rest_api",
            source_name="rest-api-telemetry",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "rest-api-syn-1",
                "method": "POST",
                "path": "/api/v1/login",
                "status_code": 200,
                "response_time_ms": 145,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="rest-api-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class JuiceShopConnector(EventSourceAdapter):
    """Connector for OWASP Juice Shop application events.

    Collects security-relevant events from the Juice Shop application (e.g.,
    login attempts, basket manipulation, vulnerability exploitation).
    """

    def __init__(self, source_id: str = "juice_shop", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="juice_shop",
            source_name="owasp-juice-shop",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "juice-shop-syn-1",
                "event_type": "login_attempt",
                "username": "test@owasp-juice.shop",
                "outcome": "failure",
                "reason": "invalid_credentials",
                "ip_address": "192.168.1.100",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="juice-shop-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class HTTPAccessLogConnector(EventSourceAdapter):
    """Connector for HTTP access logs (nginx, Apache, etc.)."""

    def __init__(self, source_id: str = "http_access_log", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="http_access_log",
            source_name="http-access-log",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "http-access-syn-1",
                "remote_addr": "10.0.0.5",
                "method": "GET",
                "uri": "/api/v1/users",
                "status": 404,
                "user_agent": "curl/7.68.0",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="http-access-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class APIAuthEventConnector(EventSourceAdapter):
    """Connector for API authentication events (successful logins, token issuance)."""

    def __init__(self, source_id: str = "api_auth", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="api_auth",
            source_name="api-authentication-events",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "api-auth-syn-1",
                "event_type": "auth_success",
                "client_id": "mobile-app",
                "user_id": "user-42",
                "auth_method": "oauth2",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="api-auth-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class APIAuthorizationFailureConnector(EventSourceAdapter):
    """Connector for API authorization failures (403, insufficient scope, etc.)."""

    def __init__(self, source_id: str = "api_authz_fail", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="api_authorization_failure",
            source_name="api-authorization-failures",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "api-authz-syn-1",
                "event_type": "authz_denied",
                "client_id": "partner-app",
                "user_id": "user-99",
                "required_scope": "admin:write",
                "resource": "/api/v1/admin/users",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="api-authz-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class ApplicationErrorConnector(EventSourceAdapter):
    """Connector for application errors and exceptions."""

    def __init__(self, source_id: str = "app_errors", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="application_error",
            source_name="application-errors",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "app-error-syn-1",
                "level": "error",
                "logger": "com.example.payment",
                "exception": "NullPointerException",
                "message": "Unexpected null in payment processor",
                "trace_id": "trace-abc123",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="app-error-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
