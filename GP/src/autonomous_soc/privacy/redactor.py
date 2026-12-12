"""Privacy and data protection layer.

Field-level redaction of PII, secrets, and credentials before any downstream use,
including LLM calls.
"""

from __future__ import annotations

import re
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent

logger = get_logger(__name__)

# Default fields considered sensitive. Configurable in later phases.
SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "credential",
    "auth",
    "session",
    "cookie",
}

SENSITIVE_KEY_PATTERNS = [re.compile(name, re.IGNORECASE) for name in SENSITIVE_FIELDS]


def _is_sensitive_key(key: str) -> bool:
    return any(pattern.search(key) for pattern in SENSITIVE_KEY_PATTERNS)


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return redact_dict(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``data`` with sensitive fields redacted."""
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if _is_sensitive_key(key):
            redacted[key] = "[REDACTED]"
            logger.debug("Redacted field", extra={"field": key})
        else:
            redacted[key] = _redact_value(value)
    return redacted


class Redactor:
    """Redactor for alert events and arbitrary dicts."""

    def redact_alert(self, alert: AlertEvent) -> AlertEvent:
        """Return a copy of the alert with sensitive fields redacted."""
        return AlertEvent(
            alert_id=alert.alert_id,
            raw_id=alert.raw_id,
            source=alert.source,
            source_type=alert.source_type,
            event_ts=alert.event_ts,
            ingest_ts=alert.ingest_ts,
            category=alert.category,
            action=alert.action,
            outcome=alert.outcome,
            host=redact_dict(alert.host),
            user=redact_dict(alert.user),
            process=redact_dict(alert.process),
            network=redact_dict(alert.network),
            file=redact_dict(alert.file),
            labels=alert.labels,
            enrichment=redact_dict(alert.enrichment),
            provenance=alert.provenance,
            dedup_fingerprint=alert.dedup_fingerprint,
            schema_version=alert.schema_version,
        )

    def redact(self, data: dict[str, Any]) -> dict[str, Any]:
        return redact_dict(data)
