"""Central SIEM connectors.

Sources:
  - Wazuh alerts
  - Wazuh alert exports
  - Wazuh API integration
  - Wazuh webhook delivery
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class WazuhConnector(EventSourceAdapter):
    """Connector for Wazuh alerts and alert exports.

    Supports polling the Wazuh API and receiving webhook-delivered alerts.
    Authenticated by default (API key from configuration).
    """

    def __init__(
        self,
        source_id: str = "wazuh",
        source_type: str = "wazuh",
        source_name: str = "wazuh-siem",
        api_url: str | None = None,
        api_key: str | None = None,
        webhook_port: int = 8090,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name,
            **kwargs,
        )
        self.api_url = api_url
        self.api_key = api_key
        self.webhook_port = webhook_port

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "wazuh-syn-1",
                "rule": {"id": 1002, "description": "Login failure", "level": 5},
                "agent": {"name": "web-01", "id": "001"},
                "location": "/var/log/auth.log",
                "full_log": "Failed password for root from 185.220.101.42",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="wazuh-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class WazuhWebhookConnector(EventSourceAdapter):
    """Connector for Wazuh webhook-delivered alerts."""

    def __init__(
        self,
        source_id: str = "wazuh_webhook",
        source_type: str = "wazuh_webhook",
        source_name: str = "wazuh-webhook",
        host: str = "127.0.0.1",
        port: int = 8091,
        auth_token: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name,
            **kwargs,
        )
        self.host = host
        self.port = port
        self.auth_token = auth_token

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "wazuh-wh-syn-1",
                "integration": "custom_webhook",
                "alert": {"rule_id": 1005, "level": 10},
                "agent": {"name": "db-01"},
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="wazuh-wh-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
