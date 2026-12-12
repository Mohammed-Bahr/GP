"""Range Adapter port contract for Cyber Range integration.

This module defines the RangeAdapter port that the Autonomous SOC platform uses
to integrate with a separate Mini-Enterprise Cyber Range. The Cyber Range is a
SEPARATE system - this module only defines the contract that the SOC uses to
communicate with it.

Contract versions:
- v1.0: Initial range integration contract
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


class RangeAdapterPort:
    """Port interface for integrating with the Mini-Enterprise Cyber Range.

    The Cyber Range is a SEPARATE system deployed independently. This port
    defines the contract that the SOC uses to receive events from the range.
    The range may push events via webhook, or the SOC may poll/collect from
    range endpoints.

    Supported integration modes:
    - static_json: Range exports static JSON/JSONL scenario files
    - webhook: Range pushes events via HTTP webhook to SOC
    - file_watch: SOC polls range export files
    - range_api: SOC polls range API endpoints
    - wazuh_forward: Range forwards Wazuh alerts to SOC
    """

    contract_version = "1.0"
    supported_contract_versions = ["1.0"]

    def health_check(self) -> dict:
        """Check connectivity to the Cyber Range.

        Returns a dict with status information about the range connection.
        """
        raise NotImplementedError

    def discover_sources(self) -> list[dict[str, Any]]:
        """Discover available data sources from the range.

        Returns a list of available data sources with their types and endpoints.
        """
        raise NotImplementedError

    def ingest_events(self, source_id: str, since: str | None = None) -> list[dict[str, Any]]:
        """Pull events from a range source.

        Args:
            source_id: The source identifier from discover_sources()
            since: Optional ISO timestamp to only get events after this time

        Returns:
            List of raw event dicts from the range
        """
        raise NotImplementedError

    def register_webhook(self, webhook_url: str, events: list[str] | None = None) -> str:
        """Register a webhook endpoint with the range for event push.

        Args:
            webhook_url: The SOC endpoint URL that the range should POST to
            events: Optional list of event types to subscribe to

        Returns:
            Webhook registration ID
        """
        raise NotImplementedError

    def unregister_webhook(self, webhook_id: str) -> bool:
        """Unregister a webhook from the range."""
        raise NotImplementedError


class RangeEvent:
    """A normalized event received from the Cyber Range.

    All range events are normalized to this common format regardless of source
    type (Windows, Linux, network, cloud, etc.).
    """

    def __init__(
        self,
        event_id: str,
        source_system: str,  # e.g., "windows-01", "ubuntu-01", "suricata-01"
        source_type: str,  # e.g., "windows_event_log", "syslog", "suricata_eve"
        event_type: str,  # e.g., "login", "process_create", "alert"
        timestamp: datetime,
        source_timestamp: datetime | None = None,
        raw_event: dict[str, Any] | None = None,
        normalized_fields: dict[str, Any] | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        self.event_id = event_id
        self.source_system = source_system
        self.source_type = source_type
        self.event_type = event_type
        self.timestamp = timestamp
        self.source_timestamp = source_timestamp or timestamp
        self.raw_event = raw_event or {}
        self.normalized_fields = normalized_fields or {}
        self.provenance = provenance or {}


__all__ = [
    "RangeAdapterPort",
    "RangeEvent",
]
