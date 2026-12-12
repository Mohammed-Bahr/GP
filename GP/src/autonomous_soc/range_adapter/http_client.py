"""HTTP Range Adapter for Cyber Range integration.

Implements the RangeAdapterPort using HTTP to communicate with the Cyber Range.
Supports both polling (SOC pulls from range) and webhook (range pushes to SOC)
modes.

The Cyber Range is a SEPARATE system - this adapter only handles the SOC side
of the integration contract.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.range_adapter.port import RangeAdapterPort, RangeEvent

logger = get_logger(__name__)


class HTTPRangeAdapter(RangeAdapterPort):
    """HTTP-based Range Adapter.

    Connects to the Cyber Range via HTTP to poll for events or receive webhook
    notifications. Supports multiple range sources within a single adapter instance.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        timeout_seconds: float = 30.0,
        verify_ssl: bool = True,
    ) -> None:
        """Initialize the HTTP Range Adapter.

        Args:
            base_url: Base URL of the Cyber Range API
            api_key: Optional API key for authentication
            timeout_seconds: Request timeout in seconds
            verify_ssl: Whether to verify SSL certificates
        """
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.verify_ssl = verify_ssl
        self._session_initialized = False

    def _get_headers(self) -> dict[str, str]:
        """Build HTTP headers for range API requests."""
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def health_check(self) -> dict[str, Any]:
        """Check connectivity to the Cyber Range.

        Returns a dict with status information about the range connection.
        """
        import urllib.request
        import json

        try:
            url = f"{self.base_url}/health"
            req = __import__("urllib.request").Request(
                url, headers=self._headers(), method="GET"
            )
            with __import__("urllib.request").urlopen(
                req, timeout=self.timeout_seconds
            ) as resp:
                if resp.status == 200:
                    data = __import__("json").loads(resp.read())
                    return {
                        "status": "healthy",
                        "range_endpoint": self.base_url,
                        "response_time_ms": 0,  # Could measure
                        "supported_contract_versions": ["1.0"],
                    }
                else:
                    return {
                        "status": "unhealthy",
                        "range_endpoint": self.base_url,
                        "error": f"HTTP {resp.status}",
                    }
        except Exception as exc:  # noqa: BLE001
            return {
                "status": "unhealthy",
                "range_endpoint": self.base_url,
                "error": str(exc),
            }

    def discover_sources(self) -> list[dict[str, Any]]:
        """Discover available data sources from the range.

        Queries the range API for available data sources that the SOC can
        ingest from.
        """
        try:
            import urllib.request
            import json

            url = f"{self.base_url}/api/v1/sources"
            req = __import__("urllib.request").Request(
                url, headers=self._headers(), method="GET"
            )
            with __import__("urllib.request").urlopen(
                req, timeout=self.timeout_seconds
            ) as resp:
                if resp.status == 200:
                    data = __import__("json").loads(resp.read())
                    sources = []
                    for source in data.get("sources", []):
                        sources.append(
                            {
                                "source_id": source.get("id", ""),
                                "source_type": source.get("type", ""),
                                "source_name": source.get("name", ""),
                                "endpoint": source.get("endpoint", ""),
                                "event_types": source.get("event_types", []),
                                "contract_version": source.get(
                                    "contract_version", "1.0"
                                ),
                            }
                        )
                    return sources
                else:
                    logger.warning(
                        "Range discovery returned status %s", resp.status
                    )
                    return []
        except Exception as exc:  # noqa: BLE001
            logger.warning("Range discovery failed: %s", exc)
            return []

    def ingest_events(
        self,
        source_id: str,
        since: str | None = None,
    ) -> list[dict[str, Any]]:
        """Pull events from a range source.

        Args:
            source_id: The source identifier from discover_sources()
            since: Optional ISO timestamp to only get events after this time

        Returns:
            List of raw event dicts from the range
        """
        try:
            import urllib.request
            import json
            from urllib.parse import urlencode

            params = {}
            if since:
                params["since"] = since

            url = f"{self.base_url}/api/v1/sources/{source_id}/events"
            if params:
                url += "?" + urlencode(params)

            req = __import__("urllib.request").Request(
                url, headers=self._headers(), method="GET"
            )
            with __import__("urllib.request").urlopen(
                req, timeout=self.timeout_seconds
            ) as resp:
                if resp.status == 200:
                    data = __import__("json").loads(resp.read())
                    events = []
                    for event in data.get("events", []):
                        events.append(
                            {
                                "event_id": event.get("event_id", ""),
                                "source_system": event.get("source_system", source_id),
                                "source_type": event.get("source_type", "unknown"),
                                "event_type": event.get("event_type", "event"),
                                "timestamp": event.get("timestamp", ""),
                                "source_timestamp": event.get(
                                    "source_timestamp", event.get("timestamp", "")
                                ),
                                "raw_event": event.get("raw_event", event),
                                "normalized_fields": event.get(
                                    "normalized_fields", {}
                                ),
                                "provenance": event.get("provenance", {}),
                            }
                        )
                    return events
                else:
                    logger.warning(
                        "Range event fetch returned status %s", resp.status
                    )
                    return []
        except Exception as exc:  # noqa: BLE001
            logger.warning("Range event fetch failed: %s", exc)
            return []

    def register_webhook(
        self,
        webhook_url: str,
        events: list[str] | None = None,
    ) -> str:
        """Register a webhook endpoint with the range for event push.

        Args:
            webhook_url: The SOC endpoint URL that the range should POST to
            events: Optional list of event types to subscribe to

        Returns:
            Webhook registration ID
        """
        try:
            import urllib.request
            import json

            url = f"{self.base_url}/api/v1/webhooks"
            payload = {
                "webhook_url": webhook_url,
                "events": events or ["all"],
            }
            req = __import__("urllib.request").Request(
                url,
                data=__import__("json").dumps(payload).encode("utf-8"),
                headers={**self._headers(), "Content-Type": "application/json"},
                method="POST",
            )
            with __import__("urllib.request").urlopen(
                req, timeout=self.timeout_seconds
            ) as resp:
                if resp.status in (200, 201):
                    data = __import__("json").loads(resp.read())
                    return data.get("webhook_id", "")
                else:
                    logger.warning(
                        "Webhook registration returned status %s", resp.status
                    )
                    return ""
        except Exception as exc:  # noqa: BLE001
            logger.warning("Range webhook registration failed: %s", exc)
            return ""

    def unregister_webhook(self, webhook_id: str) -> bool:
        """Unregister a webhook from the range."""
        try:
            import urllib.request

            url = f"{self.base_url}/api/v1/webhooks/{webhook_id}"
            req = __import__("urllib.request").Request(
                url,
                headers=self._headers(),
                method="DELETE",
            )
            with __import__("urllib.request").urlopen(
                req, timeout=self.timeout_seconds
            ) as resp:
                return resp.status in (200, 204)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Range webhook unregistration failed: %s", exc)
            return False


__all__ = ["HTTPRangeAdapter"]
