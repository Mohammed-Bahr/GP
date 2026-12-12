"""API polling connector for REST-based telemetry sources."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any, Iterator
from urllib.error import URLError
from urllib.request import Request, urlopen

from autonomous_soc.core.exceptions import SourceError
from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class APIPollingSource(EventSourceAdapter):
    """Polls a REST API endpoint for new events.

    Supports bearer token or API key authentication. Configured via environment
    variables or secret file references (never hardcoded).
    """

    def __init__(
        self,
        source_id: str = "api_poll",
        source_type: str = "api_poll",
        source_name: str = "api-polling",
        endpoint: str = "",
        method: str = "GET",
        auth_type: str = "none",  # none | bearer | api_key | basic
        auth_token: str | None = None,
        auth_header: str = "Authorization",
        poll_interval: float = 30.0,
        params: dict[str, str] | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name,
            **kwargs,
        )
        self.endpoint = endpoint
        self.method = method
        self.auth_type = auth_type
        self.auth_token = auth_token
        self.auth_header = auth_header
        self.poll_interval = poll_interval
        self.params = params or {}
        self._last_cursor: str | None = None

    def connect(self) -> None:
        if not self.endpoint:
            self.status = ConnectorStatus.UNHEALTHY
            self._last_error = "No endpoint configured"
            raise SourceError("API polling endpoint is required")
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": "autonomous-soc/0.1.0"}
        if self.auth_type == "bearer" and self.auth_token:
            headers[self.auth_header] = f"Bearer {self.auth_token}"
        elif self.auth_type == "api_key" and self.auth_token:
            headers[self.auth_header] = self.auth_token
        return headers

    def _fetch(self) -> list[dict]:
        import urllib.parse

        url = self.endpoint
        if self.params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(self.params)
        if self._last_cursor:
            url += ("&" if "?" in url else "?") + f"cursor={self._last_cursor}"
        req = Request(url, headers=self._headers(), method=self.method)
        try:
            with urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8")
                data = json.loads(body)
        except (URLError, json.JSONDecodeError, OSError) as exc:
            self.status = ConnectorStatus.DEGRADED
            self._last_error = str(exc)
            raise SourceError(f"API poll failed: {exc}") from exc
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None
        if isinstance(data, dict):
            return data.get("events", data.get("results", [data]))
        if isinstance(data, list):
            return data
        return []

    def _iter_events(self):  # type: ignore[override]
        while True:
            try:
                events = self._fetch()
            except SourceError:
                yield "error", None, {
                    "original_event_id": None,
                    "source_timestamp": None,
                    "status": ConnectorStatus.DEGRADED,
                }
                time.sleep(self.poll_interval)
                continue
            for event in events:
                oid = event.get("event_id") or event.get("id") or event.get("_id")
                ts = self._parse_ts(
                    event.get("timestamp")
                    or event.get("@timestamp")
                    or event.get("created_at")
                )
                self._last_cursor = event.get("cursor") or event.get("next_cursor")
                yield str(oid or time.time_ns()), event, {
                    "original_event_id": str(oid) if oid else None,
                    "source_timestamp": ts,
                    "status": ConnectorStatus.HEALTHY,
                }
            time.sleep(self.poll_interval)

    @staticmethod
    def _parse_ts(value) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "synthetic-api-1",
                "action": "api_request",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="synthetic-api-1",
            status=ConnectorStatus.HEALTHY,
        )
