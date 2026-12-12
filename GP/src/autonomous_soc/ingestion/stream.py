"""Live event streaming connector.

Consumes events from an in-memory queue or an optional external stream source.
Designed for near-real-time telemetry ingestion.
"""

from __future__ import annotations

import queue
import threading
from datetime import UTC, datetime
from typing import Any, Iterator

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class StreamSource(EventSourceAdapter):
    """Live event streaming source.

    Events are pushed into an internal thread-safe queue by external producers
    (or tests) and consumed in order. Suitable for live telemetry streams.
    """

    def __init__(
        self,
        source_id: str = "stream",
        source_type: str = "live_stream",
        source_name: str = "stream-ingestion",
        max_queue_size: int = 10000,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name,
            **kwargs,
        )
        self._queue: "queue.Queue[dict | None]" = queue.Queue(maxsize=max_queue_size)
        self._lock = threading.Lock()

    def connect(self) -> None:
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None

    def disconnect(self) -> None:
        # Signal consumers to stop
        try:
            self._queue.put(None, block=False)
        except Exception:
            pass
        self.status = ConnectorStatus.DISCONNECTED

    def push(self, event: dict) -> None:
        """Push an event into the stream (thread-safe)."""
        with self._lock:
            self._queue.put(event)

    def _iter_events(self):  # type: ignore[override]
        while True:
            item = self._queue.get()
            if item is None:
                # Shutdown sentinel
                break
            oid = item.get("event_id") or item.get("id") or f"stream:{id(item)}"
            ts = self._parse_ts(
                item.get("timestamp") or item.get("@timestamp") or item.get("time")
            )
            yield str(oid), item, {
                "original_event_id": str(oid),
                "source_timestamp": ts,
                "status": ConnectorStatus.HEALTHY,
            }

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
                "event_id": "synthetic-stream-1",
                "action": "stream_event",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="synthetic-stream-1",
            status=ConnectorStatus.HEALTHY,
        )
