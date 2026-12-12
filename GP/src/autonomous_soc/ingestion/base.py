"""Base ingestion adapter using the enriched RawEvent model."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Iterator

from autonomous_soc.core.models import ConnectorStatus, Provenance, RawEvent


class EventSourceAdapter:
    """Base adapter for event sources.

    Emits ``RawEvent`` envelopes that preserve the original event and its
    provenance. All required metadata fields are populated:

        source_id, source_type, source_name, original_event_id,
        ingestion_timestamp, source_timestamp, raw_event, connector_status.
    """

    def __init__(
        self,
        source_id: str,
        source_type: str = "unknown",
        source_name: str = "unknown",
        checkpoint_dir: str = ".checkpoints",
    ) -> None:
        self.source_id = source_id
        self.source_type = source_type
        self.source_name = source_name
        self.checkpoint_dir = checkpoint_dir
        self._offset: str | None = None
        self.status: ConnectorStatus = ConnectorStatus.HEALTHY
        self._last_error: str | None = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def connect(self) -> None:
        """Establish connection to the source. Override in subclasses."""
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None

    def disconnect(self) -> None:
        """Close connection to the source."""
        self.status = ConnectorStatus.DISCONNECTED

    def health(self) -> ConnectorStatus:
        return self.status

    def last_error(self) -> str | None:
        return self._last_error

    # ------------------------------------------------------------------
    # Event emission
    # ------------------------------------------------------------------
    def _make_event(
        self,
        raw_event: dict[str, Any] | str | bytes | None,
        *,
        original_event_id: str | None = None,
        source_timestamp: datetime | None = None,
        status: ConnectorStatus = ConnectorStatus.HEALTHY,
    ) -> RawEvent:
        payload = raw_event
        if isinstance(payload, (dict, list)):
            payload_str = json.dumps(payload, sort_keys=True, default=str)
        elif isinstance(payload, bytes):
            payload_str = payload.decode("utf-8", errors="replace")
        else:
            payload_str = str(payload) if payload is not None else ""

        return RawEvent(
            source_id=self.source_id,
            source_type=self.source_type,
            source_name=self.source_name,
            original_event_id=original_event_id,
            source_timestamp=source_timestamp,
            raw_event=payload,
            connector_status=status,
            payload_ref=f"{self.source_id}:{original_event_id or self._offset or '0'}",
            payload_hash="sha256:" + hashlib.sha256(payload_str.encode()).hexdigest(),
            content_type="application/json",
            provenance=Provenance(source=self.source_id),
        )

    # ------------------------------------------------------------------
    # Collection - subclasses implement _iter_events
    # ------------------------------------------------------------------
    def events(self) -> Iterator[RawEvent]:
        for offset, payload, meta in self._iter_events():
            self._offset = offset
            yield self._make_event(
                raw_event=payload,
                original_event_id=meta.get("original_event_id"),
                source_timestamp=meta.get("source_timestamp"),
                status=meta.get("status", ConnectorStatus.HEALTHY),
            )

    def checkpoint(self, offset: str) -> None:
        self._offset = offset

    def _iter_events(
        self,
    ) -> Iterator[tuple[str, dict[str, Any] | str | bytes | None, dict[str, Any]]]:
        raise NotImplementedError

    def generate_synthetic_event(self) -> RawEvent:
        """Return a single synthetic RawEvent for testing. Override per source."""
        return self._make_event(
            raw_event={"synthetic": True, "source": self.source_type},
            original_event_id="synthetic-0001",
            status=ConnectorStatus.HEALTHY,
        )
