"""Range source adapter for the Autonomous SOC ingestion pipeline.

This adapter connects the SOC to the separate Mini-Enterprise Cyber Range
via the RangeAdapter port. It converts RangeEvent objects into SOC RawEvent
objects for processing by the standard pipeline.

The Cyber Range is a SEPARATE system - this adapter only handles the SOC side
of the integration contract.
"""

from __future__ import annotations

from typing import Any, Iterator

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import RawEvent
from autonomous_soc.ingestion.base import EventSourceAdapter
from autonomous_soc.range_adapter.port import RangeAdapterPort, RangeEvent

logger = get_logger(__name__)


class RangeSourceAdapter(EventSourceAdapter):
    """Range source adapter that wraps a RangeAdapterPort.

    Connects the SOC to the separate Cyber Range via the RangeAdapterPort
    contract. Converts RangeEvent objects into SOC RawEvent objects for
    processing by the standard pipeline.

    The Cyber Range is a SEPARATE system - this adapter only handles the
    SOC side of the integration contract.
    """

    def __init__(
        self,
        source_id: str = "range",
        source_type: str = "range",
        source_name: str | None = None,
        range_adapter: RangeAdapterPort | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name or "range",
            **kwargs,
        )
        self.range_adapter = range_adapter
        self._connected = False

    def connect(self) -> None:
        """Connect to the range adapter."""
        if self.range_adapter is None:
            raise ValueError("RangeAdapter not configured")
        self.range_adapter.connect()
        self._connected = True
        self.status = "healthy"

    def disconnect(self) -> None:
        """Disconnect from the range adapter."""
        if self.range_adapter:
            self.range_adapter.disconnect()
        self._connected = False
        self.status = "disconnected"

    def health_check(self) -> dict:
        """Check the health of the range adapter connection."""
        if self.range_adapter is None:
            return {
                "status": "disconnected",
                "source": self.source_id,
                "type": self.source_type,
                "error": "No range adapter configured",
            }
        return self.range_adapter.health_check()

    def events(self) -> Iterator[RawEvent]:
        """Yield events from the range adapter.

        Yields RawEvent objects converted from range events.
        """
        if self.range_adapter is None:
            logger.warning("No range adapter configured")
            return

        self._connected = True
        self.status = "healthy"

        try:
            for range_event in self.range_adapter.events():
                try:
                    event = self._range_event_to_raw_event(range_event)
                    if event is not None:
                        yield event
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Failed to convert range event: %s", exc)
        except Exception as exc:  # noqa: BLE001
            logger.error("Range ingestion error: %s", exc)
            self.status = "error"
            raise

    def _range_event_to_raw_event(
        self, range_event: RangeEvent
    ) -> RawEvent | None:
        """Convert a RangeEvent to a RawEvent.

        Args:
            range_event: Range event from the range adapter

        Returns:
            RawEvent or None if conversion fails
        """
        try:
            return RawEvent(
                raw_id=f"range-{range_event.event_id}",
                source_id=self.source_id,
                source_type=range_event.source_type,
                source_name=self.source_name,
                original_event_id=range_event.event_id,
                ingestion_timestamp=datetime.now(UTC),
                source_timestamp=range_event.source_timestamp,
                raw_event=range_event.raw_event,
                provenance={
                    "source": "range",
                    "range_source_system": range_event.source_system,
                    "range_event_type": range_event.event_type,
                    "range_event_id": range_event.event_id,
                    "normalized_fields": range_event.normalized_fields,
                    "provenance": range_event.provenance,
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to convert range event: %s", exc)
            return None


class RangeDatasetAdapter(EventSourceAdapter):
    """Adapter for static JSON/JSONL dataset export from the Cyber Range.

    Reads range export files and converts them to SOC events.
    """

    def __init__(
        self,
        source_id: str = "range-dataset",
        source_type: str = "range_dataset",
        source_name: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name or "range-dataset",
            **kwargs,
        )
        self._static_source = None

    def connect(self) -> None:
        """Initialize the static dataset reader."""
        self.status = "healthy"

    def disconnect(self) -> None:
        """Disconnect from the dataset source."""
        self._static_source = None
        self.status = "disconnected"

    def health_check(self) -> dict:
        """Check the health of the dataset source."""
        return {
            "status": self.status,
            "source": self.source_id,
            "type": self.source_type,
        }

    def load_dataset(self, path: str) -> None:
        """Load a range dataset file for replay."""
        from autonomous_soc.ingestion.static import StaticJSONSource

        self._static_source = StaticJSONSource(
            source_id=f"{self.source_id}-dataset",
            source_type=self.source_type,
            source_name=f"{self.source_name}-dataset",
            path=path,
        )
        self._static_source.connect()

    def events(self):
        """Yield events from the static dataset."""
        if self._static_source is None:
            logger.warning("No dataset loaded for range adapter %s", self.source_id)
            return
        yield from self._static_source.events()

    def _convert_range_event(self, raw_event: dict) -> dict:
        """Convert a raw range event to a SOC event dict."""
        return {
            "event_id": raw_event.get("event_id", ""),
            "source_system": raw_event.get("source_system", self.source_id),
            "source_type": raw_event.get("source_type", "range"),
            "event_type": raw_event.get("event_type", "event"),
            "timestamp": raw_event.get(
                "timestamp", datetime.now(UTC).isoformat()
            ),
            "source_timestamp": raw_event.get("source_timestamp"),
            "raw_event": raw_event.get("raw_event", raw_event),
            "normalized_fields": raw_event.get("normalized_fields", {}),
            "provenance": raw_event.get("provenance", {}),
        }


__all__ = [
    "RangeEventAdapter",
    "RangeDatasetAdapter",
]
