"""Static JSON and JSONL dataset ingestion connector."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from autonomous_soc.core.exceptions import SourceError
from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class StaticJSONSource(EventSourceAdapter):
    """Read alert events from a static JSON or JSONL dataset file.

    Supported formats:
      - JSON list:  [ { ... }, { ... } ]
      - JSON object with ``events`` key:  { "events": [ ... ] }
      - JSONL: one JSON object per line
    """

    def __init__(
        self,
        path: str,
        source_id: str = "static_json",
        source_type: str = "static_dataset",
        source_name: str | None = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name or Path(path).name,
            **kwargs,
        )
        self.path = Path(path)
        if not self.path.is_file():
            raise SourceError(f"Static dataset not found: {path}")

    def _iter_events(self):  # type: ignore[override]
        suffix = self.path.suffix.lower()
        if suffix == ".jsonl":
            yield from self._iter_jsonl()
        else:
            yield from self._iter_json()

    def _iter_jsonl(self) -> Iterator[tuple[str, Any, dict]]:
        with self.path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    self.status = ConnectorStatus.DEGRADED
                    yield str(line_no), None, {
                        "original_event_id": f"jsonl:{line_no}",
                        "status": ConnectorStatus.DEGRADED,
                    }
                    continue
                oid = event.get("event_id") or event.get("id") or f"jsonl:{line_no}"
                ts = self._parse_ts(event.get("timestamp") or event.get("@timestamp"))
                yield str(line_no), event, {
                    "original_event_id": str(oid),
                    "source_timestamp": ts,
                    "status": ConnectorStatus.HEALTHY,
                }

    def _iter_json(self) -> Iterator[tuple[str, Any, dict]]:
        with self.path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        events = data.get("events", data) if isinstance(data, dict) else data
        if not isinstance(events, list):
            raise SourceError("Static JSON dataset must be a list or contain an 'events' list")
        for index, event in enumerate(events):
            oid = (
                event.get("event_id")
                or event.get("id")
                or event.get("_id")
                or f"static:{index}"
            )
            ts = self._parse_ts(event.get("timestamp") or event.get("@timestamp"))
            yield str(index), event, {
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
                "event_id": "synthetic-static-1",
                "action": "login",
                "outcome": "failure",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="synthetic-static-1",
            status=ConnectorStatus.HEALTHY,
        )
