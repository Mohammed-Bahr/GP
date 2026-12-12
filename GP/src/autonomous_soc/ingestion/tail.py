"""File tailing connector for log files (auth.log, syslog, etc.)."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator

from autonomous_soc.core.exceptions import SourceError
from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class FileTailSource(EventSourceAdapter):
    """Tails a log file and emits new lines as events.

    Reads from the end of the file by default (like `tail -f`). Supports JSON,
    JSONL, and plain-text log lines.
    """

    def __init__(
        self,
        path: str,
        source_id: str = "file_tail",
        source_type: str = "file_tail",
        source_name: str | None = None,
        from_beginning: bool = False,
        parse_json: bool = True,
        **kwargs,
    ) -> None:
        super().__init__(
            source_id=source_id,
            source_type=source_type,
            source_name=source_name or Path(path).name,
            **kwargs,
        )
        self.path = Path(path)
        self.from_beginning = from_beginning
        self.parse_json = parse_json
        self._file = None
        self._position = 0

    def connect(self) -> None:
        if not self.path.is_file():
            self.status = ConnectorStatus.UNHEALTHY
            self._last_error = f"Log file not found: {self.path}"
            raise SourceError(f"Log file not found: {self.path}")
        self._file = self.path.open("r", encoding="utf-8", errors="replace")
        if self.from_beginning:
            self._position = 0
        else:
            self._file.seek(0, 2)  # end of file
            self._position = self._file.tell()
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None

    def disconnect(self) -> None:
        if self._file:
            self._file.close()
            self._file = None
        self.status = ConnectorStatus.DISCONNECTED

    def _iter_events(self):  # type: ignore[override]
        while True:
            if not self._file:
                time.sleep(1)
                continue
            line = self._file.readline()
            if not line:
                time.sleep(0.5)
                continue
            self._position = self._file.tell()
            line = line.rstrip("\n\r")
            if not line:
                continue
            event = None
            if self.parse_json:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    event = {"raw": line}
            else:
                event = {"raw": line}
            oid = event.get("event_id") or event.get("id") or f"tail:{self._position}"
            ts = self._parse_ts(
                event.get("timestamp") or event.get("@timestamp") or event.get("time")
            )
            yield str(self._position), event, {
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
            from datetime import UTC

            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "synthetic-tail-1",
                "message": "synthetic log line",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="synthetic-tail-1",
            status=ConnectorStatus.HEALTHY,
        )
