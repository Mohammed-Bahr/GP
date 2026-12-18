"""Small JSON Lines logger used by the Mini Enterprise API.

Every HTTP request becomes exactly one JSON object on its own line in
``logs/events.jsonl``. A single lock protects file access, and there are no
``logging`` handlers to configure, so events cannot be duplicated by handlers.
"""

import json
import os
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

_DEFAULT_LOG_FILE = Path(__file__).resolve().parent.parent / "logs" / "events.jsonl"
_FILE_LOCK = threading.Lock()


def utc_timestamp() -> str:
    """Return the current UTC time in ISO 8601 format, for example 2026-12-14T08:00:00.123Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_event_id() -> str:
    """Return a unique event identifier."""
    return uuid4().hex


def get_log_file() -> Path:
    """Return the log file path (configurable with the LOG_FILE environment variable)."""
    return Path(os.getenv("LOG_FILE", str(_DEFAULT_LOG_FILE)))


def get_alert_file() -> Path:
    """Return the alert JSONL path (next to events.jsonl by default)."""
    configured = os.getenv("ALERT_LOG_FILE")
    return Path(configured) if configured else get_log_file().with_name("alerts.jsonl")


def append_event(event: dict[str, Any]) -> None:
    """Append one event as a single JSON line."""
    path = get_log_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))

    with _FILE_LOCK:
        with path.open("a", encoding="utf-8") as file:
            file.write(line + "\n")


def append_alert(alert: dict[str, Any]) -> None:
    """Append one alert record as a single JSON line."""
    path = get_alert_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(alert, ensure_ascii=False, separators=(",", ":"))
    with _FILE_LOCK:
        with path.open("a", encoding="utf-8") as file:
            file.write(line + "\n")


def read_recent_events(limit: int) -> list[dict[str, Any]]:
    """Read up to ``limit`` recent events, oldest first, skipping malformed lines."""
    path = get_log_file()
    if not path.exists():
        return []

    with _FILE_LOCK:
        with path.open("r", encoding="utf-8") as file:
            lines = deque(file, maxlen=limit)

    events: list[dict[str, Any]] = []
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def read_recent_alerts(limit: int) -> list[dict[str, Any]]:
    """Read up to ``limit`` recent alert records, oldest first."""
    path = get_alert_file()
    if not path.exists():
        return []
    with _FILE_LOCK:
        with path.open("r", encoding="utf-8") as file:
            lines = deque(file, maxlen=limit)
    alerts: list[dict[str, Any]] = []
    for line in lines:
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(alert, dict):
            alerts.append(alert)
    return alerts
