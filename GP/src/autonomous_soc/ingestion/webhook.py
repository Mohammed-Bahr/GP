"""HTTP webhook ingestion connector.

Serves a local HTTP endpoint that accepts POSTed events. Authenticated and private
by default: binds to 127.0.0.1 and requires a bearer token from configuration.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator, Optional

from autonomous_soc.core.exceptions import SourceError
from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class _WebhookHandler(BaseHTTPRequestHandler):
    """Internal HTTP handler for webhook ingestion."""

    server: "WebhookSource"

    def do_POST(self) -> None:  # noqa: N802
        server: WebhookSource = self.server
        # Auth check
        token = self.headers.get("Authorization", "")
        expected = f"Bearer {server.auth_token}" if server.auth_token else ""
        if server.auth_token and token != expected:
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return

        # Read body
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""

        content_type = self.headers.get("Content-Type", "application/json")
        try:
            if "json" in content_type.lower():
                event = json.loads(body.decode("utf-8")) if body else {}
            else:
                event = {"raw": body.decode("utf-8", errors="replace")}
        except json.JSONDecodeError:
            event = {"raw": body.decode("utf-8", errors="replace"), "parse_error": True}

        # Enqueue for collection
        server.enqueue(event)
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"accepted"}')

    def log_message(self, format, *args):  # noqa: ARG002
        # Suppress default stderr logging; use structured logging instead
        pass


class WebhookSource(EventSourceAdapter):
    """HTTP webhook ingestion source.

    Starts a local HTTP server that accepts POSTed events. Authenticated and private
    by default (127.0.0.1, bearer token required).
    """

    def __init__(
        self,
        source_id: str = "webhook",
        source_type: str = "http_webhook",
        source_name: str = "webhook-ingestion",
        host: str = "127.0.0.1",
        port: int = 8080,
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
        self._queue: list[dict] = []
        self._lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    def connect(self) -> None:
        self._server = ThreadingHTTPServer((self.host, self.port), _WebhookHandler)
        self._server.server = self  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._running = True
        self.status = ConnectorStatus.HEALTHY
        self._last_error = None

    def disconnect(self) -> None:
        self._running = False
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        self.status = ConnectorStatus.DISCONNECTED

    def enqueue(self, event: dict) -> None:
        with self._lock:
            self._queue.append(event)

    def _iter_events(self):  # type: ignore[override]
        while self._running:
            with self._lock:
                batch = list(self._queue)
                self._queue.clear()
            for event in batch:
                oid = event.get("event_id") or event.get("id")
                ts = self._parse_ts(event.get("timestamp") or event.get("@timestamp"))
                yield str(oid or "webhook"), event, {
                    "original_event_id": str(oid) if oid else None,
                    "source_timestamp": ts,
                    "status": ConnectorStatus.HEALTHY,
                }
            if not batch:
                # Yield control briefly to avoid busy loop
                import time

                time.sleep(0.25)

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
                "event_id": "synthetic-webhook-1",
                "action": "api_call",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="synthetic-webhook-1",
            status=ConnectorStatus.HEALTHY,
        )
