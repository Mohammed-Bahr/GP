"""JSON event parser.

Parses JSON-formatted events from any source. Maps common JSON keys to the
intermediate structured form without assuming a specific schema.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.processing.parsing.base import BaseSourceParser, ParseResult


class JSONParser(BaseSourceParser):
    """Generic JSON event parser.

    Recognizes common field names across sources (event_id, timestamp, user,
    src_ip, etc.) and maps them to the intermediate structured form.
    """

    source_type = "json"
    source_name = "json-event-parser"

    # Common field aliases recognized by the parser
    _TIMESTAMP_ALIASES = (
        "timestamp", "@timestamp", "event_time", "event_ts", "time", "ts",
        "created_at", "occurred_at",
    )
    _USERNAME_ALIASES = ("username", "user", "user_name", "account", "user_id")
    _HOSTNAME_ALIASES = ("hostname", "host", "host_name", "computer_name", "device")
    _SRC_IP_ALIASES = ("src_ip", "source_ip", "client_ip", "origin_ip")
    _DST_IP_ALIASES = ("dst_ip", "destination_ip", "target_ip", "remote_ip")
    _SRC_PORT_ALIASES = ("src_port", "source_port", "client_port", "origin_port")
    _DST_PORT_ALIASES = ("dst_port", "destination_port", "target_port", "remote_port")
    _PROTOCOL_ALIASES = ("protocol", "proto", "network_protocol")
    _PROCESS_ALIASES = ("process", "process_name", "process_name", "image")
    _CMDLINE_ALIASES = ("command_line", "cmdline", "command", "cmd")
    _FILE_PATH_ALIASES = ("file_path", "filepath", "path", "target_file")
    _SEVERITY_ALIASES = ("severity", "level", "priority", "risk_score")
    _CATEGORY_ALIASES = ("category", "event_category", "type", "event_type")
    _ACTION_ALIASES = ("action", "event_action", "operation")
    _AUTH_STATUS_ALIASES = ("authentication_status", "auth_status", "login_status")
    _NETWORK_STATUS_ALIASES = ("network_status", "connection_status", "link_status")

    def _extract_fields(
        self, raw_event: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        issues: list[str] = []
        structured: dict[str, Any] = {}

        # Helper to get first matching alias
        def _get(aliases: tuple[str, ...]) -> Any:
            for alias in aliases:
                if alias in raw_event and raw_event[alias] is not None:
                    return raw_event[alias]
            return None

        # Timestamp
        ts_value = _get(self._TIMESTAMP_ALIASES)
        structured["timestamp"] = ts_value
        if ts_value is None:
            issues.append("missing_timestamp")

        # Event ID
        structured["event_id"] = raw_event.get("event_id") or raw_event.get("id")

        # Category / Action
        structured["category"] = _get(self._CATEGORY_ALIASES)
        structured["action"] = _get(self._ACTION_ALIASES)

        # Severity
        structured["severity"] = _get(self._SEVERITY_ALIASES)

        # Network
        structured["source_ip"] = _get(self._SRC_IP_ALIASES)
        structured["destination_ip"] = _get(self._DST_IP_ALIASES)
        structured["source_port"] = _get(self._SRC_PORT_ALIASES)
        structured["destination_port"] = _get(self._DST_PORT_ALIASES)
        structured["protocol"] = _get(self._PROTOCOL_ALIASES)

        # Identity / Host / Process / File
        structured["username"] = _get(self._USERNAME_ALIASES)
        structured["hostname"] = _get(self._HOSTNAME_ALIASES)
        structured["process_name"] = _get(self._PROCESS_ALIASES)
        structured["command_line"] = _get(self._CMDLINE_ALIASES)
        structured["file_path"] = _get(self._FILE_PATH_ALIASES)

        # Auth / Network status
        structured["authentication_status"] = _get(self._AUTH_STATUS_ALIASES)
        structured["network_status"] = _get(self._NETWORK_STATUS_ALIASES)

        # Preserve all other fields as raw_attributes
        known_aliases = set()
        for alias_list in [
            self._TIMESTAMP_ALIASES, self._USERNAME_ALIASES, self._HOSTNAME_ALIASES,
            self._SRC_IP_ALIASES, self._DST_IP_ALIASES, self._SRC_PORT_ALIASES,
            self._DST_PORT_ALIASES, self._PROTOCOL_ALIASES, self._PROCESS_ALIASES,
            self._CMDLINE_ALIASES, self._FILE_PATH_ALIASES, self._SEVERITY_ALIASES,
            self._CATEGORY_ALIASES, self._ACTION_ALIASES, self._AUTH_STATUS_ALIASES,
            self._NETWORK_STATUS_ALIASES,
        ]:
            known_aliases.update(alias_list)
        known_aliases.update({"event_id", "id", "original_event"})

        raw_attributes = {
            k: v for k, v in raw_event.items() if k not in known_aliases
        }
        if raw_attributes:
            structured["raw_attributes"] = raw_attributes

        return structured, issues


__all__ = ["JSONParser"]
