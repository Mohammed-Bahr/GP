"""Syslog event parser.

Parses RFC 3164 / RFC 5424 syslog messages into the intermediate structured form.
Does not assume a specific syslog format beyond the standard.
"""

from __future__ import annotations

import re
from typing import Any

from autonomous_soc.processing.parsing.base import BaseSourceParser, ParseResult

# RFC 5424 syslog pattern: <PRI>VERSION TIMESTAMP HOSTNAME TAG PID MSGID MSG
_SYSLOG_RFC5424_RE = re.compile(
    r"^(?P<pri><\d+>)\s*(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+(?P<tag>\S+)\s+"
    r"(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<message>.*)$"
)

# RFC 3164 syslog pattern: <PRI>MONTH DAY TIME HOSTNAME TAG[PID]: MSG
_SYSLOG_RFC3164_RE = re.compile(
    r"^(?P<pri><\d+>)\s*(?P<month>\w{3})\s+(?P<day>\d+)\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+"
    r"(?P<tag>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)


class SyslogParser(BaseSourceParser):
    """Syslog parser for RFC 3164 and RFC 5424 messages."""

    source_type = "syslog"
    source_name = "syslog-parser"

    def _extract_fields(
        self, raw_event: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        issues: list[str] = []
        structured: dict[str, Any] = {}

        # The raw message may be under "message", "msg", "raw", or the whole dict
        message = (
            raw_event.get("message")
            or raw_event.get("msg")
            or raw_event.get("raw")
            or ""
        )
        if isinstance(message, dict):
            message = str(message)

        if not message:
            issues.append("missing_message")
            return structured, issues

        matched = False
        for pattern in (_SYSLOG_RFC5424_RE, _SYSLOG_RFC3164_RE):
            match = pattern.match(message.strip())
            if match:
                matched = True
                groups = match.groupdict()
                structured["timestamp"] = groups.get("timestamp")
                structured["hostname"] = groups.get("hostname")
                structured["process_name"] = groups.get("tag")
                structured["pid"] = groups.get("pid")
                structured["message"] = groups.get("message")
                structured["pri"] = groups.get("pri")
                break

        if not matched:
            # Fallback: treat the whole message as unstructured
            structured["message"] = message
            issues.append("unmatched_syslog_format")

        # Merge any top-level fields from the raw event dict
        for key in ("source", "source_type", "severity", "category", "action"):
            if key in raw_event and raw_event[key] is not None:
                structured[key] = raw_event[key]

        return structured, issues


__all__ = ["SyslogParser"]
