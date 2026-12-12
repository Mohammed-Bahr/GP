"""LEEF (Log Event Extended Format) parser.

LEEF format: LEEF:Version|Vendor|Product|Version|EventName|key=value key=value
"""

from __future__ import annotations

import re
from typing import Any

from autonomous_soc.processing.parsing.base import BaseSourceParser, ParseResult

_LEEF_RE = re.compile(
    r"^LEEF:(?P<leef_version>[^|]*)\|"
    r"(?P<vendor>[^|]*)\|"
    r"(?P<product>[^|]*)\|"
    r"(?P<product_version>[^|]*)\|"
    r"(?P<event_name>[^|]*)\|"
    r"(?P<extension>.*)$"
)

_LEEF_KV_RE = re.compile(r"(\w+)=((?:[^=\s\\]|\\.)+)")


class LEEFParser(BaseSourceParser):
    """LEEF (Log Event Extended Format) parser."""

    source_type = "leef"
    source_name = "leef-parser"

    def _extract_fields(
        self, raw_event: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        issues: list[str] = []
        structured: dict[str, Any] = {}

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

        match = _LEEF_RE.match(message.strip())
        if not match:
            issues.append("unmatched_leef_format")
            structured["raw_message"] = message
            return structured, issues

        groups = match.groupdict()
        structured["leef_version"] = groups["leef_version"]
        structured["vendor"] = groups["vendor"]
        structured["product"] = groups["product"]
        structured["product_version"] = groups["product_version"]
        structured["event_name"] = groups["event_name"]

        extension = groups["extension"]
        kv_pairs: dict[str, str] = {}
        for m in _LEEF_KV_RE.finditer(extension):
            key = m.group(1)
            value = m.group(2)
            value = value.replace("\\=", "=").replace("\\ ", " ")
            kv_pairs[key] = value

        structured["extension"] = kv_pairs

        # Map common LEEF fields
        structured["src"] = kv_pairs.get("src")
        structured["dst"] = kv_pairs.get("dst")
        structured["sport"] = kv_pairs.get("sport")
        structured["dport"] = kv_pairs.get("dport")
        structured["proto"] = kv_pairs.get("proto")
        structured["usrName"] = kv_pairs.get("usrName")
        structured["filePath"] = kv_pairs.get("filePath")
        structured["cmd"] = kv_pairs.get("cmd")

        # Map to normalized field names
        structured["source_ip"] = structured.get("src")
        structured["destination_ip"] = structured.get("dst")
        structured["source_port"] = structured.get("sport")
        structured["destination_port"] = structured.get("dport")
        structured["protocol"] = structured.get("proto")
        structured["username"] = structured.get("usrName")
        structured["process_name"] = structured.get("cmd")
        structured["file_path"] = structured.get("filePath")

        # Convert ports
        for port_field in ("source_port", "destination_port"):
            val = structured.get(port_field)
            if val is not None:
                try:
                    structured[port_field] = int(val)
                except (ValueError, TypeError):
                    structured[port_field] = None
                    issues.append(f"invalid_{port_field}: {val}")

        return structured, issues


__all__ = ["LEEFParser"]
