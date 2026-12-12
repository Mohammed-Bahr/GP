"""CEF (ArcSight Common Event Format) parser."""

from __future__ import annotations

import re
from typing import Any

from autonomous_soc.processing.parsing.base import BaseSourceParser, ParseResult

# CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|extension
_CEF_RE = re.compile(
    r"^CEF:(?P<cef_version>[^|]*)\|"
    r"(?P<device_vendor>[^|]*)\|"
    r"(?P<device_product>[^|]*)\|"
    r"(?P<device_version>[^|]*)\|"
    r"(?P<signature_id>[^|]*)\|"
    r"(?P<name>[^|]*)\|"
    r"(?P<severity>[^|]*)\|"
    r"(?P<extension>.*)$"
)

# Actually simpler: split on whitespace, then split each on first unescaped '='
_CEV_SIMPLE_RE = re.compile(r"(\w+)=((?:[^=\s\\]|\\.)+)")


class CEFParser(BaseSourceParser):
    """CEF (Common Event Format) parser."""

    source_type = "cef"
    source_name = "cef-parser"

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

        match = _CEF_RE.match(message.strip())
        if not match:
            issues.append("unmatched_cef_format")
            structured["raw_message"] = message
            return structured, issues

        groups = match.groupdict()
        structured["cef_version"] = groups["cef_version"]
        structured["device_vendor"] = groups["device_vendor"]
        structured["device_product"] = groups["device_product"]
        structured["device_version"] = groups["device_version"]
        structured["signature_id"] = groups["signature_id"]
        structured["name"] = groups["name"]
        structured["severity"] = groups["severity"]

        # Parse extension key=value pairs
        extension = groups["extension"]
        kv_pairs: dict[str, str] = {}
        for m in _CEV_SIMPLE_RE.finditer(extension):
            key = m.group(1)
            value = m.group(2)
            # Unescape
            value = value.replace("\\=", "=").replace("\\ ", " ")
            kv_pairs[key] = value

        structured["extension"] = kv_pairs

        # Map common CEF fields to structured form
        structured["source_ip"] = kv_pairs.get("src") or kv_pairs.get("sourceAddress")
        structured["destination_ip"] = kv_pairs.get("dst") or kv_pairs.get("destinationAddress")
        structured["source_port"] = kv_pairs.get("spt")
        structured["destination_port"] = kv_pairs.get("dpt")
        structured["protocol"] = kv_pairs.get("proto")
        structured["username"] = kv_pairs.get("suser") or kv_pairs.get("sourceUserName")
        structured["process_name"] = kv_pairs.get("processName")
        structured["file_path"] = kv_pairs.get("filePath")

        # Convert ports to int where possible
        for port_field in ("source_port", "destination_port"):
            val = structured.get(port_field)
            if val is not None:
                try:
                    structured[port_field] = int(val)
                except (ValueError, TypeError):
                    structured[port_field] = None
                    issues.append(f"invalid_{port_field}: {val}")

        return structured, issues


__all__ = ["CEFParser"]
