"""Normalization framework for mapping parsed events to a unified schema.

Provides field mapping from source-specific parsed fields to the canonical
AlertEvent schema (inspired by ECS/OCSF). Missing values are never invented.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import (
    AlertEvent,
    EventCategory,
    EventOutcome,
    Provenance,
)
from autonomous_soc.core.logging import get_logger
from autonomous_soc.processing.parsing.base import ParseResult

logger = get_logger(__name__)

# Mapping from ECS/OCSF-inspired field names to AlertEvent fields
FIELD_MAP: dict[str, str] = {
    # Event core
    "event.id": "alert_id",
    "event.timestamp": "event_ts",
    "event.category": "category",
    "event.action": "action",
    "event.severity": "severity",
    "event.outcome": "outcome",
    # Source
    "source.type": "source_type",
    "source.name": "source",
    "source.ip": "source_ip",
    # Destination
    "destination.ip": "destination_ip",
    "destination.port": "destination_port",
    # Source network
    "source.port": "source_port",
    "source.protocol": "protocol",
    # Network
    "network.protocol": "protocol",
    "network.source.ip": "source_ip",
    "network.source.port": "source_port",
    "network.destination.ip": "destination_ip",
    "network.destination.port": "destination_port",
    # User / Identity
    "user.name": "username",
    "user.id": "username",
    # Host
    "host.name": "hostname",
    "host.hostname": "hostname",
    # Process
    "process.name": "process_name",
    "process.command_line": "command_line",
    # File
    "file.path": "file_path",
    # Authentication
    "event.auth.status": "authentication_status",
    # Network status
    "network.status": "network_status",
    # Direct mappings for plain field names (parser output)
    "timestamp": "event_ts",
    "category": "category",
    "action": "action",
    "severity": "severity",
    "source_type": "source_type",
    "source_ip": "source_ip",
    "destination_ip": "destination_ip",
    "source_port": "source_port",
    "destination_port": "destination_port",
    "protocol": "protocol",
    "username": "username",
    "hostname": "hostname",
    "process_name": "process_name",
    "command_line": "command_line",
    "file_path": "file_path",
    "authentication_status": "authentication_status",
    "network_status": "network_status",
}


def map_ecs_field(ecs_field: str) -> str | None:
    """Map an ECS/OCSF-inspired field name to an AlertEvent field name."""
    return FIELD_MAP.get(ecs_field)


class NormalizedEvent:
    """Result of normalization.

    Contains the normalized AlertEvent and any quality issues encountered
    during mapping.
    """

    def __init__(
        self,
        alert_event: AlertEvent,
        quality_issues: list[str] | None = None,
        unmapped_fields: dict[str, Any] | None = None,
    ) -> None:
        self.alert_event = alert_event
        self.quality_issues = quality_issues or []
        self.unmapped_fields = unmapped_fields or {}


class Normalizer:
    """Normalizes parsed events into the canonical AlertEvent schema.

    Maps parsed fields using an extensible field map (ECS/OCSF-inspired).
    Missing values are never invented; absent fields remain None.
    """

    def __init__(
        self,
        source: str,
        source_type: str,
        field_map: dict[str, str] | None = None,
        provenance_module_version: str = "0.1.0",
    ) -> None:
        self.source = source
        self.source_type = source_type
        self.field_map = field_map or dict(FIELD_MAP)
        self.provenance_module_version = provenance_module_version
        self._reverse_map = {v: k for k, v in self.field_map.items()}

    def normalize(
        self, parse_result: ParseResult, raw_event_id: str | None = None
    ) -> NormalizedEvent:
        """Normalize a ParseResult into an AlertEvent."""
        structured = parse_result.structured
        quality_issues = list(parse_result.quality_issues)
        unmapped_fields: dict[str, Any] = {}

        # Build AlertEvent field by field, only from mapped values
        alert_fields: dict[str, Any] = {
            "source": self.source,
            "source_type": self.source_type,
            "raw_id": None,
            "provenance": Provenance(
                source=self.source,
                module_version=self.provenance_module_version,
            ),
        }

        # Handle original event reference
        if parse_result.raw_reference:
            alert_fields["raw_id"] = None  # Will be set as UUID if valid
            # Store raw reference in enrichment for traceability
            alert_fields.setdefault("enrichment", {})["original_event_reference"] = (
                parse_result.raw_reference
            )

        # Map each structured field
        for src_field, value in structured.items():
            if value is None or value == "":
                continue

            # Check if this is a known mapped field
            alert_field = self.field_map.get(src_field)
            if alert_field:
                alert_fields[alert_field] = self._coerce_value(alert_field, value)
            else:
                # Unmapped field - preserve in enrichment
                unmapped_fields[src_field] = value
                quality_issues.append(f"unmapped_field: {src_field}")

        # Handle nested dicts (host, user, process, network, file)
        # These are preserved as-is from the structured result
        for nested_key in ("host", "user", "process", "network", "file"):
            if nested_key in structured and isinstance(structured[nested_key], dict):
                alert_fields[nested_key] = structured[nested_key]

        # Parse timestamp if present
        if "event_ts" in alert_fields and isinstance(alert_fields["event_ts"], str):
            try:
                alert_fields["event_ts"] = datetime.fromisoformat(
                    str(alert_fields["event_ts"]).replace("Z", "+00:00")
                )
            except (ValueError, TypeError) as exc:
                quality_issues.append(f"invalid_timestamp: {alert_fields['event_ts']}")
                alert_fields["event_ts"] = datetime.now(UTC)

        # Set raw_id from original_event_reference if it looks like a UUID
        import uuid

        raw_ref = alert_fields.get("enrichment", {}).get("original_event_reference")
        if raw_ref:
            try:
                alert_fields["raw_id"] = uuid.UUID(str(raw_ref))
            except (ValueError, TypeError):
                pass  # Keep raw_id as None

        # Populate category from structured if available
        if "category" not in alert_fields and "category" in structured:
            alert_fields["category"] = structured["category"]

        # Try to map string category to EventCategory enum
        if isinstance(alert_fields.get("category"), str):
            try:
                alert_fields["category"] = EventCategory(alert_fields["category"])
            except ValueError:
                alert_fields["category"] = EventCategory.OTHER
                quality_issues.append(
                    f"unknown_event_category: {alert_fields['category']}"
                )

        # Try to map string outcome to EventOutcome enum
        if isinstance(alert_fields.get("outcome"), str):
            try:
                alert_fields["outcome"] = EventOutcome(alert_fields["outcome"])
            except ValueError:
                alert_fields["outcome"] = EventOutcome.UNKNOWN
                quality_issues.append(
                    f"unknown_event_outcome: {alert_fields['outcome']}"
                )

        alert_event = AlertEvent(**alert_fields)

        return NormalizedEvent(
            alert_event=alert_event,
            quality_issues=quality_issues,
            unmapped_fields=unmapped_fields,
        )

    @staticmethod
    def _coerce_value(field_name: str, value: Any) -> Any:
        """Coerce a parsed value to the appropriate type for the AlertEvent field."""
        if field_name in ("source_port", "destination_port"):
            if value is not None:
                try:
                    return int(value)
                except (ValueError, TypeError):
                    return None
        return value

    def add_field_mapping(self, ecs_field: str, alert_field: str) -> None:
        """Add or override a field mapping at runtime."""
        self.field_map[ecs_field] = alert_field
        self._reverse_map = {v: k for k, v in self.field_map.items()}

    def get_mapping(self, ecs_field: str) -> str | None:
        """Get the AlertEvent field for an ECS/OCSF field name."""
        return self.field_map.get(ecs_field)


__all__ = [
    "FIELD_MAP",
    "NormalizedEvent",
    "Normalizer",
    "map_ecs_field",
]
