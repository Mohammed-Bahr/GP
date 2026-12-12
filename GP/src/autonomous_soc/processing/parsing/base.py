"""Parsing framework for source-specific event parsers.

Provides a parser base class, result type, and registry. Parsers convert raw
events from specific sources into a structured intermediate form without
assuming a specific dataset format.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


@dataclass
class ParseResult:
    """Result of parsing a raw event.

    ``structured`` contains the parsed fields mapped to a source-agnostic
    intermediate form. ``quality_issues`` lists any problems encountered
    during parsing (invalid timestamps, missing fields, unknown types, etc.).
    ``raw_reference`` preserves the original event identifier for provenance.
    """

    structured: dict[str, Any]
    quality_issues: list[str] = field(default_factory=list)
    raw_reference: str | None = None
    source_timestamp: datetime | None = None
    parse_success: bool = True
    error_message: str | None = None


class SourceParser(Protocol):
    """Protocol for source-specific parsers.

    Implementations must not assume a specific dataset format beyond what the
    source naturally produces.
    """

    source_type: str
    source_name: str

    def parse(self, raw_event: dict[str, Any] | str | bytes) -> ParseResult: ...
    def can_parse(self, source_type: str) -> bool: ...


class BaseSourceParser:
    """Base implementation of SourceParser.

    Subclasses implement ``_extract_fields`` to map source-specific fields to
    the intermediate structured form.
    """

    source_type: str = "unknown"
    source_name: str = "unknown"

    def can_parse(self, source_type: str) -> bool:
        return self.source_type == source_type

    def parse(self, raw_event: dict[str, Any] | str | bytes) -> ParseResult:
        # Normalize input to a dict
        if isinstance(raw_event, bytes):
            try:
                raw_event = raw_event.decode("utf-8")
            except UnicodeDecodeError as exc:
                return ParseResult(
                    structured={},
                    quality_issues=[f"undecodable_bytes: {exc}"],
                    parse_success=False,
                    error_message=str(exc),
                )
        if isinstance(raw_event, str):
            try:
                import json

                raw_event = json.loads(raw_event)
            except (json.JSONDecodeError, ValueError) as exc:
                return ParseResult(
                    structured={"raw_text": raw_event},
                    quality_issues=[f"non_json_payload: {exc}"],
                    parse_success=False,
                    error_message=str(exc),
                    raw_reference=raw_event[:100],
                )

        if not isinstance(raw_event, dict):
            return ParseResult(
                structured={"raw_value": str(raw_event)},
                quality_issues=["non_dict_payload"],
                parse_success=False,
                error_message="payload is not a JSON object",
            )

        raw_reference = (
            raw_event.get("event_id")
            or raw_event.get("id")
            or raw_event.get("_id")
            or raw_event.get("@timestamp")
        )

        try:
            structured, issues = self._extract_fields(raw_event)
        except Exception as exc:  # noqa: BLE001 - parser must not crash pipeline
            return ParseResult(
                structured={},
                quality_issues=[f"parser_exception: {exc}"],
                parse_success=False,
                error_message=str(exc),
                raw_reference=str(raw_reference),
            )

        # Always preserve a reference to the original event
        if "original_event" not in structured:
            structured["original_event"] = raw_event

        return ParseResult(
            structured=structured,
            quality_issues=issues,
            raw_reference=str(raw_reference) if raw_reference else None,
            parse_success=True,
        )

    def _extract_fields(
        self, raw_event: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str]]:
        """Extract and map fields from a source-specific raw event.

        Returns (structured_fields, quality_issues). Must not invent missing
        values; absent fields are simply omitted.
        """
        raise NotImplementedError


class ParserRegistry:
    """Registry of source-specific parsers."""

    def __init__(self) -> None:
        self._parsers: dict[str, SourceParser] = {}

    def register(self, parser: SourceParser) -> None:
        self._parsers[parser.source_type] = parser

    def get(self, source_type: str) -> SourceParser | None:
        return self._parsers.get(source_type)

    def list_types(self) -> list[str]:
        return sorted(self._parsers.keys())

    def parse(self, source_type: str, raw_event: dict[str, Any] | str | bytes) -> ParseResult:
        parser = self.get(source_type)
        if parser is None:
            return ParseResult(
                structured={},
                quality_issues=[f"no_parser_for_source_type: {source_type}"],
                parse_success=False,
                error_message=f"No parser registered for source type: {source_type}",
            )
        return parser.parse(raw_event)


# Global parser registry
parser_registry = ParserRegistry()


def register_parser(parser: SourceParser) -> None:
    """Register a parser in the global registry."""
    parser_registry.register(parser)


def get_parser(source_type: str) -> SourceParser | None:
    """Get a parser for the given source type."""
    return parser_registry.get(source_type)


__all__ = [
    "ParseResult",
    "SourceParser",
    "BaseSourceParser",
    "ParserRegistry",
    "parser_registry",
    "register_parser",
    "get_parser",
]
