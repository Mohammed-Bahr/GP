"""Event processing pipeline.

Wires together parsing, normalization, data quality tracking, and privacy
protection. Raw events from any source are converted into normalized,
quality-tracked alert events, with a separate sanitized context for LLM use.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, RawEvent
from autonomous_soc.processing.normalization.schema import (
    NormalizedEvent,
    Normalizer,
)
from autonomous_soc.processing.parsing.base import ParseResult
from autonomous_soc.processing.privacy.base import PrivacyScope
from autonomous_soc.processing.privacy.context import SanitizedContextBuilder
from autonomous_soc.processing.quality.tracker import DataQualityTracker

logger = get_logger(__name__)


class ProcessingPipeline:
    """End-to-end event processing pipeline.

    Stages:
      1. Parse - source-specific parsing of raw events
      2. Normalize - map to unified AlertEvent schema (ECS/OCSF-inspired)
      3. Quality - track data quality issues and source reliability
      4. Privacy - pseudonymize/redact for LLM-safe context
    """

    def __init__(
        self,
        source: str,
        source_type: str,
        normalizer: Normalizer | None = None,
        quality_tracker: DataQualityTracker | None = None,
        privacy_scope: PrivacyScope = PrivacyScope.EXTERNAL_MODEL,
        hmac_key: str | None = None,
    ) -> None:
        self.source = source
        self.source_type = source_type
        self.normalizer = normalizer or Normalizer(
            source=source, source_type=source_type
        )
        self.quality_tracker = quality_tracker or DataQualityTracker()
        self.privacy_scope = privacy_scope
        self._hmac_key = hmac_key

    def process(self, raw_event: RawEvent) -> tuple[AlertEvent | None, SanitizedContextBuilder | None]:
        """Process a single RawEvent through the full pipeline.

        Returns:
            (normalized_alert_event, privacy_builder) or (None, None) if
            the event should be dropped (e.g., unparseable).
        """
        # Stage 1: Parse
        from autonomous_soc.processing.parsing.base import parser_registry

        parse_result = parser_registry.parse(self.source_type, raw_event.raw_event or {})

        if not parse_result.parse_success:
            self.quality_tracker.record_event(
                event_id=str(raw_event.raw_id),
                source_type=self.source_type,
                source_name=raw_event.source_name,
                is_valid=False,
                quality_issues=parse_result.quality_issues,
            )
            logger.warning(
                "Parse failed",
                extra={
                    "raw_id": str(raw_event.raw_id),
                    "source_type": self.source_type,
                    "issues": parse_result.quality_issues,
                },
            )
            return None, None

        # Stage 2: Normalize
        normalized = self.normalizer.normalize(parse_result, raw_event_id=str(raw_event.raw_id))

        # Stage 3: Quality tracking
        is_valid = (
            len([i for i in normalized.quality_issues if "error" in i.lower()]) == 0
        )
        self.quality_tracker.record_event(
            event_id=str(normalized.alert_event.alert_id),
            source_type=self.source_type,
            source_name=raw_event.source_name,
            is_valid=is_valid,
            quality_issues=normalized.quality_issues,
        )

        # Also record parse-quality issues
        for issue in parse_result.quality_issues:
            self.quality_tracker.record_issue(
                issue_type=__import__(
                    "autonomous_soc.processing.quality.tracker",
                    fromlist=["QualityIssueType"],
                ).QualityIssueType.PARSING_ERROR,
                message=issue,
                source_type=self.source_type,
                source_name=raw_event.source_name,
            )

        # Stage 4: Privacy - build sanitized context builder
        privacy_builder = SanitizedContextBuilder(
            scope=self.privacy_scope,
            hmac_key=self._hmac_key,
        )

        # Convert AlertEvent to dict for sanitization
        event_dict = normalized.alert_event.model_dump()

        # Build sanitized context (single event)
        privacy_builder.build_context([event_dict], scope=self.privacy_scope)

        logger.info(
            "Event processed",
            extra={
                "alert_id": str(normalized.alert_event.alert_id),
                "source_type": self.source_type,
                "quality_issues": normalized.quality_issues,
                "privacy_scope": self.privacy_scope.value,
            },
        )

        return normalized.alert_event, privacy_builder

    def process_batch(
        self, raw_events: list[RawEvent]
    ) -> tuple[list[AlertEvent], SanitizedContextBuilder]:
        """Process a batch of raw events.

        Returns:
            (list of normalized alert events, privacy builder with all events sanitized)
        """
        alert_events: list[AlertEvent] = []
        privacy_builder = SanitizedContextBuilder(
            scope=self.privacy_scope,
            hmac_key=self._hmac_key,
        )

        event_dicts = []
        for raw_event in raw_events:
            alert_event, _ = self.process(raw_event)
            if alert_event is not None:
                alert_events.append(alert_event)
                event_dicts.append(alert_event.model_dump())

        # Build combined sanitized context for all events
        privacy_builder.build_context(event_dicts, scope=self.privacy_scope)

        return alert_events, privacy_builder

    def get_quality_report(self) -> dict:
        """Get the current data quality report."""
        return self.quality_tracker.get_report().to_dict()


__all__ = ["ProcessingPipeline"]
