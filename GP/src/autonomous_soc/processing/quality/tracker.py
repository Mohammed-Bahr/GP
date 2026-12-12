"""Data quality tracking for event processing.

Tracks quality issues encountered during parsing, normalization, and enrichment,
including invalid timestamps, missing fields, parsing errors, unknown event types,
duplicate events, untrusted/malformed input, and source reliability scores.
"""

import dataclasses
from enum import Enum
from typing import Any


def _default_detected_at():
    import datetime

    return datetime.datetime.now(datetime.timezone.utc)


class QualityIssueType(str, Enum):
    INVALID_TIMESTAMP = "invalid_timestamp"
    MISSING_FIELD = "missing_field"
    PARSING_ERROR = "parsing_error"
    UNKNOWN_EVENT_TYPE = "unknown_event_type"
    DUPLICATE_EVENT = "duplicate_event"
    UNTRUSTED_INPUT = "untrusted_input"
    MALFORMED_INPUT = "malformed_input"
    SOURCE_UNRELIABLE = "source_unreliable"


class SourceReliability(str, Enum):
    TRUSTED = "trusted"
    RELIABLE = "reliable"
    UNRELIABLE = "unreliable"
    UNKNOWN = "unknown"


@dataclasses.dataclass
class QualityIssue:
    """A single data quality issue detected during processing."""

    issue_type: QualityIssueType
    field: str | None = None
    message: str = ""
    severity: str = "warning"  # info, warning, error, critical
    source_type: str | None = None
    source_name: str | None = None
    detected_at: Any = dataclasses.field(default_factory=_default_detected_at)
    details: dict = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class QualityReport:
    """Aggregated quality report for a batch of events."""

    total_events: int = 0
    valid_events: int = 0
    invalid_events: int = 0
    issues: list[QualityIssue] = dataclasses.field(default_factory=list)
    source_reliability: dict[str, SourceReliability] = dataclasses.field(default_factory=dict)
    duplicate_count: int = 0
    parse_error_count: int = 0

    @property
    def validity_ratio(self) -> float:
        if self.total_events == 0:
            return 1.0
        return self.valid_events / self.total_events

    @property
    def issue_counts_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for issue in self.issues:
            counts[issue.issue_type.value] = counts.get(issue.issue_type.value, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "total_events": self.total_events,
            "valid_events": self.valid_events,
            "invalid_events": self.invalid_events,
            "validity_ratio": self.validity_ratio,
            "issue_counts_by_type": self.issue_counts_by_type,
            "duplicate_count": self.duplicate_count,
            "parse_error_count": self.parse_error_count,
            "source_reliability": {
                k: v.value for k, v in self.source_reliability.items()
            },
        }


class DataQualityTracker:
    """Tracks data quality issues and source reliability across events."""

    def __init__(self) -> None:
        self._issues: list[QualityIssue] = []
        self._seen_event_ids: set[str] = set()
        self._source_stats: dict[str, dict] = {}
        self._source_reliability: dict[str, SourceReliability] = {}

    def record_issue(
        self,
        issue_type: QualityIssueType,
        message: str,
        field: str | None = None,
        severity: str = "warning",
        source_type: str | None = None,
        source_name: str | None = None,
        details: dict | None = None,
    ) -> None:
        issue = QualityIssue(
            issue_type=issue_type,
            field=field,
            message=message,
            severity=severity,
            source_type=source_type,
            source_name=source_name,
            details=details or {},
        )
        self._issues.append(issue)

    def record_event(
        self,
        event_id: str | None,
        source_type: str,
        source_name: str,
        is_valid: bool,
        quality_issues: list[str] | None = None,
    ) -> None:
        """Record a processed event for quality tracking."""
        if event_id:
            if event_id in self._seen_event_ids:
                self.record_issue(
                    QualityIssueType.DUPLICATE_EVENT,
                    f"Duplicate event detected: {event_id}",
                    source_type=source_type,
                    source_name=source_name,
                    severity="warning",
                )
            else:
                self._seen_event_ids.add(event_id)

        # Track source stats
        if source_type not in self._source_stats:
            self._source_stats[source_type] = {
                "total": 0,
                "valid": 0,
                "invalid": 0,
                "parse_errors": 0,
                "sources": set(),
            }
        stats = self._source_stats[source_type]
        stats["total"] += 1
        stats["sources"].add(source_name)
        if is_valid:
            stats["valid"] += 1
        else:
            stats["invalid"] += 1

        if quality_issues:
            for issue in quality_issues:
                if "parsing" in issue.lower() or "parse" in issue.lower():
                    stats["parse_errors"] += 1
                    self.record_issue(
                        QualityIssueType.PARSING_ERROR,
                        issue,
                        source_type=source_type,
                        source_name=source_name,
                    )
                elif "duplicate" in issue.lower():
                    self.record_issue(
                        QualityIssueType.DUPLICATE_EVENT,
                        issue,
                        source_type=source_type,
                        source_name=source_name,
                    )
                elif "invalid_timestamp" in issue.lower():
                    self.record_issue(
                        QualityIssueType.INVALID_TIMESTAMP,
                        issue,
                        source_type=source_type,
                        source_name=source_name,
                    )
                elif "unknown_event_category" in issue.lower():
                    self.record_issue(
                        QualityIssueType.UNKNOWN_EVENT_TYPE,
                        issue,
                        source_type=source_type,
                        source_name=source_name,
                    )
                elif "untrusted" in issue.lower() or "malformed" in issue.lower():
                    self.record_issue(
                        QualityIssueType.UNTRUSTED_INPUT,
                        issue,
                        source_type=source_type,
                        source_name=source_name,
                        severity="error",
                    )

    def set_source_reliability(
        self, source_type: str, reliability: SourceReliability
    ) -> None:
        """Manually set the reliability score for a source type."""
        self._source_reliability[source_type] = reliability

    def compute_source_reliability(self, source_type: str) -> SourceReliability:
        """Compute reliability from observed stats, or return manually set value."""
        if source_type in self._source_reliability:
            return self._source_reliability[source_type]

        stats = self._source_stats.get(source_type)
        if not stats or stats["total"] == 0:
            return SourceReliability.UNKNOWN

        valid_ratio = stats["valid"] / stats["total"]
        if valid_ratio >= 0.95:
            return SourceReliability.TRUSTED
        if valid_ratio >= 0.80:
            return SourceReliability.RELIABLE
        return SourceReliability.UNRELIABLE

    def get_report(self) -> QualityReport:
        """Generate an aggregated quality report."""
        total = sum(s["total"] for s in self._source_stats.values())
        valid = sum(s["valid"] for s in self._source_stats.values())
        invalid = sum(s["invalid"] for s in self._source_stats.values())
        parse_errors = sum(s["parse_errors"] for s in self._source_stats.values())
        duplicates = sum(
            1
            for i in self._issues
            if i.issue_type == QualityIssueType.DUPLICATE_EVENT
        )

        reliability: dict[str, SourceReliability] = {}
        for source_type in self._source_stats:
            reliability[source_type] = self.compute_source_reliability(source_type)
        reliability.update(self._source_reliability)

        return QualityReport(
            total_events=total,
            valid_events=valid,
            invalid_events=invalid,
            issues=list(self._issues),
            source_reliability=reliability,
            duplicate_count=duplicates,
            parse_error_count=parse_errors,
        )

    def reset(self) -> None:
        """Reset all tracking state."""
        self._issues.clear()
        self._seen_event_ids.clear()
        self._source_stats.clear()
        self._source_reliability.clear()


__all__ = [
    "QualityIssue",
    "QualityIssueType",
    "QualityReport",
    "SourceReliability",
    "DataQualityTracker",
]
