"""Evaluation framework for Autonomous SOC platform.

Provides comprehensive evaluation capabilities for Tier 1 triage, Tier 2
investigation, detection engines, and overall system performance.

All metrics require ground-truth data - no metrics are reported without
labeled ground-truth data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EvaluationLevel(str, Enum):
    """Evaluation levels for granularity of metrics."""

    EVENT = "event"  # Individual event-level evaluation
    ALERT = "alert"  # Alert-level evaluation
    INCIDENT = "incident"  # Incident-level investigation evaluation


class MetricCategory(str, Enum):
    """Evaluation metric categories."""

    DETECTION = "detection"
    TRIAGE = "triage"
    INVESTIGATION = "investigation"
    OPERATIONAL = "operational"
    FEEDBACK = "feedback"


@dataclass
class MetricResult:
    """Result of a single evaluation metric."""

    name: str
    value: float
    category: MetricCategory
    level: EvaluationLevel
    description: str
    sample_size: int
    metadata: dict[str, Any] | None = None


@dataclass
class EvaluationResult:
    """Complete evaluation result for a system component."""

    evaluation_id: str
    capability: str  # e.g., "tier1_triage", "tier2_investigation", "detection"
    level: EvaluationLevel
    timestamp: str
    metrics: dict[str, MetricResult]
    ground_truth_count: int
    evaluated_count: int
    coverage_percentage: float


@dataclass
class DatasetSample:
    """A single data sample in a benchmark dataset."""

    sample_id: str
    source: str
    source_type: str
    event_type: str
    ground_truth: dict[str, Any]
    expected_finding: dict[str, Any] | None = None
    expected_severity: str | None = None
    expected_mitre_techniques: list[str] | None = None
    metadata: dict[str, Any] | None = None


@dataclass
class Dataset:
    """Benchmark dataset with ground truth for evaluation."""

    dataset_id: str
    name: str
    description: str
    version: str
    samples: list[DatasetSample]
    created_at: str
    metadata: dict[str, Any] | None = None

    @property
    def sample_count(self) -> int:
        return len(self.samples)


@dataclass
class EvaluationConfiguration:
    """Configuration for an evaluation run."""

    evaluation_id: str
    name: str
    description: str
    dataset_id: str
    capability: str  # detection, triage, investigation
    level: EvaluationLevel
    metrics_to_compute: list[str]
    threshold_config: dict[str, float] | None = None
    metadata: dict[str, Any] | None = None


__all__ = [
    "EvaluationLevel",
    "MetricCategory",
    "MetricResult",
    "EvaluationResult",
    "DatasetSample",
    "Dataset",
    "EvaluationConfiguration",
]

