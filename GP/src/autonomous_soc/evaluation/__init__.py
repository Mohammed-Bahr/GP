"""Evaluation and monitoring package for Autonomous SOC platform.

Provides comprehensive evaluation capabilities including:
- Detection metrics (precision, recall, F1, FP/FN rates, detection latency)
- Tier 1 triage metrics (triage accuracy, alert prioritization, FP handling,
  escalation accuracy, duplicate suppression)
- Tier 2 investigation metrics (investigation accuracy, evidence coverage,
  scope/impact accuracy, timeline reconstruction, MITRE mapping accuracy,
  remediation recommendation quality)
- Operational metrics (MTTD, MTTriage, MTTInvestigate, MTTR, human intervention
  rate, LLM calls per incident, tokens per incident, processing time, model
  failure rate)
- Benchmark dataset management with ground truth
- Report generation for evaluation results

Every metric requires ground-truth data - metrics are not reported without
labeled evaluation data.
"""

from autonomous_soc.evaluation.datasets import Dataset, DatasetLoader, DatasetSample
from autonomous_soc.evaluation.framework import (
    EvaluationConfiguration,
    EvaluationLevel,
    EvaluationResult,
    MetricCategory,
    MetricResult,
)
from autonomous_soc.evaluation.metrics import (
    DetectionMetrics,
    EvaluationEngine,
    InvestigationMetrics,
    MetricResult,
    OperationalMetrics,
    Tier1Metrics,
)

__all__ = [
    # Framework
    "EvaluationLevel",
    "MetricCategory",
    "MetricResult",
    "EvaluationResult",
    "DatasetSample",
    "Dataset",
    "EvaluationConfiguration",
    # Datasets
    "DatasetLoader",
    "Dataset",
    "DatasetSample",
    # Metrics
    "DetectionMetrics",
    "Tier1Metrics",
    "InvestigationMetrics",
    "OperationalMetrics",
    "EvaluationEngine",
]
