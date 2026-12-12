"""Tests for the evaluation framework (ARCHIVE: evaluation metrics, datasets, framework)."""

from __future__ import annotations

import pytest

from autonomous_soc.evaluation.datasets import Dataset, DatasetSample, DatasetLoader
from autonomous_soc.evaluation.framework import (
    EvaluationLevel,
    MetricCategory,
)
from autonomous_soc.evaluation.metrics import (
    DetectionMetrics,
    EvaluationEngine,
    InvestigationMetrics,
    MetricResult,
    OperationalMetrics,
    Tier1Metrics,
)


# ---------------------------------------------------------------------------
# DetectionMetrics tests
# ---------------------------------------------------------------------------
def test_detection_metrics_perfect():
    """Test detection metrics with perfect scores."""
    metrics = DetectionMetrics(
        true_positives=100,
        false_positives=0,
        false_negatives=0,
        true_negatives=1000,
        detection_latencies=[0.5, 1.0, 1.5],
    )

    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1_score == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.false_negative_rate == 0.0
    assert metrics.accuracy == 1.0
    assert metrics.average_detection_latency_seconds == 1.0


def test_detection_metrics_zero_values():
    """Test detection metrics with all zeros."""
    metrics = DetectionMetrics()
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1_score == 0.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.false_negative_rate == 0.0
    assert metrics.accuracy == 0.0


def test_detection_metrics_mixed():
    """Test detection metrics with mixed results."""
    metrics = DetectionMetrics(
        true_positives=80,
        false_positives=20,
        false_negatives=10,
        true_negatives=900,
    )

    assert metrics.precision == 80 / (80 + 20)  # 0.8
    assert metrics.recall == 80 / (80 + 10)  # ~0.889
    assert metrics.false_positive_rate == 20 / (20 + 900)  # ~0.022
    assert metrics.false_negative_rate == 10 / (10 + 80)  # ~0.111
    assert 0.0 <= metrics.f1_score <= 1.0


# ---------------------------------------------------------------------------
# Tier1Metrics tests
# ---------------------------------------------------------------------------
def test_triage_metrics_all_correct():
    """Test triage metrics with all correct decisions."""
    metrics = Tier1Metrics(
        total_alerts=100,
        correct_triages=100,
        correct_priorities=100,
        correct_fp_handling=10,
        total_fps=10,
        correct_escalations=5,
        total_escalations=5,
        duplicate_alerts=20,
        duplicate_suppressed=20,
    )

    assert metrics.triage_accuracy == 1.0
    assert metrics.alert_prioritization_accuracy == 1.0
    assert metrics.false_positive_handling_accuracy == 1.0
    assert metrics.escalation_accuracy == 1.0
    assert metrics.duplicate_suppression_accuracy == 1.0


def test_triage_metrics_partial():
    """Test triage metrics with partial accuracy."""
    metrics = Tier1Metrics(
        total_alerts=100,
        correct_triages=80,
        correct_priorities=70,
        correct_fp_handling=5,
        total_fps=10,
        correct_escalations=3,
        total_escalations=5,
        duplicate_alerts=20,
        duplicate_suppressed=15,
    )

    assert metrics.triage_accuracy == 0.8
    assert metrics.alert_prioritization_accuracy == 0.7
    assert metrics.false_positive_handling_accuracy == 0.5
    assert metrics.escalation_accuracy == 0.6
    assert metrics.duplicate_suppression_accuracy == 0.75


# ---------------------------------------------------------------------------
# InvestigationMetrics tests
# ---------------------------------------------------------------------------
def test_investigation_metrics_all_correct():
    """Test investigation metrics with all correct."""
    metrics = InvestigationMetrics(
        total_incidents=100,
        correct_investigations=90,
        correct_scope_estimates=45,
        total_incidents_with_scope=50,
        correct_timeline_reconstructions=45,
        total_timelines=50,
        correct_mitre_matches=40,
        total_mitre_matches=50,
        correct_remediation_recommendations=30,
        total_remediation_recommendations=40,
        total_evidence_items=100,
        evidence_linked_to_findings=90,
    )

    assert metrics.investigation_accuracy == 0.9
    assert metrics.scope_accuracy == 0.9
    assert metrics.timeline_reconstruction_accuracy == 0.9
    assert metrics.mitre_mapping_accuracy == 0.8
    assert metrics.remediation_recommendation_quality == 0.75
    assert metrics.evidence_coverage_rate == 0.9


def test_investigation_metrics_zero():
    """Test investigation metrics with zero values."""
    metrics = InvestigationMetrics()
    assert metrics.investigation_accuracy == 0.0
    assert metrics.scope_accuracy == 0.0
    assert metrics.timeline_reconstruction_accuracy == 0.0
    assert metrics.mitre_mapping_accuracy == 0.0
    assert metrics.remediation_recommendation_quality == 0.0
    assert metrics.evidence_coverage_rate == 0.0


# ---------------------------------------------------------------------------
# OperationalMetrics tests
# ---------------------------------------------------------------------------
def test_operational_metrics_all():
    """Test operational metrics calculation."""
    metrics = OperationalMetrics(
        detection_times=[1.0, 2.0, 3.0],
        triage_times=[5.0, 10.0, 15.0],
        investigation_times=[60.0, 120.0, 180.0],
        response_times=[30.0, 60.0],
        total_incidents=3,
        total_llm_calls=100,
        total_tokens=50000,
        total_processing_time_seconds=600.0,
        total_model_failures=1,
        total_model_calls=100,
    )

    assert metrics.mean_time_to_detect_seconds == 2.0
    assert metrics.mean_time_to_triage_seconds == 10.0
    assert metrics.mean_time_to_investigate_seconds == 120.0
    assert metrics.mean_time_to_respond_seconds == 45.0
    assert metrics.llm_calls_per_incident == 100 / 3
    assert metrics.tokens_per_incident == 50000 / 3


def test_operational_metrics_empty():
    """Test operational metrics with no data."""
    metrics = OperationalMetrics()
    assert metrics.mean_time_to_detect_seconds == 0.0
    assert metrics.mean_time_to_triage_seconds == 0.0
    assert metrics.mean_time_to_investigate_seconds == 0.0
    assert metrics.mean_time_to_respond_seconds == 0.0
    assert metrics.llm_calls_per_incident == 0.0
    assert metrics.tokens_per_incident == 0.0
    assert metrics.model_failure_rate == 0.0


# ---------------------------------------------------------------------------
# EvaluationEngine tests
# ---------------------------------------------------------------------------
def test_evaluation_engine_detection():
    """Test detection evaluation through engine."""
    engine = EvaluationEngine()
    metrics = engine.evaluate_detection(
        true_positives=90,
        false_positives=5,
        false_negatives=5,
        true_negatives=900,
        detection_latencies=[1.0, 2.0, 3.0],
    )

    assert metrics.precision == 90 / (90 + 5)
    assert metrics.recall == 90 / (90 + 5)
    assert metrics.f1_score > 0
    assert metrics.detection_latencies == [1.0, 2.0, 3.0]


def test_evaluation_engine_triage():
    """Test triage evaluation through engine."""
    engine = EvaluationEngine()
    metrics = engine.evaluate_triage(
        total_alerts=100,
        correct_triages=90,
        correct_priorities=85,
        correct_fp_handling=8,
        total_fps=10,
        correct_escalations=4,
        total_escalations=5,
        duplicate_alerts=20,
        duplicate_suppressed=18,
    )

    assert metrics.triage_accuracy == 0.9
    assert metrics.alert_prioritization_accuracy == 0.85
    assert metrics.false_positive_handling_accuracy == 0.8
    assert metrics.escalation_accuracy == 0.8
    assert metrics.duplicate_suppression_accuracy == 0.9


def test_evaluation_engine_investigation():
    """Test investigation evaluation through engine."""
    engine = EvaluationEngine()
    metrics = engine.evaluate_investigation(
        total_incidents=100,
        correct_investigations=85,
        correct_scope_estimates=40,
        total_incidents_with_scope=50,
        correct_timeline_reconstructions=45,
        total_timelines=50,
        correct_mitre_matches=40,
        total_mitre_matches=50,
        correct_remediation_recommendations=30,
        total_remediation_recommendations=40,
        total_evidence_items=100,
        evidence_linked_to_findings=90,
    )

    assert metrics.investigation_accuracy == 0.85
    assert metrics.scope_accuracy == 0.8
    assert metrics.timeline_reconstruction_accuracy == 0.9
    assert metrics.mitre_mapping_accuracy == 0.8
    assert metrics.remediation_recommendation_quality == 0.75
    assert metrics.evidence_coverage_rate == 0.9


def test_evaluation_engine_operational():
    """Test operational evaluation through engine."""
    engine = EvaluationEngine()
    metrics = engine.evaluate_operational(
        detection_times=[1.0, 2.0, 3.0],
        triage_times=[5.0, 10.0],
        investigation_times=[60.0, 120.0],
        response_times=[30.0],
        total_incidents=3,
        total_llm_calls=100,
        total_tokens=50000,
        total_processing_time_seconds=600.0,
        total_model_failures=1,
        total_model_calls=100,
    )

    assert metrics.mean_time_to_detect_seconds == 2.0
    assert metrics.mean_time_to_triage_seconds == 7.5
    assert metrics.mean_time_to_investigate_seconds == 90.0
    assert metrics.mean_time_to_respond_seconds == 30.0
    assert metrics.llm_calls_per_incident == 100 / 3
    assert metrics.tokens_per_incident == 50000 / 3


def test_evaluation_engine_all_metrics():
    """Test getting all metrics from engine."""
    engine = EvaluationEngine()
    engine.evaluate_detection(
        true_positives=90,
        false_positives=5,
        false_negatives=5,
        true_negatives=900,
    )
    metrics = engine.get_all_metrics()
    assert "detection" in metrics
    assert metrics["detection"]["precision"] == 90 / (90 + 5)


# ---------------------------------------------------------------------------
# Dataset loader tests
# ---------------------------------------------------------------------------
def test_dataset_loader_empty():
    """Test dataset loader with no datasets."""
    loader = EvaluationEngine.__new__(EvaluationEngine)
    # Just test that DatasetLoader can be instantiated
    from autonomous_soc.evaluation.datasets import DatasetLoader

    loader = DatasetLoader(datasets_dir="/nonexistent/path")
    assert loader is not None
    assert len(loader.list_datasets()) == 0
    assert loader.get_dataset_count() == 0


# ---------------------------------------------------------------------------
# Dataset sample creation
# ---------------------------------------------------------------------------
def test_dataset_sample_creation():
    """Test dataset sample creation."""
    sample = DatasetSample(
        sample_id="sample-1",
        source="test_source",
        source_type="json",
        event_type="authentication",
        ground_truth={"is_malicious": True, "technique": "T1078"},
        expected_finding={
            "finding_type": "suspicious_authentication",
            "severity": "high",
            "confidence": 0.9,
        },
        expected_severity="high",
        expected_mitre_techniques=["T1078"],
    )
    assert sample.sample_id == "sample-1"
    assert sample.source_type == "json"
    assert sample.event_type == "authentication"
    assert sample.expected_severity == "high"
    assert "T1078" in sample.expected_mitre_techniques


# ---------------------------------------------------------------------------
# Dataset creation
# ---------------------------------------------------------------------------
def test_dataset_creation():
    """Test dataset creation."""
    sample = DatasetSample(
        sample_id="sample-1",
        source="test_source",
        source_type="json",
        event_type="authentication",
        ground_truth={"is_malicious": True},
    )
    dataset = Dataset(
        dataset_id="ds-1",
        name="Test Dataset",
        description="Test dataset for evaluation",
        samples=[sample],
        version="1.0",
    )
    assert dataset.dataset_id == "ds-1"
    assert dataset.name == "Test Dataset"
    assert dataset.sample_count == 1


# ---------------------------------------------------------------------------
# EvaluationEngine with dataset
# ---------------------------------------------------------------------------
def test_evaluation_engine_evaluate_detection_full():
    """Test full detection evaluation workflow."""
    engine = EvaluationEngine()
    metrics = engine.evaluate_detection(
        true_positives=85,
        false_positives=10,
        false_negatives=5,
        true_negatives=900,
        detection_latencies=[0.5, 1.0, 1.5, 2.0, 3.0],
    )

    assert metrics.precision == 85 / (85 + 10)
    assert metrics.recall == 85 / (85 + 5)
    assert metrics.false_positive_rate == 10 / (10 + 900)
    assert metrics.false_negative_rate == 5 / (5 + 85)
    assert metrics.average_detection_latency_seconds == sum(
        [0.5, 1.0, 1.5, 2.0, 3.0]
    ) / 5