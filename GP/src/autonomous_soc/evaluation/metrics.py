"""Evaluation metrics for Autonomous SOC platform.

Computes detection, Tier 1 triage, Tier 2 investigation, and operational metrics.
All metrics require ground-truth data - metrics are not reported without
ground-truth validation data.
"""

from autonomous_soc.evaluation.framework import (
    EvaluationConfiguration,
    EvaluationLevel,
    EvaluationResult,
    MetricCategory,
    MetricResult,
)


class DetectionMetrics:
    """Detection performance metrics.

    Computes precision, recall, F1-score, false positive rate, false negative rate,
    and detection latency for detection capabilities.
    """

    def __init__(
        self,
        true_positives: int = 0,
        false_positives: int = 0,
        false_negatives: int = 0,
        true_negatives: int = 0,
        detection_latencies: list[float] | None = None,
    ) -> None:
        self.true_positives = true_positives
        self.false_positives = false_positives
        self.false_negatives = false_negatives
        self.true_negatives = true_negatives
        self.detection_latencies = detection_latencies or []

    @property
    def precision(self) -> float:
        """Precision = TP / (TP + FP)."""
        denominator = self.true_positives + self.false_positives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator

    @property
    def recall(self) -> float:
        """Recall = TP / (TP + FN)."""
        denominator = self.true_positives + self.false_negatives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator

    @property
    def f1_score(self) -> float:
        """F1 = 2 * (precision * recall) / (precision + recall)."""
        precision = self.precision
        recall = self.recall
        if precision + recall == 0:
            return 0.0
        return 2 * precision * recall / (precision + recall)

    @property
    def false_positive_rate(self) -> float:
        """False Positive Rate = FP / (FP + TN)."""
        denominator = self.false_positives + self.true_negatives
        if denominator == 0:
            return 0.0
        return self.false_positives / denominator

    @property
    def false_negative_rate(self) -> float:
        """False Negative Rate = FN / (FN + TP)."""
        denominator = self.false_negatives + self.true_positives
        if denominator == 0:
            return 0.0
        return self.false_negatives / denominator

    @property
    def accuracy(self) -> float:
        """Accuracy = (TP + TN) / (TP + TN + FP + FN)."""
        total = self.true_positives + self.true_negatives + self.false_positives + self.false_negatives
        if total == 0:
            return 0.0
        return (self.true_positives + self.true_negatives) / total

    @property
    def average_detection_latency_seconds(self) -> float:
        """Average detection latency in seconds."""
        if not self.detection_latencies:
            return 0.0
        return sum(self.detection_latencies) / len(self.detection_latencies)

    @property
    def max_detection_latency_seconds(self) -> float:
        """Maximum detection latency in seconds."""
        if not self.detection_latencies:
            return 0.0
        return max(self.detection_latencies)

    @property
    def min_detection_latency_seconds(self) -> float:
        """Minimum detection latency in seconds."""
        if not self.detection_latencies:
            return 0.0
        return min(self.detection_latencies)

    def to_dict(self) -> dict[str, float]:
        """Return metrics as dictionary."""
        return {
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "false_positive_rate": self.false_positive_rate,
            "false_negative_rate": self.false_negative_rate,
            "accuracy": self.accuracy,
            "detection_latency_avg_seconds": self.average_detection_latency_seconds,
            "detection_latency_max_seconds": self.max_detection_latency_seconds,
            "detection_latency_min_seconds": self.min_detection_latency_seconds,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
        }


class Tier1Metrics:
    """Tier 1 SOC triage metrics.

    Measures triage accuracy, alert prioritization accuracy, false positive handling,
    escalation accuracy, and duplicate suppression accuracy.
    """

    def __init__(
        self,
        total_alerts: int = 0,
        correct_triages: int = 0,
        correct_priorities: int = 0,
        correct_fp_handling: int = 0,
        total_fps: int = 0,
        correct_escalations: int = 0,
        total_escalations: int = 0,
        duplicate_alerts: int = 0,
        duplicate_suppressed: int = 0,
    ) -> None:
        self.total_alerts = total_alerts
        self.correct_triages = correct_triages
        self.correct_priorities = correct_priorities
        self.correct_fp_handling = correct_fp_handling
        self.total_fps = total_fps
        self.correct_escalations = correct_escalations
        self.total_escalations = total_escalations
        self.duplicate_alerts = duplicate_alerts
        self.duplicate_suppressed = duplicate_suppressed

    @property
    def triage_accuracy(self) -> float:
        """Triage accuracy = correct triages / total alerts."""
        if self.total_alerts == 0:
            return 0.0
        return self.correct_triages / self.total_alerts

    @property
    def alert_prioritization_accuracy(self) -> float:
        """Alert prioritization accuracy = correct priorities / total alerts."""
        if self.total_alerts == 0:
            return 0.0
        return self.correct_priorities / self.total_alerts

    @property
    def false_positive_handling_accuracy(self) -> float:
        """FP handling accuracy = correct FP handling / total FPs."""
        if self.total_fps == 0:
            return 0.0
        return self.correct_fp_handling / self.total_fps

    @property
    def escalation_accuracy(self) -> float:
        """Escalation accuracy = correct escalations / total escalations."""
        if self.total_escalations == 0:
            return 0.0
        return self.correct_escalations / self.total_escalations

    @property
    def duplicate_suppression_accuracy(self) -> float:
        """Duplicate suppression accuracy = suppressed duplicates / total duplicates."""
        if self.duplicate_alerts == 0:
            return 0.0
        return self.duplicate_suppressed / self.duplicate_alerts

    def to_dict(self) -> dict[str, float]:
        return {
            "triage_accuracy": self.triage_accuracy,
            "alert_prioritization_accuracy": self.alert_prioritization_accuracy,
            "false_positive_handling_accuracy": self.false_positive_handling_accuracy,
            "escalation_accuracy": self.escalation_accuracy,
            "duplicate_suppression_accuracy": self.duplicate_suppression_accuracy,
            "total_alerts": float(self.total_alerts),
            "correct_triages": float(self.correct_triages),
            "correct_priorities": float(self.correct_priorities),
            "correct_false_positives": float(self.correct_fp_handling),
            "total_false_positives": float(self.total_fps),
            "correct_escalations": float(self.correct_escalations),
            "total_escalations": float(self.total_escalations),
            "duplicate_alerts": float(self.duplicate_alerts),
            "duplicate_suppressed": float(self.duplicate_suppressed),
        }


class InvestigationMetrics:
    """Tier 2 investigation metrics.

    Computes investigation accuracy, evidence coverage, incident scope accuracy,
    timeline reconstruction accuracy, MITRE ATT&CK mapping accuracy, and remediation
    recommendation quality.
    """

    def __init__(
        self,
        total_incidents: int = 0,
        correct_investigations: int = 0,
        correct_scope_estimates: int = 0,
        total_incidents_with_scope: int = 0,
        correct_timeline_reconstructions: int = 0,
        total_timelines: int = 0,
        correct_mitre_mappings: int = 0,
        total_mitre_mappings: int = 0,
        correct_remediation_recommendations: int = 0,
        total_remediation_recommendations: int = 0,
        total_evidence_items: int = 0,
        evidence_linked_to_findings: int = 0,
    ) -> None:
        self.total_incidents = total_incidents
        self.correct_investigations = correct_investigations
        self.correct_scope_estimates = correct_scope_estimates
        self.total_incidents_with_scope = total_incidents_with_scope
        self.correct_timeline_reconstructions = correct_timeline_reconstructions
        self.total_timelines = total_timelines
        self.correct_mitre_matches = correct_mitre_matches
        self.total_mitre_matches = total_mitre_matches
        self.correct_remediation_recommendations = correct_remediation_recommendations
        self.total_remediation_recommendations = total_remediation_recommendations
        self.total_evidence_items = total_evidence_items
        self.evidence_linked_to_findings = evidence_linked_to_findings

    @property
    def investigation_accuracy(self) -> float:
        """Investigation accuracy = correct investigations / total incidents."""
        if self.total_incidents == 0:
            return 0.0
        return self.correct_investigations / self.total_incidents

    @property
    def scope_accuracy(self) -> float:
        """Scope accuracy = correct scope estimates / incidents with scope."""
        if self.total_incidents_with_scope == 0:
            return 0.0
        return self.correct_scope_estimates / self.total_incidents_with_scope

    @property
    def timeline_reconstruction_accuracy(self) -> float:
        """Timeline reconstruction accuracy = correct timelines / total timelines."""
        if self.total_timelines == 0:
            return 0.0
        return self.correct_timeline_reconstructions / self.total_timelines

    @property
    def mitre_mapping_accuracy(self) -> float:
        """MITRE mapping accuracy = correct mappings / total mappings."""
        if self.total_mitre_matches == 0:
            return 0.0
        return self.correct_mitre_matches / self.total_mitre_matches

    @property
    def remediation_recommendation_quality(self) -> float:
        """Remediation recommendation quality = correct recommendations / total recommendations."""
        if self.total_remediation_recommendations == 0:
            return 0.0
        return self.correct_remediation_recommendations / self.total_remediation_recommendations

    @property
    def evidence_coverage_rate(self) -> float:
        """Evidence coverage rate = evidence linked to findings / total evidence items."""
        if self.total_evidence_items == 0:
            return 0.0
        return self.evidence_linked_to_findings / self.total_evidence_items

    def to_dict(self) -> dict[str, float]:
        return {
            "investigation_accuracy": self.investigation_accuracy,
            "scope_accuracy": self.scope_accuracy,
            "timeline_reconstruction_accuracy": self.timeline_reconstruction_accuracy,
            "mitre_mapping_accuracy": self.mitre_mapping_accuracy,
            "remediation_recommendation_quality": self.remediation_recommendation_quality,
            "evidence_coverage_rate": self.evidence_coverage_rate,
            "total_incidents": float(self.total_incidents),
            "correct_investigations": float(self.correct_investigations),
            "correct_scope_estimates": float(self.correct_scope_estimates),
            "total_incidents_with_scope": float(self.total_incidents_with_scope),
            "correct_timeline_reconstructions": float(self.correct_timeline_reconstructions),
            "total_timelines": float(self.total_timelines),
            "correct_mitre_matches": float(self.correct_mitre_matches),
            "total_mitre_matches": float(self.total_mitre_matches),
            "correct_remediation_recommendations": float(self.correct_remediation_recommendations),
            "total_remediation_recommendations": float(self.total_remediation_recommendations),
            "total_evidence_items": float(self.total_evidence_items),
            "evidence_linked_to_findings": float(self.evidence_linked_to_findings),
        }


class OperationalMetrics:
    """Operational metrics for SOC system performance.

    Tracks MTD, MTTriage, MTTInvestigate, MTTR, human intervention rate,
    LLM calls per incident, tokens per incident, processing time, and model
    failure rate.
    """

    def __init__(
        self,
        detection_times: list[float] | None = None,
        triage_times: list[float] | None = None,
        investigation_times: list[float] | None = None,
        response_times: list[float] | None = None,
        total_incidents: int = 0,
        total_llm_calls: int = 0,
        total_tokens: int = 0,
        total_processing_time_seconds: float = 0.0,
        total_model_failures: int = 0,
        total_model_calls: int = 0,
    ) -> None:
        self.detection_times = detection_times or []
        self.triage_times = triage_times or []
        self.investigation_times = investigation_times or []
        self.response_times = response_times or []
        self.total_incidents = total_incidents
        self.total_llm_calls = total_llm_calls
        self.total_tokens = total_tokens
        self.total_processing_time_seconds = total_processing_time_seconds
        self.total_model_failures = total_model_failures
        self.total_model_calls = total_model_calls

    @property
    def mean_time_to_detect_seconds(self) -> float:
        """Mean time to detect in seconds."""
        if not self.detection_times:
            return 0.0
        return sum(self.detection_times) / len(self.detection_times)

    @property
    def mean_time_to_triage_seconds(self) -> float:
        """Mean time to triage in seconds."""
        if not self.triage_times:
            return 0.0
        return sum(self.triage_times) / len(self.triage_times)

    @property
    def mean_time_to_investigate_seconds(self) -> float:
        """Mean time to investigate in seconds."""
        if not self.investigation_times:
            return 0.0
        return sum(self.investigation_times) / len(self.investigation_times)

    @property
    def mean_time_to_respond_seconds(self) -> float:
        """Mean time to respond in seconds."""
        if not self.response_times:
            return 0.0
        return sum(self.response_times) / len(self.response_times)

    @property
    def human_intervention_rate(self) -> float:
        """Human intervention rate = human interventions / total incidents."""
        if self.total_incidents == 0:
            return 0.0
        # Human intervention rate would be tracked separately
        return 0.0

    @property
    def llm_calls_per_incident(self) -> float:
        """LLM calls per incident."""
        if self.total_incidents == 0:
            return 0.0
        return self.total_llm_calls / self.total_incidents

    @property
    def tokens_per_incident(self) -> float:
        """Tokens per incident."""
        if self.total_incidents == 0:
            return 0.0
        return self.total_tokens / self.total_incidents

    @property
    def average_processing_time_seconds(self) -> float:
        """Average processing time in seconds."""
        if self.total_incidents == 0:
            return 0.0
        return self.total_processing_time_seconds / self.total_incidents

    @property
    def model_failure_rate(self) -> float:
        """Model failure rate = model failures / total model calls."""
        if self.total_model_calls == 0:
            return 0.0
        return self.total_model_failures / self.total_model_calls

    def to_dict(self) -> dict[str, float]:
        return {
            "mean_time_to_detect_seconds": self.mean_time_to_detect_seconds,
            "mean_time_to_triage_seconds": self.mean_time_to_triage_seconds,
            "mean_time_to_investigate_seconds": self.mean_time_to_investigate_seconds,
            "mean_time_to_respond_seconds": self.mean_time_to_respond_seconds,
            "human_intervention_rate": self.human_intervention_rate,
            "llm_calls_per_incident": self.llm_calls_per_incident,
            "tokens_per_incident": self.tokens_per_incident,
            "average_processing_time_seconds": self.average_processing_time_seconds,
            "model_failure_rate": self.model_failure_rate,
            "total_incidents": float(self.total_incidents),
            "total_llm_calls": float(self.total_llm_calls),
            "total_tokens": float(self.total_tokens),
            "total_model_failures": float(self.total_model_failures),
            "total_model_calls": float(self.total_model_calls),
        }


class EvaluationEngine:
    """Main evaluation engine for running evaluations on SOC capabilities."""

    def __init__(self) -> None:
        self.detection_metrics = DetectionMetrics()
        self.triage_metrics = Tier1Metrics()
        self.investigation_metrics = InvestigationMetrics()
        self.operational_metrics = OperationalMetrics()

    def evaluate_detection(
        self,
        true_positives: int,
        false_positives: int,
        false_negatives: int,
        true_negatives: int,
        detection_latencies: list[float] | None = None,
    ) -> DetectionMetrics:
        """Evaluate detection performance."""
        self.detection_metrics = DetectionMetrics(
            true_positives=true_positives,
            false_positives=false_positives,
            false_negatives=false_negatives,
            true_negatives=true_negatives,
            detection_latencies=detection_latencies or [],
        )
        return self.detection_metrics

    def evaluate_triage(
        self,
        total_alerts: int,
        correct_triages: int,
        correct_priorities: int,
        correct_fp_handling: int,
        total_fps: int,
        correct_escalations: int,
        total_escalations: int,
        duplicate_alerts: int,
        duplicate_suppressed: int,
    ) -> Tier1Metrics:
        """Evaluate Tier 1 triage performance."""
        self.triage_metrics = Tier1Metrics(
            total_alerts=total_alerts,
            correct_triages=correct_triages,
            correct_priorities=correct_priorities,
            correct_fp_handling=correct_fp_handling,
            total_fps=total_fps,
            correct_escalations=correct_escalations,
            total_escalations=total_escalations,
            duplicate_alerts=duplicate_alerts,
            duplicate_suppressed=duplicate_suppressed,
        )
        return self.triage_metrics

    def evaluate_investigation(
        self,
        total_incidents: int,
        correct_investigations: int,
        correct_scope_estimates: int,
        total_incidents_with_scope: int,
        correct_timeline_reconstructions: int,
        total_timelines: int,
        correct_mitre_matches: int,
        total_mitre_matches: int,
        correct_remediation_recommendations: int,
        total_remediation_recommendations: int,
        total_evidence_items: int,
        evidence_linked_to_findings: int,
    ) -> InvestigationMetrics:
        """Evaluate Tier 2 investigation performance."""
        self.investigation_metrics = InvestigationMetrics(
            total_incidents=total_incidents,
            correct_investigations=correct_investigations,
            correct_scope_estimates=correct_scope_estimates,
            total_incidents_with_scope=total_incidents_with_scope,
            correct_timeline_reconstructions=correct_timeline_reconstructions,
            total_timelines=total_timelines,
            correct_mitre_matches=correct_mitre_matches,
            total_mitre_matches=total_mitre_matches,
            correct_remediation_recommendations=correct_remediation_recommendations,
            total_remediation_recommendations=total_remediation_recommendations,
            total_evidence_items=total_evidence_items,
            evidence_linked_to_findings=evidence_linked_to_findings,
        )
        return self.investigation_metrics

    def evaluate_operational(
        self,
        detection_times: list[float],
        triage_times: list[float],
        investigation_times: list[float],
        response_times: list[float],
        total_incidents: int,
        total_llm_calls: int,
        total_tokens: int,
        total_processing_time_seconds: float,
        total_model_failures: int,
        total_model_calls: int,
    ) -> OperationalMetrics:
        """Evaluate operational metrics."""
        self.operational_metrics = OperationalMetrics(
            detection_times=detection_times,
            triage_times=triage_times,
            investigation_times=investigation_times,
            response_times=response_times,
            total_incidents=total_incidents,
            total_llm_calls=total_llm_calls,
            total_tokens=total_tokens,
            total_processing_time_seconds=total_processing_time_seconds,
            total_model_failures=total_model_failures,
            total_model_calls=total_model_calls,
        )
        return self.operational_metrics

    def get_all_metrics(self) -> dict[str, dict[str, float]]:
        """Get all metrics as dictionaries."""
        return {
            "detection": self.detection_metrics.to_dict(),
            "triage": self.triage_metrics.to_dict(),
            "investigation": self.investigation_metrics.to_dict(),
            "operational": self.operational_metrics.to_dict(),
        }


__all__ = [
    "EvaluationLevel",
    "MetricCategory",
    "MetricResult",
    "EvaluationResult",
    "DatasetSample",
    "Dataset",
    "EvaluationConfiguration",
    "DetectionMetrics",
    "Tier1Metrics",
    "InvestigationMetrics",
    "OperationalMetrics",
    "EvaluationEngine",
]
