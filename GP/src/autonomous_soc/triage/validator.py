"""Alert validation logic for Tier 1 triage.

Validates incoming alerts against evidence to determine whether they are:
- True Positive: Evidence supports the detected behavior.
- False Positive: Alert not supported / benign / incorrect detection.
- Inconclusive: Evidence insufficient to decide.
- Needs Investigation: Additional analysis required before a verdict.

Benchmark labels (TN/FN) require ground-truth knowledge and are set only during
offline evaluation - they are never inferred from the absence of an alert.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent
from autonomous_soc.triage.models import (
    AlertValidationResult,
    BenchmarkLabel,
    EvidenceRef,
    ValidationDetail,
)


class AlertValidator:
    """Validates alerts against available evidence.

    The validator examines alert structure, source information, enrichment
    data, and detection context to produce a validation result with supporting
    evidence IDs. It does not invent missing evidence - absent fields are
    recorded as missing rather than assumed.
    """

    def __init__(
        self,
        min_confidence_for_tp: float = 0.7,
        min_confidence_for_fp: float = 0.6,
        required_fields: list[str] | None = None,
    ) -> None:
        self.min_confidence_for_tp = min_confidence_for_tp
        self.min_confidence_for_fp = min_confidence_for_fp
        self.required_fields = required_fields or [
            "source",
            "source_type",
            "category",
            "action",
        ]

    def validate(
        self,
        alert: AlertEvent,
        evidence_refs: list[EvidenceRef] | None = None,
        detection_confidence: float | None = None,
        ground_truth: BenchmarkLabel | None = None,
    ) -> ValidationDetail:
        """Validate an alert and return a ValidationDetail.

        Args:
            alert: The normalized alert event to validate.
            evidence_refs: Supporting evidence references for this alert.
            detection_confidence: Confidence score from the detection engine
                (0.0-1.0), if available.
            ground_truth: Benchmark label from offline evaluation (TN/FN require
                ground-truth knowledge; not inferred from alert absence).

        Returns:
            ValidationDetail with result, confidence, reasoning, and evidence IDs.
        """
        evidence_refs = evidence_refs or []
        evidence_ids = [ref.evidence_id for ref in evidence_refs]

        # Collect missing required fields
        missing_fields: list[str] = []
        for field in self.required_fields:
            value = getattr(alert, field, None)
            if value is None or (isinstance(value, str) and value == ""):
                missing_fields.append(field)

        # Determine validation result
        result, confidence, reasoning = self._evaluate(
            alert,
            evidence_refs,
            detection_confidence,
            missing_fields,
        )

        return ValidationDetail(
            result=result,
            confidence=confidence,
            reasoning=reasoning,
            evidence_ids=evidence_ids,
            matched_fp_patterns=[],  # Populated by FP pattern matcher
            missing_evidence=missing_fields,
        )

    def _evaluate(
        self,
        alert: AlertEvent,
        evidence_refs: list[EvidenceRef],
        detection_confidence: float | None,
        missing_fields: list[str],
    ) -> tuple[AlertValidationResult, float, str]:
        """Core validation logic."""

        # Count supporting evidence
        supporting_evidence = len(evidence_refs)
        high_confidence_evidence = sum(
            1 for ref in evidence_refs if ref.relevance_score >= 0.7
        )

        # If detection confidence is very low and no supporting evidence -> FP
        if detection_confidence is not None and detection_confidence < 0.3:
            if supporting_evidence == 0:
                return (
                    AlertValidationResult.FALSE_POSITIVE,
                    0.8,
                    "Detection confidence below threshold with no supporting evidence",
                )

        # If no evidence at all and required fields missing -> Inconclusive
        if supporting_evidence == 0 and len(missing_fields) > 0:
            return (
                AlertValidationResult.INCONCLUSIVE,
                0.4,
                f"No supporting evidence; missing required fields: {', '.join(missing_fields)}",
            )

        # If detection confidence is high and we have supporting evidence -> TP
        if detection_confidence is not None and detection_confidence >= self.min_confidence_for_tp:
            if supporting_evidence > 0:
                return (
                    AlertValidationResult.TRUE_POSITIVE,
                    min(0.95, detection_confidence + 0.1),
                    f"High detection confidence ({detection_confidence:.2f}) with {supporting_evidence} supporting evidence",
                )
            else:
                # High confidence but no external evidence - still likely TP but lower confidence
                return (
                    AlertValidationResult.TRUE_POSITIVE,
                    detection_confidence,
                    f"High detection confidence ({detection_confidence:.2f}) but no external evidence",
                )

        # If we have some evidence but not enough for confident TP -> Needs Investigation
        if supporting_evidence > 0 and detection_confidence is not None:
            if detection_confidence >= 0.5:
                return (
                    AlertValidationResult.NEEDS_INVESTIGATION,
                    0.6,
                    f"Moderate detection confidence ({detection_confidence:.2f}) with {supporting_evidence} evidence items; requires investigation",
                )
            else:
                return (
                    AlertValidationResult.INCONCLUSIVE,
                    0.5,
                    f"Low detection confidence ({detection_confidence:.2f}); evidence insufficient",
                )

        # Default: Inconclusive when we can't determine
        return (
            AlertValidationResult.INCONCLUSIVE,
            0.3,
            "Insufficient evidence and detection confidence to determine validity",
        )


class BenchmarkLabeler:
    """Applies ground-truth benchmark labels for offline evaluation.

    TN and FN labels require ground-truth knowledge of the underlying activity.
    They are NOT inferred from the absence of an alert - an alert that was not
    generated could mean the activity didn't happen (TN) or the detection missed
    it (FN). Only labeled evaluation data can distinguish these.
    """

    @staticmethod
    def label(
        validation_result: AlertValidationResult,
        ground_truth_positive: bool,
        alert_was_generated: bool,
    ) -> BenchmarkLabel:
        """Determine benchmark label from ground truth and alert generation.

        Args:
            validation_result: The validation result from AlertValidator.
            ground_truth_positive: Whether malicious activity actually occurred
                (ground truth from labeled dataset).
            alert_was_generated: Whether the detection system produced an alert
                for this activity.

        Returns:
            BenchmarkLabel for offline evaluation metrics.
        """
        if ground_truth_positive and alert_was_generated:
            return BenchmarkLabel.TRUE_POSITIVE
        if not ground_truth_positive and alert_was_generated:
            return BenchmarkLabel.FALSE_POSITIVE
        if ground_truth_positive and not alert_was_generated:
            return BenchmarkLabel.FALSE_NEGATIVE
        # not ground_truth_positive and not alert_was_generated
        return BenchmarkLabel.TRUE_NEGATIVE

    @staticmethod
    def compute_metrics(
        labels: list[BenchmarkLabel],
    ) -> dict[str, float]:
        """Compute precision, recall, F1 from benchmark labels.

        Returns dict with precision, recall, f1, and counts.
        """
        tp = sum(1 for l in labels if l == BenchmarkLabel.TRUE_POSITIVE)
        fp = sum(1 for l in labels if l == BenchmarkLabel.FALSE_POSITIVE)
        tn = sum(1 for l in labels if l == BenchmarkLabel.TRUE_NEGATIVE)
        fn = sum(1 for l in labels if l == BenchmarkLabel.FALSE_NEGATIVE)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "total": len(labels),
        }


__all__ = ["AlertValidator", "BenchmarkLabeler"]
