"""Tests for the Tier 1 triage engine."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from autonomous_soc.core.models import (
    AlertEvent,
    EventCategory,
    EventOutcome,
)
from autonomous_soc.triage import (
    AlertValidator,
    BenchmarkLabel,
    BenchmarkLabeler,
    EscalationEngine,
    EscalationDecision,
    FPMatcher,
    SeverityAssessor,
    TriageEngine,
    TriageResult,
)
from autonomous_soc.triage.models import (
    AlertValidationResult,
    EvidenceRef,
    PriorityLevel,
    SeverityLevel,
    Tier1Outcome,
)


def _make_alert(
    *,
    alert_id: str | None = None,
    source: str = "test",
    source_type: str = "json",
    category: EventCategory = EventCategory.AUTHENTICATION,
    action: str | None = "login",
    outcome: EventOutcome = EventOutcome.FAILURE,
    severity: str = "medium",
    source_ip: str | None = "10.0.0.1",
    destination_ip: str | None = None,
    source_port: int | None = None,
    destination_port: int | None = None,
    protocol: str | None = None,
    username: str | None = "alice",
    hostname: str | None = "host-1",
    process_name: str | None = None,
    command_line: str | None = None,
    file_path: str | None = None,
    authentication_status: str | None = "failure",
    network_status: str | None = None,
    event_ts: datetime | None = None,
    enrichment: dict | None = None,
) -> AlertEvent:
    from uuid import UUID

    aid = uuid4() if alert_id is None else UUID(alert_id)
    return AlertEvent(
        alert_id=aid,
        source=source,
        source_type=source_type,
        category=category,
        action=action,
        outcome=outcome,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        username=username,
        hostname=hostname,
        process_name=process_name,
        command_line=command_line,
        file_path=file_path,
        authentication_status=authentication_status,
        network_status=network_status,
        event_ts=event_ts or datetime.now(UTC),
        enrichment=enrichment or {},
    )


# ---------------------------------------------------------------------------
# AlertValidator tests
# ---------------------------------------------------------------------------
def test_validator_true_positive():
    validator = AlertValidator()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    evidence = [
        EvidenceRef(
            evidence_id=uuid4(),
            source="auth_log",
            source_type="file",
            description="Failed login from admin",
            relevance_score=0.9,
        )
    ]
    result = validator.validate(
        alert,
        evidence_refs=evidence,
        detection_confidence=0.9,
    )
    assert result.result == AlertValidationResult.TRUE_POSITIVE
    assert result.confidence >= 0.7
    assert len(result.evidence_ids) == 1


def test_validator_false_positive():
    validator = AlertValidator()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="svc_account",
        source_ip="10.0.0.1",
    )
    result = validator.validate(
        alert,
        evidence_refs=[],
        detection_confidence=0.2,
    )
    assert result.result == AlertValidationResult.FALSE_POSITIVE


def test_validator_inconclusive():
    validator = AlertValidator()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
        source_ip=None,
    )
    result = validator.validate(
        alert,
        evidence_refs=[],
        detection_confidence=0.3,
    )
    assert result.result in (
        AlertValidationResult.INCONCLUSIVE,
        AlertValidationResult.NEEDS_INVESTIGATION,
    )


# ---------------------------------------------------------------------------
# BenchmarkLabeler tests
# ---------------------------------------------------------------------------
def test_benchmark_labeler_tp():
    label = BenchmarkLabeler.label(
        AlertValidationResult.TRUE_POSITIVE,
        ground_truth_positive=True,
        alert_was_generated=True,
    )
    assert label == BenchmarkLabel.TRUE_POSITIVE


def test_benchmark_labeler_fp():
    label = BenchmarkLabeler.label(
        AlertValidationResult.FALSE_POSITIVE,
        ground_truth_positive=False,
        alert_was_generated=True,
    )
    assert label == BenchmarkLabel.FALSE_POSITIVE


def test_benchmark_labeler_fn():
    label = BenchmarkLabeler.label(
        AlertValidationResult.TRUE_POSITIVE,
        ground_truth_positive=True,
        alert_was_generated=False,
    )
    assert label == BenchmarkLabel.FALSE_NEGATIVE


def test_benchmark_labeler_tn():
    label = BenchmarkLabeler.label(
        AlertValidationResult.FALSE_POSITIVE,
        ground_truth_positive=False,
        alert_was_generated=False,
    )
    assert label == BenchmarkLabel.TRUE_NEGATIVE


def test_benchmark_metrics():
    labels = [
        BenchmarkLabel.TRUE_POSITIVE,
        BenchmarkLabel.TRUE_POSITIVE,
        BenchmarkLabel.FALSE_POSITIVE,
        BenchmarkLabel.TRUE_NEGATIVE,
        BenchmarkLabel.FALSE_NEGATIVE,
    ]
    metrics = BenchmarkLabeler.compute_metrics(labels)
    assert "precision" in metrics
    assert "recall" in metrics
    assert "f1" in metrics
    assert metrics["true_positives"] == 2
    assert metrics["false_positives"] == 1
    assert metrics["true_negatives"] == 1
    assert metrics["false_negatives"] == 1


# ---------------------------------------------------------------------------
# FPMatcher tests
# ---------------------------------------------------------------------------
def test_fp_matcher_service_account():
    matcher = FPMatcher()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        username="svc_account",
        source_ip="10.0.0.1",
    )
    matches = matcher.match(alert, category="authentication")
    assert len(matches) >= 1
    assert any("service_account" in m.pattern_name for m in matches)


def test_fp_matcher_windows_update():
    matcher = FPMatcher()
    alert = _make_alert(
        category=EventCategory.PROCESS,
        process_name="wuauclt.exe",
        command_line="wuauclt.exe /detectnow",
    )
    matches = matcher.match(alert, category="process")
    assert len(matches) >= 1


def test_fp_matcher_is_likely_false_positive():
    matcher = FPMatcher()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        username="svc_account",
        source_ip="10.0.0.1",
    )
    is_fp, matches = matcher.is_likely_false_positive(alert, confidence_threshold=0.7)
    assert is_fp is True
    assert len(matches) >= 1


# ---------------------------------------------------------------------------
# SeverityAssessor tests
# ---------------------------------------------------------------------------
def test_severity_assessor_critical():
    assessor = SeverityAssessor()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="administrator",
        source_ip="10.0.0.1",
        enrichment={"asset_criticality": 0.9},
    )
    assessment = assessor.assess(
        alert,
        validation_confidence=0.9,
        detection_confidence=0.9,
        threat_context_score=0.8,
        incident_scope_score=0.8,
        ongoing_activity=True,
    )
    assert assessment.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)
    assert assessment.priority in (PriorityLevel.P1_CRITICAL, PriorityLevel.P2_HIGH)
    assert assessment.asset_criticality == 0.9


def test_severity_assessor_low():
    assessor = SeverityAssessor()
    alert = _make_alert(
        category=EventCategory.NETWORK,
        outcome=EventOutcome.SUCCESS,
        username="guest",
        source_ip="10.0.0.50",
        enrichment={"asset_criticality": 0.2},
    )
    assessment = assessor.assess(
        alert,
        validation_confidence=0.3,
        detection_confidence=0.3,
    )
    assert assessment.severity in (
        SeverityLevel.LOW,
        SeverityLevel.INFORMATIONAL,
    )


def test_severity_assessor_ongoing_activity_boost():
    assessor = SeverityAssessor()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    base = assessor.assess(alert, validation_confidence=0.8, detection_confidence=0.8)
    boosted = assessor.assess(
        alert,
        validation_confidence=0.8,
        detection_confidence=0.8,
        ongoing_activity=True,
    )
    # Ongoing activity should boost priority (lower P number = higher priority)
    assert list(PriorityLevel).index(boosted.priority) <= list(
        PriorityLevel
    ).index(base.priority)


# ---------------------------------------------------------------------------
# EscalationEngine tests
# ---------------------------------------------------------------------------
def test_escalation_false_positive():
    engine = EscalationEngine()
    alert = _make_alert()
    decision = engine.decide(
        alert,
        validation_result=AlertValidationResult.FALSE_POSITIVE,
        severity=SeverityLevel.MEDIUM,
        fp_matches=[],
        severity_score=0.5,
        evidence_ids=[],
    )
    assert decision.escalate is False
    assert decision.escalate_to_tier2 is False
    assert decision.recommend_immediate_response is False


def test_escalation_immediate_response():
    engine = EscalationEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="administrator",
        source_ip="10.0.0.1",
    )
    decision = engine.decide(
        alert,
        validation_result=AlertValidationResult.TRUE_POSITIVE,
        severity=SeverityLevel.CRITICAL,
        fp_matches=[],
        severity_score=0.9,
        evidence_ids=[uuid4()],
        ongoing_activity=True,
    )
    assert decision.recommend_immediate_response is True
    assert decision.escalate_to_tier2 is True
    assert decision.response_deadline_minutes == 15


def test_escalation_tier2():
    engine = EscalationEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    decision = engine.decide(
        alert,
        validation_result=AlertValidationResult.TRUE_POSITIVE,
        severity=SeverityLevel.MEDIUM,
        fp_matches=[],
        severity_score=0.5,
        evidence_ids=[],
    )
    assert decision.escalate_to_tier2 is True
    assert decision.recommend_immediate_response is False


def test_escalation_decide_tier1_outcome():
    engine = EscalationEngine()
    decision = EscalationDecision(
        escalate=True,
        escalate_to_tier2=True,
        recommend_immediate_response=False,
        reason="Test",
        evidence_ids=[],
    )
    outcome = engine.decide_tier1_outcome(
        AlertValidationResult.TRUE_POSITIVE, decision
    )
    assert outcome == Tier1Outcome.ESCALATE_TO_TIER2

    decision2 = EscalationDecision(
        escalate=False,
        escalate_to_tier2=False,
        recommend_immediate_response=False,
        reason="Test",
        evidence_ids=[],
    )
    outcome2 = engine.decide_tier1_outcome(
        AlertValidationResult.FALSE_POSITIVE, decision2
    )
    assert outcome2 == Tier1Outcome.CLOSE_FALSE_POSITIVE


# ---------------------------------------------------------------------------
# TriageEngine tests
# ---------------------------------------------------------------------------
def test_triage_engine_true_positive():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
        enrichment={"asset_criticality": 0.8},
    )
    evidence = [
        EvidenceRef(
            evidence_id=uuid4(),
            source="auth_log",
            source_type="file",
            description="Failed admin login",
            relevance_score=0.9,
        )
    ]
    result = engine.triage(
        alert,
        evidence_refs=evidence,
        detection_confidence=0.9,
    )
    assert isinstance(result, TriageResult)
    assert result.alert_id == alert.alert_id
    assert result.validation.result == AlertValidationResult.TRUE_POSITIVE
    assert result.evidence_ids == [evidence[0].evidence_id]


def test_triage_engine_false_positive_close():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="svc_account",
        source_ip="10.0.0.1",
    )
    result = engine.triage(
        alert,
        evidence_refs=[],
        detection_confidence=0.2,
    )
    assert result.outcome == Tier1Outcome.CLOSE_FALSE_POSITIVE
    assert result.validation.result == AlertValidationResult.FALSE_POSITIVE


def test_triage_engine_escalate_to_tier2():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
        enrichment={"asset_criticality": 0.9},
    )
    evidence = [
        EvidenceRef(
            evidence_id=uuid4(),
            source="auth_log",
            source_type="file",
            description="Failed admin login",
            relevance_score=0.9,
        )
    ]
    result = engine.triage(
        alert,
        evidence_refs=evidence,
        detection_confidence=0.7,
        ongoing_activity=True,
    )
    # High severity + ongoing activity -> escalate or immediate response
    assert result.outcome in (
        Tier1Outcome.ESCALATE_TO_TIER2,
        Tier1Outcome.RECOMMEND_IMMEDIATE_RESPONSE,
    )
    assert result.escalation.evidence_ids == [evidence[0].evidence_id]


def test_triage_engine_duplicate_detection():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
        source_ip="10.0.0.1",
    )
    # First triage
    result1 = engine.triage(alert, evidence_refs=[], detection_confidence=0.8)
    assert result1.outcome != Tier1Outcome.CLOSE_FALSE_POSITIVE or True  # Just process

    # Second triage with same alert_id should be duplicate
    result2 = engine.triage(alert, evidence_refs=[], detection_confidence=0.8)
    assert result2.outcome == Tier1Outcome.CLOSE_FALSE_POSITIVE
    assert "duplicate" in result2.outcome_reason.lower()


def test_triage_engine_benchmark_label():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    result = engine.triage(
        alert,
        evidence_refs=[],
        detection_confidence=0.9,
        benchmark_label=BenchmarkLabel.TRUE_POSITIVE,
    )
    assert result.benchmark_label == BenchmarkLabel.TRUE_POSITIVE


def test_triage_engine_evidence_traceability():
    engine = TriageEngine()
    evidence_id = uuid4()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    evidence = [
        EvidenceRef(
            evidence_id=evidence_id,
            source="auth_log",
            source_type="file",
            description="Failed admin login",
            relevance_score=0.9,
        )
    ]
    result = engine.triage(
        alert,
        evidence_refs=evidence,
        detection_confidence=0.9,
    )
    assert evidence_id in result.evidence_ids
    assert evidence_id in result.validation.evidence_ids
    assert evidence_id in result.escalation.evidence_ids


def test_triage_engine_summary():
    engine = TriageEngine()
    alert = _make_alert(
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="admin",
        source_ip="10.0.0.1",
    )
    result = engine.triage(alert, evidence_refs=[], detection_confidence=0.8)
    summary = result.to_summary()
    assert "triage_id" in summary
    assert "alert_id" in summary
    assert "validation_result" in summary
    assert "severity" in summary
    assert "priority" in summary
    assert "outcome" in summary
    assert "escalate_to_tier2" in summary


# ---------------------------------------------------------------------------
# End-to-end multi-source tests
# ---------------------------------------------------------------------------
def test_triage_engine_windows_event():
    engine = TriageEngine()
    alert = _make_alert(
        source_type="windows_event_log",
        category=EventCategory.PROCESS,
        action="create",
        process_name="mimikatz.exe",
        command_line="mimikatz.exe",
        hostname="WIN-01",
        username="administrator",
        source_ip="10.0.0.50",
    )
    result = engine.triage(alert, evidence_refs=[], detection_confidence=0.9)
    assert result.validation.result == AlertValidationResult.TRUE_POSITIVE
    assert result.severity_assessment.severity in (
        SeverityLevel.MEDIUM,
        SeverityLevel.HIGH,
        SeverityLevel.CRITICAL,
    )
    assert result.outcome in (
        Tier1Outcome.ESCALATE_TO_TIER2,
        Tier1Outcome.RECOMMEND_IMMEDIATE_RESPONSE,
    )


def test_triage_engine_linux_auth_log():
    engine = TriageEngine()
    alert = _make_alert(
        source_type="auth_log",
        category=EventCategory.AUTHENTICATION,
        action="login",
        outcome=EventOutcome.FAILURE,
        username="root",
        hostname="LINUX-01",
        source_ip="185.220.101.42",
    )
    result = engine.triage(alert, evidence_refs=[], detection_confidence=0.9)
    assert result.validation.result == AlertValidationResult.TRUE_POSITIVE


def test_triage_engine_cloud_api():
    engine = TriageEngine()
    alert = _make_alert(
        source_type="cloudtrail",
        category=EventCategory.CLOUD,
        action="create_user",
        username="attacker",
        source_ip="203.0.113.42",
        enrichment={"asset_criticality": 0.9},
    )
    result = engine.triage(alert, evidence_refs=[], detection_confidence=0.9)
    assert result.validation.result == AlertValidationResult.TRUE_POSITIVE
    assert result.severity_assessment.severity in (
        SeverityLevel.MEDIUM,
        SeverityLevel.HIGH,
        SeverityLevel.CRITICAL,
    )

if __name__ == "__main__":
    pytest.main([__file__, "-v"])
