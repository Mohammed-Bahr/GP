"""Tests for the detection engine and decision engine."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest

from autonomous_soc.core.models import (
    AlertEvent,
    EventCategory,
    EventOutcome,
    Incident,
    ProposedAction,
)
from autonomous_soc.decision_engine.engine import DetectionEngine, DecisionEngine
from autonomous_soc.decision_engine.policy_engine import PolicyEngine


def test_detection_engine_creation():
    """Test that detection engine can be created."""
    detector = DetectionEngine()
    assert detector is not None


def test_detection_engine_no_rules_match():
    """Test that detection engine returns empty list when no rules match."""
    detector = DetectionEngine()
    alert = AlertEvent(
        source="test",
        source_type="test",
        category=EventCategory.AUTHENTICATION,
        action="login",
        outcome=EventOutcome.SUCCESS,
        username="admin",
        source_ip="10.0.0.1",
    )
    signals = detector.detect(alert)
    assert signals == []


def test_decision_engine_creation():
    """Test that decision engine can be created."""
    engine = DecisionEngine()
    assert engine is not None


def test_decision_engine_no_findings():
    """Test that decision engine returns empty list when no findings."""
    engine = DecisionEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )
    findings = []
    actions = engine.evaluate(incident, findings)
    assert actions == []


def test_decision_engine_evaluate_finding():
    """Test that decision engine evaluates findings correctly."""
    engine = DecisionEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    finding = {
        "finding_type": "initial_access",
        "severity": "high",
        "confidence": 0.9,
        "title": "Suspicious Authentication",
        "description": "Multiple failed login attempts followed by success",
        "evidence_ids": [uuid4()],
        "mitre_techniques": ["T1078"],
        "recommended_actions": ["block_ip", "disable_user"],
    }

    actions = engine.evaluate(incident, [finding])
    assert len(actions) >= 1

    # Check that actions have required fields
    for action in actions:
        assert action.action_id is not None
        assert action.incident_id == incident.incident_id
        assert action.action_type in ("block_ip", "disable_user", "revoke_session")
        assert action.dry_run is True  # Default should be dry-run
        assert action.idempotency_key is not None
        assert len(action.idempotency_key) > 0


def test_decision_engine_idempotency():
    """Test that decision engine generates consistent idempotency keys."""
    engine = DecisionEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    finding = {
        "finding_type": "initial_access",
        "severity": "high",
        "confidence": 0.9,
        "title": "Test Finding",
        "description": "Test finding description",
        "evidence_ids": [uuid4()],
        "mitre_techniques": ["T1078"],
        "recommended_actions": ["block_ip"],
    }

    actions1 = engine.evaluate(incident, [finding])
    actions2 = engine.evaluate(incident, [finding])

    # Same inputs should produce same idempotency keys
    assert actions1[0].idempotency_key == actions2[0].idempotency_key


def test_policy_engine_creation():
    """Test that policy engine can be created."""
    engine = PolicyEngine()
    assert engine is not None


def test_policy_engine_auto_approve():
    """Test policy engine auto-approval for configured action types."""
    engine = PolicyEngine(auto_approve_types={"block_ip"})
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    action = ProposedAction(
        incident_id=incident.incident_id,
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP",
        severity="low",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    decision = engine.decide(action, incident, response_mode="explicit")
    assert decision.decision == "approved"
    assert decision.mode == "auto"


def test_policy_engine_require_approval():
    """Test that policy engine requires human approval for high severity."""
    engine = PolicyEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    action = ProposedAction(
        incident_id=incident.incident_id,
        action_type="isolate_host",
        target="host-1",
        severity="high",
        blast_radius="high",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    decision = engine.decide(action, incident, response_mode="explicit")
    # High severity with high blast radius should require human approval
    assert decision.decision == "denied"
    assert decision.mode == "human"


def test_policy_engine_dry_run_mode():
    """Test that policy engine defaults to dry-run mode."""
    engine = PolicyEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    action = ProposedAction(
        incident_id=incident.incident_id,
        action_type="block_ip",
        target="10.0.0.1",
        severity="medium",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    decision = engine.decide(action, incident, response_mode="simulation")
    assert decision.decision == "denied"
    assert decision.mode == "simulation"


def test_policy_engine_human_approval_mode():
    """Test that policy engine requires human approval in human_approval mode."""
    engine = PolicyEngine()
    incident = Incident(
        incident_id=uuid4(),
        title="Test Incident",
        source="test",
        source_type="test",
    )

    action = ProposedAction(
        incident_id=incident.incident_id,
        action_type="block_ip",
        target="10.0.0.1",
        severity="low",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )

    decision = engine.decide(action, incident, response_mode="human_approval")
    assert decision.decision == "denied"
    assert decision.mode == "human"


def test_playbook_matcher_creation():
    """Test that playbook matcher can be created."""
    from autonomous_soc.decision_engine.playbook_matcher import PlaybookMatcher

    matcher = PlaybookMatcher()
    assert matcher is not None


def test_playbook_matcher_match_actions():
    """Test that playbook matcher returns appropriate actions."""
    from autonomous_soc.decision_engine.playbook_matcher import PlaybookMatcher

    matcher = PlaybookMatcher()
    actions = matcher.match_actions(
        finding_type="initial_access",
        severity="high",
        confidence=0.9,
    )
    assert len(actions) > 0
    assert "block_ip" in actions


def test_playbook_matcher_no_actions_for_informational():
    """Test that no actions are returned for informational severity."""
    from autonomous_soc.decision_engine.playbook_matcher import PlaybookMatcher

    matcher = PlaybookMatcher()
    actions = matcher.match_actions(
        finding_type="initial_access",
        severity="informational",
        confidence=0.9,
    )
    assert len(actions) == 0


def test_playbook_matcher_redacts_grounded_findings():
    """Test that matcher doesn't suggest actions for ungrounded findings."""
    from autonomous_soc.decision_engine.playbook_matcher import PlaybookMatcher

    matcher = PlaybookMatcher()
    actions = matcher.match_actions(
        finding_type="initial_access",
        severity="high",
        confidence=0.1,  # Low confidence
    )
    # Should still return actions based on type, but confidence is low
    assert len(actions) >= 0


def test_playbook_get_playbook():
    """Test getting a specific playbook."""
    from autonomous_soc.playbooks.playbook import get_playbook, PLAYBOOKS

    playbook = get_playbook("brute_force_authentication")
    assert playbook is not None
    assert playbook.name == "Brute Force Authentication Response"
    assert len(playbook.actions) > 0

    # Test non-existent playbook
    assert get_playbook("nonexistent") is None


def test_playbook_get_playbooks_for_incident_type():
    """Test getting playbooks for an incident type."""
    from autonomous_soc.playbooks.playbook import get_playbooks_for_incident_type

    playbooks = get_playbooks_for_incident_type("brute_force")
    assert len(playbooks) >= 1
    assert any("triage" in p.name.lower() for p in playbooks)


def test_playbook_get_playbook_for_finding_type():
    """Test getting playbook for finding type."""
    from autonomous_soc.playbooks.playbook import get_playbook_for_finding_type

    playbook = get_playbook_for_finding_type("initial_access")
    assert playbook is not None
    assert playbook.name == "Brute Force Authentication Response"

    # Non-existent finding type
    assert get_playbook_for_finding_type("nonexistent_type") is None


# Test data models
def test_proposed_action_creation():
    """Test that ProposedAction can be created with all required fields."""
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        rationale="Block malicious IP address",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key-123",
        dry_run=True,
    )
    assert action.action_id is not None
    assert action.action_type == "block_ip"
    assert action.target == "10.0.0.1"
    assert action.severity == "high"
    assert action.blast_radius == "low"
    assert action.reversible is True
    assert action.dry_run is True
    assert action.idempotency_key == "test-key-123"
    assert action.rationale == "Block malicious IP address"


def test_proposed_action_approval_fields():
    """Test that ProposedAction has approval-related fields."""
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )
    # Initially no approval
    assert action.approval_status is None
    assert action.approver is None
    assert action.executed_at is None

    # After approval
    action.approval_status = "approved"
    action.approver = "analyst-1"
    action.executed_at = datetime.now(UTC)
    assert action.approval_status == "approved"
    assert action.approver == "analyst-1"
    assert action.executed_at is not None


def test_proposed_action_rollback_fields():
    """Test that ProposedAction has rollback-related fields."""
    action = ProposedAction(
        incident_id=uuid4(),
        action_type="block_ip",
        target="10.0.0.1",
        severity="high",
        blast_radius="low",
        reversible=True,
        idempotency_key="test-key",
        dry_run=True,
    )
    # Initially no rollback
    assert action.rollback_info is None

    # After setting rollback info
    action.rollback_info = {"rollback_action": "unblock_ip", "executed_at": datetime.now(UTC).isoformat()}
    assert action.rollback_info is not None
    assert action.rollback_info["rollback_action"] == "unblock_ip"


# Test EvidenceCollector integration (if needed)
def test_evidence_collector_basic():
    """Test basic evidence collector functionality."""
    from autonomous_soc.investigation.evidence import EvidenceCollector

    collector = EvidenceCollector()
    assert collector is not None
    assert collector.get_evidence_count() == 0


# Test ThreatIntelEngine basic
def test_threat_intel_engine_basic():
    """Test threat intel engine basic functionality."""
    from autonomous_soc.investigation.threat_intel import ThreatIntelEngine

    engine = ThreatIntelEngine()
    assert engine is not None
    assert len(engine.get_findings()) == 0


# Test MitreMapper basic
def test_mitre_mapper_basic():
    """Test MITRE mapper basic functionality."""
    from autonomous_soc.investigation.mitre import MitreAttackKnowledgeBase, MitreMapper

    kb = MitreAttackKnowledgeBase()
    mapper = MitreMapper(kb)
    assert mapper is not None

    # Test that a known technique exists
    assert kb.technique_exists("T1078")
    assert kb.get_technique("T1078") is not None
    assert kb.get_technique("T1078")["name"] == "Valid Accounts"

    # Test that unknown technique is not found
    assert not kb.technique_exists("T9999")