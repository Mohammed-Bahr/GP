"""Tests for the correlation engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from autonomous_soc.core.models import (
    AlertEvent,
    EventCategory,
    EventOutcome,
    Signal,
)
from autonomous_soc.correlation import (
    CorrelationEngine,
    GroupingEngine,
    TimeWindowStrategy,
    SharedUserStrategy,
    SharedHostStrategy,
    SharedSourceIpStrategy,
    SharedDestinationIpStrategy,
    SharedSessionStrategy,
    ProcessRelationshipStrategy,
    AuthSequenceStrategy,
    RelatedEventIdStrategy,
    AssetRelationshipStrategy,
    RuleRelationshipStrategy,
)
from autonomous_soc.correlation.dedup import Deduplicator
from autonomous_soc.correlation.incident import (
    CorrelationReason,
    IncidentCandidate,
    IncidentCandidateStatus,
)
from autonomous_soc.correlation.sequences.detector import AttackSequenceDetector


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
# IncidentCandidate tests
# ---------------------------------------------------------------------------
def test_incident_candidate_creation():
    candidate = IncidentCandidate()
    assert candidate.candidate_id is not None
    assert candidate.status == IncidentCandidateStatus.NEW
    assert candidate.severity == "info"
    assert candidate.confidence == 0.0


def test_incident_candidate_add_event():
    candidate = IncidentCandidate()
    alert_id = uuid4()
    candidate.add_event(
        alert_id=alert_id,
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="authentication",
        severity="high",
        correlation_reasons=[CorrelationReason.SAME_USER],
        username="alice",
        source_ip="10.0.0.1",
    )
    assert len(candidate.correlated_events) == 1
    assert candidate.correlated_events[0].username == "alice"
    assert "alice" in candidate.users
    assert "10.0.0.1" in candidate.source_ips
    assert CorrelationReason.SAME_USER in candidate.correlation_reasons


def test_incident_candidate_event_count():
    candidate = IncidentCandidate()
    candidate.add_event(
        alert_id=uuid4(),
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="authentication",
        severity="low",
        correlation_reasons=[],
    )
    candidate.suppress_duplicate(uuid4())
    assert candidate.event_count() == 2  # 1 correlated + 1 suppressed


def test_incident_candidate_summary():
    candidate = IncidentCandidate()
    candidate.title = "Test Incident"
    summary = candidate.to_summary()
    assert summary["candidate_id"] is not None
    assert summary["title"] == "Test Incident"
    assert summary["status"] == "new"


# ---------------------------------------------------------------------------
# Strategy tests
# ---------------------------------------------------------------------------
def test_time_window_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(event_ts=now, source_ip="10.0.0.1")
    a2 = _make_alert(event_ts=now + timedelta(minutes=30), source_ip="10.0.0.2")
    a3 = _make_alert(event_ts=now + timedelta(minutes=120), source_ip="10.0.0.3")

    strategy = TimeWindowStrategy(window_minutes=60)
    relationships = strategy.find_relationships([a1, a2, a3])

    # a1 and a2 should be related (within 60 min)
    # a1 and a3 should NOT be related (120 min > 60 min)
    # a2 and a3 should NOT be related (90 min > 60 min)
    found = any(
        r[0] == str(a1.alert_id) and r[2] == str(a2.alert_id)
        for r in relationships
    )
    assert found


def test_shared_user_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(event_ts=now, username="alice", source_ip="10.0.0.1")
    a2 = _make_alert(event_ts=now, username="alice", source_ip="10.0.0.2")
    a3 = _make_alert(event_ts=now, username="bob", source_ip="10.0.0.3")

    strategy = SharedUserStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1
    assert relationships[0][0] == str(a1.alert_id)
    assert relationships[0][2] == str(a2.alert_id)
    assert relationships[0][1] == CorrelationReason.SAME_USER


def test_shared_host_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(event_ts=now, hostname="host-1", source_ip="10.0.0.1")
    a2 = _make_alert(event_ts=now, hostname="host-1", source_ip="10.0.0.2")
    a3 = _make_alert(event_ts=now, hostname="host-2", source_ip="10.0.0.3")

    strategy = SharedHostStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1


def test_shared_source_ip_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(event_ts=now, source_ip="10.0.0.1", username="alice")
    a2 = _make_alert(event_ts=now, source_ip="10.0.0.1", username="bob")
    a3 = _make_alert(event_ts=now, source_ip="10.0.0.2", username="alice")

    strategy = SharedSourceIpStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1


def test_shared_destination_ip_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.NETWORK,
        destination_ip="10.0.0.50",
        source_ip="10.0.0.1",
    )
    a2 = _make_alert(
        event_ts=now,
        category=EventCategory.NETWORK,
        destination_ip="10.0.0.50",
        source_ip="10.0.0.2",
    )
    a3 = _make_alert(
        event_ts=now,
        category=EventCategory.NETWORK,
        destination_ip="10.0.0.60",
        source_ip="10.0.0.3",
    )

    strategy = SharedDestinationIpStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1


def test_shared_session_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        enrichment={"session_id": "sess-123"},
        source_ip="10.0.0.1",
    )
    a2 = _make_alert(
        event_ts=now,
        enrichment={"session_id": "sess-123"},
        source_ip="10.0.0.2",
    )
    a3 = _make_alert(
        event_ts=now,
        enrichment={"session_id": "sess-456"},
        source_ip="10.0.0.3",
    )

    strategy = SharedSessionStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1


def test_process_relationship_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.PROCESS,
        process_name="cmd.exe",
        command_line="cmd.exe /c whoami",
        enrichment={"process": {"pid": "100", "ppid": "1"}},
    )
    a2 = _make_alert(
        event_ts=now,
        category=EventCategory.PROCESS,
        process_name="cmd.exe",
        command_line="cmd.exe /c ipconfig",
        enrichment={"process": {"pid": "101", "ppid": "100"}},
    )
    a3 = _make_alert(
        event_ts=now,
        category=EventCategory.PROCESS,
        process_name="explorer.exe",
    )

    strategy = ProcessRelationshipStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    # a1 and a2 share process_name "cmd.exe" and parent-child (1->100)
    assert len(relationships) >= 1


def test_auth_sequence_strategy():
    now = datetime.now(UTC)
    # Failed login
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
    )
    # Successful login 5 minutes later
    a2 = _make_alert(
        event_ts=now + timedelta(minutes=5),
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.SUCCESS,
        username="alice",
    )
    # Failed login for different user
    a3 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="bob",
    )

    strategy = AuthSequenceStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    # a1 (failed) -> a2 (success) for same user alice
    found = any(
        r[0] == str(a1.alert_id) and r[2] == str(a2.alert_id)
        for r in relationships
    )
    assert found


def test_related_event_id_strategy():
    now = datetime.now(UTC)
    alert_id_a = uuid4()
    alert_id_b = uuid4()

    a1 = _make_alert(
        event_ts=now,
        alert_id=str(alert_id_a),
        enrichment={"related_event_id": str(alert_id_b)},
    )
    a2 = _make_alert(
        event_ts=now,
        alert_id=str(alert_id_b),
    )

    strategy = RelatedEventIdStrategy()
    relationships = strategy.find_relationships([a1, a2])

    assert len(relationships) == 1
    assert relationships[0][0] == str(alert_id_a)
    assert relationships[0][2] == str(alert_id_b)


def test_asset_relationship_strategy():
    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        source_ip="10.0.0.1",
        enrichment={"domain": "CORP.LOCAL"},
    )
    a2 = _make_alert(
        event_ts=now,
        source_ip="10.0.0.2",
        enrichment={"domain": "CORP.LOCAL"},
    )
    a3 = _make_alert(
        event_ts=now,
        source_ip="10.0.0.3",
        enrichment={"domain": "OTHER.DOMAIN"},
    )

    strategy = AssetRelationshipStrategy()
    relationships = strategy.find_relationships([a1, a2, a3])

    assert len(relationships) == 1


def test_rule_relationship_strategy():
    now = datetime.now(UTC)
    alert_id_a = uuid4()
    alert_id_b = uuid4()

    a1 = _make_alert(
        event_ts=now,
        alert_id=str(alert_id_a),
        enrichment={"detection_rule_id": "rule-001"},
    )
    a2 = _make_alert(
        event_ts=now,
        alert_id=str(alert_id_b),
        enrichment={"detection_rule_id": "rule-001"},
    )

    # Also test with signals
    signal = Signal(
        detector_id="test",
        detector_type="deterministic",
        rule_id="rule-002",
        alert_ids=[alert_id_a, alert_id_b],
    )

    strategy = RuleRelationshipStrategy()
    relationships = strategy.find_relationships([a1, a2], signals=[signal])

    # Should find relationships from both enrichment and signals
    assert len(relationships) >= 1


# ---------------------------------------------------------------------------
# Grouping engine tests
# ---------------------------------------------------------------------------
def test_grouping_engine_single_component():
    now = datetime.now(UTC)
    a1 = _make_alert(event_ts=now, username="alice", source_ip="10.0.0.1")
    a2 = _make_alert(event_ts=now, username="alice", source_ip="10.0.0.2")

    engine = CorrelationEngine()
    graph = engine._build_relationship_graph([a1, a2], [])

    grouping_engine = GroupingEngine()
    candidates = grouping_engine.group([a1, a2], [], graph)

    assert len(candidates) == 1
    assert candidates[0].event_count() == 2


def test_grouping_engine_separate_components():
    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        username="alice",
        source_ip="10.0.0.1",
        hostname="host-alice",
    )
    a2 = _make_alert(
        event_ts=now + timedelta(hours=25),  # Far apart in time
        username="bob",
        source_ip="10.0.0.2",
        hostname="host-bob",
    )
    # No shared attributes and far apart in time -> separate components

    engine = CorrelationEngine()
    graph = engine._build_relationship_graph([a1, a2], [])

    grouping_engine = GroupingEngine()
    candidates = grouping_engine.group([a1, a2], [], graph)

    assert len(candidates) == 2


# ---------------------------------------------------------------------------
# Sequence detector tests
# ---------------------------------------------------------------------------
def test_sequence_detector_repeated_failed_auth():
    now = datetime.now(UTC)
    events = [
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
    ]

    detector = AttackSequenceDetector()
    steps = detector.detect(events)

    # Should detect repeated_failed_auth step
    failed_auth_steps = [s for s in steps if s["step_name"] == "repeated_failed_auth"]
    assert len(failed_auth_steps) == 1
    assert len(failed_auth_steps[0]["matched_event_ids"]) == 3


def test_sequence_detector_full_chain():
    now = datetime.now(UTC)
    events = [
        # Step 1: Repeated failed auth
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
        {
            "alert_id": uuid4(),
            "event_ts": now.isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "alice",
        },
        # Step 2: Successful auth
        {
            "alert_id": uuid4(),
            "event_ts": (now + timedelta(minutes=5)).isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "success",
            "username": "alice",
        },
        # Step 3: Privileged access
        {
            "alert_id": uuid4(),
            "event_ts": (now + timedelta(minutes=10)).isoformat(),
            "category": "authentication",
            "action": "login",
            "outcome": "success",
            "username": "administrator",
        },
        # Step 4: Suspicious process
        {
            "alert_id": uuid4(),
            "event_ts": (now + timedelta(minutes=15)).isoformat(),
            "category": "process",
            "action": "create",
            "process_name": "mimikatz",
            "command_line": "mimikatz.exe",
            "username": "administrator",
        },
        # Step 5: Network connection
        {
            "alert_id": uuid4(),
            "event_ts": (now + timedelta(minutes=20)).isoformat(),
            "category": "network",
            "action": "connect",
            "source_ip": "10.0.0.50",
            "destination_ip": "185.220.101.42",
            "destination_port": 443,
            "username": "administrator",
        },
        # Step 6: Sensitive DB access
        {
            "alert_id": uuid4(),
            "event_ts": (now + timedelta(minutes=25)).isoformat(),
            "category": "database",
            "action": "query",
            "command_line": "SELECT * FROM customers INTO OUTFILE",
            "username": "administrator",
        },
    ]

    detector = AttackSequenceDetector()
    steps = detector.detect(events)

    step_names = [s["step_name"] for s in steps]
    assert "repeated_failed_auth" in step_names
    assert "successful_auth" in step_names
    assert "privileged_access" in step_names
    assert "suspicious_process" in step_names
    assert "network_connection" in step_names
    assert "sensitive_db_access" in step_names


# ---------------------------------------------------------------------------
# Deduplicator tests
# ---------------------------------------------------------------------------
def test_deduplicator_exact_match():
    c1 = IncidentCandidate()
    c1.title = "Candidate 1"
    aid1 = uuid4()
    c1.add_event(
        alert_id=aid1,
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="authentication",
        severity="high",
        correlation_reasons=[],
    )

    c2 = IncidentCandidate()
    c2.title = "Candidate 2"
    c2.add_event(
        alert_id=aid1,
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="authentication",
        severity="high",
        correlation_reasons=[],
    )

    dedup = Deduplicator()
    result = dedup.deduplicate([c1, c2])

    # Exact match - should keep only one
    assert len(result) == 1


def test_deduplicator_distinct_events():
    c1 = IncidentCandidate()
    c1.title = "Candidate 1"
    aid1 = uuid4()
    c1.add_event(
        alert_id=aid1,
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="authentication",
        severity="high",
        correlation_reasons=[],
    )

    c2 = IncidentCandidate()
    c2.title = "Candidate 2"
    aid2 = uuid4()
    c2.add_event(
        alert_id=aid2,
        source="test",
        source_type="json",
        event_ts=datetime.now(UTC),
        category="network",
        severity="medium",
        correlation_reasons=[],
    )

    dedup = Deduplicator()
    result = dedup.deduplicate([c1, c2])

    # Different events - should keep both
    assert len(result) == 2


# ---------------------------------------------------------------------------
# Correlation engine end-to-end tests
# ---------------------------------------------------------------------------
def test_correlation_engine_basic():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
        source_ip="10.0.0.1",
    )
    a2 = _make_alert(
        event_ts=now + timedelta(minutes=5),
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.SUCCESS,
        username="alice",
        source_ip="10.0.0.1",
    )

    candidates = engine.correlate([a1, a2])

    assert len(candidates) >= 1
    candidate = candidates[0]
    assert candidate.event_count() >= 2
    assert "alice" in candidate.users


def test_correlation_engine_multi_asset():
    engine = CorrelationEngine()

    now = datetime.now(UTC)

    # Windows event
    win_event = _make_alert(
        event_ts=now,
        source_type="windows_event_log",
        category=EventCategory.PROCESS,
        action="create",
        process_name="powershell.exe",
        command_line="powershell -enc",
        hostname="WIN-01",
        username="admin",
    )

    # Linux event
    linux_event = _make_alert(
        event_ts=now + timedelta(minutes=5),
        source_type="auth_log",
        category=EventCategory.AUTHENTICATION,
        action="login",
        outcome=EventOutcome.FAILURE,
        hostname="LINUX-01",
        username="admin",
        source_ip="10.0.0.1",
    )

    # AD event
    ad_event = _make_alert(
        event_ts=now + timedelta(minutes=10),
        source_type="active_directory",
        category=EventCategory.AUTHENTICATION,
        action="login",
        outcome=EventOutcome.SUCCESS,
        username="admin",
        source_ip="10.0.0.1",
    )

    candidates = engine.correlate([win_event, linux_event, ad_event])

    assert len(candidates) >= 1
    # All three should be in the same candidate (shared username + time window)
    candidate = candidates[0]
    assert candidate.event_count() == 3
    assert "windows_event_log" in candidate.source_types
    assert "auth_log" in candidate.source_types
    assert "active_directory" in candidate.source_types


def test_correlation_engine_with_signals():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    alert_id = uuid4()
    a1 = _make_alert(
        alert_id=str(alert_id),
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
    )

    signal = Signal(
        detector_id="test-detector",
        detector_type="deterministic",
        rule_id="rule-001",
        alert_ids=[alert_id],
        severity="high",
        confidence=0.9,
        explanation="Failed login detected",
        mitre_techniques=["T1110.001"],
    )

    candidates = engine.correlate([a1], signals=[signal])

    assert len(candidates) >= 1
    candidate = candidates[0]
    assert len(candidate.signal_ids) == 1
    assert "T1110.001" in candidate.mitre_techniques


def test_correlation_engine_preserves_original_events():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
        source_ip="10.0.0.1",
        command_line="curl http://evil.com",
    )

    candidates = engine.correlate([a1])

    assert len(candidates) == 1
    candidate = candidates[0]
    event = candidate.correlated_events[0]
    assert event.raw_event_ref.get("command_line") == "curl http://evil.com"
    assert event.raw_event_ref.get("username") == "alice"
    assert event.alert_id == a1.alert_id


def test_correlation_engine_attack_sequence():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    # Build a full attack chain
    events = []
    # Repeated failed auth
    for i in range(3):
        events.append(
            _make_alert(
                event_ts=now + timedelta(minutes=i),
                category=EventCategory.AUTHENTICATION,
                outcome=EventOutcome.FAILURE,
                username="admin",
                source_ip="10.0.0.1",
            )
        )
    # Successful auth
    events.append(
        _make_alert(
            event_ts=now + timedelta(minutes=10),
            category=EventCategory.AUTHENTICATION,
            outcome=EventOutcome.SUCCESS,
            username="admin",
            source_ip="10.0.0.1",
        )
    )
    # Privileged access
    events.append(
        _make_alert(
            event_ts=now + timedelta(minutes=15),
            category=EventCategory.AUTHENTICATION,
            outcome=EventOutcome.SUCCESS,
            username="administrator",
            source_ip="10.0.0.1",
        )
    )
    # Suspicious process
    events.append(
        _make_alert(
            event_ts=now + timedelta(minutes=20),
            category=EventCategory.PROCESS,
            action="create",
            process_name="mimikatz",
            username="administrator",
        )
    )
    # Network connection
    events.append(
        _make_alert(
            event_ts=now + timedelta(minutes=25),
            category=EventCategory.NETWORK,
            action="connect",
            source_ip="10.0.0.1",
            destination_ip="185.220.101.42",
            destination_port=443,
        )
    )
    # Sensitive DB access
    events.append(
        _make_alert(
            event_ts=now + timedelta(minutes=30),
            category=EventCategory.DATABASE,
            action="query",
            command_line="SELECT * FROM customers INTO OUTFILE",
            username="administrator",
        )
    )

    candidates = engine.correlate(events)

    assert len(candidates) >= 1
    candidate = candidates[0]
    assert len(candidate.attack_sequences) >= 3  # Multiple steps detected
    assert candidate.sequence_confidence > 0


def test_correlation_engine_does_not_suppress_distinct_events():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    # Two distinct events with similar descriptions but different IDs
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
        source_ip="10.0.0.1",
    )
    a2 = _make_alert(
        event_ts=now + timedelta(minutes=1),
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="bob",
        source_ip="10.0.0.2",
    )

    candidates = engine.correlate([a1, a2])

    # Both events should be preserved (different users, different IPs)
    total_events = sum(c.event_count() for c in candidates)
    assert total_events >= 2


def test_correlation_engine_promote_and_dismiss():
    engine = CorrelationEngine()

    now = datetime.now(UTC)
    a1 = _make_alert(
        event_ts=now,
        category=EventCategory.AUTHENTICATION,
        outcome=EventOutcome.FAILURE,
        username="alice",
    )

    candidates = engine.correlate([a1])
    assert len(candidates) == 1

    candidate_id = str(candidates[0].candidate_id)

    # Promote
    promoted = engine.promote_candidate(candidate_id)
    assert promoted is not None
    assert promoted.status == IncidentCandidateStatus.PROMOTED

    # Dismiss
    dismissed = engine.dismiss_candidate(candidate_id)
    assert dismissed is not None
    assert dismissed.status == IncidentCandidateStatus.DISMISSED


# ---------------------------------------------------------------------------
# Correlation reason enum tests
# ---------------------------------------------------------------------------
def test_correlation_reasons():
    assert CorrelationReason.SAME_USER.value == "same_user"
    assert CorrelationReason.SAME_HOST.value == "same_host"
    assert CorrelationReason.SAME_SOURCE_IP.value == "same_source_ip"
    assert CorrelationReason.AUTH_SEQUENCE.value == "auth_sequence"
    assert CorrelationReason.ATTACK_SEQUENCE.value == "attack_sequence"
    assert CorrelationReason.RULE_RELATIONSHIP.value == "rule_relationship"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
