"""Tests for the processing architecture: parsing, normalization, quality, privacy."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from autonomous_soc.core.models import (
    AlertEvent,
    ConnectorStatus,
    EventCategory,
    EventOutcome,
    RawEvent,
)
from autonomous_soc.processing import (
    EXTERNAL_MODEL_POLICY,
    LOCAL_PROCESSING_POLICY,
    PrivacyScope,
    SanitizedContextBuilder,
    get_policy,
)
from autonomous_soc.processing.normalization.schema import (
    NormalizedEvent,
    Normalizer,
    map_ecs_field,
)
from autonomous_soc.processing.parsing import (
    CEFParser,
    JSONParser,
    LEEFParser,
    ParseResult,
    SyslogParser,
    parser_registry,
    register_parser,
)
from autonomous_soc.processing.privacy.base import KeyedHMACPseudonymizer
from autonomous_soc.processing.quality.tracker import (
    DataQualityTracker,
    QualityIssueType,
    SourceReliability,
)


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------
def test_json_parser_basic():
    parser = JSONParser()
    result = parser.parse(
        {
            "event_id": "evt-001",
            "timestamp": "2024-01-15T10:30:00Z",
            "username": "alice",
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "action": "login",
            "category": "authentication",
            "severity": "high",
        }
    )
    assert result.parse_success is True
    assert result.structured["username"] == "alice"
    assert result.structured["source_ip"] == "10.0.0.1"
    assert result.structured["severity"] == "high"
    assert result.raw_reference == "evt-001"


def test_json_parser_missing_timestamp():
    parser = JSONParser()
    result = parser.parse({"event_id": "evt-002", "action": "login"})
    assert result.parse_success is True
    assert "missing_timestamp" in result.quality_issues


def test_syslog_parser_rfc5424():
    parser = SyslogParser()
    msg = "<34>1 2024-01-15T10:30:00Z host.example.com sshd 1234 ID42 Accepted password for alice"
    result = parser.parse({"message": msg})
    assert result.parse_success is True
    assert result.structured["hostname"] == "host.example.com"
    assert result.structured["process_name"] == "sshd"
    assert "alice" in result.structured["message"]


def test_cef_parser():
    parser = CEFParser()
    msg = "CEF:0|Vendor|Product|1.0|100|Test Event|5|src=10.0.0.1 dst=10.0.0.2 spt=1234 dpt=443 proto=tcp suser=alice"
    result = parser.parse({"message": msg})
    assert result.parse_success is True
    assert result.structured["source_ip"] == "10.0.0.1"
    assert result.structured["destination_ip"] == "10.0.0.2"
    assert result.structured["source_port"] == 1234
    assert result.structured["destination_port"] == 443
    assert result.structured["username"] == "alice"


def test_leef_parser():
    parser = LEEFParser()
    msg = "LEEF:2.0|Vendor|Product|1.0|TestEvent|src=10.0.0.1 dst=10.0.0.2 usrName=alice"
    result = parser.parse({"message": msg})
    assert result.parse_success is True
    assert result.structured["source_ip"] == "10.0.0.1"
    assert result.structured["username"] == "alice"


def test_parser_registry():
    parser_registry.register(JSONParser())
    assert parser_registry.get("json") is not None
    assert parser_registry.get("nonexistent") is None
    assert "json" in parser_registry.list_types()


def test_parser_parse_failure():
    parser = JSONParser()
    result = parser.parse("not valid json{{{")
    assert result.parse_success is False
    assert len(result.quality_issues) > 0


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------
def test_normalizer_basic_mapping():
    normalizer = Normalizer(source="test-src", source_type="json")
    parse_result = ParseResult(
        structured={
            "timestamp": "2024-01-15T10:30:00Z",
            "username": "alice",
            "source_ip": "10.0.0.1",
            "action": "login",
            "category": "authentication",
            "severity": "high",
            "event_id": "evt-001",
        },
        quality_issues=[],
        raw_reference="evt-001",
    )
    normalized = normalizer.normalize(parse_result)
    assert isinstance(normalized, NormalizedEvent)
    assert normalized.alert_event.source == "test-src"
    assert normalized.alert_event.source_type == "json"
    assert normalized.alert_event.username == "alice"
    assert normalized.alert_event.source_ip == "10.0.0.1"
    assert normalized.alert_event.severity == "high"
    assert normalized.alert_event.category == EventCategory.AUTHENTICATION


def test_normalizer_never_invents_values():
    normalizer = Normalizer(source="test-src", source_type="json")
    parse_result = ParseResult(
        structured={"action": "login"},
        quality_issues=["missing_timestamp"],
        raw_reference=None,
    )
    normalized = normalizer.normalize(parse_result)
    assert normalized.alert_event.source_ip is None
    assert normalized.alert_event.username is None
    assert normalized.alert_event.hostname is None
    assert "missing_timestamp" in normalized.quality_issues


def test_normalizer_unknown_category():
    normalizer = Normalizer(source="test-src", source_type="json")
    parse_result = ParseResult(
        structured={"category": "unknown_category_xyz"},
        quality_issues=[],
        raw_reference=None,
    )
    normalized = normalizer.normalize(parse_result)
    assert normalized.alert_event.category == EventCategory.OTHER
    assert any("unknown_event_category" in i for i in normalized.quality_issues)


def test_map_ecs_field():
    assert map_ecs_field("source.ip") == "source_ip"
    assert map_ecs_field("user.name") == "username"
    assert map_ecs_field("nonexistent.field") is None


def test_normalizer_custom_field_mapping():
    normalizer = Normalizer(source="test", source_type="json")
    normalizer.add_field_mapping("custom.field", "severity")
    parse_result = ParseResult(
        structured={"custom.field": "critical"},
        quality_issues=[],
        raw_reference=None,
    )
    normalized = normalizer.normalize(parse_result)
    assert normalized.alert_event.severity == "critical"


# ---------------------------------------------------------------------------
# Quality tracker tests
# ---------------------------------------------------------------------------
def test_quality_tracker_record_event():
    tracker = DataQualityTracker()
    tracker.record_event(
        event_id="evt-1",
        source_type="json",
        source_name="test.json",
        is_valid=True,
    )
    report = tracker.get_report()
    assert report.total_events == 1
    assert report.valid_events == 1
    assert report.validity_ratio == 1.0


def test_quality_tracker_duplicate():
    tracker = DataQualityTracker()
    tracker.record_event(event_id="evt-1", source_type="json", source_name="t", is_valid=True)
    tracker.record_event(event_id="evt-1", source_type="json", source_name="t", is_valid=True)
    report = tracker.get_report()
    assert report.duplicate_count == 1


def test_quality_tracker_source_reliability():
    tracker = DataQualityTracker()
    # 10 valid, 0 invalid -> TRUSTED
    for i in range(10):
        tracker.record_event(event_id=f"evt-{i}", source_type="json", source_name="t", is_valid=True)
    assert tracker.compute_source_reliability("json") == SourceReliability.TRUSTED

    # 5 valid, 5 invalid -> UNRELIABLE
    tracker2 = DataQualityTracker()
    for i in range(5):
        tracker2.record_event(event_id=f"evt-{i}", source_type="bad", source_name="t", is_valid=True)
    for i in range(5, 10):
        tracker2.record_event(event_id=f"evt-{i}", source_type="bad", source_name="t", is_valid=False)
    assert tracker2.compute_source_reliability("bad") == SourceReliability.UNRELIABLE


def test_quality_tracker_record_issue():
    tracker = DataQualityTracker()
    tracker.record_issue(
        QualityIssueType.INVALID_TIMESTAMP,
        "Could not parse timestamp",
        field="timestamp",
        source_type="syslog",
    )
    report = tracker.get_report()
    assert report.issue_counts_by_type["invalid_timestamp"] == 1


# ---------------------------------------------------------------------------
# Privacy tests
# ---------------------------------------------------------------------------
def test_hmac_pseudonymizer_deterministic():
    pseudo = KeyedHMACPseudonymizer(key="test-key", scope=PrivacyScope.EXTERNAL_MODEL)
    p1 = pseudo.pseudonymize("10.0.0.1", "ip", PrivacyScope.EXTERNAL_MODEL)
    p2 = pseudo.pseudonymize("10.0.0.1", "ip", PrivacyScope.EXTERNAL_MODEL)
    assert p1 == p2
    assert p1.startswith("psn:")
    assert p1 != "10.0.0.1"


def test_hmac_pseudonymizer_different_scopes():
    pseudo = KeyedHMACPseudonymizer(key="test-key", scope=PrivacyScope.EXTERNAL_MODEL)
    p1 = pseudo.pseudonymize("10.0.0.1", "ip", PrivacyScope.EXTERNAL_MODEL)
    p2 = pseudo.pseudonymize("10.0.0.1", "ip", PrivacyScope.LOCAL)
    assert p1 != p2  # Different scopes produce different pseudonyms


def test_hmac_pseudonymizer_reverse():
    pseudo = KeyedHMACPseudonymizer(key="test-key", scope=PrivacyScope.EXTERNAL_MODEL)
    original = "10.0.0.1"
    pseudonym = pseudo.pseudonymize(original, "ip", PrivacyScope.EXTERNAL_MODEL)
    reversed_val = pseudo.reverse(pseudonym)
    assert reversed_val == original


def test_sanitized_context_builder_redacts_credentials():
    builder = SanitizedContextBuilder(scope=PrivacyScope.EXTERNAL_MODEL)
    context = builder.build_context(
        [
            {
                "username": "alice",
                "password": "s3cr3t",
                "api_key": "AKIAIOSFODNN7EXAMPLE",
                "source_ip": "10.0.0.1",
            }
        ]
    )
    event = context.events[0]
    # For EXTERNAL_MODEL, sensitive fields are blocked, PII is pseudonymized
    assert event["password"] == "[BLOCKED]"
    assert event["api_key"] == "[BLOCKED]"
    assert event["username"] != "alice"  # PII pseudonymized, not redacted
    assert event["username"].startswith("psn:")
    assert event["source_ip"] != "10.0.0.1"  # IP pseudonymized
    assert event["source_ip"].startswith("psn:")


def test_sanitized_context_builder_local_scope_no_redaction():
    builder = SanitizedContextBuilder(scope=PrivacyScope.LOCAL)
    context = builder.build_context(
        [{"username": "alice", "password": "s3cr3t", "source_ip": "10.0.0.1"}]
    )
    event = context.events[0]
    assert event["password"] == "s3cr3t"  # Local scope doesn't redact
    assert event["source_ip"] == "10.0.0.1"  # Local scope doesn't pseudonymize


def test_sanitized_context_different_policies():
    local_policy = LOCAL_PROCESSING_POLICY
    external_policy = EXTERNAL_MODEL_POLICY

    builder_local = SanitizedContextBuilder(policy=local_policy)
    builder_ext = SanitizedContextBuilder(policy=external_policy)

    event = {"username": "alice", "password": "secret", "source_ip": "10.0.0.1"}

    ctx_local = builder_local.build_context([event])
    ctx_ext = builder_ext.build_context([event])

    # Local: password visible, IP visible
    assert ctx_local.events[0]["password"] == "secret"
    assert ctx_local.events[0]["source_ip"] == "10.0.0.1"

    # External: password blocked, IP pseudonymized
    assert ctx_ext.events[0]["password"] == "[BLOCKED]"
    assert ctx_ext.events[0]["source_ip"] != "10.0.0.1"


def test_sanitized_context_blocks_raw_event():
    builder = SanitizedContextBuilder(scope=PrivacyScope.EXTERNAL_MODEL)
    context = builder.build_context(
        [{"username": "alice", "raw_event": {"secret": "data"}, "source_ip": "10.0.0.1"}]
    )
    assert context.events[0]["raw_event"] == "[BLOCKED]"


def test_get_policy():
    assert get_policy(PrivacyScope.LOCAL) is LOCAL_PROCESSING_POLICY
    assert get_policy(PrivacyScope.EXTERNAL_MODEL) is EXTERNAL_MODEL_POLICY
    assert get_policy(PrivacyScope.TEST_DATA) is not LOCAL_PROCESSING_POLICY


def test_pseudonymizer_same_value_same_pseudonym():
    pseudo1 = KeyedHMACPseudonymizer(key="key1", scope=PrivacyScope.EXTERNAL_MODEL)
    pseudo2 = KeyedHMACPseudonymizer(key="key1", scope=PrivacyScope.EXTERNAL_MODEL)
    p1 = pseudo1.pseudonymize("user-alice", "username", PrivacyScope.EXTERNAL_MODEL)
    p2 = pseudo2.pseudonymize("user-alice", "username", PrivacyScope.EXTERNAL_MODEL)
    assert p1 == p2  # Same key = same pseudonym


def test_pseudonymizer_different_key_different_pseudonym():
    pseudo1 = KeyedHMACPseudonymizer(key="key1", scope=PrivacyScope.EXTERNAL_MODEL)
    pseudo2 = KeyedHMACPseudonymizer(key="key2", scope=PrivacyScope.EXTERNAL_MODEL)
    p1 = pseudo1.pseudonymize("user-alice", "username", PrivacyScope.EXTERNAL_MODEL)
    p2 = pseudo2.pseudonymize("user-alice", "username", PrivacyScope.EXTERNAL_MODEL)
    assert p1 != p2  # Different keys = different pseudonyms


# ---------------------------------------------------------------------------
# End-to-end pipeline tests
# ---------------------------------------------------------------------------
def test_pipeline_end_to_end():
    from autonomous_soc.processing import ProcessingPipeline

    pipeline = ProcessingPipeline(
        source="test-json",
        source_type="json",
        privacy_scope=PrivacyScope.EXTERNAL_MODEL,
    )

    raw_event = RawEvent(
        source_id="src-1",
        source_type="json",
        source_name="test.json",
        raw_event={
            "event_id": "evt-1",
            "timestamp": "2024-01-15T10:30:00Z",
            "username": "alice",
            "source_ip": "10.0.0.1",
            "action": "login",
            "category": "authentication",
            "password": "s3cr3t",
        },
    )

    alert_event, privacy_builder = pipeline.process(raw_event)
    assert alert_event is not None
    assert alert_event.username == "alice"
    assert alert_event.source_ip == "10.0.0.1"
    assert alert_event.category == EventCategory.AUTHENTICATION

    # Privacy builder should have sanitized context
    assert privacy_builder is not None
    # Build context with a dict that includes sensitive fields to test redaction
    event_dict = alert_event.model_dump()
    event_dict["password"] = "s3cr3t"  # Simulate sensitive field in context
    context = privacy_builder.build_context([event_dict])
    assert context.events[0]["password"] == "[BLOCKED]"
    assert context.events[0]["source_ip"].startswith("psn:")

    # Quality report
    report = pipeline.get_quality_report()
    assert report["total_events"] >= 1


def test_pipeline_parse_failure():
    from autonomous_soc.processing import ProcessingPipeline

    pipeline = ProcessingPipeline(
        source="test-json",
        source_type="unregistered_parser_type",
        privacy_scope=PrivacyScope.EXTERNAL_MODEL,
    )

    raw_event = RawEvent(
        source_id="src-1",
        source_type="unregistered_parser_type",
        source_name="test",
        raw_event={"data": "value"},
    )

    alert_event, _ = pipeline.process(raw_event)
    assert alert_event is None  # No parser for this source type

    report = pipeline.get_quality_report()
    assert report["total_events"] >= 1
    assert report["invalid_events"] >= 1


# ---------------------------------------------------------------------------
# AlertEvent model tests (new fields)
# ---------------------------------------------------------------------------
def test_alert_event_new_fields():
    event = AlertEvent(
        source="test",
        source_type="json",
        severity="high",
        source_ip="10.0.0.1",
        destination_ip="10.0.0.2",
        source_port=1234,
        destination_port=443,
        protocol="tcp",
        username="alice",
        hostname="host-1",
        process_name="sshd",
        command_line="/usr/sbin/sshd",
        file_path="/etc/passwd",
        authentication_status="success",
        network_status="connected",
    )
    assert event.severity == "high"
    assert event.source_ip == "10.0.0.1"
    assert event.destination_ip == "10.0.0.2"
    assert event.source_port == 1234
    assert event.destination_port == 443
    assert event.protocol == "tcp"
    assert event.username == "alice"
    assert event.hostname == "host-1"
    assert event.process_name == "sshd"
    assert event.command_line == "/usr/sbin/sshd"
    assert event.file_path == "/etc/passwd"
    assert event.authentication_status == "success"
    assert event.network_status == "connected"


def test_alert_event_round_trip():
    event = AlertEvent(
        source="test",
        source_type="json",
        username="alice",
        password_field="should_not_exist",  # This will be ignored by pydantic
    )
    json_str = event.model_dump_json()
    restored = AlertEvent.model_validate_json(json_str)
    assert restored.username == "alice"
    assert restored.source == event.source
