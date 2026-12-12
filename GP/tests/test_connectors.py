"""Tests for ingestion connectors and synthetic test events."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime

import pytest

from autonomous_soc.core.models import ConnectorStatus, RawEvent
from autonomous_soc.ingestion import (
    connector_registry,
    create_connector,
)
from autonomous_soc.ingestion.base import EventSourceAdapter
from autonomous_soc.ingestion.connectors import SOURCE_CONNECTORS
from autonomous_soc.ingestion.static import StaticJSONSource
from autonomous_soc.ingestion.webhook import WebhookSource
from autonomous_soc.ingestion.poll import APIPollingSource
from autonomous_soc.ingestion.tail import FileTailSource
from autonomous_soc.ingestion.stream import StreamSource


# ---------------------------------------------------------------------------
# Helper: validate a RawEvent has all required metadata fields
# ---------------------------------------------------------------------------
def assert_valid_raw_event(event: RawEvent, source_type: str) -> None:
    """Assert that a RawEvent contains all required provenance metadata."""
    assert isinstance(event, RawEvent)
    assert event.raw_id is not None
    assert event.source_id and event.source_id != "unknown"
    assert event.source_type == source_type
    assert event.source_name and event.source_name != "unknown"
    assert event.raw_event is not None
    assert event.connector_status in (
        ConnectorStatus.HEALTHY,
        ConnectorStatus.DEGRADED,
        ConnectorStatus.UNHEALTHY,
        ConnectorStatus.DISCONNECTED,
    )
    assert event.ingestion_timestamp is not None
    assert event.schema_version == "1.0"
    assert event.provenance.source == event.source_id


# ---------------------------------------------------------------------------
# Connector registry tests
# ---------------------------------------------------------------------------
def test_registry_lists_all_sources():
    sources = connector_registry.list_sources()
    assert len(sources) > 0
    assert "static_json" in sources
    assert "webhook" in sources
    assert "api_poll" in sources
    assert "file_tail" in sources
    assert "live_stream" in sources
    # Enterprise
    assert "rest_api" in sources
    assert "juice_shop" in sources
    assert "http_access_log" in sources
    assert "api_auth" in sources
    assert "api_authorization_failure" in sources
    assert "application_error" in sources
    # Linux
    assert "ubuntu_server" in sources
    assert "openssh" in sources
    assert "auth_log" in sources
    assert "syslog" in sources
    assert "auditd" in sources
    assert "process_execution" in sources
    assert "sudo_activity" in sources
    # Identity
    assert "active_directory" in sources
    assert "samba_ad" in sources
    assert "ldap" in sources
    assert "identity_auth" in sources
    assert "account_change" in sources
    assert "group_membership_change" in sources
    assert "privilege_change" in sources
    # Database
    assert "postgresql" in sources
    assert "mysql" in sources
    assert "database_auth_failure" in sources
    assert "database_query" in sources
    assert "database_admin_operation" in sources
    # Windows
    assert "windows_event_log" in sources
    assert "sysmon" in sources
    assert "powershell" in sources
    assert "process_creation" in sources
    assert "network_connection" in sources
    assert "file_registry_activity" in sources
    assert "winrm" in sources
    # Cloud
    assert "localstack" in sources
    assert "cloudtrail" in sources
    assert "iam" in sources
    assert "s3" in sources
    assert "cloud_api" in sources
    # Network
    assert "suricata_eve" in sources
    assert "zeek" in sources
    assert "dns" in sources
    assert "http_event" in sources
    assert "network_flow" in sources
    assert "firewall" in sources
    assert "network_scan" in sources
    # SIEM
    assert "wazuh" in sources
    assert "wazuh_webhook" in sources


def test_registry_unknown_source_raises():
    with pytest.raises(Exception):
        connector_registry.get("nonexistent_source_type")


# ---------------------------------------------------------------------------
# Synthetic event tests for every connector
# ---------------------------------------------------------------------------
CONNECTOR_SYNTHETIC_CASES = [
    # (source_type, kwargs, expected_source_type)
    ("rest_api", {}, "rest_api"),
    ("juice_shop", {}, "juice_shop"),
    ("http_access_log", {}, "http_access_log"),
    ("api_auth", {}, "api_auth"),
    ("api_authorization_failure", {}, "api_authorization_failure"),
    ("application_error", {}, "application_error"),
    ("ubuntu_server", {}, "ubuntu_server"),
    ("openssh", {}, "openssh"),
    ("auth_log", {}, "auth_log"),
    ("syslog", {}, "syslog"),
    ("auditd", {}, "auditd"),
    ("process_execution", {}, "process_execution"),
    ("sudo_activity", {}, "sudo_activity"),
    ("active_directory", {}, "active_directory"),
    ("samba_ad", {}, "samba_ad"),
    ("ldap", {}, "ldap"),
    ("identity_auth", {}, "identity_auth"),
    ("account_change", {}, "account_change"),
    ("group_membership_change", {}, "group_membership_change"),
    ("privilege_change", {}, "privilege_change"),
    ("postgresql", {}, "postgresql"),
    ("mysql", {}, "mysql"),
    ("database_auth_failure", {}, "database_auth_failure"),
    ("database_query", {}, "database_query"),
    ("database_admin_operation", {}, "database_admin_operation"),
    ("windows_event_log", {}, "windows_event_log"),
    ("sysmon", {}, "sysmon"),
    ("powershell", {}, "powershell"),
    ("process_creation", {}, "process_creation"),
    ("network_connection", {}, "network_connection"),
    ("file_registry_activity", {}, "file_registry_activity"),
    ("winrm", {}, "winrm"),
    ("localstack", {}, "localstack"),
    ("cloudtrail", {}, "cloudtrail"),
    ("iam", {}, "iam"),
    ("s3", {}, "s3"),
    ("cloud_api", {}, "cloud_api"),
    ("suricata_eve", {}, "suricata_eve"),
    ("zeek", {}, "zeek"),
    ("dns", {}, "dns"),
    ("http_event", {}, "http_event"),
    ("network_flow", {}, "network_flow"),
    ("firewall", {}, "firewall"),
    ("network_scan", {}, "network_scan"),
    ("wazuh", {}, "wazuh"),
    ("wazuh_webhook", {}, "wazuh_webhook"),
    # Mode-based connectors
    ("static_json", {"path": "/tmp/nonexistent.json"}, "static_dataset"),
    ("webhook", {}, "http_webhook"),
    ("api_poll", {"endpoint": "http://example.com/api"}, "api_poll"),
    ("file_tail", {"path": "/tmp/nonexistent.log"}, "file_tail"),
    ("live_stream", {}, "live_stream"),
]


@pytest.mark.parametrize("source_type,kwargs,expected_type", CONNECTOR_SYNTHETIC_CASES)
def test_every_connector_generates_valid_synthetic_event(
    source_type, kwargs, expected_type, tmp_path
):
    """Every connector must produce a valid synthetic RawEvent with full metadata."""
    # static_json requires a real file; create a temp one
    if source_type == "static_json":
        p = tmp_path / "synthetic.json"
        p.write_text(json.dumps([{"event_id": "syn-1", "action": "test"}]))
        kwargs = {**kwargs, "path": str(p)}

    connector = create_connector(source_type, **kwargs)
    assert isinstance(connector, EventSourceAdapter)
    assert connector.source_type == expected_type

    event = connector.generate_synthetic_event()
    assert_valid_raw_event(event, expected_type)

    # Connector should report healthy after synthetic event generation
    assert connector.health() in (
        ConnectorStatus.HEALTHY,
        ConnectorStatus.DEGRADED,
    )


def test_synthetic_events_have_distinct_content(tmp_path):
    """Synthetic events from different connectors should have distinct content."""
    events = {}
    for source_type, kwargs, expected_type in CONNECTOR_SYNTHETIC_CASES:
        test_kwargs = dict(kwargs)
        if source_type == "static_json":
            p = tmp_path / "synthetic.json"
            p.write_text(json.dumps([{"event_id": "syn-1", "action": "test"}]))
            test_kwargs["path"] = str(p)
        connector = create_connector(source_type, **test_kwargs)
        event = connector.generate_synthetic_event()
        events[source_type] = event

    # All events should have different raw_event content
    raw_contents = [json.dumps(e.raw_event, sort_keys=True, default=str) for e in events.values()]
    assert len(set(raw_contents)) == len(raw_contents), "Synthetic events should be distinct"


# ---------------------------------------------------------------------------
# Static JSON/JSONL connector tests
# ---------------------------------------------------------------------------
def test_static_json_connector_parses_list():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(
            [
                {"event_id": "e1", "action": "login", "outcome": "failure"},
                {"event_id": "e2", "action": "logout", "outcome": "success"},
            ],
            f,
        )
        path = f.name
    try:
        connector = StaticJSONSource(path, source_id="test_static", source_type="test_static")
        events = list(connector.events())
        assert len(events) == 2
        assert events[0].original_event_id == "e1"
        assert events[1].original_event_id == "e2"
        assert events[0].raw_event["action"] == "login"
        assert events[1].raw_event["action"] == "logout"
        for ev in events:
            assert_valid_raw_event(ev, "test_static")
    finally:
        os.unlink(path)


def test_static_jsonl_connector_parses_lines():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
        f.write('{"event_id": "j1", "action": "login"}\n')
        f.write('{"event_id": "j2", "action": "logout"}\n')
        path = f.name
    try:
        connector = StaticJSONSource(path, source_id="test_jsonl", source_type="test_jsonl")
        events = list(connector.events())
        assert len(events) == 2
        assert events[0].original_event_id == "j1"
        assert events[1].original_event_id == "j2"
    finally:
        os.unlink(path)


def test_static_json_with_events_key():
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump({"events": [{"event_id": "w1", "action": "start"}]}, f)
        path = f.name
    try:
        connector = StaticJSONSource(path, source_id="test_events_key")
        events = list(connector.events())
        assert len(events) == 1
        assert events[0].original_event_id == "w1"
    finally:
        os.unlink(path)


def test_static_missing_file_raises():
    with pytest.raises(Exception):
        StaticJSONSource("/tmp/definitely_does_not_exist_12345.json")


# ---------------------------------------------------------------------------
# Stream connector tests
# ---------------------------------------------------------------------------
def test_stream_connector_push_and_collect():
    connector = StreamSource(source_id="test_stream")
    connector.connect()
    try:
        connector.push({"event_id": "s1", "action": "push_test"})
        connector.push({"event_id": "s2", "action": "push_test2"})
        events = []
        for _ in range(2):
            for ev in connector.events():
                events.append(ev)
                if len(events) == 2:
                    break
            if len(events) == 2:
                break
        assert len(events) == 2
        assert events[0].original_event_id == "s1"
        assert events[1].original_event_id == "s2"
        for ev in events:
            assert_valid_raw_event(ev, "live_stream")
    finally:
        connector.disconnect()


# ---------------------------------------------------------------------------
# Webhook connector tests
# ---------------------------------------------------------------------------
def test_webhook_connector_requires_auth():
    connector = WebhookSource(
        source_id="test_webhook",
        host="127.0.0.1",
        port=19999,
        auth_token="secret-token",
    )
    assert connector.auth_token == "secret-token"
    assert connector.host == "127.0.0.1"
    # Synthetic event should be valid
    event = connector.generate_synthetic_event()
    assert_valid_raw_event(event, "http_webhook")


def test_webhook_connector_no_auth():
    connector = WebhookSource(source_id="test_webhook_noauth", host="127.0.0.1", port=19998)
    assert connector.auth_token is None
    event = connector.generate_synthetic_event()
    assert_valid_raw_event(event, "http_webhook")


# ---------------------------------------------------------------------------
# API polling connector tests
# ---------------------------------------------------------------------------
def test_api_polling_connector_requires_endpoint():
    connector = APIPollingSource(
        source_id="test_poll", endpoint="", source_type="api_poll"
    )
    with pytest.raises(Exception):
        connector.connect()
    assert connector.health() == ConnectorStatus.UNHEALTHY


def test_api_polling_connector_auth_config():
    connector = APIPollingSource(
        source_id="test_poll_auth",
        endpoint="http://example.com/api",
        auth_type="bearer",
        auth_token="token-123",
    )
    assert connector.auth_type == "bearer"
    assert connector.auth_token == "token-123"
    event = connector.generate_synthetic_event()
    assert_valid_raw_event(event, "api_poll")


# ---------------------------------------------------------------------------
# File tail connector tests
# ---------------------------------------------------------------------------
def test_file_tail_connector_missing_file_raises():
    connector = FileTailSource(
        path="/tmp/nonexistent_tail_12345.log", source_id="test_tail"
    )
    with pytest.raises(Exception):
        connector.connect()


# ---------------------------------------------------------------------------
# RawEvent metadata preservation test
# ---------------------------------------------------------------------------
def test_raw_event_preserves_all_required_metadata():
    event = RawEvent(
        source_id="src-001",
        source_type="test_source",
        source_name="Test Source",
        original_event_id="orig-123",
        source_timestamp=datetime.now(UTC),
        raw_event={"key": "value", "nested": {"a": 1}},
        connector_status=ConnectorStatus.HEALTHY,
    )
    assert event.source_id == "src-001"
    assert event.source_type == "test_source"
    assert event.source_name == "Test Source"
    assert event.original_event_id == "orig-123"
    assert event.raw_event == {"key": "value", "nested": {"a": 1}}
    assert event.connector_status == ConnectorStatus.HEALTHY
    assert event.ingestion_timestamp is not None
    assert event.payload_hash is not None
    assert event.payload_hash.startswith("sha256:")
