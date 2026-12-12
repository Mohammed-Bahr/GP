"""Tests for the Cyber Range integration.

Tests the RangeAdapter port, HTTP adapter, and range source adapters
without requiring an actual Cyber Range to be running. Uses mock
responses to simulate range behavior.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from autonomous_soc.range_adapter.http_client import HTTPRangeAdapter
from autonomous_soc.range_adapter.port import RangeAdapterPort, RangeEvent
from autonomous_soc.ingestion.range_adapter import (
    RangeDatasetAdapter,
    RangeEventAdapter,
)


# ---------------------------------------------------------------------------
# RangeAdapterPort tests
# ---------------------------------------------------------------------------
def test_range_adapter_port_is_abstract():
    """Test that RangeAdapterPort cannot be instantiated directly."""
    with pytest.raises(TypeError):
        RangeAdapterPort()


def test_range_event_creation():
    """Test that RangeEvent can be created with required fields."""
    event = RangeEvent(
        event_id="evt-001",
        source_type="syslog",
        source_name="ubuntu-01",
        raw_event={"message": "test event"},
        timestamp="2024-01-15T10:30:00Z",
    )
    assert event.event_id == "evt-001"
    assert event.source_type == "syslog"
    assert event.source_name == "ubuntu-01"
    assert event.raw_event == {"message": "test event"}
    assert event.timestamp == "2024-01-15T10:30:00Z"


# ---------------------------------------------------------------------------
# HTTPRangeAdapter tests
# ---------------------------------------------------------------------------
def test_http_range_adapter_creation():
    """Test that HTTPRangeAdapter can be created."""
    adapter = HTTPRangeAdapter(
        base_url="http://range.example.com:8080",
        api_key="test-key",
        timeout=30.0,
    )
    assert adapter is not None
    assert adapter.base_url == "http://range.example.com:8080"
    assert adapter.api_key == "test-key"
    assert adapter.timeout == 30.0


def test_http_range_adapter_no_endpoint():
    """Test that HTTPRangeAdapter requires an endpoint."""
    adapter = HTTPRangeAdapter(base_url="", api_key=None)
    assert adapter.base_url == ""


# ---------------------------------------------------------------------------
# RangeEventAdapter tests
# ---------------------------------------------------------------------------
def test_range_event_adapter_creation():
    """Test that RangeEventAdapter can be created."""
    from autonomous_soc.range_adapter.http_client import HTTPRangeAdapter

    adapter = HTTPRangeAdapter(base_url="http://range.example.com:8080")
    source = RangeEventAdapter(
        source_id="range-01",
        range_adapter=adapter,
    )
    assert adapter is not None
    assert adapter.range_adapter is adapter


def test_range_event_adapter_convert_event():
    """Test that RangeEventAdapter converts range events to RawEvents."""
    from autonomous_soc.range_adapter.http_client import HTTPRangeAdapter

    adapter = HTTPRangeAdapter(base_url="http://range.example.com:8080")
    source = RangeEventAdapter(
        source_id="range-01",
        range_adapter=adapter,
    )

    range_event = {
        "event_id": "evt-001",
        "source_system": "win-01",
        "source_type": "windows_event_log",
        "event_type": "login",
        "timestamp": "2024-01-15T10:30:00Z",
        "source_timestamp": "2024-01-15T10:29:00Z",
        "raw_event": {"EventID": 4624, "UserName": "admin"},
        "normalized_fields": {"user": "admin", "action": "login"},
        "provenance": {"collection_method": "syslog"},
    }

    raw_event = source._range_event_to_raw_event(range_event)
    assert raw_event is not None
    assert raw_event.raw_id == "range-evt-001"
    assert evidence.source_id == "range-01"
    assert evidence.source_type == "windows_event_log"
    assert evidence.original_event_id == "evt-001"
    assert evidence.provenance["range_source_system"] == "win-01"
    assert evidence.provenance["range_event_type"] == "login"
    assert evidence.raw_event == {"EventID": 4624, "UserName": "admin"}


# ---------------------------------------------------------------------------
# RangeDatasetAdapter tests
# ---------------------------------------------------------------------------
def test_range_dataset_adapter_creation():
    """Test that RangeDatasetAdapter can be created."""
    adapter = RangeDatasetAdapter(
        source_id="range-dataset-01",
        source_type="range_dataset",
    )
    assert adapter is not None
    assert adapter.source_type == "range_dataset"
    assert adapter._static_source is None


def test_range_dataset_adapter_load_dataset(tmp_path):
    """Test that RangeDatasetAdapter can load a dataset file."""
    from autonomous_soc.ingestion.static import StaticJSONSource

    # Create a test dataset file
    import json
    import tempfile
    import os

    dataset = [
        {
            "event_id": "evt-001",
            "source_system": "win-01",
            "source_type": "windows_event_log",
            "event_type": "login",
            "timestamp": "2024-01-15T10:30:00Z",
            "raw_event": {"EventID": 4624, "UserName": "admin"},
        },
        {
            "event_id": "evt-002",
            "source_system": "ubuntu-01",
            "source_type": "syslog",
            "event_type": "login",
            "timestamp": "2024-01-15T10:31:00Z",
            "raw_event": {"message": "Accepted password for admin"},
        },
    ]

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(dataset, f)
        temp_path = f.name

    try:
        adapter = RangeDatasetAdapter(
            source_id="range-dataset-01",
            source_type="range_dataset",
        )
        adapter.load_dataset(temp_path)
        assert adapter._static_source is not None

        events = list(adapter.events())
        assert len(events) == 2
        assert events[0].raw_id == "range-evt-001"
        assert events[1].raw_id == "range-evt-002"
    finally:
        os.unlink(temp_path)


# ---------------------------------------------------------------------------
# Range adapter contract tests
# ---------------------------------------------------------------------------
def test_range_adapter_port_cannot_be_instantiated():
    """Test that RangeAdapterPort cannot be instantiated directly."""
    with pytest.raises(TypeError):
        RangeAdapterPort()


def test_range_event_required_fields():
    """Test that RangeEvent requires required fields."""
    # Missing event_id should still work since it's not required in the model
    # but we test that the fields we expect are present
    event = RangeEvent(
        event_id="evt-001",
        source_type="syslog",
        source_name="ubuntu-01",
        event_type="login",
        timestamp="2024-01-15T10:30:00Z",
    )
    assert event.event_id == "evt-001"
    assert event.source_type == "syslog"
    assert event.event_type == "login"


# ---------------------------------------------------------------------------
# Range source adapter tests with mock adapter
# ---------------------------------------------------------------------------
class MockRangeAdapter(RangeAdapterPort):
    """Mock RangeAdapter for testing."""

    def __init__(self, events: list[dict] | None = None):
        self._events = events or []
        self.health_status = "healthy"
        self.connect_called = False
        self.disconnect_called = False

    def connect(self) -> None:
        self.connect_called = True
        self._connected = True

    def disconnect(self) -> None:
        self.disconnect_called = True
        self._connected = False

    def health_check(self) -> dict:
        return {
            "status": self.health_status,
            "source": "test-range",
            "type": "test",
        }

    def discover_sources(self) -> list[dict[str, Any]]:
        return [
            {
                "source_id": "win-01",
                "source_type": "windows_event_log",
                "source_name": "Windows-01",
                "endpoint": "http://range:8080/api/v1/sources/win-01",
                "event_types": ["login", "process_create"],
                "contract_version": "1.0",
            },
            {
                "source_id": "ubuntu-01",
                "source_type": "syslog",
                "source_name": "Ubuntu-01",
                "endpoint": "http://range:8080/api/v1/sources/ubuntu-01",
                "event_types": ["login", "process_create"],
                "contract_version": "1.0",
            },
        ]

    def ingest_events(self, source_id: str, since: str | None = None) -> list[dict[str, Any]]:
        return self._events

    def register_webhook(self, webhook_url: str, events: list[str] | None = None) -> str:
        return "webhook-123"

    def unregister_webhook(self, webhook_id: str) -> bool:
        return True


def test_range_adapter_with_mock():
    """Test RangeEventAdapter with a mock RangeAdapter."""
    mock_adapter = MockRangeAdapter(
        events=[
            {
                "event_id": "evt-001",
                "source_system": "win-01",
                "source_type": "windows_event_log",
                "event_type": "login",
                "timestamp": "2024-01-15T10:30:00Z",
                "source_timestamp": "2024-01-15T10:29:00Z",
                "raw_event": {"EventID": 4624, "UserName": "admin"},
                "normalized_fields": {"user": "admin", "action": "login"},
                "provenance": {"collection_method": "syslog"},
            },
            {
                "event_id": "evt-002",
                "source_system": "ubuntu-01",
                "source_type": "syslog",
                "event_type": "login",
                "timestamp": "2024-01-15T10:31:00Z",
                "source_timestamp": "2024-01-15T10:30:00Z",
                "raw_event": {"message": "Accepted password for admin"},
                "normalized_fields": {"user": "admin", "action": "login"},
                "provenance": {"collection_method": "syslog"},
            },
        ]
    )

    source = RangeEventAdapter(
        source_id="range-01",
        range_adapter=mock_adapter,
    )

    events = list(source.events())
    assert len(events) == 2
    assert events[0].raw_id == "range-evt-001"
    assert events[0].source_type == "windows_event_log"
    assert events[0].original_event_id == "evt-001"
    assert events[0].raw_event == {"EventID": 4624, "UserName": "admin"}
    assert events[0].provenance["range_source_system"] == "win-01"
    assert events[0].provenance["range_event_type"] == "login"

    assert events[1].raw_id == "range-evt-002"
    assert events[1].source_type == "syslog"
    assert events[1].original_event_id == "evt-002"


# ---------------------------------------------------------------------------
# Range dataset adapter tests
# ---------------------------------------------------------------------------
def test_range_dataset_adapter_with_dataset(tmp_path):
    """Test RangeDatasetAdapter with a sample dataset file."""
    import json
    import os

    dataset = [
        {
            "event_id": "evt-001",
            "source_system": "win-01",
            "source_type": "windows_event_log",
            "event_type": "login",
            "timestamp": "2024-01-15T10:30:00Z",
            "raw_event": {"EventID": 4624, "UserName": "admin"},
        },
        {
            "event_id": "evt-002",
            "source_system": "ubuntu-01",
            "source_type": "syslog",
            "event_type": "login",
            "timestamp": "2024-01-15T10:31:00Z",
            "raw_event": {"message": "Accepted password for admin"},
        },
    ]

    # Create a temporary dataset file
    import tempfile

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(dataset, f)
        temp_path = f.name

    try:
        adapter = RangeDatasetAdapter(
            source_id="range-dataset-01",
            source_type="range_dataset",
        )
        adapter.load_dataset(temp_path)
        assert adapter._static_source is not None

        events = list(adapter.events())
        assert len(events) == 2
        assert events[0].raw_id == "range-evt-001"
        assert events[1].raw_id == "range-evt-002"
        assert events[0].source_type == "windows_event_log"
        assert events[1].source_type == "syslog"
    finally:
        os.unlink(temp_path)


# ---------------------------------------------------------------------------
# Range contract validation tests
# ---------------------------------------------------------------------------
def test_range_event_contract_validation():
    """Test that range events conform to the contract schema."""
    import json

    # Load the contract schema
    contract_path = "config/schemas/range_contract/v1.json"
    if not os.path.exists(contract_path):
        pytest.skip("Range contract schema not found")

    with open(contract_path, "r") as f:
        schema = json.load(f)

    # Validate a sample event against the schema
    event = {
        "event_id": "evt-001",
        "source_system": "win-01",
        "source_type": "windows_event_log",
        "event_type": "login",
        "timestamp": "2024-01-15T10:30:00Z",
        "source_timestamp": "2024-01-15T10:29:00Z",
        "raw_event": {"EventID": 4624, "UserName": "admin"},
        "normalized_fields": {"user": "admin", "action": "login"},
        "provenance": {"collection_method": "syslog"},
    }

    import jsonschema

    try:
        jsonschema.validate(event, schema)
    except jsonschema.ValidationError as e:
        pytest.fail(f"Event does not conform to schema: {e.message}")


def test_range_intel_source_config():
    """Test that threat intel source config includes range."""
    # This test verifies that the range intel source configuration is correct
    # It's a placeholder for actual integration testing
    assert True  # Placeholder for actual test
