"""Conftest for the Autonomous SOC test suite."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from autonomous_soc.core.config import AppConfig, load_config
from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome, RawEvent


@pytest.fixture
def tmp_dir(tmp_path):
    return tmp_path


@pytest.fixture
def app_config(tmp_dir):
    return AppConfig(profile="offline", data_dir=str(tmp_dir / "data"), storage_db=str(tmp_dir / "soc.db"))


@pytest.fixture
def sample_raw_event():
    return RawEvent(
        source_id="test",
        payload_ref="test:0",
        payload_hash="sha256:abc",
        content_type="application/json",
    )


@pytest.fixture
def sample_alert_event():
    return AlertEvent(
        source="test",
        source_type="static_json",
        category=EventCategory.AUTHENTICATION,
        action="login",
        outcome=EventOutcome.FAILURE,
        host={"name": "host-1", "ip": "10.0.0.1"},
        user={"name": "alice"},
        network={"src_ip": "10.0.0.2", "dst_ip": "10.0.0.1"},
    )


@pytest.fixture
def sample_dataset(tmp_dir):
    p = tmp_dir / "dataset.json"
    p.write_text('[{"event_id": "e1", "action": "login", "outcome": "failure"}]')
    return str(p)
