"""Core tests for the Autonomous SOC foundation."""

from __future__ import annotations

from autonomous_soc.core.exceptions import AutonomousSocError, ConfigurationError
from autonomous_soc.core.health import HealthStatus
from autonomous_soc.core.models import (
    AlertEvent,
    EvidenceBundle,
    Incident,
    IncidentStatus,
    RawEvent,
    Signal,
)
from autonomous_soc.core.logging import JSONFormatter
from autonomous_soc.privacy.redactor import Redactor, redact_dict


def test_redactor_hides_sensitive_fields():
    data = {"display_name": "alice", "password": "s3cr3t", "api_key": "key-123", "nested": {"secret": "x"}}
    redacted = redact_dict(data)
    assert redacted["display_name"] == "alice"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["nested"]["secret"] == "[REDACTED]"


def test_redactor_redact_alert_preserves_ids(sample_alert_event):
    redactor = Redactor()
    redacted = redactor.redact_alert(sample_alert_event)
    assert redacted.alert_id == sample_alert_event.alert_id
    assert redacted.user.get("name") == "alice"
    assert redacted.network.get("src_ip") == "10.0.0.2"


def test_models_round_trip():
    event = RawEvent(source_id="s", payload_ref="r", payload_hash="sha256:x")
    json_str = event.model_dump_json()
    restored = RawEvent.model_validate_json(json_str)
    assert restored.raw_id == event.raw_id
    assert restored.source_id == "s"


def test_incident_transition():
    inc = Incident(title="t", status=IncidentStatus.NEW)
    inc.transition(IncidentStatus.INVESTIGATING)
    assert inc.status == IncidentStatus.INVESTIGATING


def test_evidence_bundle_truncated_flag():
    bundle = EvidenceBundle(incident_id=incident_id(), max_tokens=10, used_tokens=100, truncated=True)
    assert bundle.truncated is True


def test_autonomous_soc_error():
    err = AutonomousSocError("boom", code="TEST", details={"k": "v"})
    assert err.message == "boom"
    assert err.code == "TEST"
    assert str(err) == "boom"


def test_configuration_error_is_autonomous_soc_error():
    assert issubclass(ConfigurationError, AutonomousSocError)


def test_json_formatter_emits_valid_json():
    import logging

    formatter = JSONFormatter()
    record = logging.LogRecord("test", logging.INFO, "m.py", 1, "hello", None, None)
    out = formatter.format(record)
    import json

    obj = json.loads(out)
    assert obj["level"] == "INFO"
    assert obj["message"] == "hello"


def test_app_config_defaults():
    from autonomous_soc.core.config import AppConfig

    cfg = AppConfig()
    assert cfg.profile == "offline"
    assert cfg.response.dry_run_default is True


def incident_id():
    import uuid

    return uuid.uuid4()


def test_signal_creation():
    sig = Signal(detector_id="d1", detector_type="deterministic", severity="high")
    assert sig.detector_type == "deterministic"
    assert sig.severity == "high"


def test_health_status_enum():
    assert HealthStatus.HEALTHY.value == "healthy"
    assert HealthStatus.UNHEALTHY.value == "unhealthy"
