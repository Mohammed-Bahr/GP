import json

from app.detection import DetectionEngine
from app.logger import append_alert, append_event
from traffic.generator import build_requests


def event(index, kind, username=None, endpoint="/auth/login", status=401):
    return {
        "timestamp": "2026-12-14T08:00:00.000Z",
        "event_id": f"event-{index}",
        "event_type": kind,
        "source_ip": "192.0.2.10",
        "username": username,
        "endpoint": endpoint,
        "status_code": status,
    }


def test_normal_event_does_not_alert(tmp_path, monkeypatch):
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "events.jsonl"))
    engine = DetectionEngine()
    assert engine.process(event(1, "health_check", endpoint="/health", status=200)) == []


def test_brute_force_alert_references_source_events(tmp_path, monkeypatch):
    monkeypatch.setenv("ALERT_LOG_FILE", str(tmp_path / "alerts.jsonl"))
    engine = DetectionEngine()
    raw = [event(i, "login_failure", "alice") for i in range(5)]
    alerts = [alert for record in raw for alert in engine.process(record)]
    brute_force = next(alert for alert in alerts if alert["rule_id"] == "AUTH-001")
    assert set(brute_force["related_event_ids"]) == {record["event_id"] for record in raw}
    append_alert(brute_force)
    assert json.loads((tmp_path / "alerts.jsonl").read_text()) == brute_force


def test_account_targeting_and_success_after_failures():
    engine = DetectionEngine()
    target_engine = DetectionEngine()
    targeted = [event(i, "login_failure", name) for i, name in enumerate(("alice", "bob", "admin", "unknown-a", "unknown-b"))]
    targeting_alerts = [alert for record in targeted for alert in target_engine.process(record)]
    assert any(alert["rule_id"] == "AUTH-002" for alert in targeting_alerts)

    failures = [event(i, "login_failure", "alice") for i in range(3)]
    alerts = [alert for record in failures for alert in engine.process(record)]
    alerts.extend(engine.process(event(4, "login_success", "alice", status=200)))
    assert any(alert["rule_id"] == "AUTH-003" for alert in alerts)


def test_repeated_admin_denial_and_api_enumeration():
    engine = DetectionEngine()
    denied = [event(i, "admin_access_denied", endpoint="/api/admin", status=403) for i in range(4)]
    access_alerts = [alert for record in denied for alert in engine.process(record)]
    assert any(alert["rule_id"] == "ACCESS-001" for alert in access_alerts)

    engine = DetectionEngine()
    probes = [event(i, "not_found", endpoint=f"/api/resource-{i}", status=404) for i in range(6)]
    probe_alerts = [alert for record in probes for alert in engine.process(record)]
    assert any(alert["rule_id"] == "API-001" for alert in probe_alerts)


def test_alert_cooldown_and_generator_reproducibility():
    engine = DetectionEngine()
    generated = [event(i, "login_failure", "alice") for i in range(10)]
    alerts = [alert for record in generated for alert in engine.process(record)]
    assert len([alert for alert in alerts if alert["rule_id"] == "AUTH-001"]) == 1
    assert len(build_requests("failed_logins", attempts=7, username="alice")) == 7
    assert len(build_requests("login_after_failures", attempts=3, username="alice")) == 4


def test_raw_event_persistence_keeps_only_supplied_safe_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "events.jsonl"))
    safe_event = event(1, "login_failure", "alice")
    append_event(safe_event)
    contents = (tmp_path / "events.jsonl").read_text()
    assert "password" not in contents
    assert json.loads(contents) == safe_event
