"""Small in-process security detectors for the simulated enterprise API."""

import os
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any

from app.logger import new_event_id, utc_timestamp


class DetectionEngine:
    """Evaluate completed request events using bounded, configurable windows."""

    def __init__(self, thresholds: dict[str, int] | None = None, cooldown_seconds: int = 60):
        self.thresholds = {
            "brute_force": int(os.getenv("DETECT_BRUTE_FORCE_THRESHOLD", "5")),
            "account_targeting": int(os.getenv("DETECT_ACCOUNT_TARGETING_THRESHOLD", "5")),
            "success_after_failures": int(os.getenv("DETECT_SUCCESS_AFTER_FAILURES_THRESHOLD", "3")),
            "admin_denials": int(os.getenv("DETECT_ADMIN_DENIALS_THRESHOLD", "4")),
            "enumeration_paths": int(os.getenv("DETECT_ENUMERATION_PATHS_THRESHOLD", "6")),
            "enumeration_404s": int(os.getenv("DETECT_ENUMERATION_404_THRESHOLD", "4")),
        }
        if thresholds:
            self.thresholds.update(thresholds)
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self._lock = Lock()
        self._history: OrderedDict[str, deque[tuple[datetime, dict[str, Any]]]] = OrderedDict()
        self._last_alert: dict[tuple[str, str], datetime] = {}
        self._max_sources = 10_000
        self._max_events_per_source = 1_000

    def process(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        source = event.get("source_ip", "unknown")
        findings: list[tuple[str, str, str, str, dict[str, Any], list[str]]] = []
        with self._lock:
            if source not in self._history and len(self._history) >= self._max_sources:
                evicted_source, _ = self._history.popitem(last=False)
                for key in [key for key in self._last_alert if key[1] == evicted_source]:
                    del self._last_alert[key]
            queue = self._history.setdefault(source, deque(maxlen=self._max_events_per_source))
            self._history.move_to_end(source)
            queue.append((now, event))
            cutoff = now - timedelta(minutes=5)
            while queue and queue[0][0] < cutoff:
                queue.popleft()
            history = [item for item in queue]

            failed = [(t, e) for t, e in history if e.get("event_type") == "login_failure" and t >= now - timedelta(seconds=60)]
            if len(failed) >= self.thresholds["brute_force"]:
                findings.append(("AUTH-001", "brute_force", "high", "Repeated failed logins from one source", {"failed_attempts": len(failed), "time_window_seconds": 60}, [e["event_id"] for _, e in failed]))
            by_user = {e.get("username") for _, e in failed if e.get("username")}
            if len(by_user) >= self.thresholds["account_targeting"]:
                findings.append(("AUTH-002", "account_targeting", "high", "Failed logins target multiple accounts from one source", {"distinct_accounts": len(by_user), "usernames": sorted(by_user), "time_window_seconds": 60}, [e["event_id"] for _, e in failed]))
            if event.get("event_type") == "login_success":
                recent_failures = [(t, e) for t, e in history[:-1] if e.get("event_type") == "login_failure" and e.get("username") == event.get("username") and t >= now - timedelta(minutes=5)]
                if len(recent_failures) >= self.thresholds["success_after_failures"]:
                    findings.append(("AUTH-003", "success_after_failures", "medium", "Successful login followed repeated failures for the account", {"failed_attempts": len(recent_failures), "time_window_seconds": 300}, [e["event_id"] for _, e in recent_failures] + [event["event_id"]]))
            denials = [(t, e) for t, e in history if e.get("event_type") == "admin_access_denied" and t >= now - timedelta(seconds=60)]
            if len(denials) >= self.thresholds["admin_denials"]:
                findings.append(("ACCESS-001", "repeated_unauthorized_access", "medium", "Repeated denied access to the administrative resource", {"denied_attempts": len(denials), "resource": "/api/admin", "time_window_seconds": 60}, [e["event_id"] for _, e in denials]))
            api_requests = [(t, e) for t, e in history if t >= now - timedelta(seconds=60) and e.get("endpoint", "").startswith("/api/")]
            paths = {e.get("endpoint") for _, e in api_requests}
            missing = [(t, e) for t, e in api_requests if e.get("status_code") == 404]
            if len(paths) >= self.thresholds["enumeration_paths"] or len(missing) >= self.thresholds["enumeration_404s"]:
                findings.append(("API-001", "api_enumeration", "medium", "High diversity of API paths or repeated missing API resources", {"distinct_api_paths": len(paths), "not_found_api_requests": len(missing), "time_window_seconds": 60}, [e["event_id"] for _, e in api_requests]))

            alerts = []
            for rule_id, alert_type, severity, description, evidence, related_ids in findings:
                fingerprint = (rule_id, source)
                previous = self._last_alert.get(fingerprint)
                if previous and now - previous < self.cooldown:
                    continue
                self._last_alert[fingerprint] = now
                alerts.append({
                    "alert_id": new_event_id(),
                    "timestamp": utc_timestamp(),
                    "rule_id": rule_id,
                    "alert_type": alert_type,
                    "severity": severity,
                    "source_ip": source,
                    "username": event.get("username"),
                    "description": description,
                    "evidence": evidence,
                    "related_event_ids": list(dict.fromkeys(related_ids)),
                    "status": "new",
                })
            return alerts
