"""Attack sequence detection.

Detects multi-stage attack sequences across correlated events:

1. Repeated failed authentication (brute force / password spraying)
2. Successful authentication (possible brute force success)
3. Privileged access (privilege escalation / admin access)
4. Suspicious process execution (malicious tool execution)
5. Network connection (C2 or data exfiltration)
6. Access to a sensitive database (data access / exfiltration)

Each sequence is detected independently - not all steps are required for
a sequence match. Confidence increases with more steps matched.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome


class AttackSequenceDetector:
    """Detects multi-stage attack sequences in correlated events."""

    # Step definitions: name -> matching predicate
    SEQUENCE_STEPS: dict[str, dict[str, Any]] = {
        "repeated_failed_auth": {
            "category": EventCategory.AUTHENTICATION,
            "outcome": EventOutcome.FAILURE,
            "min_count": 3,
            "description": "Repeated failed authentication attempts",
            "mitre": "T1110.001",
        },
        "successful_auth": {
            "category": EventCategory.AUTHENTICATION,
            "outcome": EventOutcome.SUCCESS,
            "min_count": 1,
            "description": "Successful authentication",
            "mitre": "T1078",
        },
        "privileged_access": {
            "category": EventCategory.AUTHENTICATION,
            "privileged_users": ["admin", "administrator", "root", "sa"],
            "min_count": 1,
            "description": "Privileged account access",
            "mitre": "T1078",
        },
        "suspicious_process": {
            "category": EventCategory.PROCESS,
            "suspicious_processes": [
                "mimikatz", "pwdump", "procdump", "lazagne", "nc.exe",
                "netcat", "ncat", "psexec",
            ],
            "suspicious_patterns": [
                "-enc", "-encodedcommand", "iex(", "downloadstring",
                "certutil", "bitsadmin",
            ],
            "min_count": 1,
            "description": "Suspicious process execution",
            "mitre": "T1059.001",
        },
        "network_connection": {
            "category": EventCategory.NETWORK,
            "min_count": 1,
            "description": "Network connection",
            "mitre": "T1071",
        },
        "sensitive_db_access": {
            "category": EventCategory.DATABASE,
            "sensitive_operations": ["select *", "into outfile", "dump", "backup"],
            "min_count": 1,
            "description": "Sensitive database access",
            "mitre": "T1530",
        },
    }

    # Step ordering for sequence scoring
    SEQUENCE_ORDER = [
        "repeated_failed_auth",
        "successful_auth",
        "privileged_access",
        "suspicious_process",
        "network_connection",
        "sensitive_db_access",
    ]

    def __init__(self, time_window_minutes: int = 120) -> None:
        self.time_window_minutes = time_window_minutes

    def detect(
        self,
        events: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Detect attack sequences in a list of correlated events.

        Args:
            events: List of CorrelatedEvent dicts (as returned by model_dump)

        Returns:
            List of detected sequence steps with matched event IDs
        """
        if not events:
            return []

        # Convert to alert-like dicts for matching
        alert_dicts = []
        for ev in events:
            alert_dicts.append({
                "alert_id": ev.get("alert_id"),
                "event_ts": ev.get("event_ts"),
                "category": ev.get("category"),
                "action": ev.get("action"),
                "outcome": ev.get("outcome"),
                "username": ev.get("username"),
                "hostname": ev.get("hostname"),
                "process_name": ev.get("process_name"),
                "command_line": ev.get("command_line"),
                "source_ip": ev.get("source_ip"),
                "destination_ip": ev.get("destination_ip"),
                "raw_event_ref": ev.get("raw_event_ref", {}),
            })

        detected_steps: list[dict[str, Any]] = []

        for step_name in self.SEQUENCE_ORDER:
            step_def = self.SEQUENCE_STEPS[step_name]
            matched = self._match_step(alert_dicts, step_def)
            if matched["matched"]:
                detected_steps.append({
                    "step_name": step_name,
                    "step_order": self.SEQUENCE_ORDER.index(step_name),
                    "matched_event_ids": matched["event_ids"],
                    "signal_ids": [],
                    "timestamp": matched.get("timestamp"),
                    "evidence_summary": matched.get("evidence_summary", ""),
                    "confidence": matched.get("confidence", 0.0),
                    "mitre_technique": step_def.get("mitre", ""),
                })

        return detected_steps

    def _match_step(
        self,
        alert_dicts: list[dict[str, Any]],
        step_def: dict[str, Any],
    ) -> dict[str, Any]:
        """Match a single sequence step against events."""
        category = step_def.get("category")
        outcome = step_def.get("outcome")
        min_count = step_def.get("min_count", 1)

        matched_events: list[str] = []
        latest_timestamp = None

        for alert in alert_dicts:
            # Category match
            if category and alert.get("category") != category:
                continue

            # Outcome match (if specified)
            if outcome and alert.get("outcome") != outcome:
                continue

            # Privileged users check
            privileged_users = step_def.get("privileged_users", [])
            if privileged_users:
                username = alert.get("username") or ""
                if not any(pu in username.lower() for pu in privileged_users):
                    continue

            # Suspicious processes check
            suspicious_processes = step_def.get("suspicious_processes", [])
            suspicious_patterns = step_def.get("suspicious_patterns", [])
            if suspicious_processes or suspicious_patterns:
                pname = (alert.get("process_name") or "").lower()
                cmdline = (alert.get("command_line") or "").lower()
                process_match = any(
                    sp in pname for sp in suspicious_processes
                ) or any(
                    pat in cmdline for pat in suspicious_patterns
                )
                if not process_match:
                    continue

            # Sensitive operations check
            sensitive_ops = step_def.get("sensitive_operations", [])
            if sensitive_ops:
                cmdline = (alert.get("command_line") or "").lower()
                if not any(op in cmdline for op in sensitive_ops):
                    continue

            matched_events.append(str(alert["alert_id"]))
            ts = alert.get("event_ts")
            if ts:
                try:
                    ts_dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                    if latest_timestamp is None or ts_dt > latest_timestamp:
                        latest_timestamp = ts_dt
                except (ValueError, TypeError):
                    pass

        matched = len(matched_events) >= min_count
        confidence = min(0.9, len(matched_events) / (min_count * 2)) if matched else 0.0

        return {
            "matched": matched,
            "event_ids": matched_events,
            "timestamp": latest_timestamp.isoformat() if latest_timestamp else None,
            "evidence_summary": f"{len(matched_events)} event(s) matched '{step_def.get('description', step_def)}'",
            "confidence": confidence,
        }


__all__ = ["AttackSequenceDetector"]
