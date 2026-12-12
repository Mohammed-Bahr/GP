"""LLM audit logging.

Records all LLM calls for accountability, cost tracking, and security auditing.
Every LLM call is logged with role, provider, model, token usage, latency,
evidence IDs, and security scan results.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class LLMCallAuditRecord:
    """A single LLM call audit record."""

    call_id: str
    role: str
    provider: str
    model_id: str
    prompt_hash: str
    response_hash: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_seconds: float = 0.0
    success: bool = True
    error: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    evidence_count: int = 0
    security_scan_passed: bool = True
    security_risks: list[str] = field(default_factory=list)
    judge_passed: bool | None = None
    judge_issues: list[str] = field(default_factory=list)
    timestamp: float = 0.0


class LLMAuditLogger:
    """Thread-safe audit logger for LLM calls.

    Records all LLM calls for accountability, cost tracking, and security
    auditing. Records are stored in memory and can be exported for analysis.
    """

    def __init__(self) -> None:
        self._records: list[LLMCallAuditRecord] = []
        self._lock = threading.Lock()
        self._total_calls = 0
        self._total_tokens = 0
        self._total_cost_estimate = 0.0
        self._failed_calls = 0
        self._security_violations = 0

    def record(
        self,
        role: str,
        provider: str,
        model_id: str,
        prompt_hash: str,
        response_hash: str | None,
        input_tokens: int,
        output_tokens: int,
        latency_seconds: float,
        success: bool,
        error: str | None = None,
        evidence_ids: list[str] | None = None,
        security_scan_passed: bool = True,
        security_risks: list[str] | None = None,
        judge_passed: bool | None = None,
        judge_issues: list[str] | None = None,
    ) -> str:
        """Record an LLM call audit record.

        Returns the call ID.
        """
        import time

        record = LLMCallAuditRecord(
            call_id=f"call_{self._total_calls + 1}",
            role=role,
            provider=provider,
            model_id=model_id,
            prompt_hash=prompt_hash,
            response_hash=response_hash,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            latency_seconds=latency_seconds,
            success=success,
            error=error,
            evidence_ids=evidence_ids or [],
            evidence_count=len(evidence_ids or []),
            security_scan_passed=security_scan_passed,
            security_risks=security_risks or [],
            judge_passed=judge_passed,
            judge_issues=judge_issues or [],
            timestamp=__import__("time").time(),
        )

        with self._lock:
            self._records.append(record)
            self._total_calls += 1
            self._total_tokens += record.total_tokens
            if not success:
                self._failed_calls += 1
            if not security_scan_passed:
                self._security_violations += 1

        return record.call_id

    def get_record(self, call_id: str) -> LLMCallAuditRecord | None:
        """Get a specific audit record by ID."""
        with self._lock:
            for record in self._records:
                if record.call_id == call_id:
                    return record
        return None

    def get_all_records(self) -> list[LLMCallAuditRecord]:
        """Get all audit records."""
        with self._lock:
            return list(self._records)

    def get_records_by_role(self, role: str) -> list[LLMCallAuditRecord]:
        """Get all audit records for a specific role."""
        with self._lock:
            return [r for r in self._records if r.role == role]

    def get_failed_calls(self) -> list[LLMCallAuditRecord]:
        """Get all failed LLM calls."""
        with self._lock:
            return [r for r in self._records if not r.success]

    def get_security_violations(self) -> list[LLMCallAuditRecord]:
        """Get all records with security violations."""
        with self._lock:
            return [r for r in self._records if not r.security_scan_passed]

    def get_stats(self) -> dict[str, Any]:
        """Get audit statistics."""
        with self._lock:
            total = self._total_calls
            successful = total - self._failed_calls
            success_rate = (successful / total * 100) if total > 0 else 0.0
            security_violation_rate = (
                (self._security_violations / total * 100) if total > 0 else 0.0
            )

            return {
                "total_calls": total,
                "successful_calls": successful,
                "failed_calls": self._failed_calls,
                "success_rate_percent": round(success_rate, 2),
                "total_tokens": self._total_tokens,
                "security_violations": self._security_violations,
                "security_violation_rate_percent": round(
                    security_violation_rate, 2
                ),
                "roles": self._get_role_stats(),
            }

    def _get_role_stats(self) -> dict[str, dict[str, Any]]:
        """Get per-role statistics."""
        role_stats: dict[str, dict[str, Any]] = {}
        with self._lock:
            for record in self._records:
                role = record.role
                if role not in role_stats:
                    role_stats[role] = {
                        "calls": 0,
                        "successful": 0,
                        "failed": 0,
                        "tokens": 0,
                    }
                role_stats[role]["calls"] += 1
                role_stats[role]["tokens"] += record.total_tokens
                if record.success:
                    role_stats[role]["successful"] += 1
                else:
                    role_stats[role]["failed"] += 1
        return role_stats

    def clear(self) -> None:
        """Clear all audit records."""
        with self._lock:
            self._records.clear()
            self._total_calls = 0
            self._total_tokens = 0
            self._failed_calls = 0
            self._security_violations = 0


# Global audit logger instance
_audit_logger: LLMAuditLogger | None = None


def get_audit_logger() -> LLMAuditLogger:
    """Get the global audit logger instance."""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = LLMAuditLogger()
    return _audit_logger


__all__ = [
    "LLMCallAuditRecord",
    "LLMAuditLogger",
    "get_audit_logger",
]
