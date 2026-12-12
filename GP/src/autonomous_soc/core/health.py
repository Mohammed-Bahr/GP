"""Health-check interface and registry."""

from __future__ import annotations

from enum import Enum
from typing import Protocol, runtime_checkable

from autonomous_soc.core.exceptions import HealthError


class HealthStatus(str, Enum):
    """Overall health status of a component or the application."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class HealthCheck(Protocol):
    """A component health check.

    Implementations should return quickly and never raise unexpected exceptions;
    failures are reported as ``HealthStatus.UNHEALTHY``.
    """

    name: str

    def check(self) -> HealthStatus:  # pragma: no cover - interface
        ...


class HealthResult:
    """Result of a single health check."""

    def __init__(self, name: str, status: HealthStatus, message: str = "", details: dict | None = None) -> None:
        self.name = name
        self.status = status
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status.value,
            "message": self.message,
            "details": self.details,
        }


class HealthRegistry:
    """Registers and runs health checks."""

    def __init__(self) -> None:
        self._checks: dict[str, HealthCheck] = {}

    def register(self, check: HealthCheck) -> None:
        self._checks[check.name] = check

    def unregister(self, name: str) -> None:
        self._checks.pop(name, None)

    def check(self, name: str) -> HealthResult:
        check = self._checks.get(name)
        if check is None:
            raise HealthError(f"No health check registered: {name}")
        try:
            status = check.check()
        except Exception as exc:  # noqa: BLE001 - convert to unhealthy result
            return HealthResult(name, HealthStatus.UNHEALTHY, str(exc))
        return HealthResult(name, status)

    def check_all(self) -> dict[str, HealthResult]:
        return {name: self.check(name) for name in self._checks}

    def overall_status(self) -> HealthStatus:
        results = self.check_all().values()
        if not results:
            return HealthStatus.HEALTHY
        if any(r.status == HealthStatus.UNHEALTHY for r in results):
            return HealthStatus.UNHEALTHY
        if any(r.status == HealthStatus.DEGRADED for r in results):
            return HealthStatus.DEGRADED
        return HealthStatus.HEALTHY
