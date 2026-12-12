"""Central exception hierarchy for the Autonomous SOC platform."""

from __future__ import annotations


class AutonomousSocError(Exception):
    """Base exception for all platform errors."""

    def __init__(self, message: str, *, code: str | None = None, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.__class__.__name__
        self.details = details or {}

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class ConfigurationError(AutonomousSocError):
    """Raised when configuration is invalid or cannot be loaded."""


class SecretResolutionError(ConfigurationError):
    """Raised when a secret reference cannot be resolved."""


class SourceError(AutonomousSocError):
    """Raised when an event source is unavailable or returns invalid data."""


class CheckpointError(SourceError):
    """Raised when checkpoint read/write fails."""


class ProcessingError(AutonomousSocError):
    """Raised during event parsing, normalization, enrichment, or deduplication."""


class ParseError(ProcessingError):
    """Raised when an event cannot be parsed."""


class ValidationError(ProcessingError):
    """Raised when an event fails schema validation."""


class DetectionError(AutonomousSocError):
    """Raised during detection evaluation."""


class CorrelationError(AutonomousSocError):
    """Raised during incident correlation."""


class LLMError(AutonomousSocError):
    """Raised when an LLM provider call fails."""


class ContextBudgetExceeded(LLMError):
    """Raised when the LLM context budget is exceeded."""


class PolicyError(AutonomousSocError):
    """Raised when a response policy denies or cannot evaluate an action."""


class ApprovalError(PolicyError):
    """Raised when an action is not approved."""


class ResponseError(AutonomousSocError):
    """Raised when response execution fails."""


class StorageError(AutonomousSocError):
    """Raised when persistence operations fail."""


class HealthError(AutonomousSocError):
    """Raised when a health check fails."""


__all__ = [
    "AutonomousSocError",
    "ConfigurationError",
    "SecretResolutionError",
    "SourceError",
    "CheckpointError",
    "ProcessingError",
    "ParseError",
    "ValidationError",
    "DetectionError",
    "CorrelationError",
    "LLMError",
    "ContextBudgetExceeded",
    "PolicyError",
    "ApprovalError",
    "ResponseError",
    "StorageError",
    "HealthError",
]
