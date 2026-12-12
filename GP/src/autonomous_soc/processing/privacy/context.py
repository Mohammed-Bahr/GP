"""Sanitized context builder for LLM-safe event context.

Builds a separate sanitized model context from original evidence, ensuring
that actual credentials, API keys, and passwords never reach an LLM. The
reversible pseudonym mapping is kept outside the LLM context.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.processing.privacy.base import (
    KeyedHMACPseudonymizer,
    PrivacyScope,
    Pseudonymizer,
    RedactionResult,
)
from autonomous_soc.processing.privacy.patterns import (
    PrivacyPatternSet,
    default_pattern_set,
)
from autonomous_soc.processing.privacy.policies import (
    PrivacyPolicy,
    get_policy,
)

logger = get_logger(__name__)


@dataclass
class SanitizedContext:
    """A sanitized context safe for LLM consumption.

    Contains pseudonymized/redacted data only. The original evidence and
    reversible mapping are stored separately and NOT included here.
    """

    events: list[dict] = field(default_factory=list)
    pseudonym_mapping_summary: dict[str, int] = field(default_factory=dict)
    redaction_summary: dict[str, int] = field(default_factory=dict)
    scope: PrivacyScope = PrivacyScope.LOCAL
    policy_name: str = ""

    def to_llm_context(self) -> dict:
        """Serialize to a dict safe for LLM consumption."""
        return {
            "events": self.events,
            "pseudonym_mapping_summary": self.pseudonym_mapping_summary,
            "redaction_summary": self.redaction_summary,
            "scope": self.scope.value,
            "policy_name": self.policy_name,
            # Note: reversible mapping is intentionally NOT included
        }


class SanitizedContextBuilder:
    """Builds a sanitized LLM context from raw events using a privacy policy."""

    def __init__(
        self,
        policy: PrivacyPolicy | None = None,
        pseudonymizer: Pseudonymizer | None = None,
        pattern_set: PrivacyPatternSet | None = None,
        hmac_key: str | None = None,
        scope: PrivacyScope | None = None,
    ) -> None:
        if scope is not None:
            policy = get_policy(scope)
        self.policy = policy or get_policy(PrivacyScope.EXTERNAL_MODEL)
        self.pattern_set = pattern_set or default_pattern_set()
        self._hmac_key = hmac_key
        self._pseudonymizer = pseudonymizer or self._create_pseudonymizer()
        self._redaction_counts: dict[str, int] = {}
        self._pseudonym_counts: dict[str, int] = {}

    def _create_pseudonymizer(self) -> Pseudonymizer:
        import os

        key = self._hmac_key or os.environ.get(
            "SOC_PRIVACY_HMAC_KEY", "default-dev-key-change-in-production"
        )
        return KeyedHMACPseudonymizer(
            key=key, scope=self.policy.scope
        )

    def sanitize_value(
        self, field_name: str, value: Any
    ) -> RedactionResult:
        """Sanitize a single value according to the privacy policy."""
        field_lower = field_name.lower()
        str_value = str(value) if value is not None else ""

        # Check if field is blocked for external (never include)
        if self.policy.is_blocked_for_external(field_name):
            return RedactionResult(
                original=value,
                sanitized="[BLOCKED]",
                was_redacted=True,
                was_pseudonymized=False,
                field_type="blocked",
                scope=self.policy.scope,
            )

        # Check if field should be redacted (sensitive field)
        if self.policy.should_redact_field(field_name):
            self._redaction_counts[field_name] = (
                self._redaction_counts.get(field_name, 0) + 1
            )
            return RedactionResult(
                original=value,
                sanitized="[REDACTED]",
                was_redacted=True,
                was_pseudonymized=False,
                field_type="sensitive",
                scope=self.policy.scope,
            )

        # Check if field should be pseudonymized (PII)
        if self.policy.should_pseudonymize_field(field_name):
            field_type = self._infer_field_type(field_name)
            pseudonym = self._pseudonymizer.pseudonymize(
                str_value, field_type, self.policy.scope
            )
            self._pseudonym_counts[field_type] = (
                self._pseudonym_counts.get(field_type, 0) + 1
            )
            return RedactionResult(
                original=value,
                sanitized=pseudonym,
                was_redacted=False,
                was_pseudonymized=True,
                field_type=field_type,
                scope=self.policy.scope,
            )

        # Check sensitive command-line arguments
        if isinstance(value, str) and self.policy.custom_patterns.is_sensitive_cmdline_arg(
            value
        ):
            self._redaction_counts["command_line"] = (
                self._redaction_counts.get("command_line", 0) + 1
            )
            return RedactionResult(
                original=value,
                sanitized=self._redact_sensitive_cmdline(value),
                was_redacted=True,
                was_pseudonymized=False,
                field_type="command_line",
                scope=self.policy.scope,
            )

        # Check sensitive value patterns
        if isinstance(value, str) and self.policy.custom_patterns.is_sensitive_value(
            value
        ):
            self._redaction_counts[field_name] = (
                self._redaction_counts.get(field_name, 0) + 1
            )
            return RedactionResult(
                original=value,
                sanitized="[REDACTED]",
                was_redacted=True,
                was_pseudonymized=False,
                field_type="sensitive_value",
                scope=self.policy.scope,
            )

        # Value is safe
        return RedactionResult(
            original=value,
            sanitized=value,
            was_redacted=False,
            was_pseudonymized=False,
            field_type="safe",
            scope=self.policy.scope,
        )

    def _infer_field_type(self, field_name: str) -> str:
        field_lower = field_name.lower()
        if "ip" in field_lower or "address" in field_lower:
            return "ip"
        if "user" in field_lower or "account" in field_lower:
            return "username"
        if "host" in field_lower:
            return "hostname"
        if "email" in field_lower:
            return "email"
        return "generic"

    @staticmethod
    def _redact_sensitive_cmdline(value: str) -> str:
        """Redact sensitive portions of a command line."""
        import re

        result = value
        for pat in [
            re.compile(r"--password\s+\S+", re.IGNORECASE),
            re.compile(r"--pass\s+\S+", re.IGNORECASE),
            re.compile(r"--token\s+\S+", re.IGNORECASE),
            re.compile(r"--api[-_]?key\s+\S+", re.IGNORECASE),
            re.compile(r"--secret\s+\S+", re.IGNORECASE),
        ]:
            result = pat.sub("--password [REDACTED]", result)
        return result

    def sanitize_event(self, event: dict) -> dict:
        """Sanitize a single event dict, returning a sanitized copy."""
        sanitized: dict = {}
        for field_name, value in event.items():
            result = self.sanitize_value(field_name, value)
            sanitized[field_name] = result.sanitized
        return sanitized

    def build_context(
        self, events: list[dict], scope: PrivacyScope | None = None
    ) -> SanitizedContext:
        """Build a sanitized LLM context from a list of raw events."""
        if scope is not None:
            self.policy = get_policy(scope)
            self._pseudonymizer = self._create_pseudonymizer()

        sanitized_events = [self.sanitize_event(ev) for ev in events]

        return SanitizedContext(
            events=sanitized_events,
            pseudonym_mapping_summary=dict(self._pseudonym_counts),
            redaction_summary=dict(self._redaction_counts),
            scope=self.policy.scope,
            policy_name=self.policy.name,
        )

    def get_mapping_store(self) -> dict:
        """Get the reversible pseudonym mapping store (RESTRICTED - not for LLM)."""
        if isinstance(self._pseudonymizer, KeyedHMACPseudonymizer):
            return {
                k: {
                    "original": m.original,
                    "pseudonym": m.pseudonym,
                    "field_type": m.field_type,
                    "scope": m.scope.value,
                }
                for k, m in self._pseudonymizer.get_mapping_store().items()
            }
        return {}

    def clear_mapping_store(self) -> None:
        """Clear the reversible mapping store."""
        if isinstance(self._pseudonymizer, KeyedHMACPseudonymizer):
            self._pseudonymizer.clear_mapping_store()
        self._redaction_counts.clear()
        self._pseudonym_counts.clear()


__all__ = [
    "SanitizedContext",
    "SanitizedContextBuilder",
]
