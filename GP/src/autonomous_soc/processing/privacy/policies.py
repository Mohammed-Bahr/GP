"""Privacy policies for different processing contexts.

Defines how data should be pseudonymized/redacted depending on whether it
will be processed locally, sent to an external model, used for testing, or
handled as real company data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, ClassVar

from autonomous_soc.processing.privacy.base import (
    PseudonymizationMode,
    PrivacyScope,
)
from autonomous_soc.processing.privacy.patterns import (
    PrivacyPatternSet,
    default_pattern_set,
)


@dataclass
class PrivacyPolicy:
    """A privacy policy that determines how data is protected."""

    name: str
    scope: PrivacyScope
    pseudonymization_mode: PseudonymizationMode
    pseudonymize_ips: bool = True
    pseudonymize_usernames: bool = True
    pseudonymize_hostnames: bool = True
    pseudonymize_emails: bool = True
    redact_api_keys: bool = True
    redact_tokens: bool = True
    redact_passwords: bool = True
    redact_credentials: bool = True
    redact_sensitive_cmdline: bool = True
    custom_patterns: PrivacyPatternSet = field(default_factory=default_pattern_set)
    # Fields that should never leave the local context (always redacted for external)
    always_redact_fields: list[str] = field(default_factory=list)
    # Fields that should never be sent to an external LLM at all
    blocked_for_external: list[str] = field(default_factory=list)

    def should_pseudonymize_field(self, field_name: str) -> bool:
        """Determine if a field should be pseudonymized under this policy."""
        if not self.custom_patterns.is_pii_field(field_name):
            return False
        field_lower = field_name.lower()
        if "ip" in field_lower and self.pseudonymize_ips:
            return True
        if ("user" in field_lower or "account" in field_lower) and self.pseudonymize_usernames:
            return True
        if "host" in field_lower and self.pseudonymize_hostnames:
            return True
        if "email" in field_lower and self.pseudonymize_emails:
            return True
        return False

    # Maps sensitive field name patterns to the policy flag that controls them
    _FIELD_FLAG_MAP: ClassVar[dict[str, str]] = {
        "password": "redact_passwords",
        "passwd": "redact_passwords",
        "pwd": "redact_passwords",
        "secret": "redact_credentials",
        "token": "redact_tokens",
        "api_key": "redact_api_keys",
        "apikey": "redact_api_keys",
        "access_key": "redact_api_keys",
        "private_key": "redact_api_keys",
        "credential": "redact_credentials",
        "authorization": "redact_credentials",
        "session": "redact_credentials",
        "cookie": "redact_credentials",
    }

    def should_redact_field(self, field_name: str) -> bool:
        """Determine if a field should be redacted under this policy."""
        field_lower = field_name.lower()

        # Check flag-specific field patterns first
        for flag_field, flag_name in self._FIELD_FLAG_MAP.items():
            if flag_field in field_lower:
                flag_value = getattr(self, flag_name, True)
                return flag_value

        # General sensitive field check
        if self.custom_patterns.is_sensitive_field(field_name):
            return True
        if field_name in self.always_redact_fields:
            return True
        return False

    def is_blocked_for_external(self, field_name: str) -> bool:
        """Determine if a field is completely blocked from external LLM context."""
        if field_name in self.blocked_for_external:
            return True
        # Credentials and secrets are always blocked for external
        sensitive = self.custom_patterns.is_sensitive_field(field_name)
        if sensitive and self.scope == PrivacyScope.EXTERNAL_MODEL:
            return True
        return False


# Predefined policies

LOCAL_PROCESSING_POLICY = PrivacyPolicy(
    name="local_processing",
    scope=PrivacyScope.LOCAL,
    pseudonymization_mode=PseudonymizationMode.HMAC_KEYED,
    pseudonymize_ips=False,  # Local processing can see real IPs
    pseudonymize_usernames=False,
    pseudonymize_hostnames=False,
    pseudonymize_emails=False,
    redact_api_keys=False,
    redact_tokens=False,
    redact_passwords=False,
    redact_credentials=False,
    redact_sensitive_cmdline=False,
    always_redact_fields=[],
    blocked_for_external=[],
)

EXTERNAL_MODEL_POLICY = PrivacyPolicy(
    name="external_model",
    scope=PrivacyScope.EXTERNAL_MODEL,
    pseudonymization_mode=PseudonymizationMode.HMAC_KEYED,
    pseudonymize_ips=True,
    pseudonymize_usernames=True,
    pseudonymize_hostnames=True,
    pseudonymize_emails=True,
    redact_api_keys=True,
    redact_tokens=True,
    redact_passwords=True,
    redact_credentials=True,
    redact_sensitive_cmdline=True,
    always_redact_fields=[
        "password", "passwd", "secret", "api_key", "apikey",
        "access_key", "private_key", "credential", "authorization",
        "session", "cookie", "jwt", "client_secret",
    ],
    blocked_for_external=[
        "password", "passwd", "secret", "api_key", "apikey",
        "access_key", "private_key", "credential", "authorization",
        "session", "cookie", "jwt", "client_secret",
        "raw_event", "original_event",
    ],
)

TEST_DATA_POLICY = PrivacyPolicy(
    name="test_data",
    scope=PrivacyScope.TEST_DATA,
    pseudonymization_mode=PseudonymizationMode.NONE,
    pseudonymize_ips=False,
    pseudonymize_usernames=False,
    pseudonymize_hostnames=False,
    pseudonymize_emails=False,
    redact_api_keys=False,
    redact_tokens=False,
    redact_passwords=False,
    redact_credentials=False,
    redact_sensitive_cmdline=False,
    always_redact_fields=[],
    blocked_for_external=[],
)

REAL_COMPANY_DATA_POLICY = PrivacyPolicy(
    name="real_company_data",
    scope=PrivacyScope.REAL_COMPANY_DATA,
    pseudonymization_mode=PseudonymizationMode.HMAC_KEYED,
    pseudonymize_ips=True,
    pseudonymize_usernames=True,
    pseudonymize_hostnames=True,
    pseudonymize_emails=True,
    redact_api_keys=True,
    redact_tokens=True,
    redact_passwords=True,
    redact_credentials=True,
    redact_sensitive_cmdline=True,
    always_redact_fields=[
        "password", "passwd", "secret", "api_key", "apikey",
        "access_key", "private_key", "credential", "authorization",
        "session", "cookie", "jwt", "client_secret",
    ],
    blocked_for_external=[
        "password", "passwd", "secret", "api_key", "apikey",
        "access_key", "private_key", "credential", "authorization",
        "session", "cookie", "jwt", "client_secret",
        "raw_event", "original_event",
    ],
)


def get_policy(scope: PrivacyScope) -> PrivacyPolicy:
    """Get the predefined privacy policy for a scope."""
    policies = {
        PrivacyScope.LOCAL: LOCAL_PROCESSING_POLICY,
        PrivacyScope.EXTERNAL_MODEL: EXTERNAL_MODEL_POLICY,
        PrivacyScope.TEST_DATA: TEST_DATA_POLICY,
        PrivacyScope.REAL_COMPANY_DATA: REAL_COMPANY_DATA_POLICY,
    }
    return policies[scope]


__all__ = [
    "PrivacyPolicy",
    "LOCAL_PROCESSING_POLICY",
    "EXTERNAL_MODEL_POLICY",
    "TEST_DATA_POLICY",
    "REAL_COMPANY_DATA_POLICY",
    "get_policy",
]
