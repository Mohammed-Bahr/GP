"""Default sensitive data patterns for privacy protection.

These patterns identify fields and values that should be redacted or
pseudonymized before being sent to an LLM. Patterns are regex-based and
configurable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SensitivityPattern:
    """A pattern for detecting sensitive data."""

    name: str
    pattern: re.Pattern
    field_names: list[str] = field(default_factory=list)  # Field names to match
    action: str = "redact"  # redact, pseudonymize, mask
    replacement: str = "[REDACTED]"


# Default sensitive field names (matched case-insensitively)
SENSITIVE_FIELD_NAMES = [
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "credential", "auth", "session", "cookie",
    "authorization", "bearer", "jwt", "private_key", "client_secret",
    "encryption_key", "signing_key",
]

# Default value patterns (regex) for detecting sensitive values
SENSITIVE_VALUE_PATTERNS = [
    # API keys (various formats)
    re.compile(r"^(sk|pk|rk|api|AKIA)[-_]?[A-Za-z0-9]{16,}$"),
    # AWS access keys
    re.compile(r"^(AKIA|ASIA)[0-9A-Z]{16}$"),
    # Generic tokens
    re.compile(r"^[A-Za-z0-9_-]{32,}$"),
    # Bearer tokens
    re.compile(r"^Bearer\s+[A-Za-z0-9\-_=\.]+\s*$", re.IGNORECASE),
    # JWT tokens
    re.compile(r"^[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+$"),
    # Credit card-like numbers
    re.compile(r"^\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}$"),
    # SSN-like
    re.compile(r"^\d{3}-\d{2}-\d{4}$"),
    # Private key blocks
    re.compile(r"^-----BEGIN\s+[A-Z\s]+-----", re.IGNORECASE),
]

# PII field names that should be pseudonymized (not just redacted)
PII_FIELD_NAMES = [
    "ip", "source_ip", "destination_ip", "client_ip", "remote_ip",
    "username", "user_name", "user_id", "account",
    "hostname", "host_name", "computer_name", "device",
    "email", "email_address",
]

# Sensitive command-line argument patterns
SENSITIVE_CMDLINE_PATTERNS = [
    re.compile(r"--password\s+\S+", re.IGNORECASE),
    re.compile(r"--pass\s+\S+", re.IGNORECASE),
    re.compile(r"--token\s+\S+", re.IGNORECASE),
    re.compile(r"--api[-_]?key\s+\S+", re.IGNORECASE),
    re.compile(r"--secret\s+\S+", re.IGNORECASE),
    re.compile(r"-p\s+\S+", re.IGNORECASE),
    re.compile(r"credentials\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"pwd\s*=\s*\S+", re.IGNORECASE),
]


@dataclass
class PrivacyPatternSet:
    """A complete set of privacy patterns for a specific context."""

    field_name_patterns: list[re.Pattern] = field(default_factory=list)
    value_patterns: list[re.Pattern] = field(default_factory=list)
    pii_field_patterns: list[re.Pattern] = field(default_factory=list)
    cmdline_patterns: list[re.Pattern] = field(default_factory=list)
    custom_patterns: list[SensitivityPattern] = field(default_factory=list)

    def is_sensitive_field(self, field_name: str) -> bool:
        """Check if a field name matches sensitive patterns."""
        field_lower = field_name.lower()
        # Direct match
        if field_lower in [n.lower() for n in SENSITIVE_FIELD_NAMES]:
            return True
        # Regex match
        for pat in self.field_name_patterns:
            if pat.search(field_name):
                return True
        return False

    def is_pii_field(self, field_name: str) -> bool:
        """Check if a field contains PII that should be pseudonymized."""
        field_lower = field_name.lower()
        if field_lower in [n.lower() for n in PII_FIELD_NAMES]:
            return True
        for pat in self.pii_field_patterns:
            if pat.search(field_name):
                return True
        return False

    def is_sensitive_value(self, value: str) -> bool:
        """Check if a value matches sensitive value patterns."""
        for pat in self.value_patterns:
            if pat.match(value.strip()):
                return True
        return False

    def is_sensitive_cmdline_arg(self, arg: str) -> bool:
        """Check if a command-line argument contains sensitive data."""
        for pat in SENSITIVE_CMDLINE_PATTERNS:
            if pat.search(arg):
                return True
        for pat in self.cmdline_patterns:
            if pat.search(arg):
                return True
        return False


def default_pattern_set() -> PrivacyPatternSet:
    """Create a default PrivacyPatternSet with built-in patterns."""
    field_name_patterns = [
        re.compile(r".*(password|secret|token|key|credential|secret).*", re.IGNORECASE),
        re.compile(r".*(api_key|apikey|access_key|private_key).*", re.IGNORECASE),
        re.compile(r".*(auth|session|cookie|authorization).*", re.IGNORECASE),
    ]
    pii_field_patterns = [
        re.compile(r".*(ip|address|hostname|host|username|user|email).*", re.IGNORECASE),
    ]
    cmdline_patterns = [
        re.compile(r"--password\s+\S+", re.IGNORECASE),
        re.compile(r"--token\s+\S+", re.IGNORECASE),
        re.compile(r"--api[-_]?key\s+\S+", re.IGNORECASE),
    ]

    return PrivacyPatternSet(
        field_name_patterns=field_name_patterns,
        value_patterns=list(SENSITIVE_VALUE_PATTERNS),
        pii_field_patterns=pii_field_patterns,
        cmdline_patterns=cmdline_patterns,
    )


__all__ = [
    "SensitivityPattern",
    "PrivacyPatternSet",
    "SENSITIVE_FIELD_NAMES",
    "SENSITIVE_VALUE_PATTERNS",
    "PII_FIELD_NAMES",
    "SENSITIVE_CMDLINE_PATTERNS",
    "default_pattern_set",
]
