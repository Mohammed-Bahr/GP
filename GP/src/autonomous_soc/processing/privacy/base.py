"""Privacy protection framework for event processing.

Provides configurable pseudonymization and redaction before external LLM
requests. Key design principles:

* Same original value always produces the same pseudonym within a configured
  privacy scope (keyed HMAC), enabling correlation without revealing originals.
* Reversible mapping is kept outside the LLM context with restricted access.
* Never sends actual credentials, API keys, or passwords to an LLM.
* Different policies for local processing, external model processing,
  test data, and real company data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class PrivacyScope(str, Enum):
    """Privacy processing scopes."""

    LOCAL = "local"  # Local processing only, minimal redaction
    EXTERNAL_MODEL = "external_model"  # Data sent to external LLM
    TEST_DATA = "test_data"  # Synthetic/test data
    REAL_COMPANY_DATA = "real_company_data"  # Production company data


class PseudonymizationMode(str, Enum):
    HMAC_KEYED = "hmac_keyed"  # Keyed HMAC pseudonymization
    TOKEN_MAPPING = "token_mapping"  # Controlled token mapping
    NONE = "none"  # No pseudonymization


@dataclass
class PseudonymMapping:
    """A single pseudonym mapping (original -> pseudonym)."""

    original: str
    pseudonym: str
    field_type: str  # ip, username, hostname, email, etc.
    scope: PrivacyScope
    created_at: float = field(default_factory=lambda: __import__("time").time())


@dataclass
class RedactionResult:
    """Result of applying privacy protection to a value."""

    original: Any
    sanitized: Any
    was_redacted: bool
    was_pseudonymized: bool
    field_type: str
    scope: PrivacyScope


class Pseudonymizer:
    """Base interface for pseudonymization."""

    def pseudonymize(
        self, value: str, field_type: str, scope: PrivacyScope
    ) -> str: ...
    def reverse(self, pseudonym: str) -> str | None: ...


class KeyedHMACPseudonymizer(Pseudonymizer):
    """Keyed HMAC-based pseudonymizer.

    Produces deterministic pseudonyms: the same original value always maps to
    the same pseudonym within the same key + scope. The mapping is NOT
    reversible from the pseudonym alone; the original->pseudonym mapping is
    stored separately in a secure mapping store.
    """

    def __init__(
        self, key: str, scope: PrivacyScope, truncate_length: int = 16
    ) -> None:
        self._key = key.encode("utf-8")
        self._scope = scope
        self._truncate_length = truncate_length
        self._mapping_store: dict[str, PseudonymMapping] = {}
        self._reverse_store: dict[str, str] = {}  # pseudonym -> original

    def pseudonymize(
        self, value: str, field_type: str, scope: PrivacyScope
    ) -> str:
        import hmac
        import hashlib

        # Include scope in the HMAC input so the same value gets different
        # pseudonyms in different scopes (prevents cross-scope correlation)
        msg = f"{scope.value}:{field_type}:{value}".encode("utf-8")
        digest = hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        pseudonym = f"psn:{digest[:self._truncate_length]}"

        # Store the mapping (reversible, but kept outside LLM context)
        mapping = PseudonymMapping(
            original=value,
            pseudonym=pseudonym,
            field_type=field_type,
            scope=scope,
        )
        self._mapping_store[value] = mapping
        self._reverse_store[pseudonym] = value

        return pseudonym

    def reverse(self, pseudonym: str) -> str | None:
        """Reverse a pseudonym to its original value (restricted access)."""
        return self._reverse_store.get(pseudonym)

    def get_mapping_store(self) -> dict[str, PseudonymMapping]:
        """Get the full mapping store (restricted access - not for LLM context)."""
        return dict(self._mapping_store)

    def clear_mapping_store(self) -> None:
        """Clear all stored mappings."""
        self._mapping_store.clear()
        self._reverse_store.clear()


__all__ = [
    "PrivacyScope",
    "PseudonymizationMode",
    "PseudonymMapping",
    "RedactionResult",
    "Pseudonymizer",
    "KeyedHMACPseudonymizer",
]
