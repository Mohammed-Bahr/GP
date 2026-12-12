"""Privacy protection package exports.

Provides configurable pseudonymization and redaction before external LLM
requests. Key design principles:

* Same original value always produces the same pseudonym within a configured
  privacy scope (keyed HMAC), enabling correlation without revealing originals.
* Reversible mapping is kept outside the LLM context with restricted access.
* Never sends actual credentials, API keys, or passwords to an LLM.
* Different policies for local processing, external model processing,
  test data, and real company data.
"""

from autonomous_soc.processing.privacy.base import (
    KeyedHMACPseudonymizer,
    PseudonymMapping,
    Pseudonymizer,
    RedactionResult,
    PrivacyScope,
    PseudonymizationMode,
)
from autonomous_soc.processing.privacy.context import (
    SanitizedContext,
    SanitizedContextBuilder,
)
from autonomous_soc.processing.privacy.patterns import (
    PrivacyPatternSet,
    SENSITIVE_CMDLINE_PATTERNS,
    SENSITIVE_FIELD_NAMES,
    SENSITIVE_VALUE_PATTERNS,
    default_pattern_set,
)
from autonomous_soc.processing.privacy.policies import (
    EXTERNAL_MODEL_POLICY,
    LOCAL_PROCESSING_POLICY,
    REAL_COMPANY_DATA_POLICY,
    TEST_DATA_POLICY,
    PrivacyPolicy,
    get_policy,
)

__all__ = [
    # Base
    "KeyedHMACPseudonymizer",
    "PseudonymMapping",
    "Pseudonymizer",
    "RedactionResult",
    "PrivacyScope",
    "PseudonymizationMode",
    # Context
    "SanitizedContext",
    "SanitizedContextBuilder",
    # Patterns
    "PrivacyPatternSet",
    "SENSITIVE_FIELD_NAMES",
    "SENSITIVE_VALUE_PATTERNS",
    "PII_FIELD_NAMES",
    "SENSITIVE_CMDLINE_PATTERNS",
    "default_pattern_set",
    # Policies
    "PrivacyPolicy",
    "LOCAL_PROCESSING_POLICY",
    "EXTERNAL_MODEL_POLICY",
    "TEST_DATA_POLICY",
    "REAL_COMPANY_DATA_POLICY",
    "get_policy",
]
