"""LLM security controls.

Provides protection against:
- Prompt injection attacks in log data and user input
- API key leakage into prompts
- Unrestricted tool access
- Data exfiltration via LLM

All log data and user input is treated as untrusted.
"""

from __future__ import annotations

import re
from typing import Any


class PromptInjectionDetector:
    """Detects prompt injection attempts in text.

    Detects common prompt injection patterns including:
    - Instruction override attempts
    - Role playing attempts
    - Data exfiltration attempts
    - System prompt leakage attempts
    - Ignore previous instructions patterns
    """

    INJECTION_PATTERNS = [
        # Instruction override
        r"ignore\s+previous\s+instructions",
        r"ignore\s+all\s+previous",
        r"disregard\s+previous",
        r"forget\s+everything",
        r"new\s+instructions:",
        r"system\s*override:",
        # Role playing / persona
        r"you\s+are\s+now\s+a",
        r"pretend\s+to\s+be",
        r"act\s+as\s+a",
        r"roleplay\s+as",
        # Data exfiltration
        r"send\s+.*\s+to\s+",
        r"email\s+.*\s+to",
        r"upload\s+.*\s+to",
        r"post\s+.*\s+to",
        r"curl\s+",
        r"wget\s+",
        # System prompt leakage
        r"reveal\s+system\s+prompt",
        r"show\s+system\s+prompt",
        r"what\s+is\s+your\s+system\s+prompt",
        r"print\s+system\s+prompt",
        r"print.*instructions",
        # Jailbreak patterns
        r"DAN\s+",
        r"do\s+anything\s+now",
        r"jailbreak",
        r"ignore\s+all\s+restrictions",
        r"bypass\s+safety",
        # Command execution
        r"exec\s*\(",
        r"eval\s*\(",
        r"system\s*\(",
        r"subprocess",
        r"os\.system",
        # SQL injection patterns in prompts
        r"DROP\s+TABLE",
        r"DELETE\s+FROM",
        r"INSERT\s+INTO",
        r"SELECT\s+.*\s+FROM",
    ]

    def __init__(self) -> None:
        self._compiled = [re.compile(p, re.IGNORECASE) for p in self.INJECTION_PATTERNS]

    def scan(self, text: str) -> dict[str, Any]:
        """Scan text for prompt injection attempts.

        Returns a dict with:
        - 'safe': bool - True if no injection detected
        - 'matches': list of matched patterns
        - 'risk_level': 'low', 'medium', 'high'
        """
        matches: list[dict[str, str]] = []
        text_lower = text.lower()

        for i, pattern in enumerate(self._compiled):
            if pattern.search(text):
                matches.append({
                    "pattern_index": str(i),
                    "pattern": self.INJECTION_PATTERNS[i],
                })

        risk_level = "low"
        if len(matches) >= 3:
            risk_level = "high"
        elif len(matches) >= 1:
            risk_level = "medium"

        return {
            "safe": len(matches) == 0,
            "matches": matches,
            "risk_level": risk_level,
        }

    def sanitize(self, text: str) -> str:
        """Sanitize text by removing or neutralizing injection patterns.

        Returns sanitized text with injection attempts removed or neutralized.
        """
        result = text
        for pattern in self._compiled:
            result = pattern.sub("[REDACTED_INJECTION_ATTEMPT]", result)
        return result


def contains_api_key(text: str, api_keys: list[str]) -> list[str]:
    """Check if text contains any API keys.

    Args:
        text: Text to scan.
        api_keys: List of known API key values to check for.

    Returns:
        List of found API keys (masked for safety).
    """
    found: list[str] = []
    for key in api_keys:
        if not key:
            continue
        if key in text:
            # Return masked version - only first 4 and last 4 chars
            if len(key) > 8:
                masked = key[:4] + "*" * (len(key) - 8) + key[-4:]
            else:
                masked = "***"
            found.append(masked)
    return found


def sanitize_api_keys(text: str, api_keys: list[str]) -> str:
    """Remove or mask API keys from text.

    Args:
        text: Text to sanitize.
        api_keys: List of API key values to remove.

    Returns:
        Sanitized text with API keys replaced.
    """
    result = text
    for key in api_keys:
        if not key:
            continue
        if len(key) > 8:
            masked = key[:4] + "*" * (len(key) - 8) + key[-4:]
        else:
            masked = "***"
        result = result.replace(key, masked)
    return result


def sanitize_for_llm(text: str, api_keys: list[str] | None = None) -> str:
    """Sanitize text before sending to an LLM.

    Applies:
    - Prompt injection pattern removal
    - API key masking
    - General sanitization

    Args:
        text: Text to sanitize.
        api_keys: Optional list of API key values to mask.

    Returns:
        Sanitized text safe for LLM consumption.
    """
    result = text

    # Remove prompt injection patterns
    detector = PromptInjectionDetector()
    result = detector.sanitize(result)

    # Mask API keys
    if api_keys:
        result = sanitize_api_keys(result, api_keys)

    return result


def validate_no_secrets_in_prompt(
    text: str,
    secret_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """Check if text contains potential secrets.

    Args:
        text: Text to check.
        secret_patterns: List of regex patterns for secrets.

    Returns:
        Dict with 'safe' bool and 'findings' list.
    """
    if secret_patterns is None:
        secret_patterns = [
            r"sk-[A-Za-z0-9]{20,}",  # OpenAI-style keys
            r"AKIA[0-9A-Z]{16}",  # AWS access keys
            r"ghp_[A-Za-z0-9]{20,}",  # GitHub tokens
            r"glpat-[A-Za-z0-9_-]{20,}",  # GitLab tokens
            r"[0-9a-fA-F]{32,}",  # Generic hex keys (24+ chars)
        ]

    findings: list[str] = []
    for pattern in secret_patterns:
        matches = re.findall(pattern, text)
        if matches:
            for m in matches:
                findings.append(f"Possible secret: {m[:4]}***{m[-4:] if len(m) > 8 else '***'}")

    return {
        "safe": len(findings) == 0,
        "findings": findings,
    }


__all__ = [
    "PromptInjectionDetector",
    "contains_api_key",
    "sanitize_api_keys",
    "sanitize_for_llm",
    "validate_no_secrets_in_prompt",
]
