"""OpenAI-compatible LLM provider adapter."""

from autonomous_soc.llm.providers.base import (
    LLMRequest,
    LLMResponse,
    LLMProvider,
    OpenAICompatibleProvider as _OpenAICompatibleProvider,
)

__all__ = [
    "LLMRequest",
    "LLMResponse",
    "LLMProvider",
    "OpenAICompatibleProvider",
]

# Re-export for backward compatibility
OpenAICompatibleProvider = _OpenAICompatibleProvider
