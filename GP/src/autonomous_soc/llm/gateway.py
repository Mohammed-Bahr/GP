"""LLM orchestration foundation.

Provider routing and gateway with hard context budgets. Local and remote providers
through configuration aliases only.
"""

from __future__ import annotations

from autonomous_soc.core.exceptions import ContextBudgetExceeded, LLMError
from autonomous_soc.core.interfaces import LLMProvider
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AgentFinding, EvidenceBundle

logger = get_logger(__name__)


class LLMGateway:
    """Foundation LLM gateway.

    Routes ``complete`` calls to a configured provider and enforces context budgets.
    """

    def __init__(self, provider: LLMProvider, max_input_tokens: int = 4096) -> None:
        self.provider = provider
        self.max_input_tokens = max_input_tokens

    def complete(self, role: str, bundle: EvidenceBundle) -> AgentFinding:
        if bundle.used_tokens > self.max_input_tokens:
            raise ContextBudgetExceeded(
                f"Context budget exceeded: {bundle.used_tokens} > {self.max_input_tokens}"
            )
        logger.info("LLM complete", extra={"role": role, "provider": self.provider.provider_alias})
        return self.provider.complete(role, bundle)


__all__ = ["LLMGateway"]
