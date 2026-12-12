"""Autonomous SOC agent foundation.

Configurable LLM roles over evidence bundles. LLM reasoning is advisory only.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import AgentRole, LLMProvider
from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AgentFinding, EvidenceBundle

logger = get_logger(__name__)


class AgentRoleAdapter(AgentRole):  # type: ignore[misc] - implements the port
    """Foundation agent role delegating to an LLM provider."""

    def __init__(self, role_name: str, provider: LLMProvider) -> None:
        self.role_name = role_name
        self.provider = provider

    def run(self, bundle: EvidenceBundle) -> AgentFinding:
        logger.info("Agent role running", extra={"role": self.role_name, "bundle": str(bundle.bundle_id)})
        return self.provider.complete(self.role_name, bundle)


__all__ = ["AgentRoleAdapter"]
