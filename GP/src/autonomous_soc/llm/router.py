"""LLM model routing.

Maps model roles to provider instances based on configuration. Supports one model
serving every role or different models for different roles. Providers are lazily
instantiated and cached.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.llm.config import (
    ModelRole,
    ModelRoleConfig,
    ModelRoutingConfig,
    default_config,
)
from autonomous_soc.llm.providers.base import LLMProvider, OpenAICompatibleProvider

logger = get_logger(__name__)


class ModelRouter:
    """Routes LLM calls to the appropriate provider based on role.

    Each role can use a different provider/model or share one. Providers are
    instantiated lazily and cached.
    """

    def __init__(self, config: ModelRoutingConfig | None = None) -> None:
        self.config = config or default_config()
        self._providers: dict[ModelRole, LLMProvider] = {}

    def get_provider(self, role: ModelRole) -> LLMProvider | None:
        """Get or create the provider for a role.

        Returns None if the role is not configured or not enabled.
        """
        if role not in self.config.roles:
            # Use default config for the role
            cfg = ModelRoleConfig(role=role, enabled=True)
        else:
            cfg = self.config.roles[role]

        if not cfg.enabled:
            return None

        if role in self._providers:
            return self._providers[role]

        # Create provider instance
        api_key = cfg.api_key() if cfg.api_key_env else None

        provider = OpenAICompatibleProvider(
            provider_name=cfg.provider,
            model_id=cfg.model_id or role.value,
            api_key=api_key,
            endpoint=cfg.effective_endpoint(),
            temperature=cfg.temperature,
            top_p=cfg.top_p,
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            max_retries=cfg.max_retries,
            retry_backoff_seconds=cfg.retry_backoff_seconds,
        )

        self._providers[role] = provider
        return provider

    async def generate(
        self,
        role: ModelRole,
        system_prompt: str,
        user_prompt: str,
        response_format: dict[str, Any] | None = None,
        temperature: float | None = None,
        top_p: float | None = None,
        max_tokens: int | None = None,
    ) -> Any:
        """Generate a completion using the provider for a role.

        Returns the LLMResponse from the provider.
        """
        provider = self.get_provider(role)
        if provider is None:
            from autonomous_soc.llm.providers.base import LLMResponse

            return LLMResponse(
                request_id="",
                role=role.value,
                model_id="",
                content="",
                error=f"Role {role.value} is not configured or disabled",
                success=False,
            )

        cfg = self.config.get_role_config(role)

        request = LLMRequest(
            role=role.value,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            model_id=request_model_id(cfg, temperature, top_p, max_tokens),
            temperature=temperature if temperature is not None else cfg.temperature,
            top_p=top_p if top_p is not None else cfg.top_p,
            max_tokens=max_tokens if max_tokens is not None else cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
            response_format=response_format,
        )

        return await provider.generate(request)

    def is_role_enabled(self, role: ModelRole) -> bool:
        """Check if a role is enabled."""
        return self.config.is_role_enabled(role)

    def list_enabled_roles(self) -> list[ModelRole]:
        """List all enabled roles."""
        return self.config.list_enabled_roles()

    def all_roles(self) -> list[ModelRole]:
        """List all configured roles."""
        return self.config.all_roles()

    async def health_check_all(self) -> dict[ModelRole, bool]:
        """Check health of all providers."""
        results: dict[ModelRole, bool] = {}
        for role in self.list_enabled_roles():
            provider = self.get_provider(role)
            if provider:
                results[role] = await provider.health_check()
            else:
                results[role] = False
        return results

    async def close(self) -> None:
        """Close all provider clients."""
        for provider in self._providers.values():
            if hasattr(provider, "close"):
                await provider.close()
        self._providers.clear()


def request_model_id(
    cfg: ModelRoleConfig,
    temperature: float | None,
    top_p: float | None,
    max_tokens: int | None,
) -> str:
    """Build the model ID string for a request, incorporating overrides."""
    base = cfg.model_id or ""
    parts = [base]
    if temperature is not None:
        parts.append(f"temp={temperature}")
    if top_p is not None:
        parts.append(f"top_p={top_p}")
    if max_tokens is not None:
        parts.append(f"max_tokens={max_tokens}")
    return "|".join(parts)


__all__ = [
    "ModelRouter",
]
