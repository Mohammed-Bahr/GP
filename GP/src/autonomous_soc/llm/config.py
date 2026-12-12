"""LLM model routing configuration.

Configurable model roles with per-role provider, endpoint, API key environment
variable, model ID, temperature, top-p, maximum tokens, timeout, retries, and
enabled/disabled state.

No API keys, model names, or endpoints are hardcoded. All are resolved from
environment variables or configuration at startup.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ModelRole(str, Enum):
    """Configurable LLM roles within the SOC.

    Each role can be independently configured with its own provider, endpoint,
    model, and parameters. One model can serve every role, or different models
    can be assigned to different roles.
    """

    TRIAGE = "triage"
    FACTS_EXTRACTION = "facts_extraction"
    PLANNER = "planner"
    INVESTIGATOR = "investigator"
    THREAT_ANALYST = "threat_analyst"
    JUDGE = "judge"
    REMEDIATION = "remediation"
    REPORT_WRITER = "report_writer"


@dataclass
class ModelRoleConfig:
    """Configuration for a single LLM model role.

    All values are resolved from environment variables or configuration at
    startup. Nothing is hardcoded.
    """

    role: ModelRole
    provider: str = "openai_compatible"  # e.g., "openai_compatible", "local", "ollama"
    endpoint: str | None = None  # Resolved from env var at runtime
    api_key_env: str | None = None  # Environment variable name for API key
    model_id: str | None = None  # Model identifier
    temperature: float = 0.0
    top_p: float = 1.0
    max_tokens: int = 4096
    timeout_seconds: float = 60.0
    max_retries: int = 3
    retry_backoff_seconds: float = 1.0
    enabled: bool = True

    def api_key(self) -> str | None:
        """Resolve the API key from the environment variable.

        Returns None if no environment variable is configured or it is not set.
        Never returns the raw secret value unless it has been configured.
        """
        if not self.api_key_env:
            return None
        import os

        return os.environ.get(self.api_key_env)

    def effective_endpoint(self) -> str | None:
        """Return the configured endpoint.

        Endpoints are configured via environment variables or configuration
        files at startup. Nothing is hardcoded.
        """
        return self.endpoint

    def is_enabled(self) -> bool:
        """Return whether this role is enabled."""
        return self.enabled


@dataclass
class ModelRoutingConfig:
    """Complete model routing configuration.

    Maps each role to its model configuration. Roles not explicitly configured
    use defaults with the role name as the model ID.
    """

    roles: dict[ModelRole, ModelRoleConfig] = field(default_factory=dict)

    def get_role_config(self, role: ModelRole) -> ModelRoleConfig:
        """Get the configuration for a role, with sensible defaults."""
        if role in self.roles:
            return self.roles[role]
        return ModelRoleConfig(
            role=role,
            provider="openai_compatible",
            model_id=role.value,
            enabled=True,
        )

    def is_role_enabled(self, role: ModelRole) -> bool:
        """Check if a role is enabled."""
        return self.get_role_config(role).is_enabled()

    def add_role(self, config: ModelRoleConfig) -> None:
        """Add or override a role configuration."""
        self.roles[config.role] = config

    def list_enabled_roles(self) -> list[ModelRole]:
        """List all enabled roles."""
        return [role for role, cfg in self.roles.items() if cfg.enabled]

    def all_roles(self) -> list[ModelRole]:
        """List all configured roles."""
        return list(self.roles.keys())


# Default role configurations. Each role can be independently configured.
# No API keys, model names, or endpoints are hardcoded here.
DEFAULT_ROLE_CONFIGS: dict[ModelRole, ModelRoleConfig] = {
    ModelRole.TRIAGE: ModelRoleConfig(
        role=ModelRole.TRIAGE,
        provider="openai_compatible",
        endpoint="${SOC_LLM_TRIAGE_ENDPOINT}",
        api_key_env="SOC_LLM_TRIAGE_API_KEY",
        model_id="${SOC_LLM_TRIAGE_MODEL}",
        temperature=0.1,
        top_p=0.9,
        max_tokens=2048,
        timeout_seconds=30.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.FACTS_EXTRACTION: ModelRoleConfig(
        role=ModelRole.FACTS_EXTRACTION,
        provider="openai_compatible",
        endpoint="${SOC_LLM_FACTS_ENDPOINT}",
        api_key_env="SOC_LLM_FACTS_API_KEY",
        model_id="${SOC_LLM_FACTS_MODEL}",
        temperature=0.0,
        top_p=1.0,
        max_tokens=4096,
        timeout_seconds=30.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.PLANNER: ModelRoleConfig(
        role=ModelRole.PLANNER,
        provider="openai_compatible",
        endpoint="${SOC_LLM_PLANNER_ENDPOINT}",
        api_key_env="SOC_LLM_PLANNER_API_KEY",
        model_id="${SOC_LLM_PLANNER_MODEL}",
        temperature=0.2,
        top_p=0.9,
        max_tokens=2048,
        timeout_seconds=30.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.INVESTIGATOR: ModelRoleConfig(
        role=ModelRole.INVESTIGATOR,
        provider="openai_compatible",
        endpoint="${SOC_LLM_INVESTIGATOR_ENDPOINT}",
        api_key_env="SOC_LLM_INVESTIGATOR_API_KEY",
        model_id="${SOC_LLM_INVESTIGATOR_MODEL}",
        temperature=0.1,
        top_p=0.9,
        max_tokens=4096,
        timeout_seconds=60.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.THREAT_ANALYST: ModelRoleConfig(
        role=ModelRole.THREAT_ANALYST,
        provider="openai_compatible",
        endpoint="${SOC_LLM_THREAT_ANALYST_ENDPOINT}",
        api_key_env="SOC_LLM_THREAT_ANALYST_API_KEY",
        model_id="${SOC_LLM_THREAT_ANALYST_MODEL}",
        temperature=0.2,
        top_p=0.9,
        max_tokens=4096,
        timeout_seconds=60.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.JUDGE: ModelRoleConfig(
        role=ModelRole.JUDGE,
        provider="openai_compatible",
        endpoint="${SOC_LLM_JUDGE_ENDPOINT}",
        api_key_env="SOC_LLM_JUDGE_API_KEY",
        model_id="${SOC_LLM_JUDGE_MODEL}",
        temperature=0.0,
        top_p=1.0,
        max_tokens=2048,
        timeout_seconds=30.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.REMEDIATION: ModelRoleConfig(
        role=ModelRole.REMEDIATION,
        provider="openai_compatible",
        endpoint="${SOC_LLM_REMEDIATION_ENDPOINT}",
        api_key_env="SOC_LLM_REMEDIATION_API_KEY",
        model_id="${SOC_LLM_REMEDIATION_MODEL}",
        temperature=0.1,
        top_p=0.9,
        max_tokens=2048,
        timeout_seconds=30.0,
        max_retries=3,
        enabled=True,
    ),
    ModelRole.REPORT_WRITER: ModelRoleConfig(
        role=ModelRole.REPORT_WRITER,
        provider="openai_compatible",
        endpoint="${SOC_LLM_REPORT_WRITER_ENDPOINT}",
        api_key_env="SOC_LLM_REPORT_WRITER_API_KEY",
        model_id="${SOC_LLM_REPORT_WRITER_MODEL}",
        temperature=0.3,
        top_p=0.9,
        max_tokens=4096,
        timeout_seconds=60.0,
        max_retries=3,
        enabled=True,
    ),
}


def default_config() -> ModelRoutingConfig:
    """Return the default model routing configuration.

    All roles are enabled by default with placeholder environment variable
    references that must be resolved at startup.
    """
    config = ModelRoutingConfig()
    for role, cfg in DEFAULT_ROLE_CONFIGS.items():
        config.add_role(cfg)
    return config


__all__ = [
    "ModelRole",
    "ModelRoleConfig",
    "ModelRoutingConfig",
    "DEFAULT_ROLE_CONFIGS",
    "default_config",
]
