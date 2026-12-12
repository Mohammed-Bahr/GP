"""Application configuration loader with validation and secret resolution.

Configuration is layered: defaults -> profile -> environment -> CLI overrides.
Secrets are referenced via ``${env:VAR}`` or ``${file:/path}`` and resolved at
startup. Nothing is hardcoded.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from autonomous_soc.core.exceptions import (
    ConfigurationError,
    SecretResolutionError,
)
from autonomous_soc.core.logging import get_logger

logger = get_logger(__name__)

_SECRET_REF = re.compile(r"^\$\{(env|file):(.+)\}$")


class PrivacySettings(BaseModel):
    data_classification: str = "test_data"
    redact_sensitive_fields: bool = True
    allow_external_llm: bool = True
    allowed_hosts: list[str] = Field(default_factory=list)
    pseudonymization: dict[str, Any] = Field(default_factory=dict)


class ProjectSettings(BaseModel):
    name: str = "autonomous_soc"
    environment: str = "development"


class IngestionSettings(BaseModel):
    static_dataset_path: str | None = None
    stream_type: str | None = None
    stream_uri: str | None = None
    checkpoint_dir: str = ".checkpoints"


class PipelineSettings(BaseModel):
    mode: str = "static"
    batch_size: int = 500
    concurrency: int = 4
    output_dir: str = "outputs"
    cache_dir: str = ".cache"


class DetectionSettings(BaseModel):
    rules_dir: str = "config/detections"
    ml_enabled: bool = False
    model_dir: str = "models"
    sigma_enabled: bool = True
    isolation_forest_enabled: bool = True
    lof_enabled: bool = False
    one_class_svm_enabled: bool = False
    dbscan_enabled: bool = False


class TriageSettings(BaseModel):
    auto_close_supported_false_positives: bool = False
    escalation_threshold: float = 0.70
    require_evidence: bool = True


class InvestigationSettings(BaseModel):
    attack_mapping_enabled: bool = True
    threat_intelligence_enabled: bool = True
    knowledge_graph_enabled: bool = True


class ResponseSettings(BaseModel):
    simulation_mode: bool = True
    require_approval: bool = True
    allow_automatic_containment: bool = False
    dry_run_default: bool = True
    allowed_actions: list[str] = Field(default_factory=list)


class AuditSettings(BaseModel):
    enabled: bool = True
    store_inputs: bool = False
    store_outputs: bool = True


class FeedbackSettings(BaseModel):
    enabled: bool = True
    require_analyst_validation: bool = True


class RoleConfig(BaseModel):
    enabled: bool = True
    provider: str = "openai_compatible"
    base_url: str | None = None
    api_key_env: str | None = None
    model: str | None = None
    temperature: float = 0.0
    max_tokens: int = 4096


class LLMSettings(BaseModel):
    default_provider: str = "openai_compatible"
    default_model: str | None = None
    roles: dict[str, RoleConfig] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)


class IntegrationsSettings(BaseModel):
    wazuh: bool = False
    rest_api: bool = False
    linux_ssh: bool = False
    active_directory: bool = False
    postgresql: bool = False
    mysql: bool = False
    windows_winrm: bool = False
    localstack: bool = False
    suricata: bool = False
    zeek: bool = False


class AppConfig(BaseModel):
    """Top-level application configuration."""

    model_config = {"extra": "forbid"}

    profile: str = "offline"
    log_level: str = "INFO"
    json_logs: bool = True
    data_dir: str = "data"
    storage_db: str = "data/soc.db"

    project: ProjectSettings = Field(default_factory=ProjectSettings)
    privacy: PrivacySettings = Field(default_factory=PrivacySettings)
    ingestion: IngestionSettings = Field(default_factory=IngestionSettings)
    pipeline: PipelineSettings = Field(default_factory=PipelineSettings)
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    triage: TriageSettings = Field(default_factory=TriageSettings)
    investigation: InvestigationSettings = Field(default_factory=InvestigationSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    response: ResponseSettings = Field(default_factory=ResponseSettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    feedback: FeedbackSettings = Field(default_factory=FeedbackSettings)
    integrations: IntegrationsSettings = Field(default_factory=IntegrationsSettings)

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if value.upper() not in allowed:
            raise ConfigurationError(f"Invalid log_level: {value}")
        return value.upper()


def _resolve_ref(value: str) -> str:
    match = _SECRET_REF.match(value)
    if not match:
        return value
    kind, ref = match.group(1), match.group(2)
    try:
        if kind == "env":
            if ref not in os.environ:
                raise SecretResolutionError(f"Environment variable not set: {ref}")
            return os.environ[ref]
        if kind == "file":
            path = Path(ref)
            if not path.is_file():
                raise SecretResolutionError(f"Secret file not found: {ref}")
            return path.read_text().strip()
    except SecretResolutionError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SecretResolutionError(f"Failed to resolve secret {ref}: {exc}") from exc
    return value


def resolve_secret_refs(obj: Any) -> Any:
    """Recursively resolve ``${env:}`` and ``${file:}`` secret references."""
    if isinstance(obj, str):
        return _resolve_ref(obj)
    if isinstance(obj, list):
        return [resolve_secret_refs(item) for item in obj]
    if isinstance(obj, dict):
        return {key: resolve_secret_refs(val) for key, val in obj.items()}
    return obj


def load_config(path: str | Path | None = None, profile: str | None = None) -> AppConfig:
    """Load and validate application configuration.

    Precedence (low to high): defaults -> profile file -> environment -> CLI overrides.
    """
    config_path = Path(path) if path else Path("config/default.yaml")
    if not config_path.is_file():
        raise ConfigurationError(f"Config file not found: {config_path}")

    with config_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    # Apply profile override only when explicitly requested or present in config.
    active_profile = profile or raw.get("profile")
    if active_profile:
        profile_path = config_path.parent / "profiles" / f"{active_profile}.yaml"
        if profile_path.is_file():
            with profile_path.open("r", encoding="utf-8") as fh:
                profile_data = yaml.safe_load(fh) or {}
            raw = {**raw, **profile_data}
        else:
            raise ConfigurationError(f"Profile not found: {active_profile}")

    raw["profile"] = active_profile or "offline"

    # Resolve secret references before validation.
    raw = resolve_secret_refs(raw)

    try:
        config = AppConfig(**raw)
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid configuration: {exc}") from exc

    logger.info("Configuration loaded", extra={"profile": config.profile, "config_path": str(config_path)})
    return config


def get_provider_config(config: AppConfig, role: str) -> dict[str, Any]:
    """Get LLM provider configuration for a specific role.

    Returns a dict with provider, endpoint, api_key_env, model, temperature,
    top_p, max_tokens, timeout_seconds, max_retries.
    """
    roles = config.llm.roles
    role_cfg = roles.get(role, {})

    provider = role_cfg.get("provider", config.llm.default_provider)
    base_url = role_cfg.get("base_url", "")
    api_key_env = role_cfg.get("api_key_env")
    model = role_cfg.get("model", config.llm.default_model)
    temperature = role_cfg.get("temperature", 0.0)
    max_tokens = role_cfg.get("max_tokens", 4096)

    return {
        "provider": provider,
        "endpoint": base_url,
        "api_key_env": api_key_env,
        "model": model,
        "temperature": temperature,
        "top_p": role_cfg.get("top_p", 1.0),
        "max_tokens": max_tokens,
        "timeout_seconds": config.llm.options.get("timeout_s", 60),
        "max_retries": config.llm.options.get("max_retries", 3),
    }


def resolve_api_key(api_key_env: str | None) -> str | None:
    """Resolve an API key from an environment variable reference.

    Returns the API key value or None if not set.
    """
    if not api_key_env:
        return None
    import os

    return os.environ.get(api_key_env)


__all__ = [
    "AppConfig",
    "load_config",
    "resolve_secret_refs",
    "get_provider_config",
    "resolve_api_key",
    "ConfigurationError",
    "SecretResolutionError",
]
