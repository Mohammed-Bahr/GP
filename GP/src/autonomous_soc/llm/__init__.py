"""Autonomous SOC Platform - LLM Orchestration Layer.

The LLM layer provides bounded, evidence-based reasoning capabilities for the
Autonomous SOC. LLMs never see raw logs - only bounded evidence bundles with
stable IDs. All LLM calls are audited, security-scanned, and validated.

Key components:
- Configuration: Role-based model configuration (no hardcoded keys/models)
- Router: Maps roles to providers
- Providers: OpenAI-compatible LLM provider abstraction
- Prompts: Role-specific prompt templates with structured output schemas
- Chunking: Evidence context management with token budgets
- Validator: JSON Schema validation of LLM outputs
- Judge: Independent validation of LLM findings against evidence
- Orchestrator: Staged reasoning (extract -> analyze -> aggregate -> evaluate)
- Security: Prompt injection detection, secret redaction
- Audit: Complete audit trail of all LLM calls
"""

from autonomous_soc.llm.audit import LLMCallAuditRecord, LLMAuditLogger, get_audit_logger
from autonomous_soc.llm.chunking import (
    ChunkingConfig,
    EvidenceChunker,
    EvidenceChunk,
    build_evidence_context,
    estimate_tokens,
    serialize_evidence_item,
)
from autonomous_soc.llm.config import (
    ModelRole,
    ModelRoleConfig,
    ModelRoutingConfig,
    default_config,
)
from autonomous_soc.llm.judge import Judge, JudgeResult
from autonomous_soc.llm.orchestrator import StagedReasoningOrchestrator, StagedReasoningResult
from autonomous_soc.llm.prompts import ROLE_PROMPTS, RoleConfig, get_role_config, list_roles
from autonomous_soc.llm.router import ModelRouter
from autonomous_soc.llm.security import (
    PromptInjectionDetector,
    sanitize_api_keys,
    sanitize_for_llm,
    validate_no_secrets_in_prompt,
)
from autonomous_soc.llm.validator import OutputValidator, ValidationResult, ValidationError
from autonomous_soc.llm.providers.base import LLMRequest, LLMResponse, LLMProvider
from autonomous_soc.llm.providers.openai_compatible import OpenAICompatibleProvider

__all__ = [
    # Audit
    "LLMCallAuditRecord",
    "LLMAuditLogger",
    "get_audit_logger",
    # Chunking
    "ChunkingConfig",
    "EvidenceChunker",
    "EvidenceChunk",
    "build_evidence_context",
    "estimate_tokens",
    "serialize_evidence_item",
    # Config
    "ModelRole",
    "ModelRoleConfig",
    "ModelRoutingConfig",
    "default_config",
    # Judge
    "Judge",
    "JudgeResult",
    # Orchestrator
    "StagedReasoningOrchestrator",
    "StagedReasoningResult",
    # Prompts
    "RoleConfig",
    "ROLE_PROMPTS",
    "get_role_config",
    "list_roles",
    # Router
    "ModelRouter",
    # Security
    "PromptInjectionDetector",
    "sanitize_api_keys",
    "sanitize_for_llm",
    "validate_no_secrets_in_prompt",
    # Validator
    "OutputValidator",
    "ValidationResult",
    "ValidationError",
    # Providers
    "LLMRequest",
    "LLMResponse",
    "LLMProvider",
    "OpenAICompatibleProvider",
]
