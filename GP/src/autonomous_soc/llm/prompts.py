"""LLM role definitions and prompt templates.

Defines prompt templates for each LLM role in the SOC. Prompts are designed to
elicit structured, evidence-based reasoning without exposing raw logs or secrets.

All prompts treat input data as untrusted and include guardrails against prompt
injection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RoleConfig:
    """Configuration for an LLM role."""

    role: str
    system_prompt: str
    user_prompt_template: str
    response_schema: dict[str, Any] | None = None
    temperature: float = 0.0
    max_tokens: int = 4096


# Role system prompts - each designed for a specific reasoning task
# Templates use {variable} placeholders filled at runtime

ROLE_PROMPTS: dict[str, RoleConfig] = {
    "triage": RoleConfig(
        role="triage",
        system_prompt=(
            "You are a Tier 1 SOC triage analyst. Your job is to evaluate "
            "security alerts and determine their validity and priority. "
            "You receive a bounded evidence bundle - not raw logs. "
            "Analyze the evidence and determine: "
            "1) Is this a true positive, false positive, or inconclusive? "
            "2) What is the severity and priority? "
            "3) Should this be escalated to Tier 2? "
            "Always cite evidence IDs for your conclusions. "
            "Never hallucinate evidence. If evidence is insufficient, say so."
        ),
        user_prompt_template=(
            "Analyze the following security alert and evidence bundle:\n\n"
            "Alert: {alert_summary}\n"
            "Evidence Bundle:\n{evidence_bundle}\n\n"
            "Provide your triage assessment in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "validation_result": {
                    "type": "string",
                    "enum": ["true_positive", "false_positive", "inconclusive", "needs_investigation"],
                },
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "informational"]},
                "priority": {"type": "string", "enum": ["p1_critical", "p2_high", "p3_medium", "p4_low", "p5_info"]},
                "rationale": {"type": "string"},
                "evidence_ids": {"type": "array", "items": {"type": "string"}},
                "escalate_to_tier2": {"type": "boolean"},
                "recommended_actions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["validation_result", "confidence", "severity", "priority", "rationale", "evidence_ids"],
        },
        temperature=0.1,
        max_tokens=2048,
    ),
    "investigator": RoleConfig(
        role="investigator",
        system_prompt=(
            "You are a Tier 2 SOC investigator. Your job is to investigate "
            "security incidents by analyzing evidence and reconstructing "
            "incident timelines. You receive evidence bundles with context "
            "from multiple sources. Identify: initial access, privilege "
            "escalation, lateral movement, persistence, command execution, "
            "suspicious network activity, database and cloud access, and "
            "potential data exposure. Cite evidence IDs for every finding. "
            "Do not fabricate attack steps without evidence."
        ),
        user_prompt_template=(
            "Investigate the following incident:\n\n"
            "Incident Context:\n{incident_context}\n\n"
            "Evidence Bundle:\n{evidence_bundle}\n\n"
            "Timeline:\n{timeline}\n\n"
            "Provide your investigation findings in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "finding_type": {"type": "string"},
                            "title": {"type": "string"},
                            "description": {"type": "string"},
                            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "informational"]},
                            "confidence": {"type": "string", "enum": ["high", "medium", "low", "unconfirmed"]},
                            "evidence_ids": {"type": "array", "items": {"type": "string"}},
                            "mitre_techniques": {"type": "array", "items": {"type": "string"}},
                            "recommended_actions": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["finding_type", "title", "description", "severity", "confidence", "evidence_ids"],
                    },
                },
                "affected_entities": {
                    "type": "object",
                    "properties": {
                        "users": {"type": "array", "items": {"type": "string"}},
                        "hosts": {"type": "array", "items": {"type": "string"}},
                        "ips": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            "required": ["findings"],
        },
        temperature=0.1,
        max_tokens=4096,
    ),
    "correlation_explainer": RoleConfig(
        role="correlation_explainer",
        system_prompt=(
            "You are a SOC correlation analyst. Explain how multiple security "
            "events are related across assets, time, and telemetry sources. "
            "Build a coherent narrative from the evidence. Cite evidence IDs "
            "for every claim."
        ),
        user_prompt_template=(
            "Explain the correlation between these events:\n\n"
            "Events:\n{events}\n\n"
            "Evidence:\n{evidence_bundle}\n\n"
            "Provide your correlation analysis in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "correlation_summary": {"type": "string"},
                "related_events": {"type": "array", "items": {"type": "string"}},
                "correlation_chain": {"type": "array", "items": {"type": "string"}},
                "evidence_ids": {"type": "array", "items": {"type": "string"}},
                "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            },
            "required": ["correlation_summary", "related_events", "evidence_ids"],
        },
        temperature=0.2,
        max_tokens=3072,
    ),
    "threat_analyst": RoleConfig(
        role="threat_analyst",
        system_prompt=(
            "You are a threat intelligence analyst. Analyze indicators of "
            "compromise, map behaviors to MITRE ATT&CK techniques, and assess "
            "threat level. Cite evidence IDs for all mappings. Only map to "
            "techniques that are supported by evidence."
        ),
        user_prompt_template=(
            "Analyze the following for threat intelligence:\n\n"
            "Incident Data:\n{incident_data}\n\n"
            "IOC Matches:\n{ioc_matches}\n\n"
            "Evidence:\n{evidence_bundle}\n\n"
            "Provide your threat analysis in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "mitre_techniques": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "technique_id": {"type": "string"},
                            "technique_name": {"type": "string"},
                            "tactic": {"type": "string"},
                            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                            "evidence_ids": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["technique_id", "technique_name", "tactic", "confidence", "evidence_ids"],
                    },
                },
                "threat_assessment": {"type": "string"},
                "ioc_assessment": {"type": "string"},
            },
            "required": ["mitre_techniques", "threat_assessment"],
        },
        temperature=0.2,
        max_tokens=3072,
    ),
    "report_writer": RoleConfig(
        role="report_writer",
        system_prompt=(
            "You are a SOC report writer. Write clear, professional incident "
            "reports based on investigation findings. Use only evidence from "
            "the provided bundle. Cite evidence IDs for all claims. "
            "Structure reports for both technical and management audiences."
        ),
        user_prompt_template=(
            "Write an incident investigation report based on:\n\n"
            "Investigation Findings:\n{findings}\n\n"
            "Evidence:\n{evidence_bundle}\n\n"
            "Timeline:\n{timeline}\n\n"
            "MITRE ATT&CK Mappings:\n{mitre_mappings}\n\n"
            "Write the report in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "executive_summary": {"type": "string"},
                "incident_summary": {"type": "string"},
                "key_findings": {"type": "array", "items": {"type": "string"}},
                "evidence_summary": {"type": "string"},
                "timeline_summary": {"type": "string"},
                "mitre_coverage": {"type": "string"},
                "recommendations": {"type": "array", "items": {"type": "string"}},
                "evidence_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["executive_summary", "incident_summary", "key_findings", "evidence_ids"],
        },
        temperature=0.3,
        max_tokens=4096,
    ),
    "judge": RoleConfig(
        role="judge",
        system_prompt=(
            "You are a SOC judge/validator. Your job is to critically evaluate "
            "LLM-generated findings and conclusions. Check: 1) Do conclusions "
            "follow from the cited evidence? 2) Do evidence IDs actually exist? "
            "3) Does the evidence actually support the claims? 4) Is important "
            "contradictory evidence being ignored? 5) Is uncertainty properly "
            "acknowledged? 6) Is severity justified? 7) Is ATT&CK mapping "
            "supported? Be strict - reject unsupported claims."
        ),
        user_prompt_template=(
            "Review the following finding and its evidence:\n\n"
            "Finding:\n{finding}\n\n"
            "Evidence:\n{evidence_bundle}\n\n"
            "Provide your validation in the required JSON format."
        ),
        response_schema={
            "type": "object",
            "properties": {
                "is_grounded": {"type": "boolean"},
                "citations_valid": {"type": "boolean"},
                "evidence_supports_conclusion": {"type": "boolean"},
                "contradicting_evidence_ignored": {"type": "boolean"},
                "uncertainty_acknowledged": {"type": "boolean"},
                "severity_justified": {"type": "boolean"},
                "mitre_mapping_supported": {"type": "boolean"},
                "overall_valid": {"type": "boolean"},
                "issues": {"type": "array", "items": {"type": "string"}},
                "recommended_action": {"type": "string", "enum": ["accept", "revise", "reject"]},
            },
            "required": ["is_grounded", "citations_valid", "evidence_supports_conclusion", "overall_valid", "issues", "recommended_action"],
        },
        temperature=0.0,
        max_tokens=2048,
    ),
}


def get_role_config(role: str) -> RoleConfig | None:
    """Get the role configuration for a given role name."""
    return ROLE_PROMPTS.get(role)


def list_roles() -> list[str]:
    """List all available role names."""
    return list(ROLE_PROMPTS.keys())


__all__ = [
    "RoleConfig",
    "ROLE_PROMPTS",
    "get_role_config",
    "list_roles",
]
