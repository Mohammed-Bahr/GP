"""LLM Judge - validates LLM-generated findings against evidence.

The judge is a validation layer, not an infallible source of truth. It checks:

1. Whether conclusions follow from the evidence
2. Whether evidence IDs exist
3. Whether the evidence actually supports the claim
4. Whether important contradictory evidence was ignored
5. Whether uncertainty is acknowledged
6. Whether severity is justified
7. Whether ATT&CK mapping is supported

The judge uses its own LLM call with a structured validation schema.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import Incident
from autonomous_soc.investigation.models import (
    InvestigationFinding,
    InvestigationEvidence,
)
from autonomous_soc.llm.config import ModelRole, ModelRoleConfig
from autonomous_soc.llm.router import ModelRouter
from autonomous_soc.llm.security import PromptInjectionDetector
from autonomous_soc.llm.validator import OutputValidator, ValidationResult


class JudgeResult:
    """Result of a judge evaluation."""

    def __init__(
        self,
        is_grounded: bool,
        citations_valid: bool,
        evidence_supports_conclusion: bool,
        contradicting_evidence_ignored: bool,
        uncertainty_acknowledged: bool,
        severity_justified: bool,
        mitre_mapping_supported: bool,
        overall_valid: bool,
        issues: list[str],
        recommended_action: str,  # "accept", "revise", "reject"
        confidence: float = 0.0,
    ) -> None:
        self.is_grounded = is_grounded
        self.citations_valid = citations_valid
        self.evidence_supports_conclusion = evidence_supports_conclusion
        self.contradicting_evidence_ignored = contradicting_evidence_ignored
        self.uncertainty_acknowledged = uncertainty_acknowledged
        self.severity_justified = severity_justified
        self.mitre_mapping_supported = mitre_mapping_supported
        self.overall_valid = overall_valid
        self.issues = issues
        self.recommended_action = recommended_action
        self.confidence = confidence


class Judge:
    """Judge role that validates LLM findings against evidence.

    The judge uses a separate LLM call with a strict validation schema to
    evaluate whether LLM-generated findings are supported by evidence.
    """

    JUDGE_SCHEMA = {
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
            "recommended_action": {
                "type": "string",
                "enum": ["accept", "revise", "reject"],
            },
        },
        "required": [
            "is_grounded",
            "citations_valid",
            "evidence_supports_conclusion",
            "contradicting_evidence_ignored",
            "uncertainty_acknowledged",
            "severity_justified",
            "mitre_mapping_supported",
            "overall_valid",
            "issues",
            "recommended_action",
        ],
    }

    def __init__(
        self,
        router: ModelRouter,
        validator: OutputValidator | None = None,
    ) -> None:
        self.router = router
        self.validator = validator or OutputValidator()
        self.validator.register_schema("judge_finding", self.JUDGE_SCHEMA)

    async def evaluate_finding(
        self,
        finding_text: str,
        evidence_items: list[dict[str, Any]],
        finding_type: str | None = None,
        claimed_severity: str | None = None,
        claimed_mitre_techniques: list[str] | None = None,
    ) -> JudgeResult:
        """Evaluate a finding against evidence.

        Args:
            finding_text: The finding text to evaluate.
            evidence_items: List of evidence dicts with id, content, etc.
            finding_type: Type of finding being evaluated.
            claimed_severity: The severity claimed in the finding.
            claimed_mitre_techniques: MITRE techniques claimed in the finding.

        Returns:
            JudgeResult with validation details.
        """
        # Build evidence summary for the judge
        evidence_summary = self._format_evidence(evidence_items)

        # Build the judge prompt
        prompt = self._build_judge_prompt(
            finding_text=finding_text,
            evidence_summary=evidence_summary,
            finding_type=finding_type,
            claimed_severity=claimed_severity,
            claimed_mitre_techniques=claimed_mitre_techniques or [],
        )

        # Call the judge LLM
        response = await self.router.generate(
            role=ModelRole.JUDGE,
            system_prompt=self._get_judge_system_prompt(),
            user_prompt=prompt,
            response_format=self.JUDGE_SCHEMA,
            temperature=0.0,
        )

        if not response.success:
            return JudgeResult(
                is_grounded=False,
                citations_valid=False,
                evidence_supports_conclusion=False,
                contradicting_evidence_ignored=True,
                uncertainty_acknowledged=False,
                severity_justified=False,
                mitre_mapping_supported=False,
                overall_valid=False,
                issues=[f"Judge LLM error: {response.error}"],
                recommended_action="reject",
                confidence=0.0,
            )

        # Validate the judge's output against schema
        validation = self.validator.validate(
            response.content,
            schema=self.JUDGE_SCHEMA,
        )

        if not validation.valid:
            return JudgeResult(
                is_grounded=False,
                citations_valid=False,
                evidence_supports_conclusion=False,
                contradicting_evidence_ignored=True,
                uncertainty_acknowledged=False,
                severity_justified=False,
                mitre_mapping_supported=False,
                overall_valid=False,
                issues=[f"Judge output validation failed: {validation.errors}"],
                recommended_action="reject",
                confidence=0.0,
            )

        data = validation.data

        return JudgeResult(
            is_grounded=data.get("is_grounded", False),
            citations_valid=data.get("citations_valid", False),
            evidence_supports_conclusion=data.get(
                "evidence_supports_conclusion", False
            ),
            contradicting_evidence_ignored=data.get(
                "contradicting_evidence_ignored", True
            ),
            uncertainty_acknowledged=data.get(
                "uncertainty_acknowledged", False
            ),
            severity_justified=data.get("severity_justified", False),
            mitre_mapping_supported=data.get(
                "mitre_mapping_supported", False
            ),
            overall_valid=data.get("overall_valid", False),
            issues=data.get("issues", []),
            recommended_action=data.get("recommended_action", "reject"),
            confidence=0.8 if data.get("overall_valid") else 0.2,
        )

    def _get_judge_system_prompt(self) -> str:
        """Get the judge system prompt."""
        return (
            "You are a SOC Judge. Your sole responsibility is to evaluate whether "
            "LLM-generated findings are grounded in evidence. You must be strict "
            "and skeptical. Check each of the following:\n"
            "1. Is the finding grounded in the cited evidence?\n"
            "2. Do the cited evidence IDs actually exist in the evidence bundle?\n"
            "3. Does the evidence actually support the conclusion, or is it "
            "   cherry-picked/misinterpreted?\n"
            "4. Is important contradictory evidence being ignored?\n"
            "5. Is uncertainty acknowledged where appropriate?\n"
            "6. Is the severity justified by the evidence?\n"
            "7. Are MITRE ATT&CK technique mappings supported by evidence?\n"
            "\n"
            "Be strict. If evidence is missing or weak, mark the finding as "
            "unvalidated. It is better to reject a valid finding than to accept "
            "an unsupported one."
        )

    def _format_evidence(self, evidence_items: list[dict[str, Any]]) -> str:
        """Format evidence items for the judge prompt."""
        if not evidence_items:
            return "No evidence provided."

        lines = []
        for item in evidence_items:
            eid = item.get("evidence_id", "unknown")
            source = item.get("source_connector", "unknown")
            content = item.get("summary", str(item))[:500]
            lines.append(f"  - ID: {eid} | Source: {source} | {content}")

        return "\n".join(lines)

    def _build_judge_prompt(
        self,
        finding_text: str,
        evidence_summary: str,
        finding_type: str | None,
        claimed_severity: str | None,
        claimed_mitre_techniques: list[str],
    ) -> str:
        """Build the judge evaluation prompt."""
        parts = [
            "Evaluate the following finding against the evidence provided.",
            "",
            "FINDING:",
            finding_text,
            "",
            "EVIDENCE:",
            evidence_summary,
            "",
        ]

        if finding_type:
            parts.append(f"Claimed finding type: {finding_type}")
        if claimed_severity:
            parts.append(f"Claimed severity: {claimed_severity}")
        if claimed_mitre_techniques:
            parts.append(
                f"Claimed MITRE techniques: {', '.join(claimed_mitre_techniques)}"
            )

        parts.extend(
            [
                "",
                "Evaluate the finding and respond with the required JSON schema.",
                "Be strict - if evidence is insufficient, mark as unvalidated.",
            ]
        )

        return "\n".join(parts)


__all__ = [
    "Judge",
    "JudgeResult",
]
