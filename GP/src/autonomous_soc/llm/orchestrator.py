"""Autonomous SOC Agent - LLM orchestration.

Implements staged reasoning for SOC investigations using LLMs as bounded,
evidence-bound reasoning tools. The orchestrator runs stages:

1. Extract relevant facts from evidence (deterministic pre-filtering + LLM
   reasoning)
2. Analyze individual evidence groups (bounded chunks, parallel safe)
3. Aggregate findings across evidence chunks
4. Evaluate the incident as a whole with judge validation

Every LLM call is audited, security-scanned, and validated. The LLM never
sees raw logs - only bounded evidence bundles.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.llm.audit import get_audit_logger
from autonomous_soc.llm.chunking import (
    EvidenceChunker,
    build_evidence_context,
    estimate_tokens,
)
from autonomous_soc.llm.judge import Judge, JudgeResult
from autonomous_soc.llm.config import ModelRole, ModelRoutingConfig
from autonomous_soc.llm.prompts import ROLE_PROMPTS, get_role_config
from autonomous_soc.llm.router import ModelRouter
from autonomous_soc.llm.security import (
    PromptInjectionDetector,
    sanitize_for_llm,
    validate_no_secrets_in_prompt,
)
from autonomous_soc.llm.validator import OutputValidator, ValidationResult

logger = get_logger(__name__)


class StagedReasoningResult:
    """Result of staged reasoning orchestration."""

    def __init__(
        self,
        investigation_id: str,
        incident_id: str | None,
        success: bool,
        findings: list[dict[str, Any]] | None = None,
        evidence_used: list[str] | None = None,
        total_tokens: int = 0,
        total_cost_estimate: float = 0.0,
        judge_passed: bool = False,
        judge_issues: list[str] | None = None,
        stages: list[dict[str, Any]] | None = None,
        error: str | None = None,
    ) -> None:
        self.investigation_id = investigation_id
        self.incident_id = incident_id
        self.success = success
        self.findings = findings or []
        self.evidence_used = evidence_used or []
        self.total_tokens = total_tokens
        self.total_cost_estimate = total_cost_estimate
        self.judge_passed = judge_passed
        self.judge_issues = judge_issues or []
        self.stages = stages or []
        self.error = error
        self.timestamp = __import__("time").time()

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "incident_id": self.incident_id,
            "success": self.success,
            "findings": self.findings,
            "evidence_used": self.evidence_used,
            "total_tokens": self.total_tokens,
            "total_cost_estimate": self.total_cost_estimate,
            "judge_passed": self.judge_passed,
            "judge_issues": self.judge_issues,
            "stages": self.stages,
            "error": self.error,
            "timestamp": self.timestamp,
        }


class StagedReasoningOrchestrator:
    """Orchestrates staged LLM reasoning for incident investigation.

    Stages:
    1. Fact extraction - Extract relevant facts from evidence bundles
    2. Evidence group analysis - Analyze grouped evidence chunks
    3. Finding aggregation - Aggregate findings across chunks
    4. Incident evaluation - Evaluate incident as a whole
    5. Judge validation - Validate all findings against evidence

    Each stage uses bounded evidence bundles, never raw logs.
    """

    def __init__(
        self,
        router: ModelRouter,
        judge: Judge | None = None,
        validator: OutputValidator | None = None,
        chunking_config: Any | None = None,
        max_concurrent_calls: int = 3,
    ) -> None:
        self.router = router
        self.judge = judge
        self.validator = validator or OutputValidator()
        self.chunking_config = chunking_config
        self.max_concurrent_calls = max_concurrent_calls
        self._semaphore = asyncio.Semaphore(max_concurrent_calls)

    async def investigate(
        self,
        investigation_id: str,
        incident_id: str | None,
        evidence_items: list[dict[str, Any]],
        max_tokens_per_role: int = 4000,
    ) -> StagedReasoningResult:
        """Run the full staged reasoning investigation pipeline.

        Args:
            investigation_id: Unique investigation identifier.
            incident_id: Incident identifier (optional).
            evidence_items: List of evidence dicts from the investigation.
            max_tokens_per_role: Max tokens per LLM role call.

        Returns:
            StagedReasoningResult with findings, evidence usage, and
            judge validation results.
        """
        stages: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        all_evidence_ids: list[str] = []
        total_tokens = 0

        try:
            # Stage 1: Fact extraction - deterministic pre-filtering +
            # LLM reasoning on bounded evidence
            stage1_result = await self._stage1_fact_extraction(
                investigation_id, evidence_items, max_tokens_per_role
            )
            stages.append(stage1_result["stage_info"])
            all_findings.extend(stage1_result["findings"])
            all_evidence_ids.extend(stage1_result["evidence_ids"])
            total_tokens += stage1_result["tokens_used"]

            # Stage 2: Evidence group analysis - bounded chunks
            stage2_result = await self._stage2_evidence_group_analysis(
                investigation_id, evidence_items, max_tokens_per_role
            )
            stages.append(stage2_result["stage_info"])
            all_findings.extend(stage2_result["findings"])
            all_evidence_ids.extend(stage2_result["evidence_ids"])
            total_tokens += stage2_result["tokens_used"]

            # Stage 3: Finding aggregation - combine findings across chunks
            stage3_result = await self._stage3_aggregate_findings(
                investigation_id, all_findings, max_tokens_per_role
            )
            stages.append(stage3_result["stage_info"])
            all_findings = stage3_result["findings"]
            total_tokens += stage3_result["tokens_used"]

            # Stage 4: Incident evaluation - evaluate as a whole
            stage4_result = await self._stage4_incident_evaluation(
                investigation_id, incident_id, all_findings, max_tokens_per_role
            )
            stages.append(stage4_result["stage_info"])
            all_findings = stage4_result["refined_findings"]
            total_tokens += stage4_result["tokens_used"]

            # Stage 5: Judge validation - validate all findings
            judge_result = await self._stage5_judge_validation(
                investigation_id, all_findings, evidence_items
            )
            stages.append(stage4_result.get("judge_stage_info", {}))  # type: ignore[arg-type]
            total_tokens += stage4_result.get("judge_tokens", 0)

            # Filter findings based on judge results
            final_findings = self._filter_by_grounding(
                all_findings, judge_result
            )

            return StagedReasoningResult(
                investigation_id=investigation_id,
                incident_id=incident_id,
                success=True,
                findings=final_findings,
                evidence_used=list(set(all_evidence_ids)),
                total_tokens=total_tokens,
                judge_passed=judge_result.overall_valid,
                judge_issues=judge_result.issues,
                stages=stages,
            )

        except Exception as exc:  # noqa: BLE001
            logger.exception("Investigation orchestration failed")
            return StagedReasoningResult(
                investigation_id=investigation_id,
                incident_id=incident_id,
                success=False,
                findings=all_findings,
                evidence_used=list(set(all_evidence_ids)),
                total_tokens=total_tokens,
                judge_passed=False,
                judge_issues=[f"Orchestration error: {exc!s}"],
                stages=stages,
                error=str(exc),
            )

    async def _stage1_fact_extraction(
        self,
        investigation_id: str,
        evidence_items: list[dict[str, Any]],
        max_tokens: int,
    ) -> dict[str, Any]:
        """Stage 1: Extract relevant facts from evidence.

        Uses bounded evidence context - never sends all evidence at once.
        """
        # Select bounded evidence
        selected, tokens_used = build_evidence_context(
            evidence_items, max_tokens=max_tokens
        )

        evidence_ids = [
            item.get("evidence_id", str(i)) for i, item in enumerate(selected)
        ]

        # Build context string from selected evidence
        context_parts = []
        for item in selected:
            context_parts.append(
                f"Evidence ID: {item.get('evidence_id', 'unknown')}\n"
                f"Source: {item.get('source_connector', 'unknown')}\n"
                f"Content: {item.get('summary', str(item))[:500]}\n"
            )
        evidence_text = "\n".join(context_parts) if context_parts else "No evidence available."

        # Call LLM for fact extraction
        role_config = get_role_config("triage")
        prompt_template = ROLE_PROMPTS["triage"].user_prompt_template
        prompt = prompt_template.format(
            alert_summary="Evidence analysis for investigation",
            evidence_bundle=evidence_text,
        )

        response = await self._safe_llm_call(
            role=ModelRole.TRIAGE,
            system_prompt=ROLE_PROMPTS["triage"].system_prompt,
            user_prompt=prompt,
            response_schema=ROLE_PROMPTS["triage"].response_schema,
        )

        findings = []
        if response.success and response.content:
            validation = self.validator.validate(
                response.content,
                schema=ROLE_PROMPTS["triage"].response_schema,
            )
            if validation.valid:
                data = validation.data
                if isinstance(data.get("findings"), list):
                    findings = data["findings"]
                elif isinstance(data.get("conclusion"), str):
                    findings = [{
                        "finding_type": "general",
                        "title": data.get("conclusion", ""),
                        "description": data.get("rationale", ""),
                        "evidence_ids": evidence_ids,
                    }]
                else:
                    findings = [{
                        "finding_type": "general",
                        "title": "Extracted facts",
                        "description": response.content[:500],
                        "evidence_ids": evidence_ids,
                    }]

        return {
            "stage_info": {
                "stage": "fact_extraction",
                "evidence_count": len(selected),
                "tokens_used": tokens_used,
                "finding_count": len(findings),
            },
            "findings": findings,
            "evidence_ids": evidence_ids,
            "tokens_used": tokens_used,
        }

    async def _stage2_evidence_group_analysis(
        self,
        investigation_id: str,
        evidence_items: list[dict[str, Any]],
        max_tokens: int,
    ) -> dict[str, Any]:
        """Stage 2: Analyze evidence in bounded groups.

        Groups evidence by incident and analyzes each group separately
        to avoid context overflow.
        """
        chunker = EvidenceChunker(self.chunking_config)
        chunks = chunker.chunk_evidence(evidence_items, max_total_tokens=max_tokens * 2)

        all_findings: list[dict[str, Any]] = []
        all_evidence_ids: list[str] = []
        total_tokens = 0

        # Process chunks with bounded concurrency
        semaphore = asyncio.Semaphore(self.max_concurrent_calls)

        async def process_chunk(chunk: Any) -> dict[str, Any]:
            async with semaphore:
                context_parts = []
                for item in chunk.items:
                    context_parts.append(
                        f"Evidence ID: {item.get('evidence_id', 'unknown')}\n"
                        f"Source: {item.get('source_connector', 'unknown')}\n"
                        f"Content: {item.get('summary', str(item))[:400]}\n"
                    )
                evidence_text = "\n".join(context_parts) if context_parts else "No evidence."

                role_config = get_role_config("investigator")
                prompt_template = ROLE_PROMPTS["investigator"].user_prompt_template
                prompt = prompt_template.format(
                    incident_context=f"Incident {investigation_id}",
                    evidence_bundle=evidence_text,
                    timeline="Timeline reconstruction pending",
                )

                response = await self._safe_llm_call(
                    role=ModelRole.INVESTIGATOR,
                    system_prompt=ROLE_PROMPTS["investigator"].system_prompt,
                    user_prompt=prompt,
                    response_schema=ROLE_PROMPTS["investigator"].response_schema,
                )

                findings = []
                if response.success and response.content:
                    validation = self.validator.validate(
                        response.content,
                        schema=ROLE_PROMPTS["investigator"].response_schema,
                    )
                    if validation.valid:
                        data = validation.data
                        if isinstance(data.get("findings"), list):
                            findings = data["findings"]

                return {
                    "chunk_id": chunk.chunk_id,
                    "findings": findings,
                    "tokens_used": chunk.total_tokens,
                    "evidence_ids": [item.get("evidence_id", "") for item in chunk.items],
                }

        # Process all chunks concurrently (bounded)
        chunk_results = await asyncio.gather(
            *[process_chunk(chunk) for chunk in chunks]
        )

        for cr in chunk_results:
            all_findings.extend(cr["findings"])
            all_evidence_ids.extend(cr["evidence_ids"])
            total_tokens += cr["tokens_used"]

        return {
            "stage_info": {
                "stage": "evidence_group_analysis",
                "chunks_processed": len(chunks),
                "evidence_items": len(evidence_items),
                "finding_count": len(all_findings),
            },
            "findings": all_findings,
            "evidence_ids": all_evidence_ids,
            "tokens_used": total_tokens,
        }

    async def _stage3_aggregate_findings(
        self,
        investigation_id: str,
        findings: list[dict[str, Any]],
        max_tokens: int,
    ) -> dict[str, Any]:
        """Stage 3: Aggregate findings across evidence chunks.

        Merges duplicate findings, resolves conflicts, and produces a
        unified set of findings.
        """
        if not findings:
            return {
                "stage_info": {
                    "stage": "aggregation",
                    "finding_count": 0,
                },
                "findings": [],
                "tokens_used": 0,
            }

        # Build context from findings
        findings_text = []
        for i, f in enumerate(findings):
            findings_text.append(
                f"Finding {i+1}: {f.get('title', 'Untitled')}\n"
                f"  Type: {f.get('finding_type', 'unknown')}\n"
                f"  Severity: {f.get('severity', 'unknown')}\n"
                f"  Confidence: {f.get('confidence', 'unknown')}\n"
                f"  Description: {f.get('description', '')}\n"
                f"  Evidence IDs: {', '.join(str(e) for e in f.get('evidence_ids', []))}\n"
            )
        findings_text_str = "\n".join(findings_text)

        prompt = (
            "Aggregate the following investigation findings into a consolidated "
            "set. Merge duplicates, resolve contradictions, and prioritize by "
            "severity and confidence:\n\n"
            f"{findings_text}\n\n"
            "Return the aggregated findings in JSON format with fields: "
            "findings (array of {finding_type, title, description, severity, "
            "confidence, evidence_ids, recommended_actions})."
        )

        response = await self._safe_llm_call(
            role=ModelRole.INVESTIGATOR,
            system_prompt="You are an expert SOC investigator aggregating findings.",
            user_prompt=prompt,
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
                                "severity": {"type": "string"},
                                "confidence": {"type": "string"},
                                "evidence_ids": {"type": "array", "items": {"type": "string"}},
                                "recommended_actions": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["finding_type", "title", "description"],
                        },
                    },
                },
                "required": ["findings"],
            },
        )

        aggregated_findings = findings  # Fallback to original
        if response.success and response.content:
            validation = self.validator.validate(
                response.content,
                schema={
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
                                },
                                "required": ["finding_type", "title", "description"],
                            },
                        },
                    },
                    "required": ["findings"],
                },
            )
            if validation.valid:
                data = validation.data
                if isinstance(data.get("findings"), list):
                    aggregated_findings = data["findings"]

        tokens_used = estimate_tokens(findings_text) + estimate_tokens(
            json.dumps(aggregated_findings)
        )

        return {
            "stage_info": {
                "stage": "aggregation",
                "input_count": len(findings),
                "output_count": len(aggregated_findings),
            },
            "findings": aggregated_findings,
            "tokens_used": tokens_used,
        }

    async def _stage4_incident_evaluation(
        self,
        investigation_id: str,
        incident_id: str | None,
        findings: list[dict[str, Any]],
        max_tokens: int,
    ) -> dict[str, Any]:
        """Stage 4: Evaluate incident as a whole.

        Evaluates the overall incident based on aggregated findings,
        producing a final assessment with scope, impact, and recommendations.
        """
        findings_text = []
        for i, f in enumerate(findings):
            findings_text.append(
                f"Finding {i+1}: {f.get('title', 'Untitled')}\n"
                f"  Type: {f.get('finding_type', 'unknown')}\n"
                f"  Severity: {f.get('severity', 'unknown')}\n"
                f"  Confidence: {f.get('confidence', 'unknown')}\n"
                f"  Description: {f.get('description', '')}\n"
            )
        findings_text_str = "\n".join(findings_text) if findings_text else "No findings."

        prompt = (
            "Evaluate the following incident investigation findings and provide "
            "a comprehensive assessment:\n\n"
            f"{findings_text}\n\n"
            "Provide your evaluation in JSON format with fields: "
            "conclusion (confirmed/suspected/benign/inconclusive), "
            "overall_severity, overall_confidence, scope_assessment, "
            "impact_assessment, key_findings_summary, recommended_actions."
        )

        response = await self._safe_llm_call(
            role=ModelRole.INVESTIGATOR,
            system_prompt=ROLE_PROMPTS["investigator"].system_prompt,
            user_prompt=prompt,
            response_schema={
                "type": "object",
                "properties": {
                    "conclusion": {"type": "string", "enum": ["confirmed", "suspected", "benign", "inconclusive"]},
                    "overall_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "informational"]},
                    "overall_confidence": {"type": "string", "enum": ["high", "medium", "low"]},
                    "scope_assessment": {"type": "string"},
                    "impact_assessment": {"type": "string"},
                    "key_findings_summary": {"type": "string"},
                    "recommended_actions": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["conclusion", "overall_severity", "key_findings_summary", "recommended_actions"],
            },
        )

        refined_findings = list(findings)
        tokens_used = estimate_tokens(findings_text)

        if response.success and response.content:
            validation = self.validator.validate(
                response.content,
                schema={
                    "type": "object",
                    "properties": {
                        "conclusion": {"type": "string"},
                        "overall_severity": {"type": "string"},
                        "overall_confidence": {"type": "string"},
                        "scope_assessment": {"type": "string"},
                        "impact_assessment": {"type": "string"},
                        "key_findings_summary": {"type": "string"},
                        "recommended_actions": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["conclusion", "overall_severity", "key_findings_summary", "recommended_actions"],
                },
            )
            if validation.valid:
                data = validation.data
                # Add evaluation finding
                findings.append({
                    "finding_type": "incident_evaluation",
                    "title": "Incident Evaluation Summary",
                    "description": data.get("key_findings_summary", ""),
                    "severity": data.get("overall_severity", "medium"),
                    "confidence": data.get("overall_confidence", "medium"),
                    "evidence_ids": [],
                    "recommended_actions": data.get("recommended_actions", []),
                })
                tokens_used += estimate_tokens(json.dumps(data))

        return {
            "stage_info": {
                "stage": "incident_evaluation",
                "finding_count": len(findings),
            },
            "refined_findings": findings,
            "tokens_used": tokens_used,
            "judge_tokens": 0,
        }

    async def _stage5_judge_validation(
        self,
        investigation_id: str,
        findings: list[dict[str, Any]],
        evidence_items: list[dict[str, Any]],
    ) -> Any:
        """Stage 5: Judge validation of all findings.

        Uses the Judge role to validate each finding against evidence.
        Returns the JudgeResult from the last finding evaluated (or combined).
        """
        if self.judge is None:
            # No judge configured - skip validation
            return JudgeResult(
                is_grounded=False,
                citations_valid=False,
                evidence_supports_conclusion=False,
                contradicting_evidence_ignored=True,
                uncertainty_acknowledged=False,
                severity_justified=False,
                mitre_mapping_supported=False,
                overall_valid=False,
                issues=["No judge configured"],
                recommended_action="review",
                confidence=0.0,
            )

        judge_result = None
        for finding in findings:
            finding_text = f"{finding.get('title', 'Untitled')}: {finding.get('description', '')}"
            evidence_for_finding = [
                e for e in evidence_items
                if str(e.get("evidence_id", "")) in [
                    str(eid) for eid in finding.get("evidence_ids", [])
                ]
            ]

            judge_result = await self.judge.evaluate_finding(
                finding_text=finding_text,
                evidence_items=evidence_for_finding,
                finding_type=finding.get("finding_type"),
                claimed_severity=finding.get("severity"),
                claimed_mitre_techniques=finding.get("mitre_techniques", []),
            )

            # If any finding is ungrounded, flag it
            if not judge_result.overall_valid:
                break

        return judge_result

    def _filter_by_grounding(
        self,
        findings: list[dict[str, Any]],
        judge_result: Any,
    ) -> list[dict[str, Any]]:
        """Filter findings based on judge grounding results.

        If the judge found the overall investigation ungrounded,
        downgrade confidence or flag findings accordingly.
        """
        if judge_result is None or judge_result.overall_valid:
            return findings

        # Mark findings as potentially ungrounded
        filtered = []
        for f in findings:
            f_copy = dict(f)
            f_copy["grounding_warning"] = True
            f_copy["judge_issues"] = judge_result.issues
            filtered.append(f_copy)

        return filtered

    async def _safe_llm_call(
        self,
        role: ModelRole,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None = None,
    ) -> Any:
        """Make a safe LLM call with security, audit, and validation.

        Applies:
        - Security scanning (prompt injection detection)
        - Secret sanitization
        - LLM gateway call
        - Output validation against schema
        - Audit logging
        """
        from autonomous_soc.llm.security import (
            sanitize_for_llm,
            validate_no_secrets_in_prompt,
        )

        # Security: sanitize inputs
        sanitized_system = sanitize_for_llm(system_prompt)
        sanitized_user = sanitize_for_llm(user_prompt)

        # Security check for prompt injection
        security_scan = PromptInjectionDetector().scan(sanitized_user)
        if not security_scan["safe"]:
            logger.warning(
                "Prompt injection detected in LLM call",
                extra={"role": role.value, "risk_level": security_scan["risk_level"]},
            )

        # Call the LLM
        response = await self.router.generate(
            role=role,
            system_prompt=sanitized_system,
            user_prompt=sanitized_user,
            response_format=response_schema,
        )

        # Audit the call
        audit_logger = get_audit_logger()
        audit_logger.record(
            role=role.value,
            provider=response.provider,
            model_id=response.model_id,
            prompt_hash=self._hash_text(sanitized_user),
            response_hash=self._hash_text(response.content) if response.content else None,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            latency_seconds=response.latency_seconds,
            success=response.success,
            error=response.error,
            security_scan_passed=security_scan["safe"],
            security_risks=[m.get("pattern", "") for m in security_scan.get("matches", [])],
        )

        return response

    async def _safe_llm_call_with_judge(
        self,
        role: ModelRole,
        system_prompt: str,
        user_prompt: str,
        response_schema: dict[str, Any] | None = None,
        evidence_items: list[dict[str, Any]] | None = None,
        finding_text: str = "",
    ) -> tuple[Any, Any]:
        """Make an LLM call with judge validation.

        Returns (llm_response, judge_result).
        """
        response = await self._safe_llm_call(
            role=role,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=response_schema,
        )

        judge_result = None
        if self.judge is not None and response.success and response.content:
            judge_result = await self.judge.evaluate_finding(
                finding_text=finding_text or response.content,
                evidence_items=evidence_items or [],
            )

        return response, judge_result

    def _hash_text(self, text: str) -> str:
        """Hash text for audit logging (no raw text stored)."""
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


__all__ = [
    "StagedReasoningOrchestrator",
    "StagedReasoningResult",
]
