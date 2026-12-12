"""Tier 1 triage package.

Provides the first operational decision-making layer of the Autonomous SOC:
alert validation, severity/priority assessment, false-positive pattern
detection, escalation decisions, and structured triage results.
"""

from autonomous_soc.triage.escalation import EscalationEngine
from autonomous_soc.triage.fp_patterns import FPMatcher, FPMatch
from autonomous_soc.triage.models import (
    AlertValidationResult,
    BenchmarkLabel,
    EscalationDecision,
    EvidenceRef,
    PriorityLevel,
    SeverityAssessment,
    SeverityLevel,
    Tier1Outcome,
    TriageResult,
    ValidationDetail,
)
from autonomous_soc.triage.severity import SeverityAssessor
from autonomous_soc.triage.triage_engine import TriageEngine
from autonomous_soc.triage.validator import AlertValidator, BenchmarkLabeler

__all__ = [
    # Models
    "AlertValidationResult",
    "BenchmarkLabel",
    "BenchmarkLabeler",
    "SeverityLevel",
    "PriorityLevel",
    "Tier1Outcome",
    "EvidenceRef",
    "ValidationDetail",
    "SeverityAssessment",
    "TriageResult",
    # Components
    "AlertValidator",
    "SeverityAssessor",
    "FPMatcher",
    "FPMatch",
    "EscalationEngine",
    "EscalationDecision",
    # Engine
    "TriageEngine",
]
