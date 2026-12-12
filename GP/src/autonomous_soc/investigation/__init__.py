"""Autonomous SOC Tier 2 Investigation Package.

The investigation engine performs deeper investigation of incidents escalated
from Tier 1. It:

1. Retrieves incident context from correlated alerts and signals
2. Reconstructs incident timelines
3. Correlates evidence across all available sources
4. Investigates affected users, hosts, IPs, and processes
5. Identifies initial access, privilege escalation, lateral movement,
   persistence, command execution, suspicious network activity,
   database and cloud access
6. Identifies potential data exposure
7. Searches threat intelligence sources
8. Maps observed behavior to MITRE ATT&CK (with Python validation)
9. Estimates scope and business impact
10. Identifies missing and contradictory evidence
11. Determines investigation conclusion (confirmed, suspected, benign,
    inconclusive)
13. Recommends containment and remediation
14. Produces a detailed investigation report

Every finding includes supporting evidence IDs. No attack step is claimed
without supporting evidence. MITRE ATT&CK mappings are validated by Python
(technique ID must exist in knowledge base, evidence must support the mapping).
LLM suggestions are advisory only.
"""

from autonomous_soc.investigation.evidence import EvidenceCollector
from autonomous_soc.investigation.investigator import InvestigationEngine
from autonomous_soc.investigation.mitre import (
    MitreAttackKnowledgeBase,
    MitreMapper,
)
from autonomous_soc.investigation.models import (
    EvidenceType,
    FindingConfidence,
    FindingSeverity,
    FindingType,
    InvestigationConclusion,
    InvestigationEvidence,
    InvestigationFinding,
    InvestigationResult,
    InvestigationStatus,
    MitreTechniqueMapping,
    ThreatIntelMatch,
    TimelineEntry,
)
from autonomous_soc.investigation.report import InvestigationReport
from autonomous_soc.investigation.threat_intel import (
    LocalThreatIntelDatabase,
    MISPIntegration,
    OpenCTIIntegration,
    ThreatIntelEngine,
)
from autonomous_soc.investigation.timeline import TimelineReconstructor

__all__ = [
    # Models
    "InvestigationStatus",
    "InvestigationConclusion",
    "FindingSeverity",
    "FindingType",
    "EvidenceType",
    "FindingConfidence",
    "InvestigationEvidence",
    "InvestigationFinding",
    "TimelineEntry",
    "ThreatIntelMatch",
    "MitreTechniqueMapping",
    "InvestigationResult",
    # Components
    "EvidenceCollector",
    "TimelineReconstructor",
    "MitreAttackKnowledgeBase",
    "MitreMapper",
    "ThreatIntelEngine",
    "LocalThreatIntelDatabase",
    "MISPIntegration",
    "OpenCTIIntegration",
    "InvestigationReport",
    # Engine
    "InvestigationEngine",
]
