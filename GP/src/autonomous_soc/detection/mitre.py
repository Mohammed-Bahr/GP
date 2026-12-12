"""MITRE ATT&CK mapping for detections.

Maps detection rules and signals to MITRE ATT&CK techniques and tactics.
Provides a local knowledge base of ATT&CK techniques for coverage reporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ATTACKTechnique:
    """A MITRE ATT&CK technique."""

    technique_id: str  # e.g., "T1110.001"
    name: str
    tactic: str  # e.g., "credential_access"
    description: str = ""


@dataclass
class ATTACKMapping:
    """Mapping from a detection to MITRE ATT&CK."""

    detection_id: str
    technique_ids: list[str] = field(default_factory=list)
    tactic_ids: list[str] = field(default_factory=list)
    confidence: float = 0.0


# Built-in MITRE ATT&CK technique knowledge base (subset)
ATTACK_KNOWLEDGE_BASE: dict[str, ATTACKTechnique] = {
    "T1110.001": ATTACKTechnique(
        technique_id="T1110.001",
        name="Brute Force: Password Guessing",
        tactic="credential_access",
        description="Adversaries may use password guessing to brute force credentials.",
    ),
    "T1110.002": ATTACKTechnique(
        technique_id="T1110.002",
        name="Brute Force: Password Spraying",
        tactic="credential_access",
        description="Adversaries may use password spraying to brute force credentials.",
    ),
    "T1110.003": ATTACKTechnique(
        technique_id="T1110.003",
        name="Brute Force: Credential Stuffing",
        tactic="credential_access",
        description="Adversaries may use credential stuffing to brute force credentials.",
    ),
    "T1078": ATTACKTechnique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="defense_evasion",
        description="Adversaries may obtain and abuse credentials of existing accounts.",
    ),
    "T1087": ATTACKTechnique(
        technique_id="T1087",
        name="Account Discovery",
        tactic="discovery",
        description="Adversaries may attempt to obtain information about accounts.",
    ),
    "T1059": ATTACKTechnique(
        technique_id="T1059",
        name="Command and Scripting Interpreter",
        tactic="execution",
        description="Adversaries may abuse command and script interpreters.",
    ),
    "T1059.001": ATTACKTechnique(
        technique_id="T1059.001",
        name="Command and Scripting Interpreter: PowerShell",
        tactic="execution",
        description="Adversaries may abuse PowerShell for execution.",
    ),
    "T1027": ATTACKTechnique(
        technique_id="T1027",
        name="Obfuscated Files or Information",
        tactic="defense_evasion",
        description="Adversaries may obfuscate files or information.",
    ),
    "T1204": ATTACKTechnique(
        technique_id="T1204",
        name="User Execution",
        tactic="execution",
        description="Adversaries may rely upon user execution.",
    ),
    "T1566.001": ATTACKTechnique(
        technique_id="T1566.001",
        name="Phishing: Spearphishing Attachment",
        tactic="initial_access",
        description="Adversaries may send spearphishing emails with malicious attachments.",
    ),
    "T1046": ATTACKTechnique(
        technique_id="T1046",
        name="Network Service Scanning",
        tactic="discovery",
        description="Adversaries may attempt to discover network services.",
    ),
    "T1071": ATTACKTechnique(
        technique_id="T1071",
        name="Application Layer Protocol",
        tactic="command_and_control",
        description="Adversaries may use application layer protocols.",
    ),
    "T1071.004": ATTACKTechnique(
        technique_id="T1071.004",
        name="Application Layer Protocol: DNS",
        tactic="command_and_control",
        description="Adversaries may use DNS for command and control.",
    ),
    "T1041": ATTACKTechnique(
        technique_id="T1041",
        name="Exfiltration Over C2 Channel",
        tactic="exfiltration",
        description="Adversaries may exfiltrate data over C2 channels.",
    ),
    "T1020": ATTACKTechnique(
        technique_id="T1020",
        name="Automated Exfiltration",
        tactic="exfiltration",
        description="Adversaries may exfiltrate data automatically.",
    ),
    "T1543.003": ATTACKTechnique(
        technique_id="T1543.003",
        name="Create or Modify System Process: Windows Service",
        tactic="persistence",
        description="Adversaries may create or modify Windows services.",
    ),
    "T1003": ATTACKTechnique(
        technique_id="T1003",
        name="OS Credential Dumping",
        tactic="credential_access",
        description="Adversaries may attempt to dump credentials from the OS.",
    ),
    "T1555": ATTACKTechnique(
        technique_id="T1555",
        name="Credentials from Password Stores",
        tactic="credential_access",
        description="Adversaries may obtain credentials from password stores.",
    ),
    "T1548": ATTACKTechnique(
        technique_id="T1548",
        name="Abuse Elevation Control Mechanism",
        tactic="privilege_escalation",
        description="Adversaries may abuse elevation control mechanisms.",
    ),
    "T1548.001": ATTACKTechnique(
        technique_id="T1548.001",
        name="Abuse Elevation Control Mechanism: Setuid and Setgid",
        tactic="privilege_escalation",
        description="Adversaries may abuse setuid and setgid.",
    ),
    "T1098": ATTACKTechnique(
        technique_id="T1098",
        name="Account Manipulation",
        tactic="persistence",
        description="Adversaries may manipulate accounts.",
    ),
    "T1530": ATTACKTechnique(
        technique_id="T1530",
        name="Data from Cloud Storage Object",
        tactic="collection",
        description="Adversaries may access data from cloud storage objects.",
    ),
}

# Tactic mapping
TACTIC_IDS: dict[str, str] = {
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege_escalation": "TA0004",
    "defense_evasion": "TA0005",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command_and_control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


class MitreMapper:
    """Maps detections to MITRE ATT&CK techniques and tactics."""

    def __init__(self, knowledge_base: dict[str, ATTACKTechnique] | None = None) -> None:
        self.kb = knowledge_base or dict(ATTACK_KNOWLEDGE_BASE)

    def map_technique(self, technique_id: str) -> ATTACKTechnique | None:
        """Look up a MITRE ATT&CK technique by ID."""
        return self.kb.get(technique_id)

    def map_tactic(self, tactic_name: str) -> str | None:
        """Look up a MITRE ATT&CK tactic ID by name."""
        return TACTIC_IDS.get(tactic_name)

    def map_detection(
        self,
        detection_id: str,
        technique_ids: list[str],
        confidence: float = 0.0,
    ) -> ATTACKMapping:
        """Create a MITRE mapping for a detection."""
        valid_techniques = []
        tactic_ids = []

        for tid in technique_ids:
            tech = self.kb.get(tid)
            if tech:
                valid_techniques.append(tid)
                tactic_id = TACTIC_IDS.get(tech.tactic)
                if tactic_id and tactic_id not in tactic_ids:
                    tactic_ids.append(tactic_id)

        return ATTACKMapping(
            detection_id=detection_id,
            technique_ids=valid_techniques,
            tactic_ids=tactic_ids,
            confidence=confidence,
        )

    def validate_techniques(self, technique_ids: list[str]) -> list[str]:
        """Return only valid technique IDs from a list."""
        return [tid for tid in technique_ids if tid in self.kb]

    def get_coverage(self, mapped_technique_ids: list[str]) -> dict[str, Any]:
        """Compute ATT&CK coverage statistics."""
        total_techniques = len(self.kb)
        mapped = set(mapped_technique_ids) & set(self.kb.keys())

        tactics_covered = set()
        for tid in mapped:
            tech = self.kb[tid]
            tactic_id = TACTIC_IDS.get(tech.tactic)
            if tactic_id:
                tactics_covered.add(tactic_id)

        total_tactics = len(TACTIC_IDS)

        return {
            "total_techniques": total_techniques,
            "mapped_techniques": len(mapped),
            "technique_coverage": len(mapped) / total_techniques if total_techniques else 0.0,
            "total_tactics": total_tactics,
            "tactics_covered": len(tactics_covered),
            "tactic_coverage": len(tactics_covered) / total_tactics if total_tactics else 0.0,
            "mapped_technique_ids": sorted(mapped),
        }


__all__ = [
    "ATTACKTechnique",
    "ATTACKMapping",
    "MitreMapper",
    "ATTACK_KNOWLEDGE_BASE",
    "TACTIC_IDS",
]
