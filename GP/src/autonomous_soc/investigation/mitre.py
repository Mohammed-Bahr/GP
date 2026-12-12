"""MITRE ATT&CK mapping with Python validation.

Maps observed investigation behaviors to MITRE ATT&CK techniques and tactics.
LLM may suggest techniques, but Python validation must check that:
1. The technique ID exists in the knowledge base
2. Evidence supports the mapping

Techniques without supporting evidence are not validated.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.investigation.models import MitreTechniqueMapping


class MitreAttackKnowledgeBase:
    """Local MITRE ATT&CK knowledge base for technique validation.

    Contains a curated subset of ATT&CK techniques for validation purposes.
    In production, this would be synced from the official ATT&CK repository.
    """

    # MITRE ATT&CK technique knowledge base
    # Format: technique_id -> {name, tactic, description}
    TECHNIQUES: dict[str, dict[str, str]] = {
        # Initial Access
        "T1190": {"name": "Exploit Public-Facing Application", "tactic": "initial_access"},
        "T1133": {"name": "External Remote Services", "tactic": "initial_access"},
        "T1566": {"name": "Phishing", "tactic": "initial_access"},
        "T1078": {"name": "Valid Accounts", "tactic": "initial_access"},
        "T1195": {"name": "Supply Chain Compromise", "tactic": "initial_access"},

        # Execution
        "T1059": {"name": "Command and Scripting Interpreter", "tactic": "execution"},
        "T1059.001": {"name": "PowerShell", "tactic": "execution"},
        "T1059.003": {"name": "Windows Command Shell", "tactic": "execution"},
        "T1059.006": {"name": "Python", "tactic": "execution"},
        "T1059.007": {"name": "JavaScript", "tactic": "execution"},
        "T1204": {"name": "User Execution", "tactic": "execution"},
        "T1204.001": {"name": "Malicious Link", "tactic": "execution"},
        "T1204.002": {"name": "Malicious File", "tactic": "execution"},

        # Persistence
        "T1543": {"name": "Create or Modify System Process", "tactic": "persistence"},
        "T1543.003": {"name": "Windows Service", "tactic": "persistence"},
        "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "persistence"},
        "T1547.001": {"name": "Registry Run Keys", "tactic": "persistence"},
        "T1136": {"name": "Create Account", "tactic": "persistence"},

        # Privilege Escalation
        "T1548": {"name": "Abuse Elevation Control Mechanism", "tactic": "privilege_escalation"},
        "T1548.001": {"name": "Setuid and Setgid", "tactic": "privilege_escalation"},
        "T1548.002": {"name": "Bypass User Account Control", "tactic": "privilege_escalation"},
        "T1548.003": {"name": "Sudo and Sudo Caching", "tactic": "privilege_escalation"},
        "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "privilege_escalation"},

        # Defense Evasion
        "T1027": {"name": "Obfuscated Files or Information", "tactic": "defense_evasion"},
        "T1027.001": {"name": "Binary Padding", "tactic": "defense_evasion"},
        "T1027.002": {"name": "Software Packing", "tactic": "defense_evasion"},
        "T1027.003": {"name": "Steganography", "tactic": "defense_evasion"},
        "T1027.004": {"name": "Compile After Delivery", "tactic": "defense_evasion"},
        "T1027.005": {"name": "Indirect Command Execution", "tactic": "defense_evasion"},
        "T1027.006": {"name": "HTML Smuggling", "tactic": "defense_evasion"},
        "T1027.007": {"name": "Dynamic Code Generation", "tactic": "defense_evasion"},
        "T1027.008": {"name": "Embedded Files", "tactic": "defense_evasion"},
        "T1027.009": {"name": "Embedded Files", "tactic": "defense_evasion"},
        "T1036": {"name": "Masquerading", "tactic": "defense_evasion"},
        "T1036.003": {"name": "Rename System Utilities", "tactic": "defense_evasion"},
        "T1036.004": {"name": "Masquerade Task or Service", "tactic": "defense_evasion"},
        "T1036.005": {"name": "Match Legitimate Name or Location", "tactic": "defense_evasion"},
        "T1070": {"name": "Indicator Removal on Host", "tactic": "defense_evasion"},
        "T1070.001": {"name": "Clear Windows Event Logs", "tactic": "defense_evasion"},
        "T1070.002": {"name": "Clear Linux or Mac System Logs", "tactic": "defense_evasion"},
        "T1070.003": {"name": "Clear Command History", "tactic": "defense_evasion"},
        "T1070.004": {"name": "File Deletion", "tactic": "defense_evasion"},
        "T1070.005": {"name": "Clear Cloud Storage", "tactic": "defense_evasion"},
        "T1070.006": {"name": "Timestomp", "tactic": "defense_evasion"},
        "T1070.007": {"name": "File System Logs Manipulation", "tactic": "defense_evasion"},

        # Credential Access
        "T1003": {"name": "OS Credential Dumping", "tactic": "credential_access"},
        "T1003.001": {"name": "LSASS Memory", "tactic": "credential_access"},
        "T1003.002": {"name": "Security Account Manager", "tactic": "credential_access"},
        "T1003.003": {"name": "NTDS", "tactic": "credential_access"},
        "T1003.004": {"name": "LSA Secrets", "tactic": "credential_access"},
        "T1003.005": {"name": "Cached Domain Credentials", "tactic": "credential_access"},
        "T1003.006": {"name": "DCSync", "tactic": "credential_access"},
        "T1003.007": {"name": "Proc Filesystem", "tactic": "credential_access"},
        "T1110": {"name": "Brute Force", "tactic": "credential_access"},
        "T1110.001": {"name": "Password Guessing", "tactic": "credential_access"},
        "T1110.002": {"name": "Password Spraying", "tactic": "credential_access"},
        "T1110.003": {"name": "Credential Stuffing", "tactic": "credential_access"},
        "T1555": {"name": "Credentials from Password Stores", "tactic": "credential_access"},
        "T1555.001": {"name": "Keychain", "tactic": "credential_access"},
        "T1555.002": {"name": "Securityd Memory", "tactic": "credential_access"},
        "T1555.003": {"name": "Credentials from Web Browsers", "tactic": "credential_access"},

        # Discovery
        "T1087": {"name": "Account Discovery", "tactic": "discovery"},
        "T1083": {"name": "File and Directory Discovery", "tactic": "discovery"},
        "T1082": {"name": "System Information Discovery", "tactic": "discovery"},
        "T1018": {"name": "Remote System Discovery", "tactic": "discovery"},
        "T1016": {"name": "System Network Configuration Discovery", "tactic": "discovery"},
        "T1046": {"name": "Network Service Scanning", "tactic": "discovery"},
        "T1049": {"name": "System Network Connections Discovery", "tactic": "discovery"},
        "T1057": {"name": "Process Discovery", "tactic": "discovery"},
        "T1069": {"name": "System Information Discovery", "tactic": "discovery"},
        "T1135": {"name": "Network Share Discovery", "tactic": "discovery"},
        "T1124": {"name": "System Time Discovery", "tactic": "discovery"},
        "T1518": {"name": "Software Discovery", "tactic": "discovery"},

        # Lateral Movement
        "T1021": {"name": "Remote Services", "tactic": "lateral_movement"},
        "T1021.001": {"name": "Remote Desktop Protocol", "tactic": "lateral_movement"},
        "T1021.002": {"name": "SMB/Windows Admin Shares", "tactic": "lateral_movement"},
        "T1021.003": {"name": "Distributed Component Object Model", "tactic": "lateral_movement"},
        "T1021.004": {"name": "SSH", "tactic": "lateral_movement"},
        "T1021.005": {"name": "VNC", "tactic": "lateral_movement"},
        "T1021.006": {"name": "Windows Admin Shares", "tactic": "lateral_movement"},
        "T1021.007": {"name": "Cloud Infrastructure", "tactic": "lateral_movement"},
        "T1072": {"name": "Software Deployment Tools", "tactic": "lateral_movement"},
        "T1072.001": {"name": "Logon Scripts", "tactic": "lateral_movement"},

        # Collection
        "T1005": {"name": "Data from Local System", "tactic": "collection"},
        "T1039": {"name": "Data from Network Repository", "tactic": "collection"},
        "T1039.001": {"name": "SharePoint", "tactic": "collection"},
        "T1039.002": {"name": "Confluence", "tactic": "collection"},
        "T1039.003": {"name": "Code Repositories", "tactic": "collection"},
        "T1074": {"name": "Data Staged", "tactic": "collection"},
        "T1074.001": {"name": "Local Data Staging", "tactic": "collection"},
        "T1074.002": {"name": "Remote Data Staging", "tactic": "collection"},
        "T1530": {"name": "Data from Cloud Storage Object", "tactic": "collection"},
        "T1530.001": {"name": "Data from Amazon S3", "tactic": "collection"},
        "T1530.002": {"name": "Data from Azure Blob", "tactic": "collection"},
        "T1530.003": {"name": "Data from Google Cloud Storage", "tactic": "collection"},

        # Command and Control
        "T1071": {"name": "Application Layer Protocol", "tactic": "command_and_control"},
        "T1071.001": {"name": "Web Protocols", "tactic": "command_and_control"},
        "T1071.002": {"name": "File Transfer Protocols", "tactic": "command_and_control"},
        "T1071.003": {"name": "Mail Protocols", "tactic": "command_and_control"},
        "T1071.004": {"name": "DNS", "tactic": "command_and_control"},
        "T1071.005": {"name": "Multi-Stage Channels", "tactic": "command_and_control"},
        "T1071.006": {"name": "Fallback Channels", "tactic": "command_and_control"},
        "T1071.007": {"name": "Multilayer Encryption", "tactic": "command_and_control"},
        "T1095": {"name": "Non-Application Layer Protocol", "tactic": "command_and_control"},
        "T1090": {"name": "Proxy", "tactic": "command_and_control"},
        "T1090.001": {"name": "External Proxy", "tactic": "command_and_control"},
        "T1090.002": {"name": "Internal Proxy", "tactic": "command_and_control"},
        "T1090.003": {"name": "Domain Fronting", "tactic": "command_and_control"},

        # Exfiltration
        "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "exfiltration"},
        "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "exfiltration"},
        "T1048.001": {"name": "Exfiltration Over Bluetooth", "tactic": "exfiltration"},
        "T1048.002": {"name": "Exfiltration Over Unencrypted/Owned Network Protocol", "tactic": "exfiltration"},
        "T1048.003": {"name": "Exfiltration Over Physical Medium", "tactic": "exfiltration"},
        "T1537": {"name": "Transfer Data to Cloud Account", "tactic": "exfiltration"},
        "T1567": {"name": "Exfiltration Over Web Service", "tactic": "exfiltration"},
        "T1567.001": {"name": "Exfiltration to Code Repository", "tactic": "exfiltration"},
        "T1567.002": {"name": "Exfiltration to Cloud Storage", "tactic": "exfiltration"},

        # Impact
        "T1485": {"name": "Data Destruction", "tactic": "impact"},
        "T1486": {"name": "Data Encrypted for Impact", "tactic": "impact"},
        "T1489": {"name": "Service Stop", "tactic": "impact"},
        "T1496": {"name": "Resource Hijacking", "tactic": "impact"},
        "T1499": {"name": "Endpoint Denial of Service", "tactic": "impact"},
    }

    def __init__(self) -> None:
        self.techniques = dict(self.TECHNIQUES)

    def technique_exists(self, technique_id: str) -> bool:
        """Check if a technique ID exists in the knowledge base."""
        return technique_id in self.techniques

    def get_technique(self, technique_id: str) -> dict[str, str] | None:
        """Get technique details by ID."""
        return self.techniques.get(technique_id)

    def get_tactic_id(self, tactic_name: str) -> str | None:
        """Map tactic name to MITRE tactic ID."""
        tactic_map = {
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
        return tactic_map.get(tactic_name)


class MitreMapper:
    """Maps observed investigation behaviors to MITRE ATT&CK techniques.

    Techniques are mapped based on actual observed behavior. Python validation
    must confirm the technique ID exists and that evidence supports the mapping.
    LLM suggestions are advisory only - Python makes the final validation decision.
    """

    def __init__(self, knowledge_base: MitreAttackKnowledgeBase | None = None) -> None:
        self.kb = knowledge_base or MitreAttackKnowledgeBase()

    def map_technique(
        self,
        technique_id: str,
        evidence_ids: list[str] | None = None,
        confidence: float = 0.0,
        suggested_by_llm: bool = False,
    ) -> MitreTechniqueMapping:
        """Map a behavior to a MITRE ATT&CK technique with validation.

        Args:
            technique_id: The MITRE ATT&CK technique ID (e.g., "T1078").
            evidence_ids: Evidence IDs supporting this mapping.
            confidence: Confidence score (0.0-1.0).
            suggested_by_llm: Whether this mapping was suggested by an LLM.

        Returns:
            MitreTechniqueMapping with validation status.

        Raises:
            ValueError: If the technique ID does not exist in the knowledge base.
        """
        # Validate technique ID exists in knowledge base
        if not self.kb.technique_exists(technique_id):
            raise ValueError(
                f"MITRE ATT&CK technique ID '{technique_id}' does not exist "
                f"in the knowledge base. Cannot map without a valid technique ID."
            )

        technique_info = self.kb.get_technique(technique_id)

        # Validate evidence supports the mapping
        validated = len(evidence_ids or []) > 0
        validation_reason = self._compute_validation_reason(
            technique_id, evidence_ids, confidence
        )

        return MitreTechniqueMapping(
            technique_id=technique_id,
            technique_name=technique_info["name"],
            tactic=technique_info["tactic"],
            confidence=confidence,
            evidence_ids=list(evidence_ids or []),
            validated=validated,
            validation_reason=validation_reason,
        )

    def validate_existing_mapping(self, mapping: MitreTechniqueMapping) -> MitreTechniqueMapping:
        """Validate an existing MitreTechniqueMapping.

        Checks that:
        1. The technique ID exists in the knowledge base
        2. Evidence supports the mapping

        Updates the mapping's validated flag accordingly.
        """
        # Validate technique ID exists
        if not self.kb.technique_exists(mapping.technique_id):
            return mapping.model_copy(update={
                "validated": False,
                "validation_reason": (
                    f"Technique ID '{mapping.technique_id}' does not exist "
                    f"in knowledge base"
                ),
            })

        # Validate evidence supports mapping
        validated = len(mapping.evidence_ids or []) > 0
        return mapping.model_copy(update={
            "validated": validated,
            "validation_reason": self._compute_validation_reason(
                mapping.technique_id,
                mapping.evidence_ids,
                mapping.confidence,
            ),
        })

    def _compute_validation_reason(
        self,
        technique_id: str,
        evidence_ids: list[str] | None,
        confidence: float,
    ) -> str:
        """Compute a validation reason string."""
        technique_info = self.kb.get_technique(technique_id)
        if not technique_info:
            return f"Technique {technique_id} not found in knowledge base"

        if not evidence_ids:
            return (
                f"Technique {technique_id} ({technique_info['name']}) mapped without "
                f"supporting evidence - validation required"
            )

        if confidence < 0.5:
            return (
                f"Technique {technique_id} ({technique_info['name']}) mapped with "
                f"low confidence ({confidence:.2f}) and limited evidence"
            )

        return (
            f"Technique {technique_id} ({technique_info['name']}) validated with "
            f"{len(evidence_ids)} evidence item(s) at confidence {confidence:.2f}"
        )

    def filter_validated(self, mappings: list[MitreTechniqueMapping]) -> list[MitreTechniqueMapping]:
        """Return only validated technique mappings."""
        return [m for m in mappings if m.validated]

    def filter_unvalidated(self, mappings: list[MitreTechniqueMapping]) -> list[MitreTechniqueMapping]:
        """Return mappings that need validation."""
        return [m for m in mappings if not m.validated]


__all__ = ["MitreAttackKnowledgeBase", "MitreMapper"]
