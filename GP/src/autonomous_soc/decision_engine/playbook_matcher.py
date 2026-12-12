"""Playbook matcher for mapping findings to controlled response actions.

Maps detection findings to appropriate response actions based on:
- Finding type (e.g., suspicious_authentication, lateral_movement)
- Severity and confidence
- Affected entities (users, hosts, IPs)
- MITRE ATT&CK techniques
- Current response mode

Each playbook defines which actions are appropriate, their blast radius,
reversibility, and whether they require human approval.
"""

from __future__ import annotations

from typing import Any


class PlaybookMatcher:
    """Maps detection findings to controlled response playbook actions.

    Maps detection findings to appropriate response actions based on finding
    type, severity, confidence, affected entities, and MITRE ATT&CK techniques.
    """

    # Mapping of finding types to applicable action types
    FINDING_ACTION_MAP: dict[str, list[str]] = {
        "initial_access": ["block_ip", "disable_user", "revoke_session"],
        "suspicious_authentication": ["block_ip", "disable_user", "revoke_session"],
        "password_spraying": ["block_ip", "disable_user"],
        "credential_compromise": ["disable_user", "rotate_credentials", "revoke_session"],
        "privilege_escalation": ["disable_user", "rotate_credentials", "isolate_host"],
        "lateral_movement": ["block_ip", "isolate_host", "add_firewall_rule"],
        "persistence": ["disable_user", "remove_scheduled_task"],
        "command_execution": ["terminate_process", "isolate_host"],
        "suspicious_process_execution": ["terminate_process", "isolate_host"],
        "suspicious_network_activity": ["block_ip", "add_firewall_rule", "enforce_network_policy"],
        "network_scanning": ["block_ip", "add_firewall_rule"],
        "suspicious_outbound_communication": ["block_ip", "add_firewall_rule", "enforce_network_policy"],
        "database_access": ["block_ip", "isolate_host"],
        "suspicious_database_access": ["block_ip", "isolate_host"],
        "cloud_access": ["revoke_session", "rotate_credentials"],
        "suspicious_cloud_activity": ["revoke_session", "rotate_credentials"],
        "data_exposure": ["quarantine_file", "isolate_host"],
        "data_exfiltration": ["block_ip", "isolate_host", "quarantine_file"],
        "malicious_code": ["terminate_process", "isolate_host", "quarantine_file"],
        "credential_theft": ["disable_user", "rotate_credentials", "revoke_session"],
        "canary_secret_access": ["disable_user", "rotate_credentials", "revoke_session"],
    }

    # Severity-to-action mapping: which actions are appropriate for each severity
    SEVERITY_ACTION_MAP: dict[str, list[str]] = {
        "informational": [],  # No actions for informational
        "low": ["block_ip", "disable_user", "revoke_session", "quarantine_file", "add_firewall_rule"],
        "medium": ["block_ip", "disable_user", "rotate_credentials", "revoke_session",
                  "isolate_host", "terminate_process", "quarantine_file", "add_firewall_rule",
                  "enforce_network_policy"],
        "high": ["block_ip", "disable_user", "rotate_credentials", "revoke_session",
                 "isolate_host", "terminate_process", "quarantine_file", "add_firewall_rule",
                 "enforce_network_policy"],
        "critical": ["block_ip", "disable_user", "rotate_credentials", "revoke_session",
                     "isolate_host", "terminate_process", "quarantine_file", "add_firewall_rule",
                     "enforce_network_policy"],
    }

    # MITRE technique to action mapping
    MITRE_ACTION_MAP: dict[str, list[str]] = {
        "T1078": ["disable_user", "rotate_credentials", "revoke_session"],  # Valid Accounts
        "T1110": ["block_ip", "disable_user"],  # Brute Force
        "T1059": ["terminate_process", "isolate_host"],  # Command and Scripting Interpreter
        "T1059.001": ["terminate_process", "isolate_host"],  # PowerShell
        "T1021": ["block_ip", "isolate_host", "add_firewall_rule"],  # Remote Services
        "T1021.001": ["block_ip", "isolate_host"],  # Remote Desktop Protocol
        "T1021.002": ["block_ip", "isolate_host"],  # SMB/Windows Admin Shares
        "T1021.003": ["block_ip", "isolate_host"],  # DCOM
        "T1021.004": ["block_ip", "isolate_host"],  # SSH
        "T1071": ["block_ip", "add_firewall_rule", "enforce_network_policy"],  # Application Layer Protocol
        "T1041": ["block_ip", "isolate_host", "quarantine_file"],  # Exfiltration Over C2 Channel
        "T1048": ["block_ip", "isolate_host", "quarantine_file"],  # Exfiltration Over Alternative Protocol
        "T1530": ["block_ip", "isolate_host", "quarantine_file"],  # Data from Cloud Storage Object
        "T1537": ["block_ip", "isolate_host"],  # Transfer Data to Cloud Account
        "T1543": ["terminate_process", "isolate_host"],  # Create or Modify System Process
        "T1543.003": ["terminate_process", "isolate_host"],  # Windows Service
        "T1547": ["terminate_process", "isolate_host"],  # Boot or Logon Autostart Execution
        "T1547.001": ["terminate_process", "isolate_host"],  # Registry Run Keys
        "T1548": ["disable_user", "rotate_credentials", "isolate_host"],  # Abuse Elevation Control Mechanism
        "T1548.001": ["disable_user", "rotate_credentials", "isolate_host"],  # Setuid and Setgid
        "T1548.002": ["disable_user", "rotate_credentials", "isolate_host"],  # Bypass User Account Control
        "T1003": ["disable_user", "rotate_credentials", "revoke_session"],  # OS Credential Dumping
        "T1003.001": ["disable_user", "rotate_credentials", "revoke_session"],  # LSASS Memory
        "T1003.002": ["disable_user", "rotate_credentials", "revoke_session"],  # Security Account Manager
        "T1003.003": ["disable_user", "rotate_credentials", "revoke_session"],  # NTDS
        "T1555": ["disable_user", "rotate_credentials", "revoke_session"],  # Credentials from Password Stores
        "T1555.001": ["disable_user", "rotate_credentials", "revoke_session"],  # Keychain
        "T1555.002": ["disable_user", "rotate_credentials", "revoke_session"],  # Securityd Memory
        "T1555.003": ["disable_user", "rotate_credentials", "revoke_session"],  # Credentials from Web Browsers
    }

    def __init__(
        self,
        max_blast_radius: str = "medium",
        require_approval_for_severity: str = "medium",
    ) -> None:
        """Initialize the playbook matcher.

        Args:
            max_blast_radius: Maximum blast radius for actions without
                explicit human approval.
            require_approval_for_severity: Minimum severity that requires
                human approval.
        """
        self.max_blast_radius = max_blast_radius
        self.require_approval_for_severity = require_approval_for_severity

        # Blast radius levels for comparison
        self._blast_radius_levels = {
            "low": 0,
            "medium": 1,
            "high": 2,
            "critical": 3,
        }
        self.max_blast_level = self._blast_radius_levels.get(
            max_blast_radius, 1
        )

    def match_actions(
        self,
        finding_type: str,
        severity: str,
        confidence: float,
        mitre_techniques: list[str] | None = None,
        affected_entities: list[str] | None = None,
    ) -> list[str]:
        """Determine which actions are appropriate for a finding.

        Args:
            finding_type: Type of finding (e.g., "suspicious_authentication").
            severity: Severity level of the finding.
            confidence: Confidence score (0.0-1.0).
            mitre_techniques: List of MITRE ATT&CK technique IDs.
            affected_entities: List of affected entities (users, hosts, IPs).

        Returns:
            List of applicable action types.
        """
        applicable: set[str] = set()

        # Get actions from finding type mapping
        finding_type_actions = self.FINDING_ACTION_MAP.get(finding_type, [])
        applicable.update(finding_type_actions)

        # Get actions from MITRE techniques
        for technique_id in mitre_techniques or []:
            mitre_actions = self.MITRE_ACTION_MAP.get(technique_id, [])
            applicable.update(mitre_actions)

        # Filter by severity
        applicable = self._filter_by_severity(applicable, severity)

        return sorted(applicable)

    def _filter_by_severity(
        self, actions: list[str], severity: str
    ) -> list[str]:
        """Filter actions based on severity level."""
        severity_levels = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }
        current_level = severity_levels.get(severity, 0)

        filtered = []
        for action in actions:
            action_severity = self._get_action_severity(action)
            action_level = severity_levels.get(action_severity, 0)
            if current_level >= action_level:
                filtered.append(action)

        return filtered

    def _get_action_severity(self, action_type: str) -> str:
        """Get the severity level required for an action type."""
        action_severity_map: dict[str, str] = {
            "block_ip": "high",
            "disable_user": "high",
            "rotate_credentials": "medium",
            "revoke_session": "medium",
            "isolate_host": "critical",
            "terminate_process": "high",
            "quarantine_file": "medium",
            "add_firewall_rule": "high",
            "enforce_network_policy": "medium",
        }
        return action_severity_map.get(action_type, "medium")

    def get_blast_radius(self, action_type: str) -> str:
        """Get the blast radius for an action type."""
        blast_radius_map: dict[str, str] = {
            "block_ip": "low",
            "disable_user": "medium",
            "rotate_credentials": "medium",
            "revoke_session": "low",
            "isolate_host": "high",
            "terminate_process": "medium",
            "quarantine_file": "low",
            "add_firewall_rule": "medium",
            "enforce_network_policy": "medium",
        }
        return blast_radius_map.get(action_type, "medium")

    def is_reversible(self, action_type: str) -> bool:
        """Check if an action is reversible."""
        reversible_map: dict[str, bool] = {
            "block_ip": True,
            "disable_user": True,
            "rotate_credentials": False,
            "revoke_session": True,
            "isolate_host": True,
            "terminate_process": False,
            "quarantine_file": True,
            "add_firewall_rule": True,
            "enforce_network_policy": True,
        }
        return reversible_map.get(action_type, False)

    def requires_approval(
        self,
        action_type: str,
        severity: str,
        confidence: float,
    ) -> bool:
        """Determine if an action requires human approval."""
        severity_levels = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }
        current_severity = severity_levels.get(severity, 0)
        require_severity = severity_levels.get(
            self.require_approval_for_severity, 2
        )

        # Always require approval for high severity or above
        if current_level >= 3:  # high or critical
            return True

        # Require approval for medium severity if blast radius is high
        if current_level >= 2:  # medium or above
            blast_radius = self.get_blast_radius(action_type)
            if blast_radius == "high":
                return True

        return False

    def get_playbook_for_incident_type(
        self,
        incident_type: str,
    ) -> dict[str, Any]:
        """Get the recommended playbook for an incident type.

        Returns a dictionary with:
        - name: Playbook name
        - description: Human-readable description
        - actions: List of action types in order of preference
        - auto_execute: Whether auto-execution is allowed
        - requires_approval: Whether human approval is required
        """
        playbooks: dict[str, dict[str, Any]] = {
            "initial_access": {
                "name": "Initial Access Response",
                "description": "Respond to initial access attempts (e.g., brute force, credential stuffing)",
                "actions": ["block_ip", "disable_user", "revoke_session"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "privilege_escalation": {
                "name": "Privilege Escalation Response",
                "description": "Respond to privilege escalation attempts",
                "actions": ["disable_user", "rotate_credentials", "isolate_host"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "lateral_movement": {
                "name": "Lateral Movement Response",
                "description": "Respond to lateral movement attempts",
                "actions": ["block_ip", "isolate_host", "add_firewall_rule"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "persistence": {
                "name": "Persistence Response",
                "description": "Respond to persistence mechanisms",
                "actions": ["disable_user", "remove_scheduled_task"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "command_execution": {
                "name": "Command Execution Response",
                "description": "Respond to suspicious command execution",
                "actions": ["terminate_process", "isolate_host"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "network_activity": {
                "name": "Network Activity Response",
                "description": "Respond to suspicious network activity",
                "actions": ["block_ip", "add_firewall_rule", "enforce_network_policy"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "database_access": {
                "name": "Database Access Response",
                "description": "Respond to suspicious database access",
                "actions": ["block_ip", "isolate_host"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "cloud_access": {
                "name": "Cloud Access Response",
                "description": "Respond to suspicious cloud activity",
                "actions": ["revoke_session", "rotate_credentials"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "data_exfiltration": {
                "name": "Data Exfiltration Response",
                "description": "Respond to data exfiltration attempts",
                "actions": ["block_ip", "isolate_host", "quarantine_file"],
                "auto_execute": False,
                "requires_approval": True,
            },
            "credential_compromise": {
                "name": "Credential Compromise Response",
                "description": "Respond to compromised credentials",
                "actions": ["disable_user", "rotate_credentials", "revoke_session"],
                "auto_execute": False,
                "requires_approval": True,
            },
        }

        return playbooks.get(
            incident_type,
            {
                "name": "Generic Incident Response",
                "description": "Generic incident response playbook",
                "actions": ["block_ip", "disable_user"],
                "auto_execute": False,
                "requires_approval": True,
            },
        )


__all__ = ["PlaybookMatcher"]
