"""Response playbooks for the Autonomous SOC Platform.

Playbooks define the sequence of actions to take for different types of incidents.
Each playbook specifies:
- The actions to take in order
- Whether each action requires human approval
- The blast radius of each action
- Whether each action is reversible

Playbooks are data-driven and can be extended without code changes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PlaybookAction:
    """A single action within a playbook."""

    action_type: str
    required_approval: bool = True
    blast_radius: str = "medium"
    reversible: bool = True
    priority: int = 1  # Lower number = higher priority


@dataclass
class Playbook:
    """A playbook defines a sequence of actions for a specific incident type."""

    name: str
    description: str
    actions: list[PlaybookAction]
    auto_execute: bool = False
    requires_approval: bool = True
    applicable_incident_types: list[str] = Field(default_factory=list)
    applicable_signal_types: list[str] = field(default_factory=list)


# Registry of all playbooks
PLAYBOOKS: dict[str, Playbook] = {
    "brute_force_authentication": Playbook(
        name="Brute Force Authentication Response",
        description="Respond to brute force authentication attacks by blocking "
        "the source IP and disabling the targeted account.",
        actions=[
            PlaybookAction(
                action_type="block_ip",
                required_approval=True,
                blast_radius="low",
                reversible=True,
                priority=1,
            ),
            PlaybookAction(
                action_type="disable_user",
                required_approval=True,
                blast_radius="medium",
                reversible=True,
                priority=2,
            ),
            PlaybookAction(
                action_type="revoke_session",
                required_approval=True,
                blast_radius="low",
                reversible=True,
                priority=3,
            ),
        ],
        applicable_incident_types=["brute_force", "credential_stuffing"],
        applicable_signal_types=["repeated_failed_logins", "password_spraying"],
    ),
    "password_spraying": {
        "name": "Password Spraying Response",
        "description": "Respond to password spraying attacks by blocking the "
        "source IP and disabling targeted accounts.",
        "actions": [
            {"action_type": "block_ip", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "disable_user", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 2},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["password_spraying", "credential_stuffing"],
    },
    "suspicious_privileged_login": {
        "name": "Suspicious Privileged Login Response",
        "description": "Respond to suspicious privileged login attempts by "
        "revoking sessions and rotating credentials.",
        "actions": [
            {"action_type": "revoke_session", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "rotate_credentials", "required_approval": True, "blast_radius": "medium", "reversible": False, "priority": 2},
            {"action_type": "disable_user", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 3},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["suspicious_authentication", "anomalous_login"],
    },
    "compromised_account": {
        "name": "Compromised Account Response",
        "description": "Respond to potentially compromised accounts by disabling "
        "the account, rotating credentials, and revoking sessions.",
        "actions": [
            {"action_type": "disable_user", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 1},
            {"action_type": "rotate_credentials", "required_approval": True, "blast_radius": "medium", "reversible": False, "priority": 2},
            {"action_type": "revoke_session", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 3},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["credential_compromise", "account_takeover"],
    },
    "suspicious_endpoint_execution": {
        "name": "Suspicious Process Execution Response",
        "description": "Respond to suspicious process execution by terminating "
        "the process and isolating the host.",
        "actions": [
            {"action_type": "terminate_process", "required_approval": True, "blast_radius": "medium", "reversible": False, "priority": 1},
            {"action_type": "isolate_host", "required_approval": True, "blast_radius": "high", "reversible": True, "priority": 2},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["suspicious_process", "malware_detection"],
    },
    "potential_lateral_movement": {
        "name": "Lateral Movement Response",
        "description": "Respond to lateral movement attempts by isolating the "
        "affected host and blocking the source IP.",
        "actions": [
            {"action_type": "isolate_host", "required_approval": True, "blast_radius": "high", "reversible": True, "priority": 1},
            {"action_type": "block_ip", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 2},
            {"action_type": "add_firewall_rule", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 3},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["lateral_movement", "lateral_movement_detected"],
    },
    "suspicious_database_access": {
        "name": "Suspicious Database Access Response",
        "description": "Respond to suspicious database access by blocking the "
        "source IP and isolating the database host.",
        "actions": [
            {"action_type": "block_ip", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "isolate_host", "required_approval": True, "blast_radius": "high", "reversible": True, "priority": 2},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["database_access", "suspicious_db_access"],
    },
    "suspicious_cloud_activity": {
        "name": "Suspicious Cloud Activity Response",
        "description": "Respond to suspicious cloud activity by revoking "
        "sessions and rotating credentials.",
        "actions": [
            {"action_type": "revoke_session", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "rotate_credentials", "required_approval": True, "blast_radius": "medium", "reversible": False, "priority": 2},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["cloud_access", "suspicious_cloud_activity"],
    },
    "network_scanning": {
        "name": "Network Scanning Response",
        "description": "Respond to network scanning by blocking the scanning IP "
        "and adding firewall rules.",
        "actions": [
            {"action_type": "block_ip", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "add_firewall_rule", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 2},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["network_scanning", "port_scan"],
    },
    "suspicious_outbound_communication": {
        "name": "Suspicious Network Communication Response",
        "description": "Respond to suspicious network communication by blocking "
        "the destination IP and enforcing network policies.",
        "actions": [
            {"action_type": "block_ip", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 1},
            {"action_type": "add_firewall_rule", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 2},
            {"action_type": "enforce_network_policy", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 3},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["suspicious_network", "c2_communication"],
    },
    "canary_secret_access": {
        "name": "Canary Secret Access Response",
        "description": "Respond to canary secret access by disabling the "
        "compromised account and rotating credentials.",
        "actions": [
            {"action_type": "disable_user", "required_approval": True, "blast_radius": "medium", "reversible": True, "priority": 1},
            {"action_type": "rotate_credentials", "required_approval": True, "blast_radius": "medium", "reversible": False, "priority": 2},
            {"action_type": "revoke_session", "required_approval": True, "blast_radius": "low", "reversible": True, "priority": 3},
        ],
        "auto_execute": False,
        "requires_approval": True,
        "applicable_incident_types": ["canary_access", "credential_theft"],
    },
}


def get_playbook(playbook_id: str) -> Playbook | None:
    """Get a playbook by its ID.

    Args:
        playbook_id: The ID of the playbook to retrieve.

    Returns:
        The Playbook object, or None if not found.
    """
    return PLAYBOOKS.get(playbook_id)


def get_playbooks_for_incident_type(incident_type: str) -> list[Playbook]:
    """Get all playbooks applicable to a given incident type.

    Args:
        incident_type: The type of incident.

    Returns:
        List of matching playbooks.
    """
    return [
        pb
        for pb in PLAYBOOKS.values()
        if incident_type in pb.applicable_incident_types
    ]


def get_playbook_for_finding_type(finding_type: str) -> Playbook | None:
    """Get the best matching playbook for a finding type.

    Args:
        finding_type: The type of finding (e.g., "suspicious_authentication").

    Returns:
        The best matching playbook, or None if no match found.
    """
    for pb in PLAYBOOKS.values():
        if finding_type in pb.applicable_signal_types:
            return pb
    return None


__all__ = [
    "PlaybookAction",
    "Playbook",
    "PLAYBOOKS",
    "get_playbook",
    "get_playbooks_for_incident_type",
    "get_playbook_for_finding_type",
]
