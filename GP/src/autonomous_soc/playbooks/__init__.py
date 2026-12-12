"""Playbook definitions for controlled response actions.

Playbooks define the sequence of actions to take for different types of incidents.
Each playbook specifies which actions to take, their blast radius, reversibility,
and whether they require human approval.
"""

from autonomous_soc.playbooks.playbook import (
    Playbook,
    PlaybookAction,
    PLAYBOOKS,
    get_playbook,
    get_playbook_for_finding_type,
    get_playbooks_for_incident_type,
)

__all__ = [
    "Playbook",
    "PlaybookAction",
    "PLAYBOOKS",
    "get_playbook",
    "get_playbook_for_finding_type",
    "get_playbooks_for_incident_type",
]
