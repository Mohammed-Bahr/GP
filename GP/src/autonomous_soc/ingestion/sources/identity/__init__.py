"""Identity layer connectors.

Sources:
  - Active Directory
  - Samba AD
  - LDAP
  - Authentication and authorization events
  - Account changes
  - Group membership changes
  - Privilege changes
"""

from __future__ import annotations

from datetime import UTC, datetime

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class ActiveDirectoryConnector(EventSourceAdapter):
    """Connector for Active Directory telemetry (auth, account changes, etc.)."""

    def __init__(self, source_id: str = "active_directory", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="active_directory",
            source_name="active-directory",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "ad-syn-1",
                "event_type": "account_lockout",
                "user": "jdoe",
                "domain": "CORP.LOCAL",
                "domain_controller": "DC01.CORP.LOCAL",
                "source_ip": "10.0.0.77",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="ad-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class SambaADConnector(EventSourceAdapter):
    """Connector for Samba Active Directory telemetry."""

    def __init__(self, source_id: str = "samba_ad", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="samba_ad",
            source_name="samba-active-directory",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "samba-syn-1",
                "event_type": "logon",
                "user": "smbuser",
                "workstation": "WS-05",
                "share": "finance",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="samba-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class LDAPConnector(EventSourceAdapter):
    """Connector for LDAP telemetry (binds, searches, modifications)."""

    def __init__(self, source_id: str = "ldap", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="ldap",
            source_name="ldap-directory",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "ldap-syn-1",
                "event_type": "bind",
                "dn": "uid=jsmith,ou=people,dc=example,dc=com",
                "auth_method": "simple",
                "outcome": "failure",
                "reason": "invalid_credentials",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="ldap-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class AuthEventConnector(EventSourceAdapter):
    """Connector for generic identity authentication and authorization events."""

    def __init__(self, source_id: str = "identity_auth", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="identity_auth",
            source_name="identity-authentication-authorization",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "id-auth-syn-1",
                "event_type": "auth",
                "subject": "svc_account",
                "method": "kerberos",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="id-auth-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class AccountChangeConnector(EventSourceAdapter):
    """Connector for identity account change events (create, modify, disable)."""

    def __init__(self, source_id: str = "account_change", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="account_change",
            source_name="account-changes",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "id-acct-syn-1",
                "event_type": "account_disabled",
                "user": "temp_contract",
                "changed_by": "admin",
                "reason": "contract_ended",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="id-acct-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class GroupMembershipChangeConnector(EventSourceAdapter):
    """Connector for identity group membership change events."""

    def __init__(self, source_id: str = "group_membership", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="group_membership_change",
            source_name="group-membership-changes",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "id-group-syn-1",
                "event_type": "group_member_added",
                "group": "Domain Admins",
                "member": "jsmith",
                "changed_by": "admin",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="id-group-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class PrivilegeChangeConnector(EventSourceAdapter):
    """Connector for identity privilege change events."""

    def __init__(self, source_id: str = "privilege_change", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="privilege_change",
            source_name="privilege-changes",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "id-priv-syn-1",
                "event_type": "privilege_escalation",
                "user": "jsmith",
                "old_privilege": "user",
                "new_privilege": "admin",
                "granted_by": "admin",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="id-priv-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
