"""Connector registry and factory for all telemetry sources.

Maps source types to connector classes and provides factory methods for
instantiating connectors from configuration.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.exceptions import ConfigurationError

# Enterprise application layer
from autonomous_soc.ingestion.sources.enterprise import (
    APIAuthorizationFailureConnector,
    APIAuthEventConnector,
    ApplicationErrorConnector,
    HTTPAccessLogConnector,
    JuiceShopConnector,
    RESTAPIConnector,
)
# Linux layer
from autonomous_soc.ingestion.sources.linux import (
    AuditdConnector,
    AuthLogConnector,
    OpenSSHConnector,
    ProcessExecutionConnector,
    SudoActivityConnector,
    SyslogConnector,
    UbuntuServerConnector,
)
# Identity layer
from autonomous_soc.ingestion.sources.identity import (
    AccountChangeConnector,
    ActiveDirectoryConnector,
    AuthEventConnector,
    GroupMembershipChangeConnector,
    LDAPConnector,
    PrivilegeChangeConnector,
    SambaADConnector,
)
# Database layer
from autonomous_soc.ingestion.sources.database import (
    DatabaseAdminOperationConnector,
    DatabaseAuthFailureConnector,
    DatabaseQueryConnector,
    MySQLConnector,
    PostgreSQLConnector,
)
# Windows layer
from autonomous_soc.ingestion.sources.windows import (
    FileRegistryActivityConnector,
    NetworkConnectionConnector,
    PowerShellConnector,
    ProcessCreationConnector,
    SysmonConnector,
    WinRMConnector,
    WindowsEventLogConnector,
)
# Cloud layer
from autonomous_soc.ingestion.sources.cloud import (
    CloudAPIConnector,
    CloudTrailConnector,
    IAMConnector,
    LocalStackConnector,
    S3Connector,
)
# Network layer
from autonomous_soc.ingestion.sources.network import (
    DNSEventConnector,
    FirewallConnector,
    HTTPEventConnector,
    NetworkConnectionFlowConnector,
    NetworkScanConnector,
    SuricataConnector,
    ZeekConnector,
)
# SIEM
from autonomous_soc.ingestion.sources.siem import WazuhConnector, WazuhWebhookConnector
# Mode-based connectors
from autonomous_soc.ingestion.poll import APIPollingSource
from autonomous_soc.ingestion.static import StaticJSONSource
from autonomous_soc.ingestion.stream import StreamSource
from autonomous_soc.ingestion.tail import FileTailSource
from autonomous_soc.ingestion.webhook import WebhookSource

# Registry: source_type -> connector class
SOURCE_CONNECTORS: dict[str, type] = {
    # Mode-based
    "static_json": StaticJSONSource,
    "jsonl": StaticJSONSource,
    "webhook": WebhookSource,
    "api_poll": APIPollingSource,
    "file_tail": FileTailSource,
    "live_stream": StreamSource,
    # Enterprise application layer
    "rest_api": RESTAPIConnector,
    "juice_shop": JuiceShopConnector,
    "http_access_log": HTTPAccessLogConnector,
    "api_auth": APIAuthEventConnector,
    "api_authorization_failure": APIAuthorizationFailureConnector,
    "application_error": ApplicationErrorConnector,
    # Linux layer
    "ubuntu_server": UbuntuServerConnector,
    "openssh": OpenSSHConnector,
    "auth_log": AuthLogConnector,
    "syslog": SyslogConnector,
    "auditd": AuditdConnector,
    "process_execution": ProcessExecutionConnector,
    "sudo_activity": SudoActivityConnector,
    # Identity layer
    "active_directory": ActiveDirectoryConnector,
    "samba_ad": SambaADConnector,
    "ldap": LDAPConnector,
    "identity_auth": AuthEventConnector,
    "account_change": AccountChangeConnector,
    "group_membership_change": GroupMembershipChangeConnector,
    "privilege_change": PrivilegeChangeConnector,
    # Database layer
    "postgresql": PostgreSQLConnector,
    "mysql": MySQLConnector,
    "database_auth_failure": DatabaseAuthFailureConnector,
    "database_query": DatabaseQueryConnector,
    "database_admin_operation": DatabaseAdminOperationConnector,
    # Windows layer
    "windows_event_log": WindowsEventLogConnector,
    "sysmon": SysmonConnector,
    "powershell": PowerShellConnector,
    "process_creation": ProcessCreationConnector,
    "network_connection": NetworkConnectionConnector,
    "file_registry_activity": FileRegistryActivityConnector,
    "winrm": WinRMConnector,
    # Cloud layer
    "localstack": LocalStackConnector,
    "cloudtrail": CloudTrailConnector,
    "iam": IAMConnector,
    "s3": S3Connector,
    "cloud_api": CloudAPIConnector,
    # Network layer
    "suricata_eve": SuricataConnector,
    "zeek": ZeekConnector,
    "dns": DNSEventConnector,
    "http_event": HTTPEventConnector,
    "network_flow": NetworkConnectionFlowConnector,
    "firewall": FirewallConnector,
    "network_scan": NetworkScanConnector,
    # SIEM
    "wazuh": WazuhConnector,
    "wazuh_webhook": WazuhWebhookConnector,
}


class ConnectorRegistry:
    """Registry of all available telemetry source connectors."""

    def __init__(self) -> None:
        self._connectors: dict[str, type] = dict(SOURCE_CONNECTORS)

    def register(self, source_type: str, connector_class: type) -> None:
        self._connectors[source_type] = connector_class

    def list_sources(self) -> list[str]:
        return sorted(self._connectors.keys())

    def get(self, source_type: str) -> type:
        if source_type not in self._connectors:
            raise ConfigurationError(
                f"No connector registered for source type: {source_type}. "
                f"Available: {self.list_sources()}"
            )
        return self._connectors[source_type]

    def create(self, source_type: str, **kwargs) -> Any:
        connector_class = self.get(source_type)
        return connector_class(**kwargs)


# Global registry instance
connector_registry = ConnectorRegistry()


def create_connector(source_type: str, **kwargs) -> Any:
    """Factory function to create a connector by source type."""
    return connector_registry.create(source_type, **kwargs)


__all__ = [
    "ConnectorRegistry",
    "connector_registry",
    "create_connector",
    "SOURCE_CONNECTORS",
]
