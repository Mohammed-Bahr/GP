"""Ingestion package for the Autonomous SOC platform.

Provides connector abstractions for collecting telemetry from enterprise sources
(application, Linux, identity, database, Windows, cloud, network, SIEM).

All connectors preserve the original event and its provenance via the ``RawEvent``
model with required metadata: source_id, source_type, source_name,
original_event_id, ingestion_timestamp, source_timestamp, raw_event,
connector_status.
"""

from autonomous_soc.ingestion.base import EventSourceAdapter
from autonomous_soc.ingestion.connectors import (
    ConnectorRegistry,
    create_connector,
    connector_registry,
)
from autonomous_soc.ingestion.poll import APIPollingSource
from autonomous_soc.ingestion.static import StaticJSONSource
from autonomous_soc.ingestion.stream import StreamSource
from autonomous_soc.ingestion.tail import FileTailSource
from autonomous_soc.ingestion.webhook import WebhookSource

# Source-specific connectors
from autonomous_soc.ingestion.sources.cloud import (
    CloudAPIConnector,
    CloudTrailConnector,
    IAMConnector,
    LocalStackConnector,
    S3Connector,
)
from autonomous_soc.ingestion.sources.database import (
    DatabaseAdminOperationConnector,
    DatabaseAuthFailureConnector,
    DatabaseQueryConnector,
    MySQLConnector,
    PostgreSQLConnector,
)
from autonomous_soc.ingestion.sources.enterprise import (
    APIAuthEventConnector,
    APIAuthorizationFailureConnector,
    ApplicationErrorConnector,
    HTTPAccessLogConnector,
    JuiceShopConnector,
    RESTAPIConnector,
)
from autonomous_soc.ingestion.sources.identity import (
    AccountChangeConnector,
    ActiveDirectoryConnector,
    AuthEventConnector,
    GroupMembershipChangeConnector,
    LDAPConnector,
    PrivilegeChangeConnector,
    SambaADConnector,
)
from autonomous_soc.ingestion.sources.linux import (
    AuditdConnector,
    AuthLogConnector,
    OpenSSHConnector,
    ProcessExecutionConnector,
    SudoActivityConnector,
    SyslogConnector,
    UbuntuServerConnector,
)
from autonomous_soc.ingestion.sources.network import (
    DNSEventConnector,
    FirewallConnector,
    HTTPEventConnector,
    NetworkConnectionFlowConnector,
    NetworkScanConnector,
    SuricataConnector,
    ZeekConnector,
)
from autonomous_soc.ingestion.sources.siem import WazuhConnector, WazuhWebhookConnector
from autonomous_soc.ingestion.sources.windows import (
    FileRegistryActivityConnector,
    NetworkConnectionConnector,
    PowerShellConnector,
    ProcessCreationConnector,
    SysmonConnector,
    WinRMConnector,
    WindowsEventLogConnector,
)
from autonomous_soc.ingestion.range_adapter import (
    RangeDatasetAdapter,
    RangeSourceAdapter,
)

__all__ = [
    # Base
    "EventSourceAdapter",
    # Registry
    "ConnectorRegistry",
    "create_connector",
    "connector_registry",
    # Modes
    "StaticJSONSource",
    "WebhookSource",
    "APIPollingSource",
    "FileTailSource",
    "StreamSource",
    # Enterprise
    "RESTAPIConnector",
    "JuiceShopConnector",
    "HTTPAccessLogConnector",
    "APIAuthEventConnector",
    "APIAuthorizationFailureConnector",
    "ApplicationErrorConnector",
    # Linux
    "UbuntuServerConnector",
    "OpenSSHConnector",
    "AuthLogConnector",
    "SyslogConnector",
    "AuditdConnector",
    "ProcessExecutionConnector",
    "SudoActivityConnector",
    # Identity
    "ActiveDirectoryConnector",
    "SambaADConnector",
    "LDAPConnector",
    "AuthEventConnector",
    "AccountChangeConnector",
    "GroupMembershipChangeConnector",
    "PrivilegeChangeConnector",
    # Database
    "PostgreSQLConnector",
    "MySQLConnector",
    "DatabaseAuthFailureConnector",
    "DatabaseQueryConnector",
    "DatabaseAdminOperationConnector",
    # Windows
    "WindowsEventLogConnector",
    "SysmonConnector",
    "PowerShellConnector",
    "ProcessCreationConnector",
    "NetworkConnectionConnector",
    "FileRegistryActivityConnector",
    "WinRMConnector",
    # Cloud
    "LocalStackConnector",
    "CloudTrailConnector",
    "IAMConnector",
    "S3Connector",
    "CloudAPIConnector",
    # Network
    "SuricataConnector",
    "ZeekConnector",
    "DNSEventConnector",
    "HTTPEventConnector",
    "NetworkConnectionFlowConnector",
    "FirewallConnector",
    "NetworkScanConnector",
    # SIEM
    "WazuhConnector",
    "WazuhWebhookConnector",
    # Range
    "RangeEventAdapter",
    "RangeDatasetAdapter",
]
