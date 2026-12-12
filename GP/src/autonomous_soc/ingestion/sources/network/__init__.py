"""Network layer connectors.

Sources:
  - Suricata EVE JSON
  - Zeek logs
  - DNS events
  - HTTP events
  - Network connections
  - Flow records
  - Firewall allow/deny events
  - Network scanning indicators
"""

from __future__ import annotations

from datetime import UTC, datetime

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class SuricataConnector(EventSourceAdapter):
    """Connector for Suricata EVE JSON events (alerts, HTTP, DNS, TLS, flow)."""

    def __init__(self, source_id: str = "suricata", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="suricata_eve",
            source_name="suricata-eve-json",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "suricata-syn-1",
                "event_type": "alert",
                "alert": {
                    "signature": "ET TROJAN Known CnC",
                    "category": "Trojan Activity",
                    "severity": 1,
                },
                "src_ip": "10.0.0.99",
                "dest_ip": "185.220.101.42",
                "src_port": 49152,
                "dest_port": 443,
                "proto": "TCP",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="suricata-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class ZeekConnector(EventSourceAdapter):
    """Connector for Zeek (Bro) logs (conn, dns, http, ssl, files)."""

    def __init__(self, source_id: str = "zeek", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="zeek",
            source_name="zeek-logs",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "zeek-syn-1",
                "event_type": "http",
                "uid": "C12345",
                "id_orig_h": "10.0.0.1",
                "id_orig_p": 49152,
                "id_resp_h": "93.184.216.34",
                "id_resp_p": 80,
                "method": "GET",
                "host": "example.com",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="zeek-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class DNSEventConnector(EventSourceAdapter):
    """Connector for DNS events."""

    def __init__(self, source_id: str = "dns", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="dns",
            source_name="dns-events",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "dns-syn-1",
                "query": "evil-domain.com",
                "query_type": "A",
                "response_code": "NXDOMAIN",
                "resolver": "10.0.0.53",
                "client_ip": "10.0.0.20",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="dns-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class HTTPEventConnector(EventSourceAdapter):
    """Connector for HTTP events."""

    def __init__(self, source_id: str = "http_event", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="http_event",
            source_name="http-events",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "http-syn-1",
                "method": "POST",
                "uri": "/upload",
                "status": 200,
                "bytes_in": 5242880,
                "bytes_out": 128,
                "client_ip": "10.0.0.30",
                "server_ip": "10.0.0.40",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="http-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class NetworkConnectionFlowConnector(EventSourceAdapter):
    """Connector for network connection / flow records."""

    def __init__(self, source_id: str = "netflow", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="network_flow",
            source_name="network-connection-flow-records",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "netflow-syn-1",
                "protocol": "TCP",
                "src_ip": "10.0.0.10",
                "dst_ip": "10.0.0.20",
                "src_port": 49152,
                "dst_port": 445,
                "packets": 150,
                "bytes": 45000,
                "duration_sec": 30,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="netflow-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class FirewallConnector(EventSourceAdapter):
    """Connector for firewall allow/deny events."""

    def __init__(self, source_id: str = "firewall", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="firewall",
            source_name="firewall-allow-deny",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "fw-syn-1",
                "action": "deny",
                "src_ip": "185.220.101.42",
                "dst_ip": "10.0.0.1",
                "src_port": 12345,
                "dst_port": 22,
                "protocol": "TCP",
                "interface": "eth0",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="fw-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class NetworkScanConnector(EventSourceAdapter):
    """Connector for network scanning indicators."""

    def __init__(self, source_id: str = "network_scan", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="network_scan",
            source_name="network-scanning-indicators",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "scan-syn-1",
                "scan_type": "port_scan",
                "scanner_ip": "185.220.101.42",
                "target_ip": "10.0.0.1",
                "ports_scanned": [22, 80, 443, 3389, 445],
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="scan-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
