"""Network detection rules.

Detects:
  - Port scanning indicators
  - Suspicious DNS patterns
  - Unexpected outbound connections
  - Repeated connections to suspicious destinations
  - Unusual traffic volume
  - Firewall policy violations
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.detection.custom import CustomPythonRule
from autonomous_soc.detection.rules import RuleSeverity

SUSPICIOUS_DESTINATIONS = [
    "185.220.101.42", "45.142.120.0", "91.219.59.0",
    "193.169.255.0", "5.252.237.0",
]

COMMON_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 3389, 3306, 5432, 6379, 27017]

SUSPICIOUS_DNS_PATTERNS = [
    r"[a-z0-9]{32,}\.(?:com|net|org|io|xyz|top)",  # DGA-like long domains
    r"\.(?:xyz|top|club|work|site|online)$",  # Suspicious TLDs
]


def port_scanning_rule(
    threshold_ports: int = 10,
    window_minutes: int = 5,
) -> CustomPythonRule:
    """Detect port scanning indicators (many ports from one source)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        dest_port = alert.destination_port
        source_ip = alert.source_ip

        if dest_port is None or not source_ip:
            return None

        return {
            "matched": True,
            "evidence": {
                "source_ip": source_ip,
                "destination_ip": alert.destination_ip,
                "destination_port": dest_port,
                "protocol": alert.protocol,
                "threshold_ports": threshold_ports,
                "window_minutes": window_minutes,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Network connection to port {dest_port} (potential scan indicator)",
            "severity": "medium",
            "confidence": 0.6,
            "mitre_techniques": ["T1046"],  # Network Service Scanning
            "recommended_actions": [
                "Count unique destination ports from same source IP",
                "Check if source is a security scanner (authorized)",
                "Block source IP if scanning confirmed",
            ],
        }

    return CustomPythonRule(
        rule_id="network.port_scanning",
        name="Port Scanning Indicator",
        description="Detects potential port scanning activity",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.6,
        mitre_techniques=["T1046"],
        threshold={"min_count": threshold_ports},
        recommended_actions=[
            "Count unique destination ports from same source IP",
            "Check if source is authorized scanner",
            "Block source IP if scanning confirmed",
        ],
    )


def suspicious_dns_rule() -> CustomPythonRule:
    """Detect suspicious DNS patterns (DGA, unusual TLDs, data exfiltration)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        # DNS events typically have the domain in process/command or file fields
        domain = alert.process_name or alert.file_path or alert.command_line or ""

        if not domain:
            return None

        import re
        matched_patterns = []
        for pattern in SUSPICIOUS_DNS_PATTERNS:
            if re.search(pattern, domain, re.IGNORECASE):
                matched_patterns.append(pattern)

        # Check for very long subdomains (potential DNS tunneling)
        if domain and len(domain.split(".")[0]) > 50:
            matched_patterns.append("long_subdomain")

        if not matched_patterns:
            return None

        return {
            "matched": True,
            "evidence": {
                "domain": domain[:200],
                "source_ip": alert.source_ip,
                "dest_ip": alert.destination_ip,
                "matched_patterns": matched_patterns,
                "query_length": len(domain),
            },
            "explanation": f"Suspicious DNS query: {domain[:100]}",
            "severity": "medium",
            "confidence": 0.7,
            "mitre_techniques": ["T1071.004"],  # Application Layer Protocol: DNS
            "recommended_actions": [
                "Check domain reputation via threat intelligence",
                "Analyze DNS query volume from same source",
                "Block domain if confirmed malicious",
                "Check for DNS tunneling indicators",
            ],
        }

    return CustomPythonRule(
        rule_id="network.suspicious_dns",
        name="Suspicious DNS Patterns",
        description="Detects suspicious DNS queries (DGA, unusual TLDs, tunneling)",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.7,
        mitre_techniques=["T1071.004"],
        recommended_actions=[
            "Check domain reputation via threat intelligence",
            "Analyze DNS query volume from same source",
            "Block domain if confirmed malicious",
        ],
    )


def unexpected_outbound_connection_rule(
    allowed_destinations: list[str] | None = None,
) -> CustomPythonRule:
    """Detect unexpected outbound connections to unknown destinations."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        dest_ip = alert.destination_ip
        if not dest_ip:
            return None

        allowed = allowed_destinations or []
        # Private IP ranges are typically expected
        private_prefixes = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                            "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                            "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                            "172.30.", "172.31.", "192.168.", "127.")

        is_private = any(dest_ip.startswith(p) for p in private_prefixes)
        is_allowed = dest_ip in allowed

        if is_private or is_allowed:
            return None

        return {
            "matched": True,
            "evidence": {
                "source_ip": alert.source_ip,
                "destination_ip": dest_ip,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "bytes_transferred": alert.network.get("bytes") if alert.network else None,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Unexpected outbound connection to {dest_ip}",
            "severity": "medium",
            "confidence": 0.7,
            "mitre_techniques": ["T1071", "T1041"],
            "recommended_actions": [
                "Check destination IP reputation",
                "Verify if the connection is business-justified",
                "Block destination if unauthorized",
                "Review process that initiated the connection",
            ],
        }

    return CustomPythonRule(
        rule_id="network.unexpected_outbound",
        name="Unexpected Outbound Connection",
        description="Detects outbound connections to unexpected destinations",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.7,
        mitre_techniques=["T1071", "T1041"],
        recommended_actions=[
            "Check destination IP reputation",
            "Verify if the connection is business-justified",
            "Block destination if unauthorized",
        ],
    )


def repeated_suspicious_destinations_rule(
    threshold_count: int = 5,
    window_minutes: int = 30,
) -> CustomPythonRule:
    """Detect repeated connections to suspicious destinations."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        dest_ip = alert.destination_ip
        if not dest_ip:
            return None

        if dest_ip not in SUSPICIOUS_DESTINATIONS:
            return None

        return {
            "matched": True,
            "evidence": {
                "source_ip": alert.source_ip,
                "destination_ip": dest_ip,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "is_known_bad": True,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Connection to known suspicious destination: {dest_ip}",
            "severity": "high",
            "confidence": 0.9,
            "mitre_techniques": ["T1071", "T1041"],
            "recommended_actions": [
                "Block destination IP at firewall",
                "Investigate all hosts connecting to this destination",
                "Check for data exfiltration or C2 communication",
                "Add to blocklist and threat intel",
            ],
        }

    return CustomPythonRule(
        rule_id="network.repeated_suspicious_destinations",
        name="Repeated Connections to Suspicious Destinations",
        description="Detects connections to known malicious/suspicious destinations",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.9,
        mitre_techniques=["T1071", "T1041"],
        recommended_actions=[
            "Block destination IP at firewall",
            "Investigate all hosts connecting to this destination",
            "Check for data exfiltration or C2 communication",
        ],
    )


def unusual_traffic_volume_rule(
    threshold_bytes: int = 100_000_000,  # 100 MB
) -> CustomPythonRule:
    """Detect unusual traffic volume (potential data exfiltration)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        bytes_transferred = None
        if alert.network and isinstance(alert.network, dict):
            bytes_transferred = alert.network.get("bytes") or alert.network.get("bytes_out")

        if bytes_transferred is None:
            return None

        try:
            bytes_val = int(bytes_transferred)
        except (ValueError, TypeError):
            return None

        if bytes_val < threshold_bytes:
            return None

        return {
            "matched": True,
            "evidence": {
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "bytes_transferred": bytes_val,
                "threshold_bytes": threshold_bytes,
                "protocol": alert.protocol,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Unusual traffic volume: {bytes_val / 1e6:.1f} MB transferred",
            "severity": "medium",
            "confidence": 0.65,
            "mitre_techniques": ["T1041", "T1020"],
            "recommended_actions": [
                "Verify if the transfer is authorized",
                "Check destination for data exfiltration indicators",
                "Review file access preceding the transfer",
                "Apply DLP controls if needed",
            ],
        }

    return CustomPythonRule(
        rule_id="network.unusual_traffic_volume",
        name="Unusual Traffic Volume",
        description="Detects unusually large data transfers",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.65,
        mitre_techniques=["T1041", "T1020"],
        recommended_actions=[
            "Verify if the transfer is authorized",
            "Check destination for data exfiltration indicators",
            "Review file access preceding the transfer",
        ],
    )


def firewall_policy_violation_rule() -> CustomPythonRule:
    """Detect firewall allow/deny policy violations."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category != EventCategory.NETWORK:
            return None

        action_lower = (alert.action or "").lower()
        is_firewall_event = any(
            ind in action_lower for ind in ["firewall", "deny", "drop", "block", "reject"]
        )

        if not is_firewall_event:
            return None

        return {
            "matched": True,
            "evidence": {
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "destination_port": alert.destination_port,
                "protocol": alert.protocol,
                "action": alert.action,
                "event_timestamp": alert.event_ts.isoformat() if alert.event_ts else None,
            },
            "explanation": f"Firewall policy event: {alert.action}",
            "severity": "low",
            "confidence": 0.8,
            "mitre_techniques": ["T1046", "T1071"],
            "recommended_actions": [
                "Review firewall rule that triggered the event",
                "Check if the blocked connection was malicious",
                "Update firewall rules if needed",
            ],
        }

    return CustomPythonRule(
        rule_id="network.firewall_policy_violation",
        name="Firewall Policy Violation",
        description="Detects firewall allow/deny policy events",
        detection_fn=detect,
        version="1.0.0",
        severity="low",
        confidence=0.8,
        mitre_techniques=["T1046", "T1071"],
        recommended_actions=[
            "Review firewall rule that triggered the event",
            "Check if the blocked connection was malicious",
            "Update firewall rules if needed",
        ],
    )


def build_all_network_rules() -> list[CustomPythonRule]:
    """Build all network detection rules."""
    return [
        port_scanning_rule(),
        suspicious_dns_rule(),
        unexpected_outbound_connection_rule(),
        repeated_suspicious_destinations_rule(),
        unusual_traffic_volume_rule(),
        firewall_policy_violation_rule(),
    ]


__all__ = [
    "port_scanning_rule",
    "suspicious_dns_rule",
    "unexpected_outbound_connection_rule",
    "repeated_suspicious_destinations_rule",
    "unusual_traffic_volume_rule",
    "firewall_policy_violation_rule",
    "build_all_network_rules",
    "SUSPICIOUS_DESTINATIONS",
    "SUSPICIOUS_DNS_PATTERNS",
]
