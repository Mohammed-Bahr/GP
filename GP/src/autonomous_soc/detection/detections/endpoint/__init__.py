"""Endpoint detection rules.

Detects:
  - Suspicious process creation
  - Suspicious command-line behavior
  - Unexpected privilege changes
  - Suspicious PowerShell activity
  - Unusual file access
  - Unexpected service creation
"""

from __future__ import annotations

from autonomous_soc.core.models import AlertEvent, EventCategory, EventOutcome
from autonomous_soc.detection.custom import CustomPythonRule
from autonomous_soc.detection.rules import RuleSeverity

SUSPICIOUS_PROCESSES = [
    "mimikatz", "pwdump", "gsecdump", "procdump", "lazagne",
    "nc.exe", "netcat", "ncat", "psexec", "psftp",
]

SUSPICIOUS_COMMAND_LINE_PATTERNS = [
    r"-enc\s+", r"-encodedcommand\s+", r"iex\s*\(", r"invoke-expression",
    r"downloadstring", r"webclient", r"http://.*\.exe", r"https://.*\.exe",
    r"certutil\s+-urlcache", r"bitsadmin\s+/transfer",
    r"powershell\s+-ep\s+bypass", r"powershell\s+-nop\s+-w\s+hidden",
    r"cmd\s*/c\s+", r"/c\s+del\s+", r"vssadmin\s+delete\s+shadows",
    r"wbadmin\s+delete\s+catalog",
]

SUSPICIOUS_FILE_PATHS = [
    "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
    "\\programdata\\", "\\users\\public\\",
]

SUSPICIOUS_SERVICES = [
    "remoteaccess", "telnet", "rsh", "rexec",
]


def suspicious_process_creation_rule() -> CustomPythonRule:
    """Detect suspicious process creation."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.PROCESS, EventCategory.OTHER):
            return None
        if alert.action not in (None, "create", "start", "execution", "process_start"):
            return None

        process_name = (alert.process_name or "").lower()
        command_line = alert.command_line or ""

        # Check process name
        matched_process = None
        for susp in SUSPICIOUS_PROCESSES:
            if susp in process_name:
                matched_process = susp
                break

        # Check command line patterns
        matched_pattern = None
        import re
        for pattern in SUSPICIOUS_COMMAND_LINE_PATTERNS:
            if re.search(pattern, command_line, re.IGNORECASE):
                matched_pattern = pattern
                break

        if not matched_process and not matched_pattern:
            return None

        evidence = {
            "process_name": alert.process_name,
            "command_line": alert.command_line,
            "hostname": alert.hostname,
            "username": alert.username,
            "pid": alert.process.get("pid") if alert.process else None,
            "ppid": alert.process.get("ppid") if alert.process else None,
            "matched_process": matched_process,
            "matched_pattern": matched_pattern,
        }

        explanation_parts = []
        if matched_process:
            explanation_parts.append(f"Suspicious process: {matched_process}")
        if matched_pattern:
            explanation_parts.append(f"Suspicious command pattern: {matched_pattern}")

        return {
            "matched": True,
            "evidence": evidence,
            "explanation": "; ".join(explanation_parts),
            "severity": "high",
            "confidence": 0.85,
            "mitre_techniques": ["T1059", "T1059.001", "T1204", "T1566.001"],
            "recommended_actions": [
                "Isolate the endpoint if process is confirmed malicious",
                "Capture process memory and command-line history",
                "Check parent process for injection or lateral movement",
                "Scan for additional indicators on the host",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.suspicious_process_creation",
        name="Suspicious Process Creation",
        description="Detects creation of suspicious or malicious processes",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.85,
        mitre_techniques=["T1059", "T1059.001", "T1204", "T1566.001"],
        recommended_actions=[
            "Isolate the endpoint if process is confirmed malicious",
            "Capture process memory and command-line history",
            "Check parent process for injection or lateral movement",
            "Scan for additional indicators on the host",
        ],
    )


def suspicious_command_line_rule() -> CustomPythonRule:
    """Detect suspicious command-line behavior (obfuscation, encoded commands)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.PROCESS, EventCategory.OTHER):
            return None

        command_line = alert.command_line or ""
        if not command_line:
            return None

        import re
        matched_patterns = []
        for pattern in SUSPICIOUS_COMMAND_LINE_PATTERNS:
            if re.search(pattern, command_line, re.IGNORECASE):
                matched_patterns.append(pattern)

        if not matched_patterns:
            return None

        # Check for long/encoded commands (obfuscation indicator)
        is_obfuscated = len(command_line) > 500 or any(
            p in command_line.lower() for p in ["-enc", "-encodedcommand", "iex("]
        )

        return {
            "matched": True,
            "evidence": {
                "command_line": command_line[:1000],  # Truncate for storage
                "hostname": alert.hostname,
                "username": alert.username,
                "process_name": alert.process_name,
                "matched_patterns": matched_patterns,
                "is_obfuscated": is_obfuscated,
            },
            "explanation": f"Suspicious command-line: {len(matched_patterns)} pattern(s) matched",
            "severity": "high" if is_obfuscated else "medium",
            "confidence": 0.8 if is_obfuscated else 0.65,
            "mitre_techniques": ["T1059", "T1059.001", "T1027"],
            "recommended_actions": [
                "Decode and analyze the command payload",
                "Check parent process for script execution",
                "Look for downstream file writes or network connections",
                "Add command to blocklist if confirmed malicious",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.suspicious_command_line",
        name="Suspicious Command-Line Behavior",
        description="Detects obfuscated or suspicious command-line execution",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.7,
        mitre_techniques=["T1059", "T1059.001", "T1027"],
        recommended_actions=[
            "Decode and analyze the command payload",
            "Check parent process for script execution",
            "Look for downstream file writes or network connections",
            "Add command to blocklist if confirmed malicious",
        ],
    )


def unexpected_privilege_change_rule() -> CustomPythonRule:
    """Detect unexpected privilege changes (elevation, group membership)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.AUTHENTICATION, EventCategory.OTHER):
            return None

        privilege_indicators = [
            "privilege", "elevation", "group_add", "group_member",
            "admin", "sudo", "runas", "uac", "token",
        ]

        action_lower = (alert.action or "").lower()
        command_lower = (alert.command_line or "").lower()
        process_lower = (alert.process_name or "").lower()

        is_privilege_event = any(
            ind in action_lower or ind in command_lower or ind in process_lower
            for ind in privilege_indicators
        )

        if not is_privilege_event:
            return None

        # Check if targeting privileged accounts/groups
        targets_privileged = any(
            priv in (alert.username or "").lower()
            for priv in ["admin", "administrator", "root", "domain admins"]
        ) or any(
            priv in (alert.command_line or "").lower()
            for priv in ["domain admins", "administrators", "root"]
        )

        return {
            "matched": True,
            "evidence": {
                "username": alert.username,
                "hostname": alert.hostname,
                "action": alert.action,
                "process_name": alert.process_name,
                "command_line": alert.command_line,
                "targets_privileged_group": targets_privileged,
            },
            "explanation": "Privilege change or elevation event detected",
            "severity": "high" if targets_privileged else "medium",
            "confidence": 0.75 if targets_privileged else 0.6,
            "mitre_techniques": ["T1078", "T1548", "T1548.001"],
            "recommended_actions": [
                "Verify the privilege change was authorized",
                "Check if the account is now in a privileged group",
                "Review sudo/Administrator logs for the account",
                "Look for lateral movement using elevated privileges",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.unexpected_privilege_change",
        name="Unexpected Privilege Change",
        description="Detects unexpected privilege elevation or group membership changes",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.65,
        mitre_techniques=["T1078", "T1548", "T1548.001"],
        recommended_actions=[
            "Verify the privilege change was authorized",
            "Check if the account is now in a privileged group",
            "Review sudo/Administrator logs",
        ],
    )


def suspicious_powershell_rule() -> CustomPythonRule:
    """Detect suspicious PowerShell activity."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.PROCESS, EventCategory.OTHER):
            return None

        process_name = (alert.process_name or "").lower()
        command_line = alert.command_line or ""

        is_powershell = "powershell" in process_name or "pwsh" in process_name
        if not is_powershell:
            return None

        import re
        suspicious_indicators = []
        for pattern in SUSPICIOUS_COMMAND_LINE_PATTERNS:
            if re.search(pattern, command_line, re.IGNORECASE):
                suspicious_indicators.append(pattern)

        # Additional PowerShell-specific indicators
        ps_indicators = [
            "executionpolicy", "bypass", "nop", "hidden", "windowstyle",
            "downloadfile", "invoke-webrequest", "invoke-restmethod",
            "start-process", "iex(", "invoke-expression",
        ]
        for ind in ps_indicators:
            if ind in command_line.lower() and ind not in suspicious_indicators:
                suspicious_indicators.append(ind)

        if not suspicious_indicators and not (
            "-enc" in command_line.lower() or "-encodedcommand" in command_line.lower()
        ):
            # PowerShell alone is not suspicious without indicators
            return None

        return {
            "matched": True,
            "evidence": {
                "process_name": alert.process_name,
                "command_line": command_line[:1000],
                "hostname": alert.hostname,
                "username": alert.username,
                "suspicious_indicators": suspicious_indicators[:10],
                "has_encoded_command": "-enc" in command_line.lower() or "-encodedcommand" in command_line.lower(),
            },
            "explanation": f"Suspicious PowerShell activity: {len(suspicious_indicators)} indicator(s)",
            "severity": "high",
            "confidence": 0.8,
            "mitre_techniques": ["T1059.001", "T1027"],
            "recommended_actions": [
                "Capture full PowerShell transcription logs",
                "Decode any encoded commands",
                "Check for downloaded scripts or modules",
                "Correlate with network connections from the host",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.suspicious_powershell",
        name="Suspicious PowerShell Activity",
        description="Detects suspicious PowerShell usage including encoded commands",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.8,
        mitre_techniques=["T1059.001", "T1027"],
        recommended_actions=[
            "Capture full PowerShell transcription logs",
            "Decode any encoded commands",
            "Check for downloaded scripts or modules",
        ],
    )


def unusual_file_access_rule() -> CustomPythonRule:
    """Detect unusual file access patterns."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.FILE, EventCategory.OTHER):
            return None

        file_path = alert.file_path or ""
        if not file_path:
            return None

        path_lower = file_path.lower()
        matched_path = None
        for susp_path in SUSPICIOUS_FILE_PATHS:
            if susp_path in path_lower:
                matched_path = susp_path
                break

        # Check for access to sensitive system files
        sensitive_files = [
            "\\sam\\", "\\security\\", "\\system32\\config\\",
            "\\ntds.dit", "\\windows\\system32\\config\\sam",
        ]
        matched_sensitive = None
        for sens in sensitive_files:
            if sens in path_lower:
                matched_sensitive = sens
                break

        if not matched_path and not matched_sensitive:
            return None

        return {
            "matched": True,
            "evidence": {
                "file_path": alert.file_path,
                "username": alert.username,
                "hostname": alert.hostname,
                "process_name": alert.process_name,
                "action": alert.action,
                "matched_suspicious_path": matched_path,
                "matched_sensitive_file": matched_sensitive,
            },
            "explanation": f"Unusual file access: {alert.file_path}",
            "severity": "high" if matched_sensitive else "medium",
            "confidence": 0.75 if matched_sensitive else 0.6,
            "mitre_techniques": ["T1003", "T1555", "T1204"],
            "recommended_actions": [
                "Verify the file access was authorized",
                "Check if sensitive credentials were accessed",
                "Review process that accessed the file",
                "Look for credential dumping activity",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.unusual_file_access",
        name="Unusual File Access",
        description="Detects access to sensitive or unusual file paths",
        detection_fn=detect,
        version="1.0.0",
        severity="medium",
        confidence=0.65,
        mitre_techniques=["T1003", "T1555", "T1204"],
        recommended_actions=[
            "Verify the file access was authorized",
            "Check if sensitive credentials were accessed",
            "Review process that accessed the file",
        ],
    )


def unexpected_service_creation_rule() -> CustomPythonRule:
    """Detect unexpected service creation (persistence mechanism)."""

    def detect(alert: AlertEvent) -> dict | None:
        if alert.category not in (EventCategory.OTHER,):
            return None

        action_lower = (alert.action or "").lower()
        is_service_event = any(
            ind in action_lower for ind in ["service", "create_service", "install_service"]
        )
        process_name = (alert.process_name or "").lower()
        is_service_tool = any(
            tool in process_name for tool in ["sc.exe", "sc ", "services.msc"]
        )

        if not is_service_event and not is_service_tool:
            return None

        # Check if creating a suspicious service name
        service_name = alert.process.get("service_name") if alert.process else None
        command_line = alert.command_line or ""

        suspicious_service_indicators = []
        if service_name:
            for susp in SUSPICIOUS_SERVICES:
                if susp in service_name.lower():
                    suspicious_service_indicators.append(susp)

        return {
            "matched": True,
            "evidence": {
                "action": alert.action,
                "process_name": alert.process_name,
                "command_line": command_line[:1000],
                "service_name": service_name,
                "hostname": alert.hostname,
                "username": alert.username,
                "suspicious_service_indicators": suspicious_service_indicators,
            },
            "explanation": "Service creation or modification detected",
            "severity": "high",
            "confidence": 0.75,
            "mitre_techniques": ["T1543.003"],
            "recommended_actions": [
                "Verify the service was authorized",
                "Check the service binary path and permissions",
                "Review service startup type (auto vs manual)",
                "Correlate with system boot persistence",
            ],
        }

    return CustomPythonRule(
        rule_id="endpoint.unexpected_service_creation",
        name="Unexpected Service Creation",
        description="Detects creation or modification of system services",
        detection_fn=detect,
        version="1.0.0",
        severity="high",
        confidence=0.75,
        mitre_techniques=["T1543.003"],
        recommended_actions=[
            "Verify the service was authorized",
            "Check the service binary path and permissions",
            "Review service startup type",
        ],
    )


def build_all_endpoint_rules() -> list[CustomPythonRule]:
    """Build all endpoint detection rules."""
    return [
        suspicious_process_creation_rule(),
        suspicious_command_line_rule(),
        unexpected_privilege_change_rule(),
        suspicious_powershell_rule(),
        unusual_file_access_rule(),
        unexpected_service_creation_rule(),
    ]


__all__ = [
    "suspicious_process_creation_rule",
    "suspicious_command_line_rule",
    "unexpected_privilege_change_rule",
    "suspicious_powershell_rule",
    "unusual_file_access_rule",
    "unexpected_service_creation_rule",
    "build_all_endpoint_rules",
    "SUSPICIOUS_PROCESSES",
    "SUSPICIOUS_COMMAND_LINE_PATTERNS",
    "SUSPICIOUS_FILE_PATHS",
]
