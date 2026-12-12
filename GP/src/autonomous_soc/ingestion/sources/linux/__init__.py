"""Linux layer connectors.

Sources:
  - Ubuntu servers
  - OpenSSH
  - auth.log
  - syslog
  - auditd
  - Process and command execution events
  - Privilege and sudo activity
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class UbuntuServerConnector(EventSourceAdapter):
    """Connector for Ubuntu server telemetry (system logs, package events, etc.)."""

    def __init__(self, source_id: str = "ubuntu_server", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="ubuntu_server",
            source_name="ubuntu-server",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "ubuntu-syn-1",
                "hostname": "ubuntu-01",
                "event_type": "package_install",
                "package": "openssh-server",
                "user": "root",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="ubuntu-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class OpenSSHConnector(EventSourceAdapter):
    """Connector for OpenSSH telemetry (connections, authentication, key usage)."""

    def __init__(self, source_id: str = "openssh", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="openssh",
            source_name="openssh",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "ssh-syn-1",
                "event_type": "ssh_login",
                "user": "admin",
                "source_ip": "10.0.0.50",
                "port": 22,
                "auth_method": "publickey",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="ssh-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class AuthLogConnector(EventSourceAdapter):
    """Connector for Linux /var/log/auth.log events."""

    def __init__(self, source_id: str = "auth_log", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="auth_log",
            source_name="auth-log",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "authlog-syn-1",
                "program": "sshd",
                "pid": 1234,
                "message": "Accepted publickey for admin from 10.0.0.50 port 22",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="authlog-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class SyslogConnector(EventSourceAdapter):
    """Connector for Linux syslog events."""

    def __init__(self, source_id: str = "syslog", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="syslog",
            source_name="syslog",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "syslog-syn-1",
                "facility": "kernel",
                "severity": "info",
                "hostname": "server-01",
                "message": "eth0: link up",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="syslog-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class AuditdConnector(EventSourceAdapter):
    """Connector for Linux auditd events."""

    def __init__(self, source_id: str = "auditd", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="auditd",
            source_name="auditd",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "auditd-syn-1",
                "type": "SYSCALL",
                "arch": "x86_64",
                "syscall": "openat",
                "exe": "/usr/bin/cat",
                "uid": 0,
                "pid": 5678,
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="auditd-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class ProcessExecutionConnector(EventSourceAdapter):
    """Connector for Linux process and command execution events."""

    def __init__(self, source_id: str = "process_exec", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="process_execution",
            source_name="process-command-execution",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "proc-syn-1",
                "process": "curl",
                "pid": 9012,
                "ppid": 1001,
                "user": "alice",
                "command_line": "curl http://example.com/malicious",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="proc-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class SudoActivityConnector(EventSourceAdapter):
    """Connector for Linux privilege and sudo activity events."""

    def __init__(self, source_id: str = "sudo_activity", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="sudo_activity",
            source_name="sudo-privilege-activity",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "sudo-syn-1",
                "user": "bob",
                "command": "/usr/bin/apt-get update",
                "tty": "pts/0",
                "cwd": "/home/bob",
                "outcome": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="sudo-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
