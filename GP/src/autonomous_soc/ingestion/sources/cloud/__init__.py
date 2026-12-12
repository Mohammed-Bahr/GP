"""Cloud layer connectors.

Sources:
  - LocalStack
  - AWS-style CloudTrail events
  - IAM activity
  - S3 access and configuration changes
  - Security-related cloud API activity
"""

from __future__ import annotations

from datetime import UTC, datetime

from autonomous_soc.core.models import ConnectorStatus
from autonomous_soc.ingestion.base import EventSourceAdapter


class LocalStackConnector(EventSourceAdapter):
    """Connector for LocalStack (local AWS emulator) telemetry."""

    def __init__(self, source_id: str = "localstack", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="localstack",
            source_name="localstack-cloud-emulator",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "localstack-syn-1",
                "service": "s3",
                "operation": "CreateBucket",
                "bucket": "test-bucket",
                "region": "us-east-1",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="localstack-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class CloudTrailConnector(EventSourceAdapter):
    """Connector for AWS-style CloudTrail events."""

    def __init__(self, source_id: str = "cloudtrail", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="cloudtrail",
            source_name="cloudtrail-events",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "cloudtrail-syn-1",
                "event_name": "CreateUser",
                "userIdentity": {"arn": "arn:aws:iam::123456789012:user/admin"},
                "eventSource": "iam.amazonaws.com",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "203.0.113.42",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="cloudtrail-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class IAMConnector(EventSourceAdapter):
    """Connector for cloud IAM activity (user, role, policy changes)."""

    def __init__(self, source_id: str = "iam", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="iam",
            source_name="cloud-iam-activity",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "iam-syn-1",
                "event_type": "policy_attached",
                "user": "dev_user",
                "policy": "AdministratorAccess",
                "attached_by": "admin",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="iam-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class S3Connector(EventSourceAdapter):
    """Connector for S3 access and configuration change events."""

    def __init__(self, source_id: str = "s3", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="s3",
            source_name="s3-access-configuration",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "s3-syn-1",
                "bucket": "sensitive-data",
                "operation": "PutObject",
                "key": "backups/database.dump",
                "source_ip": "203.0.113.42",
                "acl": "public-read",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="s3-syn-1",
            status=ConnectorStatus.HEALTHY,
        )


class CloudAPIConnector(EventSourceAdapter):
    """Connector for security-related cloud API activity."""

    def __init__(self, source_id: str = "cloud_api", **kwargs) -> None:
        super().__init__(
            source_id=source_id,
            source_type="cloud_api",
            source_name="cloud-security-api-activity",
            **kwargs,
        )

    def generate_synthetic_event(self):
        return self._make_event(
            raw_event={
                "event_id": "cloud-api-syn-1",
                "api": "ec2",
                "action": "AuthorizeSecurityGroupIngress",
                "group_id": "sg-12345",
                "cidr": "0.0.0.0/0",
                "port": 22,
                "user": "admin",
                "timestamp": datetime.now(UTC).isoformat(),
            },
            original_event_id="cloud-api-syn-1",
            status=ConnectorStatus.HEALTHY,
        )
