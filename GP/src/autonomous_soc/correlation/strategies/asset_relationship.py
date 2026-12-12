"""Asset relationship correlation strategy.

Correlates events based on known asset relationships (e.g., a host belongs
to an AD domain, a database is managed by a specific admin, a cloud
resource belongs to a VPC). Asset relationships come from enrichment data.
"""

from __future__ import annotations

from typing import Any

from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.incident import CorrelationReason
from autonomous_soc.correlation.strategies.base import CorrelationStrategy


class AssetRelationshipStrategy(CorrelationStrategy):
    """Correlates events based on asset relationships from enrichment data."""

    name = "asset_relationship"
    reason = CorrelationReason.ASSET_RELATIONSHIP

    def _get_asset_key(self, alert: AlertEvent) -> str | None:
        """Extract an asset grouping key from enrichment data."""
        enrichment = alert.enrichment
        # Check for asset group, domain, VPC, etc.
        for key in ("asset_group", "domain", "vpc_id", "subscription_id",
                    "resource_group", "ad_domain", "ou"):
            val = enrichment.get(key)
            if val:
                return str(val)
        # Check host domain
        host = alert.host or {}
        domain = host.get("domain")
        if domain:
            return str(domain)
        return None

    def find_relationships(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[tuple[str, CorrelationReason, str]]:
        relationships: list[tuple[str, CorrelationReason, str]] = []

        asset_groups: dict[str, list[str]] = {}
        for alert in alerts:
            key = self._get_asset_key(alert)
            if key:
                asset_groups.setdefault(key, []).append(str(alert.alert_id))

        for key, alert_ids in asset_groups.items():
            if len(alert_ids) > 1:
                for i in range(len(alert_ids)):
                    for j in range(i + 1, len(alert_ids)):
                        relationships.append(
                            (alert_ids[i], self.reason, alert_ids[j])
                        )

        return relationships


__all__ = ["AssetRelationshipStrategy"]
