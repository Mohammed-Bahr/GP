"""Enrichment adapter: asset, user, host, IP context from local inventory.

Deterministic Python enrichment using local lookup data. No external calls by default.
"""

from __future__ import annotations

from autonomous_soc.core.interfaces import Enricher
from autonomous_soc.core.models import AlertEvent


class EnricherAdapter(Enricher):
    """Enrich alerts with local asset/identity/geo context."""

    def __init__(self, inventory: dict[str, dict] | None = None) -> None:
        self.inventory = inventory or {}

    def enrich(self, alert: AlertEvent) -> AlertEvent:
        enrichment = dict(alert.enrichment)
        host_name = alert.host.get("name") if isinstance(alert.host, dict) else None
        if host_name and host_name in self.inventory:
            enrichment["asset"] = self.inventory[host_name]
        ip = None
        if isinstance(alert.network, dict):
            ip = alert.network.get("src_ip") or alert.network.get("dst_ip")
        if ip and ip in self.inventory:
            enrichment["ip_context"] = self.inventory[ip]
        return AlertEvent(
            alert_id=alert.alert_id,
            raw_id=alert.raw_id,
            source=alert.source,
            source_type=alert.source_type,
            event_ts=alert.event_ts,
            ingest_ts=alert.ingest_ts,
            category=alert.category,
            action=alert.action,
            outcome=alert.outcome,
            host=alert.host,
            user=alert.user,
            process=alert.process,
            network=alert.network,
            file=alert.file,
            labels=alert.labels,
            enrichment=enrichment,
            provenance=alert.provenance,
            dedup_fingerprint=alert.dedup_fingerprint,
            schema_version=alert.schema_version,
        )
