"""Correlation engine orchestrator.

Combines events from different assets (Windows, Linux, Active Directory, REST
APIs, databases, cloud services, network sensors, Wazuh) into incident
candidates using multiple correlation strategies:

- Time windows
- Shared users, hosts, IP addresses
- Process relationships
- Session identifiers
- Authentication sequences
- Related event identifiers
- Asset relationships
- Detection rule relationships

Also detects attack sequences (repeated failed auth → successful auth →
privileged access → suspicious process → network connection → sensitive DB
access).

The engine creates incident candidates - not final incidents - and applies
careful deduplication and suppression that never suppresses distinct security
events simply because their descriptions are similar.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from autonomous_soc.core.logging import get_logger
from autonomous_soc.core.models import AlertEvent, Signal
from autonomous_soc.correlation.dedup import Deduplicator, SuppressionRule
from autonomous_soc.correlation.grouping import GroupingEngine
from autonomous_soc.correlation.incident import (
    AttackSequenceStep,
    CorrelationReason,
    IncidentCandidate,
    IncidentCandidateStatus,
)
from autonomous_soc.correlation.sequences import AttackSequenceDetector
from autonomous_soc.correlation.strategies import (
    AssetRelationshipStrategy,
    AuthSequenceStrategy,
    ProcessRelationshipStrategy,
    RelatedEventIdStrategy,
    SharedDestinationIpStrategy,
    SharedHostStrategy,
    SharedSessionStrategy,
    SharedSourceIpStrategy,
    SharedUserStrategy,
    TimeWindowStrategy,
)

logger = get_logger(__name__)


class CorrelationEngine:
    """Main correlation engine.

    Coordinates multiple correlation strategies, attack sequence detection,
    grouping, deduplication, and suppression to produce incident candidates.
    """

    def __init__(
        self,
        time_window_minutes: int = 60,
        enable_dedup: bool = True,
        enable_suppression: bool = True,
        min_events_for_candidate: int = 1,
    ) -> None:
        self.time_window_minutes = time_window_minutes
        self.enable_dedup = enable_dedup
        self.enable_suppression = enable_suppression
        self.min_events_for_candidate = min_events_for_candidate

        # Initialize strategies
        self.strategies: list[Any] = [
            TimeWindowStrategy(window_minutes=time_window_minutes),
            SharedUserStrategy(),
            SharedHostStrategy(),
            SharedSourceIpStrategy(),
            SharedDestinationIpStrategy(),
            SharedSessionStrategy(),
            ProcessRelationshipStrategy(),
            AuthSequenceStrategy(),
            RelatedEventIdStrategy(),
            AssetRelationshipStrategy(),
        ]

        self.grouping_engine = GroupingEngine()
        self.deduplicator = Deduplicator()
        self.sequence_detector = AttackSequenceDetector()

        self._candidates: dict[str, IncidentCandidate] = {}
        self._event_to_candidate: dict[str, str] = {}  # alert_id -> candidate_id

    def correlate(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal] | None = None,
    ) -> list[IncidentCandidate]:
        """Correlate alerts and signals into incident candidates.

        Args:
            alerts: List of normalized alert events
            signals: Optional list of detection signals

        Returns:
            List of incident candidates
        """
        signals = signals or []

        logger.info(
            "Starting correlation",
            extra={"alert_count": len(alerts), "signal_count": len(signals)},
        )

        # Step 1: Run all correlation strategies to find relationships
        relationship_graph = self._build_relationship_graph(alerts, signals)

        # Step 2: Group related events into initial candidates
        candidates = self.grouping_engine.group(alerts, signals, relationship_graph)

        # Step 3: Detect attack sequences within each candidate
        for candidate in candidates:
            # Convert CorrelatedEvent objects to dicts for sequence detector
            event_dicts = [e.model_dump() for e in candidate.correlated_events]
            sequences = self.sequence_detector.detect(event_dicts)
            for seq in sequences:
                candidate.add_attack_sequence_step(
                    step_name=seq["step_name"],
                    step_order=seq["step_order"],
                    event_ids=seq.get("matched_event_ids", []),
                    signal_ids=seq.get("signal_ids", []),
                    timestamp=seq.get("timestamp"),
                    evidence_summary=seq.get("evidence_summary", ""),
                )
                if seq.get("confidence", 0) > candidate.sequence_confidence:
                    candidate.sequence_confidence = seq["confidence"]

        # Step 4: Deduplication
        if self.enable_dedup:
            candidates = self.deduplicator.deduplicate(candidates)

        # Step 5: Suppression (careful - only suppress true duplicates)
        if self.enable_suppression:
            candidates = self._apply_suppression(candidates)

        # Step 6: Filter candidates below minimum event threshold
        candidates = [
            c for c in candidates if c.event_count() >= self.min_events_for_candidate
        ]

        # Step 7: Update severity and confidence
        for candidate in candidates:
            self._finalize_candidate(candidate)

        # Store candidates
        for candidate in candidates:
            self._candidates[str(candidate.candidate_id)] = candidate

        logger.info(
            "Correlation complete",
            extra={
                "input_alerts": len(alerts),
                "input_signals": len(signals),
                "candidates": len(candidates),
            },
        )

        return candidates

    def _build_relationship_graph(
        self,
        alerts: list[AlertEvent],
        signals: list[Signal],
    ) -> dict[str, list[tuple[str, CorrelationReason, str]]]:
        """Build a graph of relationships between events.

        Returns a dict mapping alert_id -> list of (related_alert_id, reason, strategy_name).
        """
        graph: dict[str, list[tuple[str, CorrelationReason, str]]] = {}
        alert_by_id: dict[str, AlertEvent] = {
            str(a.alert_id): a for a in alerts
        }

        # Initialize graph nodes
        for alert in alerts:
            graph.setdefault(str(alert.alert_id), [])

        # Run each strategy
        for strategy in self.strategies:
            relationships = strategy.find_relationships(alerts, signals)
            for alert_id, reason, related_id in relationships:
                graph.setdefault(alert_id, []).append(
                    (related_id, reason, strategy.name)
                )
                graph.setdefault(related_id, []).append(
                    (alert_id, reason, strategy.name)
                )

        return graph

    def _apply_suppression(
        self, candidates: list[IncidentCandidate]
    ) -> list[IncidentCandidate]:
        """Apply suppression rules.

        Only suppresses events that are true duplicates (same event_id already
        represented in another candidate). Distinct events with similar
        descriptions are NOT suppressed.
        """
        if len(candidates) <= 1:
            return candidates

        # Build a map of event_id -> set of candidate IDs containing it
        event_to_candidates: dict[str, set[str]] = {}
        for candidate in candidates:
            for event in candidate.correlated_events:
                event_to_candidates.setdefault(str(event.alert_id), set()).add(
                    str(candidate.candidate_id)
                )

        # Find candidates that are fully subsumed by other candidates
        # (every event in this candidate also appears in at least one OTHER candidate)
        to_remove: set[str] = set()
        for candidate in candidates:
            cid = str(candidate.candidate_id)
            all_events_covered_elsewhere = True
            for event in candidate.correlated_events:
                eid = str(event.alert_id)
                other_candidates = event_to_candidates.get(eid, set()) - {cid}
                if not other_candidates:
                    all_events_covered_elsewhere = False
                    break
            if all_events_covered_elsewhere and len(candidate.correlated_events) > 0:
                to_remove.add(cid)

        return [c for c in candidates if str(c.candidate_id) not in to_remove]

    def _finalize_candidate(self, candidate: IncidentCandidate) -> None:
        """Finalize candidate severity and confidence."""
        # Severity: max of all correlated events
        max_severity = "info"
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        for event in candidate.correlated_events:
            sev = event.severity.lower()
            if severity_order.get(sev, 0) > severity_order.get(max_severity, 0):
                max_severity = sev
        candidate.severity = max_severity

        # Confidence: based on correlation reasons and sequence confidence
        base_confidence = 0.3
        if len(candidate.correlated_events) > 1:
            base_confidence = 0.5
        if len(candidate.correlation_reasons) > 1:
            base_confidence = min(0.8, base_confidence + 0.1)
        if candidate.attack_sequences:
            base_confidence = min(0.9, base_confidence + 0.2)
        candidate.confidence = round(base_confidence + candidate.sequence_confidence * 0.1, 2)

        # Set title based on key entities
        if not candidate.title:
            entities = []
            if candidate.users:
                entities.append(f"user={candidate.users[0]}")
            if candidate.hosts:
                entities.append(f"host={candidate.hosts[0]}")
            if candidate.source_ips:
                entities.append(f"src_ip={candidate.source_ips[0]}")
            title_parts = ", ".join(entities) if entities else "unknown"
            candidate.title = f"Correlated incident: {title_parts}"

        # Set status
        if candidate.status == IncidentCandidateStatus.NEW:
            candidate.status = IncidentCandidateStatus.READY_FOR_REVIEW

    def get_candidate(self, candidate_id: str) -> IncidentCandidate | None:
        """Get a candidate by ID."""
        return self._candidates.get(candidate_id)

    def get_all_candidates(self) -> list[IncidentCandidate]:
        """Get all stored candidates."""
        return list(self._candidates.values())

    def promote_candidate(self, candidate_id: str) -> IncidentCandidate | None:
        """Promote a candidate to a final incident status."""
        candidate = self._candidates.get(candidate_id)
        if candidate:
            candidate.status = IncidentCandidateStatus.PROMOTED
        return candidate

    def dismiss_candidate(self, candidate_id: str) -> IncidentCandidate | None:
        """Dismiss a candidate."""
        candidate = self._candidates.get(candidate_id)
        if candidate:
            candidate.status = IncidentCandidateStatus.DISMISSED
        return candidate

    def merge_candidates(
        self, source_id: str, target_id: str
    ) -> IncidentCandidate | None:
        """Merge one candidate into another."""
        source = self._candidates.get(source_id)
        target = self._candidates.get(target_id)
        if not source or not target:
            return None

        # Move all events from source to target
        for event in source.correlated_events:
            target.add_event(
                alert_id=event.alert_id,
                source=event.source,
                source_type=event.source_type,
                event_ts=event.event_ts,
                category=event.category,
                severity=event.severity,
                correlation_reasons=event.correlation_reasons,
                action=event.action,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                username=event.username,
                hostname=event.hostname,
                process_name=event.process_name,
                command_line=event.command_line,
                matched_by=event.matched_by,
                raw_event_ref=event.raw_event_ref,
            )

        # Move signal IDs
        for sid in source.signal_ids:
            target.add_signal(sid)

        # Move MITRE techniques
        for tid in source.mitre_techniques:
            target.add_mitre_technique(tid)

        # Move attack sequences
        for seq in source.attack_sequences:
            target.add_attack_sequence_step(
                step_name=seq.step_name,
                step_order=seq.step_order,
                event_ids=seq.matched_event_ids,
                signal_ids=seq.signal_ids,
                timestamp=seq.timestamp,
                evidence_summary=seq.evidence_summary,
            )

        source.status = IncidentCandidateStatus.MERGED
        source.merge_target_id = target.candidate_id

        self._finalize_candidate(target)
        return target
