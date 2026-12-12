"""Module interfaces (ports) for the Autonomous SOC platform.

These ``Protocol`` definitions express the ports of the hexagonal architecture.
Concrete adapters implement them; the application core never imports adapters.
"""

from __future__ import annotations

from typing import Iterator, Protocol, runtime_checkable

from autonomous_soc.core.models import (
    AlertEvent,
    AgentFinding,
    ApprovalDecision,
    ActionResult,
    EvidenceBundle,
    Incident,
    ProposedAction,
    RawEvent,
    Signal,
)
from autonomous_soc.core.health import HealthCheck


@runtime_checkable
class EventSource(HealthCheck, Protocol):
    """Yield raw events and manage checkpoints."""

    source_id: str

    def events(self) -> Iterator[RawEvent]: ...
    def checkpoint(self, offset: str) -> None: ...


@runtime_checkable
class Parser(Protocol):
    """Parse a raw event into structured fields."""

    def parse(self, raw: RawEvent) -> dict: ...


@runtime_checkable
class Normalizer(Protocol):
    """Normalize structured fields into a canonical AlertEvent."""

    def normalize(self, structured: dict, source: str) -> AlertEvent: ...


@runtime_checkable
class Enricher(Protocol):
    """Enrich an AlertEvent with asset, user, host, IP context."""

    def enrich(self, alert: AlertEvent) -> AlertEvent: ...


@runtime_checkable
class Deduplicator(Protocol):
    """Detect malformed, duplicated, and repeated alerts."""

    def is_duplicate(self, alert: AlertEvent) -> bool: ...
    def record(self, alert: AlertEvent) -> None: ...


@runtime_checkable
class Detector(Protocol):
    """Evaluate an alert and produce signals."""

    detector_id: str

    def detect(self, alert: AlertEvent) -> list[Signal]: ...


@runtime_checkable
class Correlator(Protocol):
    """Correlate signals into incidents."""

    def correlate(self, signals: list[Signal]) -> list[Incident]: ...


@runtime_checkable
class ThreatIntelProvider(Protocol):
    """Look up indicators of compromise."""

    def lookup(self, indicator: str) -> list[dict]: ...


@runtime_checkable
class MitreMapper(Protocol):
    """Map behaviors to MITRE ATT&CK techniques."""

    def map_behavior(self, signal: Signal) -> list[str]: ...


@runtime_checkable
class EvidenceSelector(Protocol):
    """Select and bound evidence for an incident."""

    def select(self, incident: Incident) -> EvidenceBundle: ...


@runtime_checkable
class LLMProvider(Protocol):
    """Generate a finding from an evidence bundle."""

    provider_alias: str
    model_alias: str

    def complete(self, role: str, bundle: EvidenceBundle) -> AgentFinding: ...


@runtime_checkable
class AgentRole(Protocol):
    """A configurable LLM-backed agent role."""

    role_name: str

    def run(self, bundle: EvidenceBundle) -> AgentFinding: ...


@runtime_checkable
class ResponseAction(Protocol):
    """A controlled response action."""

    action_type: str

    def propose(self, finding: AgentFinding, incident: Incident) -> ProposedAction: ...
    def execute(self, action: ProposedAction, approved: bool) -> ActionResult: ...


@runtime_checkable
class ApprovalPolicy(Protocol):
    """Decide whether a proposed action may execute."""

    def decide(self, action: ProposedAction) -> ApprovalDecision: ...


@runtime_checkable
class Reporter(Protocol):
    """Build an incident report."""

    def build(self, incident: Incident, bundle: EvidenceBundle) -> dict: ...


@runtime_checkable
class EventBus(Protocol):
    """Publish and subscribe to internal events."""

    def publish(self, topic: str, payload: dict) -> None: ...
    def subscribe(self, topic: str, handler) -> None: ...


@runtime_checkable
class Repository(Protocol):
    """Persist domain aggregates."""

    def add(self, aggregate) -> None: ...
    def get(self, aggregate_type, id) -> object | None: ...
    def save(self, aggregate) -> None: ...
