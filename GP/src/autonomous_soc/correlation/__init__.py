"""Correlation engine package.

Combines events from different assets (Windows, Linux, Active Directory, REST
APIs, databases, cloud services, network sensors, Wazuh) into incident
candidates using multiple correlation strategies.
"""

from autonomous_soc.correlation.dedup import Deduplicator, SuppressionRule
from autonomous_soc.correlation.engine import CorrelationEngine
from autonomous_soc.correlation.grouping import GroupingEngine
from autonomous_soc.correlation.incident import (
    AttackSequenceStep,
    CorrelationReason,
    CorrelatedEvent,
    IncidentCandidate,
    IncidentCandidateStatus,
)
from autonomous_soc.correlation.sequences.detector import AttackSequenceDetector
from autonomous_soc.correlation.strategies import (
    AssetRelationshipStrategy,
    AuthSequenceStrategy,
    CorrelationStrategy,
    ProcessRelationshipStrategy,
    RelatedEventIdStrategy,
    RuleRelationshipStrategy,
    SharedDestinationIpStrategy,
    SharedHostStrategy,
    SharedSessionStrategy,
    SharedSourceIpStrategy,
    SharedUserStrategy,
    TimeWindowStrategy,
)

__all__ = [
    # Engine
    "CorrelationEngine",
    # Grouping
    "GroupingEngine",
    # Dedup
    "Deduplicator",
    "SuppressionRule",
    # Incident model
    "IncidentCandidate",
    "IncidentCandidateStatus",
    "CorrelatedEvent",
    "AttackSequenceStep",
    "CorrelationReason",
    # Sequence detection
    "AttackSequenceDetector",
    # Strategies
    "CorrelationStrategy",
    "TimeWindowStrategy",
    "SharedUserStrategy",
    "SharedHostStrategy",
    "SharedSourceIpStrategy",
    "SharedDestinationIpStrategy",
    "SharedSessionStrategy",
    "ProcessRelationshipStrategy",
    "AuthSequenceStrategy",
    "RelatedEventIdStrategy",
    "AssetRelationshipStrategy",
    "RuleRelationshipStrategy",
]
