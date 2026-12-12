"""Processing package for the Autonomous SOC platform.

Provides parsing, normalization, data quality tracking, and privacy protection
for incoming security events. The processing pipeline converts raw events from
any source into normalized, quality-tracked, privacy-protected alert events.
"""

from autonomous_soc.processing.normalization.schema import (
    FIELD_MAP,
    NormalizedEvent,
    Normalizer,
    map_ecs_field,
)
from autonomous_soc.processing.parsing import (
    BaseSourceParser,
    ParseResult,
    ParserRegistry,
    SourceParser,
    get_parser,
    parser_registry,
    register_parser,
)
from autonomous_soc.processing.pipeline import ProcessingPipeline
from autonomous_soc.processing.privacy import (
    EXTERNAL_MODEL_POLICY,
    LOCAL_PROCESSING_POLICY,
    PrivacyPolicy,
    PrivacyScope,
    SanitizedContext,
    SanitizedContextBuilder,
    TEST_DATA_POLICY,
    REAL_COMPANY_DATA_POLICY,
    get_policy,
)
from autonomous_soc.processing.quality import (
    DataQualityTracker,
    QualityIssue,
    QualityIssueType,
    QualityReport,
    SourceReliability,
)

__all__ = [
    # Normalization
    "FIELD_MAP",
    "NormalizedEvent",
    "Normalizer",
    "map_ecs_field",
    # Parsing
    "BaseSourceParser",
    "ParseResult",
    "ParserRegistry",
    "SourceParser",
    "get_parser",
    "parser_registry",
    "register_parser",
    # Pipeline
    "ProcessingPipeline",
    # Privacy
    "PrivacyScope",
    "PrivacyPolicy",
    "SanitizedContext",
    "SanitizedContextBuilder",
    "get_policy",
    "LOCAL_PROCESSING_POLICY",
    "EXTERNAL_MODEL_POLICY",
    "TEST_DATA_POLICY",
    "REAL_COMPANY_DATA_POLICY",
    # Quality
    "DataQualityTracker",
    "QualityIssue",
    "QualityIssueType",
    "QualityReport",
    "SourceReliability",
]
