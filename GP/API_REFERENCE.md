# API REFERENCE — Autonomous SOC Platform

> Interface definitions only. No Python implementation exists yet; this file is filled
> in as modules are implemented in Phase 0+.

---

## Ports (`core.contracts`)

All external behavior is expressed as Python `Protocol` interfaces.

### EventSource
```python
class EventSource(Protocol):
    def health(self) -> Health: ...
    def capabilities(self) -> Capabilities: ...
    def events(self) -> Iterator[RawEvent]: ...
    def checkpoint(self, offset: str) -> None: ...
```

### Parser
```python
class Parser(Protocol):
    def parse(self, raw: RawEvent) -> StructuredEvent: ...
```

### Normalizer
```python
class Normalizer(Protocol):
    def normalize(self, structured: StructuredEvent) -> AlertEvent: ...
```

### Enricher
```python
class Enricher(Protocol):
    def enrich(self, alert: AlertEvent) -> AlertEvent: ...
```

### Deduplicator
```python
class Deduplicator(Protocol):
    def is_duplicate(self, alert: AlertEvent) -> bool: ...
    def record(self, alert: AlertEvent) -> None: ...
```

### Detector
```python
class Detector(Protocol):
    def detect(self, alert: AlertEvent) -> List[Signal]: ...
```

### Correlator
```python
class Correlator(Protocol):
    def correlate(self, signals: List[Signal]) -> List[Incident]: ...
```

### ThreatIntelProvider
```python
class ThreatIntelProvider(Protocol):
    def lookup(self, indicator: str) -> List[IntelMatch]: ...
```

### MitreMapper
```python
class MitreMapper(Protocol):
    def map_behavior(self, signal: Signal) -> List[TechniqueMatch]: ...
```

### EvidenceSelector
```python
class EvidenceSelector(Protocol):
    def select(self, incident: Incident) -> EvidenceBundle: ...
```

### LLMProvider
```python
class LLMProvider(Protocol):
    def complete(self, role: str, bundle: EvidenceBundle) -> AgentFinding: ...
```

### AgentRole
```python
class AgentRole(Protocol):
    def run(self, bundle: EvidenceBundle) -> AgentFinding: ...
```

### Tool
```python
class Tool(Protocol):
    def execute(self, params: dict) -> ToolResult: ...
```

### ResponseAction
```python
class ResponseAction(Protocol):
    def propose(self, finding: AgentFinding) -> ProposedAction: ...
    def execute(self, action: ProposedAction, approved: bool) -> ActionResult: ...
```

### ApprovalPolicy
```python
class ApprovalPolicy(Protocol):
    def decide(self, action: ProposedAction) -> ApprovalDecision: ...
```

### Reporter
```python
class Reporter(Protocol):
    def build(self, incident: Incident, bundle: EvidenceBundle) -> Report: ...
```

### FeedbackStore
```python
class FeedbackStore(Protocol):
    def record(self, verdict: Feedback) -> None: ...
```

### RangeAdapter
```python
class RangeAdapter(Protocol):
    def health(self) -> Health: ...
    def events(self) -> Iterator[RawEvent]: ...
```

### EventBus / Repository
In-proc event bus and repository abstractions for persistence.

---

## Processing Layer (`autonomous_soc.processing`)

The processing layer converts raw events into normalized, quality-tracked,
privacy-protected alert events. It consists of parsing, normalization, quality
tracking, and privacy protection sub-systems.

### Parsing

- `SourceParser` — Protocol for source-specific parsers
- `BaseSourceParser` — Base implementation with `parse()` and `can_parse()`
- `ParseResult` — Parsed output with structured fields, quality issues, raw reference
- `ParserRegistry` — Registry mapping `source_type` to parser; `create_connector()`
- Built-in parsers: `JSONParser`, `SyslogParser`, `CEFParser`, `LEEFParser`

### Normalization

- `Normalizer` — Maps parsed fields to canonical `AlertEvent` schema (ECS/OCSF-inspired)
- `NormalizedEvent` — Result containing alert event, quality issues, unmapped fields
- `FIELD_MAP` — Extensible dict mapping ECS field names to `AlertEvent` fields
- `map_ecs_field()` — Look up an AlertEvent field for an ECS name

### Data Quality Tracking

- `DataQualityTracker` — Records quality issues and source reliability
- `QualityIssue` — Single issue with type, field, message, severity
- `QualityIssueType` — INVALID_TIMESTAMP, MISSING_FIELD, PARSING_ERROR,
  UNKNOWN_EVENT_TYPE, DUPLICATE_EVENT, UNTRUSTED_INPUT, MALFORMED_INPUT,
  SOURCE_UNRELIABLE
- `QualityReport` — Aggregated report with validity ratio and issue counts
- `SourceReliability` — TRUSTED, RELIABLE, UNRELIABLE, UNKNOWN

### Privacy Protection

- `PrivacyScope` — LOCAL, EXTERNAL_MODEL, TEST_DATA, REAL_COMPANY_DATA
- `PrivacyPolicy` — Configurable policy for pseudonymization and redaction
- `Predefined policies`: `LOCAL_PROCESSING_POLICY`, `EXTERNAL_MODEL_POLICY`,
  `TEST_DATA_POLICY`, `REAL_COMPANY_DATA_POLICY`
- `KeyedHMACPseudonymizer` — Deterministic HMAC-based pseudonymization
- `SanitizedContextBuilder` — Builds LLM-safe context from raw events
- `SanitizedContext` — Sanitized output safe for LLM consumption
- `PrivacyPatternSet` — Configurable regex patterns for sensitive data detection

### Pipeline

- `ProcessingPipeline` — End-to-end pipeline: parse → normalize → quality → privacy
- `process()` — Process a single `RawEvent` → `(AlertEvent, SanitizedContextBuilder)`
- `process_batch()` — Process multiple events into a combined sanitized context

---

## Detection Layer (`autonomous_soc.detection`)

The detection layer evaluates normalized alerts through rule-based detectors and optional
ML anomaly detectors, producing `Signal` objects. The LLM never replaces detection rules.

### Engine

- `DetectionEngine` — Orchestrates rule-based and ML detection; `detect(alert)` returns
  `list[Signal]`
- `build_default_detection_engine()` — Builds an engine with all default rules
  (auth, endpoint, network, database, cloud)

### Rules

- `DetectionRule` — Base rule with versioning, severity, confidence, MITRE mapping,
  thresholds, and recommended actions
- `RuleEngine` — Evaluates multiple rules against alerts; `evaluate(alert)` returns
  `list[Signal]`
- `RuleSeverity` — INFO, LOW, MEDIUM, HIGH, CRITICAL
- `RuleType` — SIGMA, WAZUH, CUSTOM, THRESHOLD, CORRELATION

### Rule Types

- `CustomPythonRule` — Python callable-based detection
- `ThresholdRule` — Count/time-window threshold detection
- `SigmaRule` — Sigma-format detection rules
- `WazuhRule` — Wazuh rule and alert metadata support

### MITRE ATT&CK Mapping

- `MitreMapper` — Maps detections to ATT&CK techniques/tactics
- `ATTACKTechnique` — ATT&CK technique knowledge base entry
- `ATTACKMapping` — Detection-to-ATT&CK mapping result
- `ATTACK_KNOWLEDGE_BASE` — Built-in technique database
- `TACTIC_IDS` — ATT&CK tactic ID mappings

### ML Anomaly Detection (Optional)

- `MLDetectorInterface` — Protocol for ML detectors
- `MLModelType` — ISOLATION_FOREST, LOCAL_OUTLIER_FACTOR, ONE_CLASS_SVM, DBSCAN,
  RANDOM_FOREST, XGBOOST
- `BaseMLDetector` — Base ML detector with train/detect
- `IsolationForestDetector` — Isolation Forest anomaly detection
- `LocalOutlierFactorDetector` — LOF anomaly detection
- `OneClassSVMDetector` — One-Class SVM anomaly detection
- `DBSCANDetector` — DBSCAN density-based anomaly detection
- `RandomForestDetector` — Supervised Random Forest (requires labeled data)
- `XGBoostDetector` — Supervised XGBoost (requires labeled data + xgboost)
- `FeatureVector` — Feature vector extracted from alerts

---

## Correlation Layer (`autonomous_soc.correlation`)

The correlation layer evaluates normalized alerts and groups them into incident
candidates using multiple correlation strategies. The LLM never replaces correlation
logic — all correlation is deterministic Python.

### Engine

- `CorrelationEngine` — Orchestrates correlation strategies, grouping, deduplication,
  and attack sequence detection; `correlate(alerts, signals)` returns
  `list[IncidentCandidate]`

### Correlation Strategies (Ports)

- `CorrelationStrategy` — Protocol for correlation strategies
- `TimeWindowStrategy` — Events within a configurable time window
- `SharedUserStrategy` — Events sharing the same username
- `SharedHostStrategy` — Events sharing the same hostname
- `SharedSourceIpStrategy` — Events sharing the same source IP
- `SharedDestinationIpStrategy` — Events sharing the same destination IP
- `SharedSessionStrategy` — Events sharing the same session ID
- `ProcessRelationshipStrategy` — Parent-child process relationships
- `AuthSequenceStrategy` — Authentication sequences (failed → success)
- `RelatedEventIdStrategy` — Events referencing each other by event ID
- `AssetRelationshipStrategy` — Events sharing asset group, domain, VPC
- `RuleRelationshipStrategy` — Events triggered by the same detection rule

### Grouping & Deduplication

- `GroupingEngine` — Groups related events into incident candidates using connected
  components analysis on the relationship graph
- `Deduplicator` — Deduplicates candidates; only exact duplicate event sets are merged.
  Distinct security events are never suppressed
- `SuppressionRule` — Rule definition for event suppression

### Incident Candidate Model

- `IncidentCandidate` — Candidate incident with correlated events, evidence, and
  recommended investigation steps. Carries `candidate_id`, `title`, `severity`,
  `confidence`, `correlated_events`, `signal_ids`, `users`, `hosts`, `source_ips`,
  `destination_ips`, `mitre_techniques`, `attack_sequences`, and full provenance
- `CorrelatedEvent` — Original event preserved within a candidate with stable IDs,
  source references, and correlation reasons
- `AttackSequenceStep` — A single step within a detected attack sequence
- `IncidentCandidateStatus` — NEW, CORRELATING, READY_FOR_REVIEW, IN_REVIEW,
  PROMOTED, DISMISSED, MERGED
- `CorrelationReason` — SAME_USER, SAME_HOST, SAME_SOURCE_IP, SAME_DESTINATION_IP,
  SAME_SESSION, PROCESS_RELATIONSHIP, TIME_WINDOW, AUTH_SEQUENCE, ASSET_RELATIONSHIP,
  RULE_RELATIONSHIP, RELATED_EVENT_ID, ATTACK_SEQUENCE

### Attack Sequence Detection

- `AttackSequenceDetector` — Detects multi-stage attack sequences:
  1. Repeated failed authentication (T1110.001/T1110.002/T1110.003)
  2. Successful authentication (T1078)
  3. Privileged access (T1078/T1087)
  4. Suspicious process execution (T1059/T1059.001/T1027)
  5. Network connection (T1071)
  6. Sensitive database access (T1530)

---

## Tier 1 Triage Layer (`autonomous_soc.triage`)

The triage layer is the first operational decision-making layer of the Autonomous SOC.
It evaluates alerts and produces structured triage decisions with full evidence
traceability. The LLM never replaces triage logic — all triage is deterministic Python.

### Alert Validation

- `AlertValidator` — Validates alerts against evidence; produces `ValidationDetail`
  with result (TP/FP/Inconclusive/NeedsInvestigation), confidence, and reasoning
- `AlertValidationResult` — TRUE_POSITIVE, FALSE_POSITIVE, INCONCLUSIVE,
  NEEDS_INVESTIGATION

### Benchmark Evaluation

- `BenchmarkLabeler` — Applies ground-truth benchmark labels for offline evaluation
  (TP/FP/TN/FN); TN and FN require ground-truth knowledge, not inference from alert
  absence
- `BenchmarkLabel` — TRUE_POSITIVE, FALSE_POSITIVE, TRUE_NEGATIVE, FALSE_NEGATIVE

### False-Pattern Detection

- `FPMatcher` — Matches alerts against known false-positive patterns (service accounts,
  scheduled tasks, Windows update, legitimate DNS, etc.)
- `FPMatch` — Pattern match result with confidence and matched field/value

### Severity & Priority Assessment

- `SeverityAssessor` — Computes severity and priority from weighted factors:
  asset criticality, account privilege, business impact, evidence confidence,
  threat context, incident scope
- `SeverityLevel` — CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
- `PriorityLevel` — P1_CRITICAL, P2_HIGH, P3_MEDIUM, P4_LOW, P5_INFO
- `SeverityAssessment` — Detailed assessment with per-factor scores and rationale

### Escalation Decision

- `EscalationEngine` — Decides Tier 1 disposition: close-FP / mark-inconclusive /
  continue-investigation / escalate-to-Tier2 / recommend-immediate-response
- `EscalationDecision` — Escalation decision with reason, evidence IDs, suggested
  actions, and deadline
- `Tier1Outcome` — CLOSE_FALSE_POSITIVE, MARK_INCONCLUSIVE,
  CONTINUE_INVESTIGATION, ESCALATE_TO_TIER2, RECOMMEND_IMMEDIATE_RESPONSE

### Triage Engine

- `TriageEngine` — Main orchestrator; `triage(alert, ...)` returns `TriageResult`
- `TriageResult` — Complete triage result with validation, severity assessment,
  escalation decision, outcome, evidence IDs, and recommended next steps
- `ValidationDetail` — Validation result with confidence, reasoning, evidence IDs,
  matched FP patterns, missing evidence
- `EvidenceRef` — Evidence reference with source, description, relevance score

---

## Tier 2 Investigation Layer (`autonomous_soc.investigation`)

The investigation layer performs deeper investigation of incidents escalated from
Tier 1. It correlates evidence across sources, reconstructs timelines, maps behaviors
to MITRE ATT&CK, and produces structured investigation reports. The LLM never replaces
investigation logic — all investigation is deterministic Python.

### Investigation Engine

- `InvestigationEngine` — Main orchestrator; `investigate(alerts, signals, ...)`
  returns `InvestigationResult`
- `InvestigationResult` — Complete investigation result with findings, evidence,
  timeline, threat intel matches, MITRE mappings, scope/impact assessment, conclusion,
  and remediation recommendations

### Investigation Evidence

- `EvidenceCollector` — Collects evidence from alerts and signals with evidence-to-finding
  linking
- `InvestigationEvidence` — Evidence item with source connector, source type, timestamp,
  relevant fields, relevance reason, confidence, related entities, and raw event ref

### Timeline Reconstruction

- `TimelineReconstructor` — Reconstructs chronological incident timelines from alerts
  and events with entity extraction and significance scoring
- `TimelineEntry` — Timeline entry with timestamp, source connector, event type,
  description, entities, and significance

### Threat Intelligence

- `ThreatIntelEngine` — Manages threat intel lookups across local IOC database,
  MISP integration, and OpenCTI integration (optional, graceful degradation)
- `ThreatIntelIOC` — IOC indicator with type, value, source, confidence, tags
- `LocalThreatIntelDatabase` — Local IOC database for offline lookups
- `MISPIntegration` — MISP platform integration (optional)
- `OpenCTIIntegration` — OpenCTI platform integration (optional)

### MITRE ATT&CK Mapping

- `MitreMapper` — Maps observed behaviors to ATT&CK techniques with Python validation
  (technique ID must exist in KB, evidence must support mapping)
- `MitreAttackKnowledgeBase` — Bundled ATT&CK knowledge base (70+ techniques)
- `MitreTechniqueMapping` — Technique mapping with technique ID, name, tactic,
  confidence, evidence IDs, and validation status

### Investigation Report

- `InvestigationReport` — Generates structured investigation reports with all sections
  (summary, timeline, evidence, intel, MITRE mapping, scope/impact, recommendations)
- Supports Markdown output via `to_markdown()`

---

## Domain models (`core.models`)

Versioned, provenance-carrying pydantic models:
- `RawEvent`, `AlertEvent`, `Signal`, `Incident`, `EvidenceBundle`, `AgentFinding`,
  `ProposedAction`, `ApprovalDecision`, `ActionResult`, `Report`, `Feedback`.

Each carries `schema_version` and `provenance`.

---

## CLI (`cli` / `app`)

Planned commands (implemented in Phase 0+):
- `soc health`
- `soc ingest --source <dataset|stream|range> ...`
- `soc detect --replay`
- `soc triage`
- `soc investigate --incident <id>`
- `soc approve --action <id>`
- `soc report --incident <id> --format md|json`
- `soc eval`

---

## HTTP API (optional, Phase 11)

Thin surface for approvals and incident status; delegates to services. No business logic
in the API layer.
