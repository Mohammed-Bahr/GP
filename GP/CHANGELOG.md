# Changelog

## [0.7.0] — 2026-12-11 — Evaluation Framework implementation release

### Added
- `src/autonomous_soc/evaluation/` package with evaluation framework, dataset management,
  and comprehensive metrics
- `tests/test_evaluation.py` — 28 tests for evaluation components (all passing)
- Total test count: 255 tests, all passing

### Evaluation Framework (`src/autonomous_soc/evaluation/`)
- `framework.py` — EvaluationLevel, MetricCategory, MetricResult, EvaluationResult,
  DatasetSample, Dataset, EvaluationConfiguration
- `datasets.py` — DatasetLoader with dataset loading, versioning, and validation
- `metrics.py` — DetectionMetrics, Tier1Metrics, InvestigationMetrics,
  OperationalMetrics, EvaluationEngine

### Evaluation Metrics Coverage
- **Detection**: precision, recall, F1-score, false positive rate, false negative rate,
  detection latency
- **Tier 1 Triage**: triage accuracy, alert prioritization accuracy, false positive
  handling accuracy, escalation accuracy, duplicate suppression accuracy
- **Tier 2 Investigation**: investigation accuracy, scope accuracy, timeline
  reconstruction accuracy, MITRE mapping accuracy, remediation recommendation quality,
  evidence coverage rate
- **Operational**: mean time to detect, mean time to triage, mean time to investigate,
  mean time to respond, human intervention rate, LLM calls per incident, tokens per
  incident, average processing time, model failure rate

## [0.6.0] — 2026-12-11 — LLM Orchestration implementation release

### Added
- `src/autonomous_soc/llm/` package with LLM orchestration, evidence-based reasoning,
  and strict LLM boundary controls
- `tests/test_llm_orchestration.py` — 28 tests for LLM components (all passing)
- Total test count: 227 tests, all passing

### LLM Orchestration (`src/autonomous_soc/llm/`)
- `core/config.py` — Role configuration with provider, endpoint, API key env ref,
  model ID, temperature, top-p, max tokens, timeout, retries, enabled state
- `core/router.py` — Model routing for roles (local vs remote per role)
- `core/providers/base.py` — LLMProvider base class and OpenAI-compatible provider
- `core/prompts.py` — Role definitions and prompt templates (triage, investigator,
  correlation-explainer, threat-analyst, report-writer, judge, remediation)
- `core/chunking.py` — Evidence chunking and context management with hard token budgets
- `core/validator.py` — Structured output validation against JSON Schema
- `core/judge.py` — Judge role for validation of LLM findings against evidence
- `core/orchestrator.py` — Staged reasoning orchestrator (extract → investigate →
  aggregate → evaluate → judge)
- `core/security.py` — Prompt injection detection, API key redaction, no secrets in
  prompts
- `core/audit.py` — Audit logging for all LLM calls

### Dependency upgrades
- `pytest-asyncio` added for async test support

## [0.5.0] — 2026-12-11 — Tier 2 Investigation implementation release

### Added
- `src/autonomous_soc/investigation/` package with investigation engine, evidence
  collection, timeline reconstruction, MITRE ATT&CK mapping, threat intelligence,
  and incident reporting
- `tests/test_investigation.py` — 28 tests for investigation components (all passing)
- Total test count: 227 tests, all passing

### Tier 2 Investigation (`src/autonomous_soc/investigation/`)
- `InvestigationEngine` — Main orchestrator: evidence collection → timeline
  reconstruction → threat intel lookup → MITRE ATT&CK mapping → finding generation
  → scope/impact estimation → conclusion → recommendations
- `InvestigationEvidence` — Evidence items with stable IDs, source connectors,
  relevance reasons, confidence, and support/contradiction links to findings
- `InvestigationFinding` — Findings with finding type, severity, confidence,
  evidence IDs, MITRE techniques, and recommended actions
- `TimelineReconstructor` — Chronological timeline reconstruction with significance
  scoring and entity extraction
- `EvidenceCollector` — Evidence collection from alerts and signals with
  evidence-to-finding linking
- `MitreMapper` — Python-validated MITRE ATT&CK technique mapping (technique ID
  existence and evidence support validation)
- `ThreatIntelEngine` — Local IOC database, MISP integration, OpenCTI integration
  (optional, graceful degradation)
- `InvestigationReport` — Structured report generation with Markdown output
- Attack sequence detection: 6-stage attack chain (failed auth → success → privileged
  access → suspicious process → network connection → sensitive DB access)

## [0.4.0] — 2026-12-11 — Tier 1 Triage implementation release

### Added
- `src/autonomous_soc/triage/` package with alert validation, severity/priority
  assessment, false-positive pattern detection, escalation decisions, and structured
  triage results
- `tests/test_triage.py` — 28 tests for triage components (all passing)
- Total test count: 197 tests, all passing

### Tier 1 Triage (`src/autonomous_soc/triage/`)
- `TriageEngine` — Main orchestrator: validate → enrich → assess severity → escalate →
  produce structured triage result
- `AlertValidator` — Alert validation with TP/FP/Inconclusive/NeedsInvestigation taxonomy
- `BenchmarkLabeler` — Ground-truth benchmark labels (TP/FP/TN/FN) for offline eval
- `SeverityAssessor` — Weighted severity/priority scoring (asset criticality, account
  privilege, business impact, evidence confidence, threat context, incident scope)
- `FPMatcher` — Known false-positive pattern detection (svc accounts, scheduled tasks,
  Windows update, legitimate DNS, etc.)
- `EscalationEngine` — Tier 1 disposition: close-FP / inconclusive / continue-investigate /
  escalate-to-Tier2 / recommend-immediate-response
- `TriageResult` — Complete triage result with full evidence traceability

## [0.3.1] — 2026-12-11 — Correlation engine implementation release

### Added
- `src/autonomous_soc/correlation/` package with correlation engine, grouping,
  deduplication, and attack sequence detection
- `tests/test_correlation.py` — 29 tests for correlation components (all passing)
- Total test count: 169 tests, all passing

### Correlation (`src/autonomous_soc/correlation/`)
- `CorrelationEngine` — Orchestrates 11 correlation strategies, grouping, dedup,
  and attack sequence detection
- `CorrelationStrategy` protocol + 11 implementations:
  TimeWindow, SharedUser, SharedHost, SharedSourceIp, SharedDestinationIp,
  SharedSession, ProcessRelationship, AuthSequence, RelatedEventId,
  AssetRelationship, RuleRelationship
- `GroupingEngine` — Connected components analysis for incident grouping
- `Deduplicator` — Exact duplicate detection; distinct events never suppressed
- `AttackSequenceDetector` — 6-stage attack sequence detection
  (failed auth → success → privileged access → suspicious process → network → DB)
- `IncidentCandidate`, `CorrelatedEvent`, `AttackSequenceStep` — Domain models
  with full provenance preservation
- `MitreMapper` integration for technique/tactic mapping on correlated events

## [0.3.0] — 2026-12-11 — Detection engine implementation release

### Added
- `src/autonomous_soc/detection/` package with rule-based and ML anomaly detection
- `tests/test_detection.py` — 47 tests for detection components (all passing)
- Total test count: 140 tests, all passing

### Detection Engine (`src/autonomous_soc/detection/`)
- `DetectionEngine` — Orchestrator for rule-based + ML detection
- `DetectionRule` / `RuleEngine` — Versioned rules with severity, confidence,
  thresholds, MITRE ATT&CK references, recommended actions
- `CustomPythonRule` — Python callable-based detection rules
- `ThresholdRule` — Count/time-window threshold detection
- `SigmaRule` — Sigma-format detection rules (selection/condition evaluation)
- `WazuhRule` — Wazuh rule support (level, groups, match/regex patterns)
- 27 detection rules across 5 categories:
  - **Authentication** (7): repeated failed logins, success after failures,
    password spraying, multiple accounts from one source, unusual location/time,
    privileged account anomaly
  - **Endpoint** (6): suspicious process creation, command-line, privilege changes,
    suspicious PowerShell, unusual file access, service creation
  - **Network** (6): port scanning, suspicious DNS, unexpected outbound, suspicious
    destinations, traffic volume, firewall violations
  - **Database** (4): auth failures, admin queries, unusual access, bulk data access
  - **Cloud** (4): IAM changes, privilege escalation, resource exposure,
    suspicious API activity
- MITRE ATT&CK mapping with knowledge base (20+ techniques)
- ML anomaly detection (optional): Isolation Forest, Local Outlier Factor,
  One-Class SVM, DBSCAN, Random Forest, XGBoost
- Every signal contains: detection ID, source event IDs, rule/model ID, timestamp,
  severity, confidence, explanation, supporting evidence, recommended steps

## [0.2.1] — 2026-12-11 — Processing layer implementation release

### Added
- `src/autonomous_soc/processing/` package with parsing, normalization, quality,
  privacy, and pipeline modules
- `tests/test_processing.py` — 30 tests for processing components (all passing)
- Total test count: 106 tests, all passing

### Processing (`src/autonomous_soc/processing/`)
- `parsing/` — `SourceParser` protocol, `BaseSourceParser`, `ParserRegistry`,
  `JSONParser`, `SyslogParser`, `CEFParser`, `LEEFParser`
- `normalization/` — `Normalizer` with ECS/OCSF-inspired `FIELD_MAP`,
  `NormalizedEvent`, extensible field mappings
- `quality/` — `DataQualityTracker`, `QualityIssue`, `QualityReport`,
  `SourceReliability`, `QualityIssueType`
- `privacy/` — `PrivacyScope`, `PrivacyPolicy`, `KeyedHMACPseudonymizer`,
  `SanitizedContextBuilder`, `SanitizedContext`, `PrivacyPatternSet`
  - Four policies: `LOCAL_PROCESSING_POLICY`, `EXTERNAL_MODEL_POLICY`,
    `TEST_DATA_POLICY`, `REAL_COMPANY_DATA_POLICY`
  - HMAC-SHA256 pseudonymization with scope separation
  - Configurable redaction patterns for credentials, API keys, tokens, PII
- `pipeline.py` — `ProcessingPipeline` wiring parse → normalize → quality → privacy

### Core model updates (`src/autonomous_soc/core/models.py`)
- `AlertEvent` expanded with unified ECS/OCSF-inspired fields:
  `severity`, `source_ip`, `destination_ip`, `source_port`, `destination_port`,
  `protocol`, `username`, `hostname`, `process_name`, `command_line`, `file_path`,
  `authentication_status`, `network_status`
- `RawEvent.auto-computes `payload_hash` via model validator
- `ConnectorStatus` enum added

### Updated documentation
- `PIPELINE.md` — Processing architecture section with parser/normalizer/quality/privacy details
- `API_REFERENCE.md` — Processing layer API documentation
- `DATA_SCHEMAS.md` — Complete `AlertEvent` field reference table

## [0.2.0] — 2026-12-11 — Foundation implementation release

### Added
- `src/autonomous_soc/` package with 24 modules covering core, ingestion, detection,
  correlation, triage, investigation, threat intelligence, MITRE mapping, knowledge
  graph, evidence, agent, LLM, decision engine, response, playbooks, reporting,
  feedback, evaluation, integrations, and API
- `pyproject.toml` with package configuration and `soc` CLI entry point
- `pytest.ini` test configuration
- `config/default.yaml` and `config/profiles/{offline,hybrid,range}.yaml`
- `config/response/policies.yaml`
- `tests/test_core.py` and `tests/test_connectors.py` (63 tests, all passing)

### Core (`src/autonomous_soc/core/`)
- `models.py` — `RawEvent` with required provenance metadata
  (source_id, source_type, source_name, original_event_id, ingestion_timestamp,
  source_timestamp, raw_event, connector_status), `ConnectorStatus`, `AlertEvent`,
  `Signal`, `Incident`, `EvidenceBundle`, `AgentFinding`, `ProposedAction`,
  `ApprovalDecision`, `ActionResult`, `Feedback`, auto-computed `payload_hash`
- `exceptions.py` — Exception hierarchy (`AutonomousSocError`, `ConfigurationError`,
  `SourceError`, `ProcessingError`, `DetectionError`, `LLMError`, `PolicyError`,
  `ResponseError`, `StorageError`, `HealthError`)
- `health.py` — `HealthCheck` protocol, `HealthStatus`, `HealthRegistry`
- `interfaces.py` — All module ports/Protocols
- `logging.py` — Structured JSON logging via stdlib `logging`
- `config.py` — Layered config loader (defaults → profile → env → CLI),
  `${env:}`/`${file:}` secret references, fail-fast on missing secrets

### Ingestion (`src/autonomous_soc/ingestion/`)
- `base.py` — `EventSourceAdapter` with connect/disconnect/health/events/checkpoint
- `static.py` — Static JSON/JSONL dataset connector
- `webhook.py` — HTTP webhook ingestion (authenticated, private on 127.0.0.1 by default)
- `poll.py` — API polling connector (bearer/api_key/basic auth)
- `tail.py` — File tailing connector (auth.log, syslog, etc.)
- `stream.py` — Live event streaming connector
- `connectors.py` — Connector registry and `create_connector` factory
- `sources/` — 36 source-specific connectors across 8 layers:
  - Enterprise: REST API, Juice Shop, HTTP access logs, API auth, API authz failure,
    application errors
  - Linux: Ubuntu, OpenSSH, auth.log, syslog, auditd, process execution, sudo activity
  - Identity: Active Directory, Samba AD, LDAP, auth events, account changes,
    group membership changes, privilege changes
  - Database: PostgreSQL, MySQL, DB auth failures, DB queries, DB admin operations
  - Windows: Event Log, Sysmon, PowerShell, process creation, network connections,
    file/registry activity, WinRM
  - Cloud: LocalStack, CloudTrail, IAM, S3, cloud API
  - Network: Suricata EVE, Zeek, DNS, HTTP, network flow, firewall, network scanning
  - SIEM: Wazuh, Wazuh webhook
- Every connector provides `generate_synthetic_event()` for testing

### CLI (`soc`)
`validate-config`, `ingest`, `live`, `triage`, `investigate`, `report`, `status`, `test`

## [0.1.0] — 2026-12-11 — Documentation and design release

### Added
- `ARCHITECTURE.md` — system architecture, 19 layers, Tier 1 / Tier 2 / Response mapping,
  LLM evidence boundary, ports and adapters
- `MODULES.md` — module responsibilities, interfaces, dependency plan
- `PIPELINE.md` — central end-to-end pipeline description with placeholder Mermaid diagram
- `CONFIGURATION.md` — configuration, profiles, secret references
- `INTEGRATION_GUIDE.md` — external system and Cyber Range integration
- `API_REFERENCE.md` — interface definitions (no implementation yet)
- `DATA_SCHEMAS.md` — JSON schemas for alerts, incidents, evidence, reports
- `MODELS_AND_ALGORITHMS.md` — domain models and deterministic algorithms
- `SOC_WORKFLOWS.md` — Tier 1, Tier 2, response workflows
- `RESPONSE_PLAYBOOKS.md` — controlled response playbooks
- `TESTING.md` — testing strategy and acceptance criteria
- `SECURITY_REVIEW.md` — security analysis and privacy controls
- `RESEARCH_CONTRIBUTIONS.md` — research contributions and evaluation approach
- `PROJECT_STATUS.md` — implementation status
- `CHANGELOG.md` — this file
- `docs/diagrams/*.md` — 11 Mermaid architecture/diagram files

### Notes
- The repository is not a Git repository.

