# PIPELINE — Autonomous SOC Platform

> **This file is the central description of the entire project.**
>
> It describes the complete end-to-end workflow and is updated as each module is
> implemented. Nothing in this file describes completed functionality; all behavior is
> planned until the corresponding source code and tests exist.

---

## Complete workflow

```mermaid
flowchart TB

  subgraph SOURCES["Data Sources"]
    STATIC["Static JSON dataset"]
    STREAM["Live stream<br/>(syslog / webhook / file tail / kafka)"]
    RANGE["Cyber Range export<br/>(versioned contract)"]
  end

  subgraph PIPELINE["Autonomous SOC Pipeline"]

    INGEST["Ingestion<br/>L1, L2<br/>Python"]
    PARSE["Parsing<br/>L3<br/>Python"]
    NORM["Normalization<br/>L3<br/>Python"]
    PRIV["Privacy Protection<br/>L4<br/>Python"]
    ENRICH["Enrichment<br/>L3/L5<br/>Python"]
    DEDUP["Deduplication<br/>L3<br/>Python"]
    DETECT["Detection<br/>L5<br/>Python + optional ML"]
    CORR["Correlation<br/>L7<br/>Python"]
    TIER1["Alert Triage<br/>L6<br/>Python + advisory LLM"]
    TIER2["Tier 2 Investigation<br/>L8<br/>Python + advisory LLM"]
    EVID["Evidence Validation<br/>L12<br/>Python"]
    LLM["LLM Reasoning<br/>L13, L14<br/>LLM (bounded evidence only)"]
    DECIDE["Decision Engine<br/>L15<br/>Python policy + human approval"]
    APPROVE["Response Approval<br/>L15<br/>Human / policy gate"]
    EXEC["Response Execution<br/>L16<br/>Python playbooks + integrations"]
    REPORT["Incident Reporting<br/>L17<br/>Python"]
    FEEDBACK["Feedback & Evaluation<br/>L18, L19<br/>Python + analyst"]

    INGEST --> PARSE --> NORM --> PRIV --> ENRICH --> DEDUP --> DETECT --> CORR --> TIER1 --> TIER2 --> EVID --> LLM --> DECIDE --> APPROVE --> EXEC --> REPORT --> FEEDBACK
  end

  STATIC --> INGEST
  STREAM --> INGEST
  RANGE --> INGEST

  TIER1 -.->|escalate| TIER2
  DECIDE -.-> APPROVE
  APPROVE -.->|human gate| DECIDE

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef ml fill:#553c9a,stroke:#b794f4,color:#fff
  classDef llm fill:#7c3aed,stroke:#a78bfa,color:#fff
  classDef human fill:#22543d,stroke:#68d391,color:#fff
  class INGEST,PARSE,NORM,PRIV,ENRICH,DEDUP,CORR,EVID,DECIDE,EXEC,REPORT,FEEDBACK python
  class DETECT ml
  class LLM llm
  class APPROVE human
```

> Placeholder diagram. Replaced with the implemented pipeline as modules are built.

---

## Operation ownership by stage

| # | Stage | Layer | Owner | Details |
|---|---|---|---|---|
| 1 | Data Sources | L1/L2 | External / Cyber Range | Static JSON datasets, live streams (syslog/webhook/file-tail/kafka), Cyber Range export |
| 2 | Ingestion | L1, L2 | **Python** | Intake, monitoring, source adapters, checkpointing, immutable raw store |
| 3 | Parsing | L3 | **Python** | Per-source format parsing (JSON, syslog, CEF, LEEF, …) |
| 4 | Normalization | L3 | **Python** | Canonical `AlertEvent` schema (ECS-compatible subset) |
| 5 | Privacy Protection | L4 | **Python** | PII/secret/credential redaction; privacy-preserving store + audit |
| 6 | Enrichment | L3/L5 | **Python** | Asset, user, host, IP context from local inventory |
| 7 | Deduplication | L3 | **Python** | Malformed, duplicated, repeated alert detection (fingerprint + window) |
| 8 | Detection | L5 | **Python + optional ML** | Categorize, severity/priority, informational vs actionable, suspicious auth/process/network; optional ML anomaly |
| 9 | Correlation | L7 | **Python** | Cross-asset/source correlation, timeline reconstruction, IOC identification |
| 10 | Alert Triage | L6 | **Python + advisory LLM** | Initial evidence, FP patterns, escalate to Tier 2, status, triage report |
| 11 | Tier 2 Investigation | L8 | **Python + advisory LLM** | Investigate users/hosts/IPs/processes/files, DB/cloud, scope/impact, gaps, remediation, reassess |
| 12 | Evidence Validation | L12 | **Python** | Evidence selection, context-size limits, redaction, bounded cited bundle |
| 13 | LLM Reasoning | L13, L14 | **LLM** (local/remote) | Configurable roles over EvidenceBundle only; never raw logs |
| 14 | Decision Engine | L15 | **Python** | Policy engine: allow / require-human / deny |
| 15 | Response Approval | L15 | **Human** (or auto per policy) | Approval gate; dry-run default |
| 16 | Response Execution | L16 | **Python** | Playbook-gated integrations: IP block, account disable, credential rotation, session revocation, endpoint isolation, process termination, firewall rule, file quarantine, network policy |
| 17 | Incident Reporting | L17 | **Python** | Triage + investigation reports from evidence; exporters |
| 18 | Feedback & Evaluation | L18, L19 | **Python + analyst** | Analyst verdicts, metrics, drift, rule-tuning proposals |

---

## Processing Architecture — Implemented Modules

The processing layer (`src/autonomous_soc/processing/`) converts raw events from any
source into normalized, quality-tracked, privacy-protected alert events. It consists of
four sub-systems:

### Parsing (`processing/parsing/`)

Source-specific parsers convert raw events into a structured intermediate form.
Supported parsers:

| Parser | Source Type | Handles |
|---|---|---|
| `JSONParser` | `json` | Generic JSON events with common field aliases |
| `SyslogParser` | `syslog` | RFC 3164 / RFC 5424 syslog messages |
| `CEFParser` | `cef` | ArcSight Common Event Format |
| `LEEFParser` | `leef` | Log Event Extended Format |

Parsers are registered in a `ParserRegistry` and selected by `source_type`. Each parser
returns a `ParseResult` containing structured fields, quality issues, and a raw reference
for provenance. Raw events that cannot be parsed are quarantined with quality issues,
never silently dropped.

### Normalization (`processing/normalization/`)

The `Normalizer` maps parsed fields to the canonical `AlertEvent` schema using an
extensible field map inspired by ECS/OCSF. The mapping covers:

- Event core: ID, timestamp, category, action, severity, outcome
- Network: source/destination IP, ports, protocol
- Identity: username, hostname
- Process: name, command line
- File: path
- Authentication and network status

Missing values are never invented — absent fields remain `None`. Custom field mappings
can be added at runtime via `add_field_mapping()`.

### Data Quality Tracking (`processing/quality/`)

The `DataQualityTracker` records quality issues per event:

- **Invalid timestamps**: unparseable or missing timestamps
- **Missing fields**: absent required fields
- **Parsing errors**: parser exceptions or unrecognized formats
- **Unknown event types**: categories that don't match known enums
- **Duplicate events**: repeated `event_id` values
- **Untrusted/malformed input**: non-JSON payloads, undecodable bytes
- **Source reliability**: computed per source type from valid/invalid event ratios
  (trusted ≥95%, reliable ≥80%, unreliable <80%)

### Privacy Protection (`processing/privacy/`)

The `SanitizedContextBuilder` builds LLM-safe context from raw events using configurable
privacy policies:

| Policy | Scope | IPs | Usernames | Passwords | API Keys |
|---|---|---|---|---|---|
| `local_processing` | local | visible | visible | visible | visible |
| `external_model` | external_model | pseudonymized | pseudonymized | blocked | blocked |
| `test_data` | test_data | visible | visible | visible | visible |
| `real_company_data` | real_company_data | pseudonymized | pseudonymized | blocked | blocked |

Pseudonymization uses keyed HMAC (`HMAC-SHA256`) with the scope included in the input,
ensuring the same original value produces the same pseudonym within a scope but different
pseudonyms across scopes. The reversible mapping is stored separately and never included
in LLM context. Credentials, API keys, and passwords are never sent to an LLM.

---

## Detection Engine (L5) — Implemented Modules

The detection engine (`src/autonomous_soc/detection/`) evaluates normalized alerts
through rule-based detectors and optional ML anomaly detectors, producing `Signal`
objects with full provenance. The LLM never replaces detection rules.

### Rule-Based Detection

Rules carry versioning, severity, confidence, MITRE ATT&CK references, and configurable
thresholds. Supported rule types:

| Rule Type | Description |
|---|---|
| `custom` | Python callable-based detection rules |
| `sigma` | Sigma-format detection rules |
| `wazuh` | Wazuh rule and alert metadata support |
| `threshold` | Count/time-window threshold rules |
| `correlation` | Multi-event correlation rules |

Every detection signal contains:
- **Detection ID** — unique signal identifier
- **Source event IDs** — alert IDs that triggered the detection
- **Rule/model identifier** — which detector fired
- **Detection timestamp** — when the detection occurred
- **Severity** — info/low/medium/high/critical
- **Confidence** — 0.0 to 1.0 confidence score
- **Explanation** — human-readable detection rationale
- **Supporting evidence** — relevant event fields and context
- **Recommended next investigation steps** — actionable follow-up items

### Detection Categories

| Category | Rules | MITRE Techniques |
|---|---|---|
| **Authentication** | Repeated failed logins, successful login after failures, password spraying, multiple accounts from one source, unusual location/time, privileged account anomalies | T1110.001, T1110.002, T1078, T1087 |
| **Endpoint** | Suspicious process creation, suspicious command-line, privilege changes, suspicious PowerShell, unusual file access, service creation | T1059, T1059.001, T1027, T1204, T1566.001, T1543.003 |
| **Network** | Port scanning, suspicious DNS, unexpected outbound, suspicious destinations, traffic volume, firewall violations | T1046, T1071.004, T1071, T1041, T1020 |
| **Database** | Auth failures, admin queries, unusual access patterns, bulk data access | T1110.003, T1071, T1059, T1087, T1530 |
| **Cloud** | IAM changes, privilege escalation, resource exposure, suspicious API activity | T1078, T1098, T1548, T1071, T1530 |

### ML Anomaly Detection (Optional)

ML detectors are optional and disabled by default. Supported algorithms:

| Algorithm | Type | Use Case |
|---|---|---|
| Isolation Forest | Unsupervised | General anomaly detection |
| Local Outlier Factor | Unsupervised | Local density-based anomalies |
| One-Class SVM | Unsupervised | Boundary-based anomaly detection |
| DBSCAN | Unsupervised | Density-based clustering anomalies |
| Random Forest | Supervised | Known attack pattern classification |
| XGBoost | Supervised | Known attack pattern classification (if installed) |

Feature extraction and model execution are handled entirely by Python. An anomaly
score **never automatically means an attack** — it is a signal for investigation.
Supervised models (Random Forest, XGBoost) require labeled training datasets.

### MITRE ATT&CK Mapping

All detections can be mapped to MITRE ATT&CK techniques and tactics using the built-in
knowledge base. Coverage statistics are available for evaluating detection breadth
across the ATT&CK framework.

---

## Correlation Engine (L7) — Implemented Modules

The correlation engine (`src/autonomous_soc/correlation/`) combines events from different
assets (Windows, Linux, Active Directory, REST APIs, databases, cloud services, network
sensors, Wazuh) into incident candidates using multiple correlation strategies:

### Correlation Strategies

| Strategy | Correlates By |
|---|---|
| `TimeWindow` | Events within a configurable time window |
| `SharedUser` | Events sharing the same username |
| `SharedHost` | Events sharing the same hostname |
| `SharedSourceIp` | Events sharing the same source IP |
| `SharedDestinationIp` | Events sharing the same destination IP |
| `SharedSession` | Events sharing the same session ID |
| `ProcessRelationship` | Parent-child process relationships |
| `AuthSequence` | Authentication sequences (failed → success) |
| `RelatedEventId` | Events referencing each other by event ID |
| `AssetRelationship` | Events sharing asset group, domain, VPC |
| `RuleRelationship` | Events triggered by the same detection rule |

### Incident Candidates

The engine produces `IncidentCandidate` objects — not final incidents. Each candidate
preserves all original event references with full provenance:

- **Evidence Management**: All correlated events are stored with their original fields,
  timestamps, and source references. No data is lost during correlation.
- **Deduplication**: Exact duplicate events (same event ID) are detected and suppressed.
  Distinct security events are never suppressed simply because their descriptions are
  similar.
- **Attack Sequence Detection**: Detects multi-stage attack patterns:
  1. Repeated failed authentication
  2. Successful authentication (possible brute force success)
  3. Privileged access (admin/root/sa)
  4. Suspicious process execution
  5. Network connection (C2 or exfiltration)
  6. Sensitive database access
- **MITRE ATT&CK Mapping**: All correlated events are mapped to ATT&CK techniques and
  tactics for coverage reporting.

### Correlation Correlation Factors

Events are grouped into candidates when they share:
- Same user, host, IP address, or session
- Temporal proximity (within configurable time window)
- Parent-child process relationships
- Authentication sequences (failed → successful login)
- Explicit event ID references
- Asset relationships (same domain, VPC, resource group)
- Detection rule relationships (same rule or MITRE technique)

---

## Tier 1 — Alert Triage (capability A) — Implemented

Path: Sources → Ingestion → Parsing → Normalization → Privacy → Enrichment →
Deduplication → Detection → **Alert Triage** → (initial triage report).

The Tier 1 triage engine (`src/autonomous_soc/triage/`) is the first operational
decision-making layer. For every incoming alert, it performs:

### Tier 1 Processing Steps

| Step | Component | Description |
|---|---|---|
| 1. Alert Validation | `AlertValidator` | Validates alert structure and evidence; classifies as TP/FP/Inconclusive/NeedsInvestigation |
| 2. Duplicate Detection | `TriageEngine` | Detects duplicate alerts within a configurable time window |
| 3. FP Pattern Matching | `FPMatcher` | Matches against known false-positive patterns (svc accounts, scheduled tasks, Windows update, etc.) |
| 4. Severity Assessment | `SeverityAssessor` | Scores severity based on asset criticality, account privilege, business impact, evidence confidence, threat context, incident scope |
| 5. Priority Calculation | `SeverityAssessor` | Maps severity to P1-P5 priority levels |
| 6. Escalation Decision | `EscalationEngine` | Decides close-FP / inconclusive / continue-investigate / escalate-to-Tier2 / immediate-response |
| 7. Result Generation | `TriageEngine` | Produces structured `TriageResult` with full evidence traceability |

### Alert Validation Taxonomy

| Result | Meaning |
|---|---|
| **True Positive** | Alert is supported by evidence of the behavior it detects |
| **False Positive** | Alert not supported / benign / incorrect detection |
| **Inconclusive** | Evidence insufficient to decide |
| **Needs Investigation** | Additional analysis required before a verdict |

### Benchmark Evaluation Labels

For offline evaluation, `BenchmarkLabeler` supports ground-truth labels:
- **TP**: Alert generated, malicious activity confirmed
- **FP**: Alert generated, no malicious activity
- **TN**: No alert generated, no malicious activity
- **FN**: No alert generated, malicious activity occurred (requires ground truth)

TN and FN are never inferred from alert absence — they require labeled evaluation data.

### Severity Levels

| Level | Description |
|---|---|
| **Critical** | Score ≥ 0.8 |
| **High** | Score ≥ 0.6 |
| **Medium** | Score ≥ 0.4 |
| **Low** | Score ≥ 0.2 |
| **Informational** | Score < 0.2 |

### Priority Levels

Priority considers more than detection score:
- **Asset criticality** (20% weight)
- **Account privilege** (20% weight)
- **Business impact** (20% weight)
- **Evidence confidence** (15% weight)
- **Threat context** (15% weight)
- **Incident scope** (10% weight)

Priority levels: P1-Critical, P2-High, P3-Medium, P4-Low, P5-Info.
Ongoing activity boosts priority by one level.

### Tier 1 Outcomes

| Outcome | Description |
|---|---|
| **Close False Positive** | Alert validated as FP; closed with explanation |
| **Mark Inconclusive** | Evidence insufficient; flagged for review |
| **Continue Investigation** | Basic investigation continues at Tier 1 |
| **Escalate to Tier 2** | Escalated to Tier 2 for deeper investigation |
| **Recommend Immediate Response** | Critical/high severity; immediate controlled response recommended |

### Evidence Traceability

Every decision includes supporting evidence IDs:
- `ValidationDetail.evidence_ids` — Evidence supporting validation result
- `SeverityAssessment` — Component scores with rationale
- `EscalationDecision.evidence_ids` — Evidence supporting escalation decision
- `TriageResult.evidence_ids` — All evidence referenced in the triage

LLM: advisory only, over a bounded `EvidenceBundle`; raw logs never reach the LLM.

---

## Tier 2 — Incident Investigation (capability B)

Path: escalated from Tier 1 → Correlation → Tier 2 Investigation → Evidence Validation
→ (optional LLM Reasoning) → Decision Engine → Incident Reporting.

Python operations:
- Correlate events across multiple assets and telemetry sources.
- Reconstruct incident timelines.
- Investigate suspicious users, hosts, IPs, processes, and files.
- Identify possible lateral movement; investigate privilege escalation.
- Investigate suspicious authentication and access patterns.
- Identify potentially compromised accounts and endpoints.
- Investigate suspicious network communication; analyze database and cloud activity.
- Identify related IOCs; map behaviors to MITRE ATT&CK.
- Estimate incident scope and business impact.
- Identify missing and contradictory evidence.
- Recommend containment and remediation.
- Reassess the incident after new evidence arrives.
- Generate a complete investigation report.

LLM: advisory only over validated evidence; never raw logs.

---

## Controlled Response (capability C)

Path: findings → Decision Engine → Response Approval → Response Execution → Incident Reporting.

Supported recommendations (playbook-gated, never unrestricted LLM commands):
- IP blocking
- Account disabling
- Credential rotation
- Session revocation
- Endpoint isolation
- Process termination
- Firewall rule recommendations
- Suspicious file quarantine
- Network policy enforcement

Rules:
- Default mode: dry-run (no side effects).
- Human approval gate unless policy explicitly auto-approves a bounded action class.
- Every action auditable (actor, input IDs, evidence citations, version).
- Idempotency keys prevent duplicate execution; rollback hooks where reversible.

---

## LLM boundary (enforced at Evidence Validation → LLM Reasoning)

- The LLM receives **only** the `EvidenceBundle`: bounded context, redacted, cited.
- Raw logs are structurally blocked from reaching any LLM call.
- Context-size limits enforced deterministically before each call; overflow → deterministic
  summarization with `truncated=true`.
- Roles are data-driven (Tier 1 triage, Tier 2 investigator, correlation explainer,
  report writer) and selected via configuration — local and remote providers through
  aliases; no hardcoded keys/models/endpoints.
- Findings without valid `cited_evidence_ids` are flagged ungrounded and cannot drive
  automatic response.

---

## Determinism guarantees

Stages 1–12, 14–18 are deterministic for a fixed input + configuration + state; replay
yields identical results. Only stage 13 (agent/LLM) is non-deterministic; its output is
advisory, audited, and must cite evidence before influencing response or reports.

---

## Documentation update rule

As each module is implemented, this file is updated to:
- Replace the placeholder diagram with the actual pipeline diagram.
- Mark the stage as implemented with a link to the module and tests.
- Record observed (not planned) behavior and metrics.
