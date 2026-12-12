# MODULES — Autonomous SOC Platform

> Companion to `ARCHITECTURE.md` / `PIPELINE.md`. Maps every module to the required
> architecture layers (L1–L19) and operational tiers (Tier 1 triage, Tier 2 investigation,
> Controlled response). **Status: PROPOSED — no code exists yet.**

Legend: **Phase** refers to `IMPLEMENTATION_ROADMAP.md`. "Depends on" lists ports, not
adapters (dependency inversion).

---

## 1. Module × layer map

| # | Module | Layer(s) | Tier | Phase |
|---|---|---|---|---|
| 1 | `core.contracts` | All (ports) | 1, 2, R | 0 |
| 2 | `core.models` | All (entities) | 1, 2, R | 0 |
| 3 | `core.config` | Platform | 1, 2, R | 0 |
| 4 | `core.schema` / `core.errors` / `core.telemetry` / `core.clock` | Platform | 1, 2, R | 0 |
| 5 | `persistence` | Platform | 1, 2, R | 0–1 |
| 6 | `runtime` (bus, scheduler, workers, health) | Platform | 1, 2, R | 0–1 |
| 7 | `cli` / `app` (composition root) | Platform | 1, 2, R | 0 |
| 8 | `ingestion` | L1 Ingestion | 1, 2 | 1 |
| 9 | `range_bridge` | L2 Connector & Integration | 1, 2 | 11 |
| 10 | `processing` (parsers/normalize/dedup) | L3 Event Processing | 1 | 1–2 |
| 11 | `privacy` (redaction, privacy store) | L4 Privacy & Data Protection | 1, 2 | 2 |
| 12 | `detection` | L5 Detection Engine | 1 | 3 |
| 13 | `triage` | L6 Alert Triage Engine | 1 | 4 |
| 14 | `correlation` | L7 Correlation Engine | 2 | 5 |
| 15 | `investigation` | L8 Incident Investigation Engine | 2 | 5 |
| 16 | `intel` | L9 Threat Intelligence Engine | 1, 2 | 6 |
| 17 | `mitre` | L10 MITRE ATT&CK Mapping | 2 | 6 |
| 18 | `knowledge_graph` | L11 Security Knowledge Graph | 2 | 6 |
| 19 | `evidence` | L12 Evidence Management | 1, 2 | 7 |
| 20 | `agents` + `llm` | L13 Agent / L14 Orchestration | 1, 2 | 7 |
| 21 | `decision` (policy) | L15 Decision & Policy Engine | R | 8 |
| 22 | `response` (playbook actions) | L16 Response & Playbook Engine | R | 8 |
| 23 | `reporting` | L17 Incident Reporting | 1, 2 | 9 |
| 24 | `feedback` | L18 Analyst Feedback | 1, 2 | 10 |
| 25 | `evaluation` | L19 Evaluation & Monitoring | 1, 2 | 10 |
| 26 | `api` (optional approvals/status surface) | L15/L17 | R | 11 |

---

## 2. Module definitions

### 2.1 Platform (cross-cutting)

**`core.contracts`** — `Protocol`/`ABC` interfaces for every port (`EventSource`, `Parser`,
`Normalizer`, `Enricher`, `Deduplicator`, `Detector`, `Correlator`, `ThreatIntelProvider`,
`MitreMapper`, `EvidenceSelector`, `LLMProvider`, `AgentRole`, `Tool`, `ResponseAction`,
`ApprovalPolicy`, `Reporter`, `FeedbackStore`, `RangeAdapter`, `EventBus`, `Repository`).
No logic; typing/pydantic only. Depends on `core.models`. Phase 0.

**`core.models`** — `RawEvent`, `AlertEvent`, `Signal`, `Incident`, `EvidenceBundle`,
`AgentFinding`, `ProposedAction`, `ApprovalDecision`, `ActionResult`, `Report`, `Feedback`,
all with `schema_version` + `provenance`. Phase 0.

**`core.config`** — layered loader (`default → profile → env → CLI`), `${env:}`/`${file:}`
secret refs, fail-fast on missing secrets, typed subsystem configs, no hardcoded
endpoints/models/keys. Phase 0.

**`core.schema` / `core.errors` / `core.telemetry` / `core.clock`** — JSON Schema
validation, domain exceptions, structured audit logging, injectable clock
(`FixedClock` for deterministic tests). Phase 0.

**`persistence`** — repositories + SQLite default + file blob store + migrations for all
entities; checkpoint store; audit log. Depends on `core.contracts`/`core.models`. Phase 0–1.

**`runtime`** — in-proc `EventBus` (optional broker adapter), scheduler, worker loop
binding pipeline stages, health/readiness, graceful shutdown, degraded-mode flags. Phase 0–1.

**`cli` / `app`** — `soc` CLI (`run`, `ingest`, `replay`, `triage`, `investigate`,
`approve`, `report`, `eval`, `health`) and composition root where concrete adapters are
wired. Phase 0 (skeleton), grows each phase.

---

### 2.2 Tier 1 — Alert Triage (capability A)

**`ingestion` (L1)** — receive/monitor alerts from static JSON datasets + live streams
(syslog/webhook/file-tail/optional kafka) + Cyber Range export; checkpoint + resume;
immutable raw store keyed by content hash. Implements `EventSource`. Phase 1.

**`processing` (L3)** — `parsers/` (json/syslog/cef/leef...), `normalize/` (canonical
`AlertEvent` + ECS-subset mapping), `dedup/` (malformed/duplicated/repeated detection via
fingerprint + window). Composes in `pipeline.py`. Implements `Parser`, `Normalizer`,
`Deduplicator`. Phase 1–2.

**`privacy` (L4)** — field-level redaction of PII/secrets/credentials; privacy-preserving
store + access audit; enforces redaction before any downstream use (incl. LLM). Phase 2.

**`detection` (L5)** — deterministic rule engine + YAML rule packs + Sigma adapter +
threshold detectors; ML anomaly detectors (optional, phase 4); categorize alerts; initial
severity/priority; informational vs actionable discrimination; suspicious authentication;
suspicious process/network. Implements `Detector`. Phase 3 (+ML in 4).

**`triage` (L6)** — Tier 1 engine: initial evidence collection; known false-positive
patterns; escalate suspicious/insufficient cases to Tier 2; maintain alert/incident
status; produce initial triage report. Phase 4.

---

### 2.3 Tier 2 — Incident Investigation (capability B)

**`correlation` (L7)** — cross-asset/source correlation, timeline reconstruction, lateral
movement, privilege escalation, related IOC identification; entity/time/graph grouping;
incident builder + lifecycle state. Implements `Correlator`. Phase 5.

**`investigation` (L8)** — investigate users/hosts/IPs/processes/files; DB & cloud
activity; compromised accounts/endpoints; suspicious network communication; scope &
business impact; missing/contradictory evidence; containment & remediation recommendations;
reassess on new evidence; complete investigation report. Phase 5.

**`intel` (L9)** — IOC enrichment: local STIX/CSV bundles + TTL cache + optional MISP/
remote providers; scoring/decay; never blocks processing on remote unavailability.
Implements `ThreatIntelProvider`. Phase 6.

**`mitre` (L10)** — bundled ATT&CK knowledge-base snapshot; map behaviors to techniques/
tactics with source + confidence; coverage report. Implements `MitreMapper`. Phase 6.

**`knowledge_graph` (L11)** — entities + relationships (user, host, IP, process, file)
supporting correlation/investigation. Phase 6.

---

### 2.4 Evidence + Agent (L12–L14)

**`evidence` (L12)** — deterministic evidence selection + relevance scoring + diversity
caps; redaction; token budget; `EvidenceBundle` builder with stable cited IDs;
timeline/entity-graph summaries. Implements `EvidenceSelector`. Phase 7.

**`agents` + `llm` (L13/L14)** — configurable LLM roles (Tier 1 triage, Tier 2
investigator, correlation explainer, report writer); LLM gateway/router mapping role →
provider alias → model alias from config; local + remote OpenAI-compatible adapters;
guardrails (citations required, no raw logs, token budget, circuit breaker, ungrounded
rejection); audit per call. Implements `LLMProvider`, `AgentRole`, `Tool`. Phase 7.

---

### 2.5 Controlled Response (capability C)

**`decision` (L15)** — YAML policy engine: allow / require-human / deny based on severity,
blast radius, grounding, target criticality; human approval queue; dry-run default.
Implements `ApprovalPolicy`. Phase 8.

**`response` (L16)** — playbook-gated action specs: IP blocking, account disabling,
credential rotation, session revocation, endpoint isolation, process termination, firewall
rules, file quarantine, network policy; executor with dry-run, idempotency keys, rollback
hooks, full audit; adapters (dry-run first; firewall/EDR/IAM/ticketing optional).
Implements `ResponseAction`. Phase 8.

---

### 2.6 Reporting, Feedback, Evaluation (L17–L19)

**`reporting` (L17)** — triage + investigation reports built from evidence (not free
text); Jinja templates; exporters md/json (pdf/stix later). Implements `Reporter`. Phase 9.

**`feedback` (L18)** — analyst verdicts/corrections (TP/FP/FN, severity adjust, comments);
SQLite store. Implements `FeedbackStore`. Phase 10.

**`evaluation` (L19)** — precision/recall/F1, FP rate, time-to-triage, grounding rate,
token/cost usage, drift detection, advisory rule-tuning proposals (never auto-applied).
Phase 10.

**`api` (optional)** — minimal HTTP for approvals/incident status/health; delegates to
services; no business logic. Phase 11.

---

### 2.7 Cyber Range integration (L2)

**`range_bridge` (L2)** — isolates all range coupling behind `RangeAdapter`; version
negotiation; HTTP JSON client (timeouts/retries/version check); static dataset import +
replay; contracts under `range_bridge/contracts/`; ground truth kept separate from live
detection/LLM. Phase 11.

---

## 3. Dependency direction

```
cli/app (composition root)
  └─ runtime / api
        └─ capability modules (ingestion, range_bridge, processing, privacy, detection,
            triage, correlation, investigation, intel, mitre, knowledge_graph, evidence,
            agents/llm, decision, response, reporting, feedback, evaluation)
              └─ core.contracts + core.models
                    └─ stdlib + pydantic

adapters (persistence/sqlite, llm/providers, ingestion/stream, response/adapters,
intel/providers)
  implement ports; import only core + stdlib + optional libs; NEVER other capability modules.
```

Forbidden: capability module importing another module's concrete adapter; core importing
adapters; global config reads or network I/O at import time.

---

## 4. Per-module Definition of Done

Done = port(s) + typed models + default adapter + test double + unit + contract tests +
config entries (no hardcoding) + audit/telemetry hooks + deterministic behavior verified
+ no raw-log path to an LLM (where relevant) + this file updated.
