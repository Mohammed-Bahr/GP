# ARCHITECTURE — Autonomous SOC Platform

> **Status:** PROPOSED — awaiting approval. No implementation code exists yet. This
> document defines the target architecture, boundaries, data flow, interfaces, and
> dependency plan for an offline-capable, evidence-driven Autonomous SOC system with
> Tier 1 triage, Tier 2 investigation, and controlled response capabilities.

---

## 0. Repository audit (baseline)

`C:\Users\User\Desktop\GP` was inspected before any design work:

| Check | Result |
|---|---|
| Files (incl. hidden) | docs/, ARCHITECTURE.md, MODULES.md, IMPLEMENTATION_ROADMAP.md, docs/diagrams/ |
| App source code | **None** — no modules, functions, entry points, or dependencies exist |
| Git repository | **Not a git repo** |
| Existing working code | **None** — nothing to preserve or migrate |

This is effectively greenfield. All structure below is a proposal; no existing logic is
overwritten.

---

## 1. Operational responsibilities

The agent must satisfy three groups:

**A. Tier 1 SOC — alert triage:** receive/monitor alerts; validate structure + source;
detect malformed/duplicated/repeated alerts; categorize; initial severity/priority;
enrich with asset/user/host/IP/threat-intel context; identify suspicious authentication,
processes, and network activity; distinguish informational vs actionable alerts;
initial evidence collection; known false-positive patterns; escalate suspicious /
insufficient cases to Tier 2; maintain alert/incident status; initial triage report.

**B. Tier 2 SOC — incident investigation:** deeper investigation; cross-asset/source
correlation; timeline reconstruction; investigate users/hosts/IPs/processes/files;
lateral movement; privilege escalation; suspicious authentication/access patterns;
compromised accounts/endpoints; suspicious network communication; database and cloud
activity; related IOCs; MITRE ATT&CK mapping; scope & business impact; missing /
contradictory evidence; containment & remediation recommendations; reassess on new
evidence; complete investigation report.

**C. Controlled response:** IP blocking, account disabling, credential rotation, session
revocation, endpoint isolation, process termination, firewall rules, suspicious file
quarantine, network policy enforcement — **via controlled playbooks and integrations,
never unrestricted LLM commands**.

---

## 2. Architecture requirements & principles

| # | Principle | Consequence |
|---|---|---|
| P1 | Python owns deterministic security logic | Triage, investigation, correlation, detection, policy, evidence selection are pure Python + config, auditable without an LLM. |
| P2 | LLM is bounded reasoning, not a data sink | Only `EvidenceBundle` objects cross the LLM boundary; raw logs are structurally blocked. |
| P3 | Evidence before inference | Every LLM call receives a curated, redacted, token-capped bundle the model must cite. |
| P4 | Ports and adapters | External tools (streams, intel feeds, LLM providers, response targets, Cyber Range) sit behind interfaces. |
| P5 | Configuration over hardcoding | No API keys, model names, endpoints, or credentials in code; layered config + secret references. |
| P6 | Offline-first | SQLite + local files + local LLM work with zero network; remote providers opt-in. |
| P7 | Independently testable modules | Dependency injection, fakes per port, golden fixtures, no hidden globals. |
| P8 | Provenance first-class | Every derived object records parent IDs, module version, timestamps. |
| P9 | Idempotent, versioned contracts | Events, incidents, evidence bundles, range payloads, reports carry `schema_version`. |
| P10 | Fail closed on side effects | Response defaults to dry-run; approval required unless policy explicitly auto-approves. |

---

## 3. Architecture layers (required)

| Layer | Role | Tiers served |
|---|---|---|
| L1 Ingestion | Alert intake & monitoring; static JSON + live streaming; checkpoints + raw store | 1, 2 |
| L2 Connector & Integration | Source adapters, Cyber Range adapter (versioned contract) | 1, 2 |
| L3 Event Processing | Validate structure/source; normalize canonical alert schema; malformed/duplicate/repeat detection | 1 |
| L4 Privacy & Data Protection | Redact PII/secrets; privacy-preserving store + access audit | 1, 2 |
| L5 Detection Engine | Categorize; initial severity/priority; informational vs actionable; suspicious auth/process/network | 1 |
| L6 Alert Triage Engine | Tier 1: initial evidence, FP patterns, escalate, status, triage report | 1 |
| L7 Correlation Engine | Tier 2: cross-asset/source correlation, timelines, lateral movement, priv-esc, IOCs | 2 |
| L8 Incident Investigation Engine | Tier 2: users/hosts/IPs/processes/files, DB/cloud, scope/impact, gaps, remediation, reassess | 2 |
| L9 Threat Intelligence Engine | IOC enrichment (local cache + providers) | 1, 2 |
| L10 MITRE ATT&CK Mapping | Map behaviors to techniques/tactics | 2 |
| L11 Security Knowledge Graph | Entities + relationships (user, host, IP, process, file) | 2 |
| L12 Evidence Management | Deterministic selection + context-size limits; bounded, redacted, cited Evidence Bundle | 1, 2 |
| L13 Autonomous SOC Agent | Configurable LLM roles (Tier 1 triage / Tier 2 investigator) | 1, 2 |
| L14 LLM Orchestration & Model Routing | Provider router (local/remote aliases), guardrails | 1, 2 |
| L15 Decision & Policy Engine | Controlled playbooks + human approval gate | Response |
| L16 Response & Playbook Engine | IP blocking, account disable, credential rotation, session revocation, endpoint isolation, process termination, firewall rules, file quarantine, network policy | Response |
| L17 Incident Reporting | Triage + investigation reports from evidence; exporters md/json/pdf/stix | 1, 2 |
| L18 Analyst Feedback | Verdicts / corrections | 1, 2 |
| L19 Evaluation & Monitoring | Metrics, drift, model/provider evaluation, rule-tuning proposals | 1, 2 |

---

## 4. System context

```mermaid
flowchart LR
  subgraph EXT["External / separate"]
    RANGE["Mini-Enterprise Cyber Range<br/>(separate repo/deployment)"]
    INTEL["Threat Intel feeds<br/>(STIX / MISP / CSV bundles)"]
    LLM_LOCAL["Local LLM runtime<br/>(OpenAI-compatible alias)"]
    LLM_REMOTE["Remote LLM API<br/>(OpenAI-compatible alias)"]
    TARGETS["Response targets<br/>(firewall / EDR / IAM / ticketing)"]
    HUMAN["SOC Analyst<br/>(Tier 1 / Tier 2 / approval)"]
  end

  SOC["Autonomous SOC Platform"]

  RANGE -->|versioned JSON/HTTP (Range Adapter)| SOC
  SOC -->|control / ack (opt-in)| RANGE
  INTEL --> SOC
  SOC <-->|provider aliases (local/remote)| LLM_LOCAL
  SOC <-->|provider aliases (local/remote)| LLM_REMOTE
  SOC -->|approved actions only| TARGETS
  SOC --> HUMAN
  HUMAN --> SOC
```

---

## 5. Layered data flow

Full diagram is at `docs/diagrams/architecture.mmd`; pipeline view at
`docs/diagrams/pipeline.mmd`. Summary:

```
Sources -> Ingestion(L1,L2) -> Processing(L3) -> Privacy(L4) ->
Detection(L5) -> Tier-1 Triage(L6) -> [escalate] ->
Tier-2 Correlation+Investigation(L7,L8,L9,L10,L11) ->
Evidence Management(L12) -> Agent/LLM(L13,L14) ->
Decision & Policy(L15) -> Response Playbooks(L16) ->
Reporting(L17) -> Feedback(L18) -> Evaluation(L19)
```

Invariants:
1. Raw payloads never leave ingestion/privacy except through the evidence selector.
2. Processing is deterministic for fixed input + config + state.
3. Detection produces signals; triage owns Tier-1 disposition; correlation/investigation own Tier-2.
4. Intel/MITRE annotate additively; never mutate scores silently.
5. Agent output is advisory; policy gate is the only path to side effects.
6. Every transition is auditable (actor, input IDs, version).

---

## 6. Core domain model (versioned, provenance-carrying)

- `RawEvent`: raw_id, source_id, ingest_ts, payload_ref, payload_hash (sha256), content_type, schema_version.
- `AlertEvent` (canonical): alert_id, raw_id, source, event_ts, category, action, outcome, host/user/process/network/file fields, enrichment, provenance, dedup_fingerprint.
- `Signal`: signal_id, detector_id, type (deterministic|ml), alert_ids, rule_id, severity, score, confidence, explanation, mitre_techniques, evidence_refs.
- `Incident`: incident_id, title, status, severity, signals, entities, timeline, intel_matches, mitre_techniques, assignee, sla, provenance.
- `EvidenceBundle` (the **only** LLM input): bundle_id, items[] with stable evidence_id, kind, summary, redacted_fields, token_estimate; budget metadata (max_tokens, used_tokens, truncated).
- `AgentFinding`: finding_id, role, provider_alias, model_alias, conclusion, confidence, cited_evidence_ids[], recommended_actions[], token_usage, prompt_version.
- `ProposedAction` / `ApprovalDecision` / `ActionResult`: action_type, target, params, rationale, blast_radius, idempotency_key, dry_run, decision, approver, executed_at, rollback_ref.

---

## 7. Interfaces (ports) — dependency inversion

Ports live in `core.contracts`; adapters implement them; inner layers never import outer adapters.

| Port | Responsibility | Default adapter | Test double |
|---|---|---|---|
| `EventSource` | yield raw events + checkpoints | static JSON / file tail / webhook | in-memory list |
| `Parser` | raw → structured fields | per-format (json/syslog/cef/leef) | fixture parser |
| `Normalizer` | structured → `AlertEvent` | canonical schema mapper | identity |
| `Enricher` | asset/user/host/IP/geo context | local inventory | static maps |
| `Deduplicator` | malformed/dup/repeat detection | SQLite window store | in-memory set |
| `Detector` | `AlertEvent` → `Signal[]` | rules + ML models | scripted detector |
| `Correlator` | signals → incident grouping | entity+time/graph | fixed groups |
| `ThreatIntelProvider` | IOC lookup | local STIX/CSV cache | dict provider |
| `MitreMapper` | behavior → ATT&CK techniques | local ATT&CK KB | static map |
| `EvidenceSelector` | incident → `EvidenceBundle` | weighted selector + caps | fixed bundle |
| `LLMProvider` | completion | local/remote alias adapter | fake LLM |
| `AgentRole` | bundle → `AgentFinding` | role impl | canned finding |
| `Tool` | bounded auditable capability | read-only tools | no-op |
| `ResponseAction` | side-effect contract | dry-run adapter | dry-run |
| `ApprovalPolicy` | allow / require-human / deny | YAML policy | always-require |
| `Reporter` | incident → report doc | md/json exporter | snapshot |
| `FeedbackStore` | verdicts + metrics | SQLite | in-memory |
| `RangeAdapter` | SOC ↔ Cyber Range contract | HTTP/JSON | file fixture |
| `EventBus` | stage handoff | in-proc queue | synchronous |
| `Repository` | persistence | SQLite | in-memory |

Adapter rules: translate provider errors to domain errors; declare `health()` and `capabilities()`; no provider SDK types leak into domain models.

---

## 8. Configuration, secrets, offline operation

- Layered config: `default.yaml` → profile (`offline`/`hybrid`/`range`) → env → CLI.
- Secrets only as references (`${env:VAR}`, `${file:/path}`), resolved at startup; unresolved required secrets fail fast.
- Provider/model/endpoint names are **aliases** in config; nothing hardcoded.
- Offline-first: SQLite + file blob store; bundled STIX/CSV intel + ATT&CK KB snapshot; local LLM adapter; deterministic-only degradation when providers unavailable.

---

## 9. Testing strategy

| Level | Scope | Gate |
|---|---|---|
| Unit | parsers, normalizers, dedup, rules, scoring, evidence selector, policy | deterministic fixtures |
| Contract | every adapter vs its port (LLM, range, intel, response) | shared contract suite |
| Integration | ingest→detect→triage→correlate→investigate on golden datasets | reproducible outputs |
| E2E | static dataset + range replay → triage + investigation report | offline deterministic path |
| Safety | redaction completeness, prompt-injection corpus, ungrounded-finding rejection | must pass before response phase |

---

## 10. Cyber Range separation

The Cyber Range is a **separate repository/deployment**. The SOC depends only on a
versioned `RangeAdapter` contract (JSON/HTTP) under `range_bridge/contracts/` and
`config/schemas/`. Ground truth stays in the range/evaluation layer and is never fed to
live detection or the LLM; it is used only by offline evaluation jobs. Incompatible range
contract versions fail closed.

---

## 11. Approval gate

No implementation begins until `ARCHITECTURE.md`, `MODULES.md`, `PIPELINE.md`,
`IMPLEMENTATION_ROADMAP.md`, and the Mermaid diagrams are approved. First milestone on
approval is Phase 0 (scaffolding, contracts, config, tests, CI) — no detection logic yet.
