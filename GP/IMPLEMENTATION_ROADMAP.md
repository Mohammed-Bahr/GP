# IMPLEMENTATION ROADMAP — Autonomous SOC Platform

> Companion to `ARCHITECTURE.md`, `MODULES.md`, `PIPELINE.md`. Sequencing, deliverables,
> acceptance criteria, and dependency plan aligned to Tier 1 triage, Tier 2 investigation,
> and Controlled response. **Status: PROPOSED — no implementation until approval.**

---

## 1. Roadmap principles

1. **Contracts before code.** Phase 0 freezes ports/models/config so later phases never
   require architectural rewrites.
2. **Offline Tier-1 path first.** Ingest → process → detect → triage → report must work
   with no network before Tier 2, ML, remote LLM, or range integration.
3. **Each phase is independently demoable and testable** on static JSON data.
4. **Feature flags / config gates** so an incomplete phase never destabilizes earlier ones.
5. **Evaluate continuously** — metrics tracked from the first detection phase.

---

## 2. Phase overview

```mermaid
flowchart LR
  P0["M0<br/>Scaffolding,<br/>Contracts &<br/>Test Harness"] --> P1["M1<br/>Ingestion +<br/>Processing<br/>(L1, L3)"]
  P1 --> P2["M2<br/>Privacy +<br/>Dedup<br/>(L4)"]
  P2 --> P3["M3<br/>Detection<br/>(L5)"]
  P3 --> P4["M4<br/>Tier-1 Triage<br/>+ Report<br/>(L6, L17)"]
  P4 --> P5["M5<br/>ML Detection<br/>(L5 opt)"]
  P4 --> P6["M6<br/>Tier-2 Correlation<br/>+ Investigation<br/>(L7, L8)"]
  P6 --> P7["M7<br/>Intel + MITRE +<br/>Knowledge Graph<br/>(L9, L10, L11)"]
  P7 --> P8["M8<br/>Evidence +<br/>Agent + LLM<br/>(L12–L14)"]
  P8 --> P9["M9<br/>Decision & Policy<br/>+ Response<br/>(L15, L16)"]
  P9 --> P10["M10<br/>Feedback +<br/>Evaluation<br/>(L18, L19)"]
  P10 --> P11["M11<br/>Cyber Range<br/>Integration<br/>(L2)"]
  P11 --> P12["M12<br/>Hardening +<br/>Release"]
  P5 --> P12
  P6 --> P12
```

Critical path: M0 → M1 → M2 → M3 → M4 → M6 → M7 → M8 → M9 → M12.
M5 (ML) parallel after M3; M10/M11 parallel where staffing allows.

---

## 3. Phase detail

### M0 — Scaffolding, Contracts, Test Harness

**Goal:** Freeze the skeleton; all later work additive.

Deliverables:
- `soc/` package, `pyproject.toml`, Python 3.11+.
- `core.models` (all entities with `schema_version` + provenance).
- `core.contracts` (all ports). `core.config` (layered loader, `${env:}`/`${file:}`
  secret refs, fail-fast). `config/default.yaml` + `offline` profile; no secrets/models/
  endpoints in code.
- `core.schema`, `core.errors`, `core.telemetry`, `core.clock` (`FixedClock`).
- `persistence` interfaces + in-memory + SQLite adapters for `raw_events`/`alert_events`.
- `runtime` in-proc `EventBus` + health. `cli`/`app` skeleton (`soc health`, `soc --version`).
- Test harness: pytest, fakes for every port, import-boundary test, CI config.
- `config/schemas/`, `docs/diagrams/`.

Acceptance:
- `soc health` runs offline and reports adapter status.
- Import-boundary test passes; no core → adapter imports.
- Config precedence + missing-secret fail-fast tested.
- Models round-trip and reject bad `schema_version`. ≥90% coverage on `core.*`.

Exit gate: architecture review sign-off; no open contract ambiguities blocking M1.

---

### M1 — Ingestion + Processing (L1, L3) — Tier 1 start

**Goal:** Read static JSON dataset end-to-end into canonical alerts deterministically.

Deliverables:
- `ingestion/static_json` reader + deterministic replay + checkpoints + raw blob store.
- `processing/parsers/json`, `normalize/` ECS-subset `AlertEvent` mapper.
- `EventSource` contract suite; checkpoint-resume tests.
- Small versioned sample dataset under `soc/datasets/` + golden raw→canonical fixtures.
- CLI: `soc ingest --source dataset --path ...`, `soc replay`.

Acceptance:
- Same dataset replayed twice → byte-identical canonical alert sets.
- Resume after interrupt loses/duplicates zero events.
- ≥95% of dataset lines parse; failures quarantined with reasons.
- No LLM/network involvement.

---

### M2 — Privacy + Dedup (L4) — Tier 1

**Goal:** Deterministic redaction and malformed/duplicate/repeat detection.

Deliverables:
- `privacy/`: field-level PII/secret redaction + privacy store + access audit.
- `processing/dedup/`: fingerprint + suppression-window store + metrics.
- Redaction test corpus (secrets/PII) passes with zero leaks.
- Dedup window edge / repeated-event / colliding-fingerprint tests.

Acceptance:
- Duplicate storm reduces count by expected ratio with no true-event loss on fixtures.
- Redaction complete before any downstream consumer (incl. LLM path).
- Deterministic replay reproduces identical outputs.

---

### M3 — Detection Engine (L5) — Tier 1

**Goal:** Auditable rule-based detection producing explainable signals.

Deliverables:
- `detection/deterministic`: rule engine + YAML rule packs + Sigma adapter + thresholds.
- `detection/fusion` keeping individual signal contributions visible.
- `Signal` model wiring + evidence refs + MITRE hint IDs.
- Detection eval harness: TP/FP/FN on labeled dataset; per-rule stats.
- CLI: `soc detect --replay`.

Acceptance:
- Every signal references exact triggering events + rule version.
- Golden dataset precision/recall baseline recorded.
- Rule authoring is config-only (no code change).
- Deterministic replay reproduces identical signals.

---

### M4 — Tier-1 Triage + Report (L6, L17) — Capability A complete

**Goal:** Tier 1 dispositions alerts and emits an initial triage report.

Deliverables:
- `triage/`: initial evidence collection; FP pattern matching; escalate suspicious /
  insufficient to Tier 2; alert/incident status maintenance; initial triage report.
- `reporting/`: triage report builder from evidence; md/json exporters.
- CLI: `soc triage`, `soc report --incident`.

Acceptance:
- Informational / known-FP events closed at Tier 1 without LLM.
- Escalation rule (threshold / insufficient) routes to Tier 2 path.
- Triage report links every claim to evidence IDs.
- Offline, deterministic, no LLM required.

---

### M5 — ML Anomaly Detection (L5 optional) — parallel after M3

**Goal:** Add ML detectors without weakening Tier-1 determinism.

Deliverables:
- `detection/ml/features` versioned feature contract (shared with rules).
- Training/eval scripts; versioned model artifacts (checksums).
- Baseline models behind `Detector`; seeded determinism tests.
- Feature-attribution explanations attached to ML `Signal`.

Acceptance:
- Same artifact + input → identical scores (seeded).
- ML signals tagged `detector_type=ml` with `model_id`/`version` + feature snapshot.
- Rules path fully functional if ML artifacts absent.
- Baseline anomaly precision/recall recorded vs labeled data.

---

### M6 — Tier-2 Correlation + Investigation (L7, L8) — Capability B start

**Goal:** Escalated incidents correlated and investigated to a complete report.

Deliverables:
- `correlation/`: grouping (entity/time/graph), timeline reconstruction, lateral movement,
  privilege escalation, IOC identification; incident builder + lifecycle state.
- `investigation/`: users/hosts/IPs/processes/files; DB/cloud activity; compromised
  accounts/endpoints; network communication; scope/business impact; missing/contradictory
  evidence; remediation recommendations; reassess on new evidence; complete investigation
  report.
- Golden scenario → expected incident grouping fixtures; lifecycle legality tests.

Acceptance:
- Replaying a scenario → identical incident set/IDs (idempotency keys).
- Merge/split behavior matches documented rules.
- Investigation report links claims to evidence; scope/impact estimated.

---

### M7 — Threat Intel + MITRE + Knowledge Graph (L9, L10, L11)

**Goal:** Offline-first enrichment of Tier-1/Tier-2 output.

Deliverables:
- `intel/`: IOC store + local STIX/CSV bundles + TTL cache + scoring; local adapter;
  MISP/remote optional.
- `mitre/`: bundled ATT&CK snapshot + mapper + coverage report.
- `knowledge_graph/`: entities + relationships (user, host, IP, process, file).
- Additive annotations only (never silent score mutation).
- CLI: `soc intel sync --offline`, `soc mitre coverage`.

Acceptance:
- Fully functional with network disabled (local bundle only).
- IOC normalization handles IP/domain/hash/URL variants; TTL/decay tested.
- Technique mappings cite source + confidence.
- Ground truth never consulted during live annotation.

---

### M8 — Evidence + Agent + LLM (L12–L14) — Capability A/B reasoning

**Goal:** Deterministic evidence bundles + role-based LLM reasoning with hard bounds.

Deliverables:
- `evidence/`: selector (relevance + diversity caps), redaction, budget, bundler
  (stable IDs); timeline + entity-graph summaries.
- `agents/llm`: gateway, router (role → provider alias → model alias), local + remote
  OpenAI-compatible adapters, audit, budget, circuit breaker, offline degradation.
- `agents/roles`: Tier 1 triage, Tier 2 investigator, correlation explainer, report writer.
- `agents/orchestrator` state machine + guardrails (citations required, injection-safe).
- Fake `LLMProvider` + prompt-injection corpus tests.

Acceptance:
- Agent API accepts only `EvidenceBundle` (raw logs structurally blocked).
- Hard token cap never exceeded; overflow → deterministic summary + `truncated=true`.
- Ungrounded findings (no valid citations) blocked from auto-response.
- Works offline with local provider; no provider → deterministic path completes,
  agent stages `degraded`.

---

### M9 — Decision & Policy + Response (L15, L16) — Capability C complete

**Goal:** Safe, policy-governed response via controlled playbooks.

Deliverables:
- `decision/`: YAML policy engine (allow / require-human / deny); human approval queue;
  dry-run default. Implements `ApprovalPolicy`.
- `response/`: action specs (IP block, account disable, credential rotation, session
  revocation, endpoint isolation, process termination, firewall rule, file quarantine,
  network policy) with blast-radius + reversibility metadata; executor with dry-run,
  idempotency keys, rollback hooks, audit; adapters (dry-run first; firewall/EDR/IAM/
  ticketing optional). Implements `ResponseAction`.

Acceptance:
- Default config executes nothing unless policy + approval allow it.
- Policy matrix tests (auto / human-required / denied / ungrounded-denied).
- Idempotency key prevents duplicate actions on retry/replay.
- Every action/approval/result immutable in audit log; rollback tested (dry-run).

---

### M10 — Feedback + Evaluation (L18, L19)

**Goal:** Close the loop with analyst verdicts and measurable quality.

Deliverables:
- `feedback/`: verdict schema (TP/FP/FN, severity adjust, comments); SQLite store.
- `evaluation/`: precision/recall/F1, FP rate, time-to-triage, grounding rate,
  token/cost usage, drift detection; advisory rule-tuning proposals (human-reviewed,
  never auto-applied).
- CLI: `soc feedback`, `soc eval`.

Acceptance:
- Metric math verified on synthetic fixtures.
- Verdict upserts idempotent; history preserved.
- Tuning proposals are reviewable artifacts.
- Evaluation runs fully offline against stored history.

---

### M11 — Cyber Range Integration (L2) — Capability L / M live streaming

**Goal:** Connect to the separate range via versioned contract only; add live transports.

Deliverables:
- `range_bridge/`: `RangeAdapter` port, HTTP adapter (timeout/retry/version check),
  static dataset import + replay, `contracts/` JSON schemas.
- `config/profiles/range.yaml`; import/replay CLI.
- Live stream adapters (file tail/syslog/webhook/optional kafka) behind `EventSource`.
- Ground-truth isolation: eval-only, excluded from live detection/LLM.

Acceptance:
- Contract tests pass vs range fixture payloads; version mismatch fails closed.
- SOC imports/replays range scenario with no range code imported into SOC.
- New transport added as pure adapter (no core redesign).

---

### M12 — Hardening + Release

**Goal:** Production-readiness for lab + dissertation demo.

Deliverables:
- Security review (secrets, redaction, audit, injection); performance/backpressure pass.
- Offline bundle (`scripts/` + `deployments/`), docker-compose, install docs.
- Coverage/perf/eval dashboards; ADR updates; user + operator guides.
- Reproducible evaluation report vs labeled scenarios (rules vs rules+ML vs +agent).

Acceptance:
- Clean-room offline install → run demo dataset → incident + triage + investigation
  report.
- All contract suites green; critical modules covered; no hardcoded secrets/endpoints/
  models.
- Documented baseline metrics + known limitations; release checklist signed off.

---

## 4. Capability → phase traceability

| Capability | Phases |
|---|---|
| A. Tier 1 SOC | M0–M4 (core), M5 (ML optional) |
| B. Tier 2 SOC | M0–M3 foundation, M6–M8 |
| C. Controlled response | M9 |
| L. Cyber Range separation | M11 (contract defined M0) |
| M. Static JSON + live streaming | M1 static; M11 live transports |

---

## 5. Definition of Ready / Done (per phase)

**Ready:** ports/models it needs exist or are defined in that phase; config keys +
schema versions agreed; golden fixtures available; test strategy + acceptance metrics
written.

**Done:** default adapter + test double; unit + contract tests green; deterministic replay
verified; no hardcoded secrets/endpoints/models; audit/telemetry hooks; demo command
documented; `MODULES.md` updated; regression suite (all previous phases) green.

---

## 6. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Scope creep before core stable | Contracts frozen M0; feature flags; vertical slices |
| LLM context overrun / cost | Hard token budget; deterministic summaries; per-incident caps |
| Prompt injection via logs | Untrusted-content delimiters; guardrails; injection corpus tests |
| Non-deterministic results | Seeded ML; `FixedClock`; replay tests each phase |
| Privacy leakage to remote LLM | Redaction before bundling; only bundles cross boundary; offline default |
| Range coupling leaks into SOC | Contract-only adapter; import-boundary + ground-truth isolation tests |
| ML overfitting on small data | Labeled eval harness; rules path as baseline; honest metrics |
| Unsafe autonomous response | Dry-run default; policy gate; human approval; audit + rollback |
| Wrong live-transport assumption | `EventSource` port defined M0; transport = pure adapter later |

---

## 7. Evaluation plan (running through phases)

Tracked from first detection phase; reported at M10/M12:
- Detection: precision, recall, F1, FP rate (rules vs rules+ML), per-rule stats.
- Correlation: incident grouping accuracy vs ground truth.
- Agent: grounding rate, evidence coverage, truncation rate, token/cost per incident,
  latency.
- Response: policy compliance rate, approval turnaround, idempotency/rollback success.
- Reporting: claim-evidence coverage.
- System: deterministic replay pass rate, offline-completion rate, degraded-mode
  frequency, redaction leaks (must be 0).

Ablation for final report: rules-only → +ML → +intel/MITRE → +agent → +response.

---

## 8. Immediate next step (post-approval)

1. Incorporate any review feedback into the four docs + diagrams.
2. Resolve open questions (first live transport, local LLM runtime reference, CLI vs API
   for approvals, report format priority, target standards).
3. Begin **Phase 0** only: scaffolding, models, ports, config, tests, CI — no detection
   logic. Demo: `soc health` offline + import-boundary + config tests green.

**Awaiting approval before any implementation.**
