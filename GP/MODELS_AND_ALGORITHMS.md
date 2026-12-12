# MODELS AND ALGORITHMS — Autonomous SOC Platform

> Domain models and deterministic algorithms. Nothing is implemented yet; created in
> Phase 0+.

---

## Domain models

All models are versioned, provenance-carrying, and immutable where practical:
- `RawEvent`, `AlertEvent`, `Signal`, `Incident`, `EvidenceBundle`, `AgentFinding`,
  `ProposedAction`, `ApprovalDecision`, `ActionResult`, `Report`, `Feedback`.

Timestamps are timezone-aware. Every derived object records parent IDs, module version,
and timestamps.

---

## Deterministic algorithms (Python)

### Parsing & normalization
Per-source parsers map raw payloads to structured fields; normalizer maps to the canonical
ECS-subset `AlertEvent`. Same input => same output.

### Deduplication
Fingerprint = hash of stable alert fields + time bucket. Suppression window store prevents
duplicate/repeated alerts from reprocessing.

### Detection (rules)
Rule engine evaluates YAML rule packs against `AlertEvent`s. Each fired `Signal` carries
rule ID, severity, score, confidence, deterministic explanation, and evidence refs.

### Detection (ML, optional)
Versioned model artifacts (checksums), fixed-seed inference, feature-attribution summary.
ML signals tagged `detector_type=ml` with `model_id`/`version` + feature snapshot.

### Correlation
Entity/time/graph grouping of signals into incidents. Idempotent upsert via idempotency
keys; merge/split rules are documented and deterministic.

### Enrichment
Local asset/identity/geo lookup tables; merge precedence is data-driven.

### Evidence selection
Relevance scoring (signal severity, temporal proximity, entity overlap, IOC confidence,
novelty), diversity caps per source/kind, field-level redaction, hard token budget with
deterministic ordering.

### Policy engine
YAML policy -> allow / require-human / deny based on severity, blast radius, grounding,
target criticality.

### Response executor
Dry-run default, idempotency keys, rollback hooks, immutable audit log.

---

## Non-deterministic component (LLM)

Only the agent/LLM stage is non-deterministic. Output is advisory, audited, and must cite
valid `evidence_id`s. Ungrounded findings are blocked from auto-response.

---

## Status

No implementation yet. Models and algorithms are specified here and implemented module by
module starting in Phase 0.
