# SECURITY REVIEW — Autonomous SOC Platform

> Security analysis and privacy controls. Nothing is implemented yet; controls are
> encoded starting in Phase 0 and validated in the safety test gate.

---

## Trust boundaries

| Boundary | Direction | Control |
|---|---|---|
| Sources → SOC | Inbound | Validation, schema, content-hash raw store |
| SOC → LLM | Outbound | EvidenceBundle only; raw logs structurally blocked |
| LLM → SOC | Inbound | Structured output validation, citation requirement, grounding check |
| SOC → Response targets | Outbound | Playbook gate, dry-run default, human approval, audit |
| SOC ↔ Cyber Range | Bidirectional | Versioned RangeAdapter contract; ground truth isolated |

---

## Privacy & data protection

- PII, secrets, credentials redacted at evidence bundling (L4/L12) before any downstream
  use, including LLM.
- Redaction test corpus (secrets/PII) must pass with zero leaks before the response
  phase ships.
- Raw payloads stored immutably, content-hashed, access-audited.

## Secrets

- No API keys, model names, endpoints, or credentials hardcoded.
- Secrets referenced via `${env:VAR}` or `${file:/path}`; unresolved required secrets
  fail fast.
- Secret values never logged or included in object representations.

## LLM safety

- Prompt-injection corpus tests; log-derived text delimited as untrusted data.
- Guardrails: citations required, no raw logs, token budget, circuit breaker.
- Ungrounded findings (no valid `cited_evidence_ids`) blocked from auto-response.
- Offline degradation: agent stages report `degraded`; deterministic pipeline continues.

## Response safety

- Dry-run default; no side effects unless policy + approval allow.
- Human approval gate for high-impact actions.
- Idempotency keys prevent duplicate execution.
- Rollback hooks where reversible.
- Full audit log: actor, input IDs, evidence citations, version.

## Status

No implementation yet. Security controls are specified here and validated by the safety
test gate before the response phase.
