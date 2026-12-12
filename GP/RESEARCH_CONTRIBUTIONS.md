# RESEARCH CONTRIBUTIONS — Autonomous SOC Platform

> Research positioning and evaluation approach. Nothing is implemented yet; metrics are
> tracked starting in M3/M4.

---

## Contributions

1. **Tiered SOC automation with hard LLM boundary** — Python owns deterministic security
   logic; LLMs handle only language reasoning over bounded, redacted, cited evidence
   bundles. Raw logs never reach an LLM.

2. **Offline-first, modular SOC** — SQLite + local files + local LLM work with zero
   network; remote providers opt-in via configuration aliases.

3. **Evidence-driven investigation** — deterministic evidence selection, context-size
   limits, redaction, and citation requirements before any LLM call.

4. **Human-in-the-loop response** — playbook-gated actions, dry-run default, approval
   gate, audit, rollback.

5. **Cyber Range separation** — versioned adapter contract keeps the SOC independent of a
   separate range; ground truth used only for offline evaluation.

6. **Analyst feedback loop** — verdicts feed metrics, drift detection, and advisory
   rule-tuning proposals (never auto-applied).

---

## Evaluation plan (tracked from M3/M4)

- Detection: precision, recall, F1, FP rate (rules vs rules+ML), per-rule stats.
- Correlation: incident grouping accuracy vs ground truth.
- Agent: grounding rate, evidence coverage, truncation rate, token/cost per incident,
  latency.
- Response: policy compliance rate, approval turnaround, idempotency/rollback success.
- Reporting: claim-evidence coverage (statements linked to evidence).
- System: deterministic replay pass rate, offline-completion rate, degraded-mode
  frequency, redaction leaks (must be 0).

## Ablation (final report)

Rules-only → +ML → +intel/MITRE → +agent investigation → +response, showing contribution
and cost of each layer.

## Status

No implementation yet. Evaluation harness created in M3/M4; metrics reported at M10/M12.
