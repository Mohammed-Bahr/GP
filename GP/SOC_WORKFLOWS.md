# SOC WORKFLOWS — Autonomous SOC Platform

> Tier 1, Tier 2, and response workflows. Nothing is implemented yet; workflows are
> encoded in modules starting in Phase 3.

---

## Tier 1 — Alert Triage

1. **Ingest** — receive/monitor alerts from static JSON or live streams (Python).
2. **Process** — validate structure/source; parse; normalize; enrich; deduplicate (Python).
3. **Detect** — categorize; initial severity/priority; informational vs actionable;
   suspicious authentication; suspicious process/network (Python + optional ML).
4. **Triage** — initial evidence collection; known FP patterns; maintain status; produce
   initial triage report (Python).
5. **Escalate** — suspicious or insufficiently understood cases go to Tier 2.
6. **Report** — initial triage report built from evidence (Python).

LLM: advisory only, over bounded evidence; never raw logs.

---

## Tier 2 — Incident Investigation

1. **Correlate** — cross-asset/source correlation; timeline reconstruction; lateral
   movement; privilege escalation; related IOCs (Python).
2. **Investigate** — users/hosts/IPs/processes/files; DB/cloud activity; compromised
   accounts/endpoints; suspicious network communication (Python).
3. **Enrich** — threat intelligence; MITRE ATT&CK mapping; security knowledge graph
   (Python).
4. **Scope** — incident scope and business impact; missing/contradictory evidence
   (Python).
5. **Recommend** — containment and remediation recommendations (Python).
6. **Reassess** — on new evidence (Python).
7. **Reason (advisory)** — LLM over validated evidence bundle only (LLM).
8. **Report** — complete investigation report (Python).

---

## Controlled Response

1. **Propose** — containment/remediation recommendations become proposed actions (Python).
2. **Policy** — allow / require-human / deny based on severity, blast radius, grounding
   (Python policy engine).
3. **Approve** — human approval gate; dry-run default (Human).
4. **Execute** — playbook-gated actions: IP block, account disable, credential rotation,
   session revocation, endpoint isolation, process termination, firewall rule, file
   quarantine, network policy (Python integrations).
5. **Audit** — immutable log of action, approval, result (Python).
6. **Rollback** — where reversible (Python).

LLM never executes actions.

---

## Evidence boundary (applies to all workflows)

- Raw logs never reach an LLM.
- LLM receives only a bounded, redacted, cited `EvidenceBundle`.
- Context-size limits enforced before each LLM call.
- Ungrounded findings blocked from auto-response.
