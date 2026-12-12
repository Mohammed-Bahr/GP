# Tier 1 Triage

```mermaid
flowchart TB

  subgraph INPUT["Input"]
    ALERT["AlertEvent (canonical, deduplicated)"]
  end

  subgraph TIER1["Tier 1 — Alert Triage Engine (L6) — Python + advisory LLM"]
    CAT["Categorize alerts"]
    SEV["Initial severity & priority"]
    INFO["Informational vs actionable"]
    SUSP_AUTH["Suspicious authentication"]
    SUSP_PROC["Suspicious process / network"]
    FP["Known false-positive patterns"]
    EVID1["Initial evidence collection"]
    ESCALATE["Escalate suspicious / insufficient to Tier 2"]
    STATUS["Alert & incident status"]
    TRIAGE_REPORT["Initial triage report"]
  end

  ALERT --> CAT --> SEV --> INFO
  SUSP_AUTH --> CAT
  SUSP_PROC --> CAT
  FP --> SEV
  INFO --> EVID1 --> ESCALATE --> STATUS --> TRIAGE_REPORT

  subgraph PRIV["Privacy (L4) — Python"]
    REDACT["Redact PII / secrets"]
  end
  PRIV --> CAT

  ESCALATE -.->|escalated incident| TIER2["Tier 2 Investigation"]

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef advisory fill:#7c3aed,stroke:#a78bfa,color:#fff
  class CAT,SEV,INFO,SUSP_AUTH,SUSP_PROC,FP,EVID1,STATUS,TRIAGE_REPORT python
  class ESCALATE advisory
```

## Responsibilities

- Python: categorize, severity/priority, informational vs actionable, suspicious auth,
  suspicious process/network, FP patterns, initial evidence collection, status, triage
  report.
- Advisory LLM: only over a bounded `EvidenceBundle`; never raw logs.
- Escalation: anything above threshold or insufficiently understood goes to Tier 2.

> Design document; no implementation yet.
