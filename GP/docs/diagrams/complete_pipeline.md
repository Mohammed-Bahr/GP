# Complete Pipeline

```mermaid
flowchart TB

  subgraph SOURCES["Data Sources"]
    STATIC["Static JSON dataset"]
    STREAM["Live stream<br/>(syslog / webhook / file tail / kafka)"]
    RANGE["Cyber Range export<br/>(versioned contract)"]
  end

  subgraph PIPELINE["Autonomous SOC Pipeline"]

    INGEST["Ingestion<br/>(L1, L2)<br/>Python"]
    PARSE["Parsing<br/>(L3)<br/>Python"]
    NORM["Normalization<br/>(L3)<br/>Python"]
    PRIV["Privacy Protection<br/>(L4)<br/>Python"]
    ENRICH["Enrichment<br/>(L3/L5)<br/>Python"]
    DEDUP["Deduplication<br/>(L3)<br/>Python"]
    DETECT["Detection<br/>(L5)<br/>Python + optional ML"]
    CORR["Correlation<br/>(L7)<br/>Python"]
    TIER1["Alert Triage<br/>(L6)<br/>Python + advisory LLM"]
    TIER2["Tier 2 Investigation<br/>(L8)<br/>Python + advisory LLM"]
    EVID["Evidence Validation<br/>(L12)<br/>Python"]
    LLM["LLM Reasoning<br/>(L13, L14)<br/>LLM (bounded evidence only)"]
    DECIDE["Decision Engine<br/>(L15)<br/>Python policy + human approval"]
    APPROVE["Response Approval<br/>(L15)<br/>Human / policy gate"]
    EXEC["Response Execution<br/>(L16)<br/>Python playbooks + integrations"]
    REPORT["Incident Reporting<br/>(L17)<br/>Python"]
    FEEDBACK["Feedback & Evaluation<br/>(L18, L19)<br/>Python + analyst"]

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

## Operation ownership

| Stage | Owner |
|---|---|
| Data Sources | External systems / Cyber Range |
| Ingestion → Deduplication | Python |
| Enrichment | Python |
| Detection | Python (rules) + optional ML (anomaly) |
| Correlation | Python |
| Alert Triage | Python; advisory LLM only over evidence bundles |
| Tier 2 Investigation | Python; advisory LLM only over evidence bundles |
| Evidence Validation | Python |
| LLM Reasoning | LLM (local or remote provider) |
| Decision Engine | Python policy engine |
| Response Approval | Human (or auto-approve per policy) |
| Response Execution | Python playbooks + integrations |
| Incident Reporting | Python |
| Feedback & Evaluation | Python + human analyst |

> Placeholder diagram. This file is updated as each module is implemented.
