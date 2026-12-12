# Event Processing

```mermaid
flowchart TB

  subgraph INPUT["Input"]
    RAW["RawEvent (from Ingestion)"]
  end

  subgraph PROCESS["Event Processing (L3) — Python"]
    VALIDATE["Validate event structure<br/>+ source information"]
    PARSE["Parsing<br/>(per-source format)"]
    NORM["Normalization<br/>canonical AlertEvent schema"]
    ENRICH["Enrichment<br/>asset / user / host / IP"]
    DEDUP["Deduplication<br/>malformed / duplicate / repeat"]
  end

  subgraph OUTPUT["Output"]
    ALERT["AlertEvent (canonical)"]
  end

  RAW --> VALIDATE --> PARSE --> NORM --> ENRICH --> DEDUP --> ALERT

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  class VALIDATE,PARSE,NORM,ENRICH,DEDUP python
```

## Responsibilities (Python)

- Validate event structure and source information.
- Parse per-source formats (JSON, syslog, CEF, LEEF, …).
- Normalize to the canonical `AlertEvent` schema (ECS-compatible subset).
- Enrich with asset, user, host, and IP context from local inventory.
- Detect malformed, duplicated, and repeated alerts via fingerprint + window.
- Deterministic: same input + config + state => same output.

> Design document; no implementation yet.
