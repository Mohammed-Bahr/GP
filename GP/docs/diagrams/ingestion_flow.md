# Ingestion Flow

```mermaid
flowchart TB

  subgraph SOURCES["Data Sources"]
    STATIC["Static JSON dataset"]
    STREAM["Live stream<br/>(syslog / webhook / file tail / kafka)"]
    RANGE["Cyber Range export"]
  end

  subgraph INGEST["Ingestion (L1, L2) — Python"]
    INTAKE["Alert intake & monitoring"]
    ADAPTERS["Source adapters<br/>(static_json / stream / range)"]
    CHECK["Checkpointing + resume"]
    RAW["Raw immutable store<br/>(content-hashed)"]
    INTAKE --> ADAPTERS --> CHECK --> RAW
  end

  STATIC --> INTAKE
  STREAM --> INTAKE
  RANGE -->|RangeAdapter contract| ADAPTERS

  RAW -->|RawEvent| NORM["Event Processing (L3)"]

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  class INTAKE,ADAPTERS,CHECK,RAW python
```

## Responsibilities (Python)

- Receive and monitor incoming alerts from static JSON datasets and live streams.
- Source adapters behind the `EventSource` port; Cyber Range via `RangeAdapter`.
- Checkpointing so replay is lossless and duplicate-free.
- Raw payloads stored immutably, keyed by content hash (SHA-256).
- No parsing, enrichment, or LLM calls in this stage.

> Design document; no implementation yet.
