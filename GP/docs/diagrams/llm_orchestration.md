# LLM Orchestration

```mermaid
flowchart TB

  subgraph INPUT["Input to LLM"]
    EVBUNDLE["Evidence Bundle<br/>(bounded, redacted, cited)<br/>from L12 Evidence Management"]
  end

  subgraph ORCH["LLM Orchestration (L13, L14)"]
    ROLES["Configurable LLM Roles<br/>(Tier 1 triage / Tier 2 investigator<br/>correlation explainer / report writer)"]
    ROUTER["Provider Router<br/>role -> provider alias -> model alias<br/>(config only)"]
    GUARD["Guardrails<br/>citations required<br/>no raw logs<br/>token budget<br/>circuit breaker"]
    AUDIT["LLM Audit<br/>tokens, latency, prompt hash,<br/>evidence IDs, redaction stats"]
  end

  subgraph PROVIDERS["Providers (configured, not hardcoded)"]
    LOCAL["Local LLM runtime<br/>(OpenAI-compatible)"]
    REMOTE["Remote LLM API<br/>(OpenAI-compatible)"]
  end

  EVBUNDLE --> ROLES --> ROUTER --> GUARD --> AUDIT
  ROUTER --> LOCAL
  ROUTER --> REMOTE

  GUARD -. "ONLY bounded evidence bundles" .-> ROLES
  INPUT -. "NEVER raw logs" .-> GUARD

  AUDIT -->|degraded if unavailable| OFFLINE["Deterministic-only mode<br/>(offline capability)"]

  classDef llm fill:#7c3aed,stroke:#a78bfa,color:#fff
  classDef guard fill:#553c9a,stroke:#b794f4,color:#fff
  classDef provider fill:#1a365d,stroke:#63b3ed,color:#fff
  class ROLES,ROUTER,GUARD,AUDIT llm
  class LOCAL,REMOTE provider
```

## Rules

- The LLM receives only the `EvidenceBundle`; raw logs are structurally blocked.
- Hard token cap enforced before each call; overflow => deterministic summary +
  `truncated=true`.
- Findings without valid `cited_evidence_ids` are flagged ungrounded and cannot drive
  auto-response.
- Roles/providers/models are configuration aliases; no hardcoding.
- Offline degradation: agent stages report `degraded`; deterministic pipeline continues.

> Design document; no implementation yet.
