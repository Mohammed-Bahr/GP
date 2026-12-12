# Model Routing

```mermaid
flowchart TB

  subgraph CONFIG["Configuration (config/llm/roles.yaml + providers.yaml)"]
    ROLE_CFG["Role: provider_alias, model_alias,<br/>max_input_tokens, temperature, timeout, retry"]
    PROVIDER_CFG["Provider alias -> endpoint env ref<br/>(no hardcoded keys or URLs)"]
  end

  subgraph ROUTER["Model Router (L14) — Python"]
    LOOKUP["role -> provider_alias -> model_alias"]
    BUDGET["enforce max_input_tokens /<br/>max_output_tokens per role"]
    RETRY["bounded retries + backoff +<br/>circuit breaker"]
  end

  subgraph CALL["LLM Call"]
    PROMPT["build prompt from EvidenceBundle only"]
    INVOKE["invoke provider adapter"]
    PARSE["validate structured output<br/>(JSON schema)"]
  end

  subgraph PROVIDERS["Providers (adapters)"]
    LOCAL["local (Ollama / llama.cpp /<br/>OpenAI-compatible local)"]
    REMOTE["remote (OpenAI-compatible API)"]
  end

  CONFIG --> ROUTER --> CALL --> PROVIDERS
  RETRY -->|failure| DEGRADED["degraded: deterministic-only<br/>agent stages skipped"]

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef provider fill:#553c9a,stroke:#b794f4,color:#fff
  class LOOKUP,BUDGET,RETRY,PROMPT,INVOKE,PARSE python
  class LOCAL,REMOTE provider
```

## Principles

- No API keys, model names, or endpoints hardcoded; all resolved from config/env.
- Provider aliases decouple roles from vendors.
- Token budgets are role-specific and hard-enforced.
- Structured output validated before an `AgentFinding` is accepted.

> Design document; no implementation yet.
