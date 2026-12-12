# Response Workflow

```mermaid
flowchart TB

  subgraph INPUT["Input"]
    FINDING["Agent Finding / Investigation Recommendation"]
  end

  subgraph DECIDE["Decision & Policy Engine (L15) — Python"]
    POLICY["Policy engine<br/>(allow / require-human / deny)"]
    BLAST["Blast-radius + grounding check"]
    IDENTITY["Idempotency key"]
  end

  subgraph APPROVE["Response Approval (L15) — Human / Policy"]
    GATE["Approval gate<br/>(dry-run default)"]
    HUMAN["Analyst approve / reject"]
  end

  subgraph EXEC["Response Execution (L16) — Python playbooks + integrations"]
    DRY["Dry-run (default)"]
    ACTIONS["Controlled actions<br/>IP block<br/>Account disable<br/>Credential rotation<br/>Session revocation<br/>Endpoint isolation<br/>Process termination<br/>Firewall rule<br/>File quarantine<br/>Network policy"]
    ROLLBACK["Rollback hooks"]
    AUDIT["Full audit log"]
  end

  FINDING --> POLICY --> BLAST --> IDENTITY --> GATE
  GATE -->|require-human| HUMAN
  HUMAN -->|approve| DRY
  HUMAN -->|reject| DENIED["Action denied"]
  GATE -->|auto-approve (bounded)| DRY
  DRY --> ACTIONS --> ROLLBACK --> AUDIT

  ACTIONS -. "playbooks / integrations only" .-> TARGETS["Response targets<br/>(firewall / EDR / IAM / ticketing)"]
  ACTIONS -. "NEVER unrestricted LLM commands" .-> LLM["LLM (excluded from execution)"]

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef human fill:#22543d,stroke:#68d391,color:#fff
  classDef target fill:#2d3748,stroke:#cbd5e0,color:#fff
  class POLICY,BLAST,IDENTITY,DRY,ACTIONS,ROLLBACK,AUDIT python
  class GATE,HUMAN human
  class TARGETS,LLM target
```

## Rules

- Actions implemented through controlled playbooks and integrations only.
- Default mode: dry-run (no side effects).
- Human approval required unless policy explicitly auto-approves a bounded action class.
- Every action auditable: actor, input IDs, evidence citations, version.
- Reversible where possible; idempotency keys prevent duplicate execution.
- LLM never executes actions.

> Design document; no implementation yet.
