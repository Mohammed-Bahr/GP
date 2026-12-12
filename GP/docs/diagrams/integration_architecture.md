# Integration Architecture

```mermaid
flowchart LR

  subgraph SOC["Autonomous SOC Platform"]
    L2["L2 Connector & Integration Layer"]
    RANGE_ADAPTER["Range Adapter<br/>(versioned JSON/HTTP)"]
    INTEL_ADAPTER["Threat Intel Adapter<br/>(STIX / MISP / CSV)"]
    LLM_ADAPTER["LLM Provider Adapter<br/>(local / remote aliases)"]
    RESP_ADAPTER["Response Adapter<br/>(firewall / EDR / IAM / ticketing)"]
  end

  subgraph EXT["External Systems"]
    RANGE["Mini-Enterprise Cyber Range<br/>(separate repo/deployment)"]
    INTEL_FEEDS["Threat Intel Feeds"]
    LLM_PROVIDERS["LLM Providers<br/>(local / remote)"]
    RESPONSE_TARGETS["Response Targets"]
  end

  L2 --> RANGE_ADAPTER
  INTEL_ADAPTER --> INTEL_FEEDS
  LLM_ADAPTER --> LLM_PROVIDERS
  RESP_ADAPTER --> RESPONSE_TARGETS

  RANGE_ADAPTER <-->|versioned contract| RANGE
  SOC -->|opt-in control / ack| RANGE

  classDef soc fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef ext fill:#2d3748,stroke:#cbd5e0,color:#fff
  class L2,RANGE_ADAPTER,INTEL_ADAPTER,LLM_ADAPTER,RESP_ADAPTER soc
  class RANGE,INTEL_FEEDS,LLM_PROVIDERS,RESPONSE_TARGETS ext
```

## Integration rules

- Cyber Range is a separate system; SOC depends only on the versioned `RangeAdapter`
  contract (`range_bridge/contracts/`, `config/schemas/`).
- Ground truth stays in the range/evaluation layer; never fed to live detection or LLM.
- Incompatible range contract versions fail closed.
- All adapters implement ports in `core.contracts`; no provider SDK types leak into
  domain models.
- Health checks and capability discovery on every adapter.

> Design document; no implementation yet.
