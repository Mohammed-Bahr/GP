# Overall Architecture

```mermaid
flowchart TB

  subgraph EXT["External / Separate Systems"]
    RANGE["Mini-Enterprise Cyber Range<br/>(separate repo/deployment)"]
    INTEL["Threat Intel feeds<br/>(STIX / MISP / CSV bundles)"]
    LLM_LOCAL["Local LLM runtime<br/>(OpenAI-compatible alias)"]
    LLM_REMOTE["Remote LLM API<br/>(OpenAI-compatible alias)"]
    TARGETS["Response targets<br/>(firewall / EDR / IAM / ticketing)"]
    HUMAN["SOC Analyst<br/>(Tier 1 / Tier 2 / approval)"]
  end

  subgraph SOC["Autonomous SOC Platform (Python deterministic core)"]

    L1["L1 Ingestion<br/>alert intake + monitoring"]
    L2["L2 Connector &<br/>Integration Layer"]
    L3["L3 Event Processing<br/>validate + normalize + dedup"]
    L4["L4 Privacy &<br/>Data Protection<br/>redact PII / secrets"]
    L5["L5 Detection Engine<br/>categorize + severity +<br/>suspicious auth / proc / net"]
    L6["L6 Alert Triage Engine<br/>(Tier 1)<br/>initial evidence + FP + escalate"]
    L7["L7 Correlation Engine<br/>(Tier 2)<br/>cross-source correlation + timeline"]
    L8["L8 Incident Investigation<br/>(Tier 2)<br/>investigate + scope + remediate"]
    L9["L9 Threat Intelligence<br/>IOC enrichment"]
    L10["L10 MITRE ATT&CK<br/>Mapping"]
    L11["L11 Security Knowledge<br/>Graph"]
    L12["L12 Evidence Management<br/>bounded, redacted, cited bundle"]
    L13["L13 Autonomous SOC Agent<br/>configurable LLM roles"]
    L14["L14 LLM Orchestration &<br/>Model Routing<br/>local / remote aliases"]
    L15["L15 Decision & Policy Engine<br/>playbooks + approval gate"]
    L16["L16 Response & Playbook Engine<br/>controlled integrations only"]
    L17["L17 Incident Reporting<br/>evidence-based reports"]
    L18["L18 Analyst Feedback"]
    L19["L19 Evaluation & Monitoring"]
  end

  L1 --> L2 --> L3 --> L4 --> L5 --> L6
  L6 -->|escalate| L7 --> L8
  L8 --> L9 --> L10 --> L11
  L6 --> L12 --> L13 --> L14 --> L15 --> L16 --> L17 --> L18 --> L19

  L4 -.-> L13
  L12 -. "ONLY bounded evidence bundles" .-> L13
  L3 -. "NEVER raw logs to LLM" .-> L14

  RANGE -->|versioned JSON/HTTP (Range Adapter)| L2
  INTEL --> L9
  LLM_LOCAL --> L14
  LLM_REMOTE --> L14
  L16 -->|approved actions only| TARGETS
  SOC --> HUMAN
  HUMAN --> L15
  HUMAN --> L18

  classDef external fill:#2d3748,stroke:#cbd5e0,color:#fff
  classDef llm fill:#553c9a,stroke:#b794f4,color:#fff
  classDef policy fill:#742a2a,stroke:#fc8181,color:#fff
  classDef human fill:#22543d,stroke:#68d391,color:#fff
  class RANGE,INTEL,LLM_LOCAL,LLM_REMOTE,TARGETS external
  class L13,L14 llm
  class L15,L16 policy
  class HUMAN human
```

## Notes

- **LLM boundary:** layers L13/L14 are the only layers permitted to call an LLM, and only
  via the `EvidenceBundle` produced by L12. Raw logs never reach an LLM.
- **Cyber Range:** external system; coupled only through L2 `RangeAdapter` contract.
- **Response:** L16 executes only approved actions via playbooks; dry-run by default.
- **Status:** design document; no implementation yet.
