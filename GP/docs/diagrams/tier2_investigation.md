# Tier 2 Investigation

```mermaid
flowchart TB

  subgraph INPUT["Input"]
    ESCALATED["Escalated incident from Tier 1"]
  end

  subgraph TIER2["Tier 2 — Incident Investigation (L7, L8) — Python + advisory LLM"]
    CROSS["Correlate across assets<br/>+ telemetry sources"]
    TIMELINE["Incident timeline<br/>reconstruction"]
    LATERAL["Lateral movement detection"]
    PRIVESC["Privilege escalation detection"]
    INVEST["Investigate users / hosts /<br/>IPs / processes / files"]
    COMPROM["Compromised accounts<br/>+ endpoints"]
    DB_CLOUD["Database & cloud activity"]
    NETWORK["Suspicious network<br/>communication"]
    IOC["Related IOC identification"]
    SCOPE["Incident scope + business impact"]
    GAPS["Missing / contradictory<br/>evidence"]
    REMEDIATE["Containment + remediation<br/>recommendations"]
    REASSESS["Reassess after new evidence"]
    INVEST_REPORT["Complete investigation report"]
  end

  CROSS --> TIMELINE --> LATERAL --> PRIVESC
  CROSS --> INVEST --> COMPROM --> SCOPE --> GAPS --> REMEDIATE --> REASSESS --> INVEST_REPORT
  DB_CLOUD --> INVEST
  NETWORK --> INVEST
  IOC --> TIMELINE

  subgraph KNOW["Knowledge (L9, L10, L11) — Python"]
    TI["Threat Intel enrichment"]
    MITRE["MITRE ATT&CK mapping"]
    KG["Security Knowledge Graph"]
  end
  TI --> SEV_T2["Severity context"]
  MITRE --> CAT_T2["Technique mapping"]
  KG --> CROSS

  REASSESS -->|new evidence| EVID["Evidence Validation (L12)"]
  EVID --> LLM_REASON["LLM Reasoning (L13, L14)<br/>bounded evidence only"]
  LLM_REASON --> DECIDE["Decision Engine (L15)"]

  classDef python fill:#1a365d,stroke:#63b3ed,color:#fff
  classDef advisory fill:#7c3aed,stroke:#a78bfa,color:#fff
  class CROSS,TIMELINE,LATERAL,PRIVESC,INVEST,COMPROM,DB_CLOUD,NETWORK,IOC,SCOPE,GAPS,REMEDIATE,REASSESS,INVEST_REPORT python
  class ESCALATED advisory
  class LLM_REASON advisory
```

## Responsibilities

- Python: correlation, timelines, lateral movement, privilege escalation, investigation of
  users/hosts/IPs/processes/files, DB/cloud, IOCs, scope/impact, gaps, remediation,
  reassess, investigation report.
- Threat Intel, MITRE mapping, Knowledge Graph: Python enrichment.
- Advisory LLM: only over validated `EvidenceBundle`; never raw logs.

> Design document; no implementation yet.
