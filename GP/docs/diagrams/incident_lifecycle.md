# Incident Lifecycle

```mermaid
stateDiagram-v2

  [*] --> New : incident created (Tier 1 escalation or Tier 2 correlation)
  New --> Triage : initial triage report produced
  Triage --> Closed_Info : informational / known FP (Tier 1 closes)
  Triage --> Investigating : escalate to Tier 2
  Investigating --> Correlating : cross-source correlation
  Correlating --> Investigating : deeper investigation
  Investigating --> Evidence_Validated : evidence bundle validated
  Evidence_Validated --> Agent_Reasoning : LLM reasoning over evidence
  Agent_Reasoning --> Decision_Pending : proposed actions
  Decision_Pending --> Awaiting_Approval : human approval required
  Decision_Pending --> Auto_Approved : policy auto-approves
  Awaiting_Approval --> Approved : analyst approves
  Awaiting_Approval --> Rejected : analyst rejects
  Rejected --> Investigating : reassess with new evidence
  Auto_Approved --> Executing : dry-run default
  Executing --> Executed : playbook action complete
  Executed --> Reporting : incident report
  Reporting --> Closed_Resolved : incident closed
  Closed_Resolved --> [*] : archive

  state "Feedback Loop" as FB <<choice>>
  Reporting --> FB : analyst verdict
  FB --> Closed_Resolved : TP / confirmed
  FB --> Reopened : FP / new evidence
  Reopened --> Investigating
```

## Lifecycle states

| State | Owner | Notes |
|---|---|---|
| New | System | Incident created from Tier 1 escalation or Tier 2 correlation |
| Triage | Tier 1 (Python) | Initial triage report |
| Closed_Info | Tier 1 | Informational / known false positive |
| Investigating | Tier 2 (Python + advisory LLM) | Deep investigation |
| Correlating | Tier 2 (Python) | Cross-source correlation |
| Evidence_Validated | L12 (Python) | Bounded, redacted, cited bundle |
| Agent_Reasoning | LLM (advisory) | Evidence bundle only |
| Decision_Pending | L15 (Python) | Proposed actions |
| Awaiting_Approval | Human | Approval gate |
| Auto_Approved | L15 (policy) | Bounded auto-approval |
| Executing | L16 (Python) | Dry-run default |
| Executed | L16 (Python) | Action complete + audit |
| Reporting | L17 (Python) | Evidence-based report |
| Closed_Resolved | System | Incident closed |
| Reopened | Human / System | New evidence or FP |

> Design document; no implementation yet.
