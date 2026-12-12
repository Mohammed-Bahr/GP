# DATA SCHEMAS — Autonomous SOC Platform

> JSON schemas for versioned contracts. Nothing is implemented yet; schemas are created
> in `soc/config/schemas/` during Phase 0.

---

## RawEvent
```json
{
  "type": "object",
  "required": ["raw_id", "source_id", "ingest_ts", "payload_ref", "payload_hash", "content_type", "schema_version"],
  "properties": {
    "raw_id": {"type": "string", "format": "uuid"},
    "source_id": {"type": "string"},
    "ingest_ts": {"type": "string", "format": "date-time"},
    "payload_ref": {"type": "string"},
    "payload_hash": {"type": "string", "pattern": "^sha256:"},
    "content_type": {"type": "string"},
    "schema_version": {"type": "string"}
  }
}
```

## RawEvent

ECS-compatible subset. Fields:

| Field | Type | Description |
|---|---|---|
| `alert_id` | uuid | Unique alert identifier |
| `raw_id` | uuid \| null | Reference to source `RawEvent` |
| `source` | string | Source system name |
| `source_type` | string | Source type/category |
| `event_ts` | datetime | Event occurrence time |
| `ingest_ts` | datetime | Ingestion time |
| `category` | string | Event category (authentication, process, network, file, database, cloud, other) |
| `action` | string \| null | Event action |
| `severity` | string | Alert severity (info, low, medium, high, critical) |
| `outcome` | string \| null | Event outcome (success, failure, unknown) |
| `source_ip` | string \| null | Source IP address |
| `destination_ip` | string \| null | Destination IP address |
| `source_port` | integer \| null | Source port |
| `destination_port` | integer \| null | Destination port |
| `protocol` | string \| null | Network protocol |
| `username` | string \| null | User name |
| `hostname` | string \| null | Host name |
| `process_name` | string \| null | Process name |
| `command_line` | string \| null | Process command line |
| `file_path` | string \| null | File path |
| `authentication_status` | string \| null | Authentication result |
| `network_status` | string \| null | Network connection status |
| `host` | object | Host details (nested) |
| `user` | object | User details (nested) |
| `process` | object | Process details (nested) |
| `network` | object | Network details (nested) |
| `file` | object | File details (nested) |
| `labels` | object | Key-value labels |
| `enrichment` | object | Enrichment data |
| `provenance` | object | Processing provenance |
| `dedup_fingerprint` | string \| null | Deduplication fingerprint |
| `schema_version` | string | Schema version |

Missing values are never invented — absent fields remain `null`.

## Signal

| Field | Type | Description |
|---|---|---|
| `signal_id` | uuid | Unique signal identifier |
| `detector_id` | string | Detector that fired (e.g., `custom:rule-id`) |
| `detector_type` | string | `deterministic` or `ml` |
| `alert_ids` | uuid[] | Source alert IDs that triggered the detection |
| `rule_id` | string \| null | Rule identifier |
| `severity` | string | info, low, medium, high, critical |
| `score` | float | Anomaly/confidence score (0.0-1.0) |
| `confidence` | float | Confidence in the detection (0.0-1.0) |
| `explanation` | string | Human-readable detection rationale |
| `mitre_techniques` | string[] | MITRE ATT&CK technique IDs |
| `evidence_refs` | uuid[] | References to supporting evidence |
| `model_id` | string \| null | ML model ID (for ML detections) |
| `model_version` | string \| null | ML model version |
| `feature_snapshot` | object | Feature values used (for ML detections) |
| `created_at` | datetime | Detection timestamp |
| `schema_version` | string | Schema version |

## Incident
`model_id`, `model_version`, `feature_snapshot`.

## Incident
`incident_id`, `title`, `status` (`new`|`triage`|`investigating`|`correlating`|`evidence_validated`|`agent_reasoning`|`decision_pending`|`awaiting_approval`|`auto_approved`|`executing`|`executed`|`reporting`|`closed_resolved`|`reopened`), `severity`, `signals`, `entities`, `timeline`, `intel_matches`, `mitre_techniques`, `assignee`, `sla`, `provenance`.

## EvidenceBundle (the only LLM input)
`bundle_id`, `incident_id`, `items[]` (each: `evidence_id`, `kind`, `summary`,
`redacted_fields`, `token_estimate`), `budget` (`max_tokens`, `used_tokens`, `truncated`).

## AgentFinding
`finding_id`, `incident_id`, `role`, `provider_alias`, `model_alias`, `conclusion`,
`confidence`, `cited_evidence_ids[]`, `recommended_actions[]`, `token_usage`, `latency_ms`,
`prompt_version`, `created_at`.

## ProposedAction / ApprovalDecision / ActionResult
Action: `action_type`, `target`, `params`, `rationale`, `blast_radius`, `idempotency_key`,
`reversible`, `dry_run`. Decision: `policy_id`, `mode` (`auto`|`human`), `decision`,
`approver`, `reason`, `decided_at`. Result: `status`, `output_ref`, `rollback_ref`,
`executed_at`.

## Report / Feedback
Report sections built from evidence. Feedback: verdict (`TP`|`FP`|`FN`), severity adjust,
comments.

## Schema versioning
Every contract carries `schema_version`. Incompatible versions fail closed.
