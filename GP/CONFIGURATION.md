# CONFIGURATION — Autonomous SOC Platform

> All configuration is data-driven. No API keys, model names, endpoints, or credentials
> are hardcoded. Nothing in this file describes completed functionality; the config
> loader is created in Phase 0.

---

## Configuration layers (precedence, low → high)

1. `soc/config/default.yaml` — non-secret defaults
2. `soc/config/profiles/<profile>.yaml` — profile overrides (`offline`, `hybrid`, `range`)
3. Environment variables
4. CLI overrides

## Secret references

Secrets are never stored in YAML. They are referenced and resolved at startup:

- `${env:SOC_LLM_API_KEY}` — environment variable
- `${file:/run/secrets/llm_key}` — file contents

Unresolved required secrets cause fast failure with a clear message. Secret values are
never logged or included in object representations.

## Configuration structure

### `config/default.yaml`

The canonical configuration file is `config/default.yaml`. Copy it to
`config/local.yaml` for local overrides.

```yaml
project:
  name: "autonomous_soc"
  environment: "development"

privacy:
  data_classification: "test_data"
  redact_sensitive_fields: true
  allow_external_llm: true
  allowed_hosts: []
  pseudonymization:
    enabled: true
    method: "hmac"
    preserve_consistent_identity: true
    mapping_storage: "restricted"

llm:
  default_provider: "openai_compatible"
  default_model: "model-name"

  roles:
    triage:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_TRIAGE_API_KEY"
      model: "model-name"
      temperature: 0.0
      max_tokens: 1200

    facts:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_FACTS_API_KEY"
      model: "model-name"
      temperature: 0.0
      max_tokens: 1500

    planner:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_PLANNER_API_KEY"
      model: "model-name"
      temperature: 0.0
      max_tokens: 1200

    investigator:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_INVESTIGATOR_API_KEY"
      model: "model-name"
      temperature: 0.0
      max_tokens: 2500

    judge:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_JUDGE_API_KEY"
      model: "model-name"
      temperature: 0.0
      max_tokens: 1000

    remediation:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_REMEDIATION_API_KEY"
      model: "model-name"
      temperature: 0.2
      max_tokens: 1500

    report_writer:
      enabled: true
      provider: "openai_compatible"
      base_url: "https://example.com/v1"
      api_key_env: "SOC_REPORT_API_KEY"
      model: "model-name"
      temperature: 0.1
      max_tokens: 2000

  options:
    timeout_s: 60
    max_retries: 3
    max_concurrency: 3
    requests_per_minute: 30
    context_limit_tokens: 8000
    max_events_per_context: 30
    max_evidence_chars: 3000
    max_tool_calls_per_investigation: 12

ingestion:
  static_dataset_path: null
  stream_type: null
  stream_uri: null
  checkpoint_dir: .checkpoints

pipeline:
  mode: "static"
  batch_size: 500
  concurrency: 4
  output_dir: "outputs"
  cache_dir: ".cache"

detection:
  rules_dir: config/detections
  ml_enabled: false
  model_dir: models
  sigma_enabled: true
  isolation_forest_enabled: true
  lof_enabled: false
  one_class_svm_enabled: false
  dbscan_enabled: false

triage:
  auto_close_supported_false_positives: false
  escalation_threshold: 0.70
  require_evidence: true

investigation:
  attack_mapping_enabled: true
  threat_intelligence_enabled: true
  knowledge_graph_enabled: true

response:
  simulation_mode: true
  require_approval: true
  allow_automatic_containment: false
  allowed_actions: []

audit:
  enabled: true
  store_inputs: false
  store_outputs: true

feedback:
  enabled: true
  require_analyst_validation: true
```

## LLM Roles

Each role can be independently configured with its own provider, endpoint, model, and
parameters. Roles that are not explicitly configured use the defaults from
`default_provider` and `default_model`.

A disabled role (`enabled: false`) is never invoked by the LLM orchestration layer.

### Role configuration fields

| Field | Type | Description |
|---|---|---|
| `enabled` | boolean | Whether the role is active. Disabled roles never receive requests. |
| `provider` | string | Provider alias: `openai_compatible`, `ollama`, `gemini` |
| `base_url` | string | Base URL for the provider API |
| `api_key_env` | string | Environment variable name containing the API key (never the key itself) |
| `model` | string | Model identifier |
| `temperature` | float | Sampling temperature (0.0 = deterministic) |
| `max_tokens` | int | Maximum output tokens |
| `top_p` | float | Nucleus sampling parameter |
| `timeout_s` | int | Request timeout in seconds |
| `max_retries` | int | Maximum retry attempts |
| `retry_backoff_seconds` | float | Backoff between retries |

### Provider aliases

Roles reference provider aliases, not vendors:

```yaml
llm:
  providers:
    reasoning-local:
      type: openai_compatible
      endpoint_ref: ${env:SOC_LOCAL_LLM_ENDPOINT}
      model_alias: local-fast
    reasoning-remote:
      type: openai_compatible
      endpoint_ref: ${env:SOC_REMOTE_LLM_ENDPOINT}
      model_alias: remote-reasoning

  roles:
    triage:
      provider_alias: reasoning-local
      model_alias: local-fast
      max_input_tokens: 4096
      max_output_tokens: 1024
      temperature: 0.0
    investigator:
      provider_alias: reasoning-remote
      model_alias: remote-reasoning
      max_input_tokens: 8192
      max_output_tokens: 2048
```

### Provider support

| Provider | Description |
|---|---|
| `openai_compatible` | OpenAI-compatible API (OpenAI, Azure OpenAI, local servers) |
| `ollama` | Ollama local LLM runtime |
| `gemini` | Google Gemini API |

## Profiles

| Profile | Intended use |
|---|---|
| `offline` | SQLite + local files + local LLM; zero network required |
| `hybrid` | Offline core + optional remote LLM/intel providers |
| `range` | Range adapter enabled; replay/evaluation mode |

## Detection rules

Rule packs live in `soc/config/detections/*.yaml` and are versioned. Rule authoring is
config-only; no code change required to add or tune a rule.

## Response policies

Approval policy lives in `soc/config/response/policies.yaml`: allow / require-human /
deny based on severity, blast radius, grounding, and target criticality.

## Status

The `soc/config/` directory and loader are implemented in `src/autonomous_soc/core/config.py`.
