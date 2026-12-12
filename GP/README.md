# Autonomous SOC Platform

Offline-capable, modular, evidence-driven Autonomous SOC system with Tier 1 triage,
Tier 2 investigation, and human-approval-gated controlled response.

## Current status

**Design and documentation phase only. No Python implementation has been written yet.**

All files in this repository are specification and architecture documents. The
implementation roadmap (`IMPLEMENTATION_ROADMAP.md`) defines Phase 0 (scaffolding,
contracts, tests) as the first coding milestone.

```
ARCHITECTURE.md   MODULES.md        PIPELINE.md
CONFIGURATION.md  INTEGRATION_GUIDE.md API_REFERENCE.md
DATA_SCHEMAS.md   MODELS_AND_ALGORITHMS.md SOC_WORKFLOWS.md
RESPONSE_PLAYBOOKS.md TESTING.md      SECURITY_REVIEW.md
RESEARCH_CONTRIBUTIONS.md PROJECT_STATUS.md CHANGELOG.md

docs/diagrams/   overall_architecture.md
                 complete_pipeline.md
                 ingestion_flow.md
                 event_processing.md
                 tier1_triage.md
                 tier2_investigation.md
                 llm_orchestration.md
                 model_routing.md
                 incident_lifecycle.md
                 response_workflow.md
                 integration_architecture.md
```

## What the platform does

| Responsibility | Owner |
|---|---|
| Tier 1 alert triage | Python deterministic processing |
| Tier 2 incident investigation | Python + optional ML |
| Evidence collection & validation | Python |
| LLM reasoning | Configurable local / remote providers (bounded evidence only) |
| Decision & policy | Python policy engine + human approval |
| Response execution | Playbook-gated integrations, dry-run by default |
| Reporting, feedback, evaluation | Python |

## Prerequisites

- Python 3.11+
- `pip` (or `uv`)
- Optional: local LLM runtime (Ollama / llama.cpp / any OpenAI-compatible server) for agent stages

## Installation (placeholder)

The `soc/` package skeleton is not yet implemented. Once Phase 0 lands:

```bash
cd soc
python -m venv .venv
. .venv/bin/activate
pip install -e .
```

## Configuration

Copy `soc/config/default.yaml` and select a profile (`offline`, `hybrid`, `range`).
Secrets are referenced via `${env:VAR}` or `${file:/path}` — nothing is hardcoded.
See `CONFIGURATION.md`.

## Running (placeholder)

```bash
# Placeholder commands — implemented in Phase 0+
soc health
soc ingest --source dataset --path datasets/sample.json
soc detect --replay
soc triage
soc report --incident <id> --format md
```

## Testing

See `TESTING.md`. No test suite exists yet; it is created in Phase 0.

## Connecting the Cyber Range

The Cyber Range is a separate system. Integration is via the versioned
`RangeAdapter` contract (JSON/HTTP). See `INTEGRATION_GUIDE.md` and
`docs/diagrams/integration_architecture.md`.

## Documentation map

- `ARCHITECTURE.md` — system design, layers, principles, boundaries
- `MODULES.md` — module responsibilities, interfaces, dependency plan
- `PIPELINE.md` — central end-to-end workflow description
- `CONFIGURATION.md` — configuration, profiles, secret references
- `INTEGRATION_GUIDE.md` — connecting external systems and the Cyber Range
- `API_REFERENCE.md` — Python module API (to be filled as code is written)
- `DATA_SCHEMAS.md` — JSON schemas for alerts, incidents, evidence, reports
- `MODELS_AND_ALGORITHMS.md` — domain models and deterministic algorithms
- `SOC_WORKFLOWS.md` — Tier 1, Tier 2, and response workflows
- `RESPONSE_PLAYBOOKS.md` — controlled response playbooks
- `TESTING.md` — testing strategy and acceptance criteria
- `SECURITY_REVIEW.md` — security analysis and privacy controls
- `RESEARCH_CONTRIBUTIONS.md` — research contributions and evaluation approach
- `PROJECT_STATUS.md` — implementation status
- `CHANGELOG.md` — change log
