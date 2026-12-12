# TESTING — Autonomous SOC Platform

> Testing strategy. No test suite exists yet; created in Phase 0.

---

## Test levels

| Level | Scope | Gate |
|---|---|---|
| Unit | parsers, normalizers, dedup, rules, scoring, evidence selector, policy | deterministic fixtures |
| Contract | every adapter vs its port (LLM, range, intel, response) | shared contract suite |
| Integration | ingest → detect → triage → correlate → investigate on golden datasets | reproducible outputs |
| E2E | static dataset + range replay → triage + investigation report | offline deterministic path |
| Safety | redaction completeness, prompt-injection corpus, ungrounded-finding rejection | must pass before response phase |

## Determinism

Rules path must reproduce identical incidents for identical input + config + state.
Replay tests run in every CI pipeline.

## Coverage target

≥90% coverage on `core.*` pure logic; contract tests for every adapter.

## Independence

Every module is independently testable: dependencies injected via ports, no hidden
globals, no implicit I/O at import time. Fakes provided for every port.

## Status

No tests written yet. Test harness created in Phase 0.
