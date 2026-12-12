# RESPONSE PLAYBOOKS — Autonomous SOC Platform

> Controlled response playbooks. Nothing is implemented yet; playbooks are encoded in
> `soc/response/` starting in Phase 8 (M9).

---

## Principle

Actions are implemented through controlled playbooks and integrations — never unrestricted
LLM commands. Default mode: dry-run (no side effects). Human approval gate unless policy
explicitly auto-approves a bounded action class.

---

## Playbooks

| Playbook | Action | Approval | Reversible | Idempotency |
|---|---|---|---|---|
| IP Blocking | block_ip | Human (or auto per policy) | Yes (unblock) | Yes |
| Account Disabling | disable_user | Human | Yes (reenable) | Yes |
| Credential Rotation | rotate_credentials | Human | No | Yes |
| Session Revocation | revoke_session | Human | No | Yes |
| Endpoint Isolation | isolate_host | Human | Yes (de-isolate) | Yes |
| Process Termination | terminate_process | Human | No | Yes |
| Firewall Rule | add_firewall_rule | Human | Yes (remove rule) | Yes |
| File Quarantine | quarantine_file | Human | Yes (restore) | Yes |
| Network Policy | enforce_network_policy | Human | Yes (revert) | Yes |

---

## Execution rules

- Every action carries an `idempotency_key` to prevent duplicate execution on replay.
- `blast_radius` and `reversible` metadata inform the policy engine.
- `dry_run=true` by default; live execution requires policy + approval.
- All actions, approvals, and results are immutable in the audit log.
- Rollback hooks executed where reversible.
- LLM never executes actions; it only recommends via `AgentFinding`.
