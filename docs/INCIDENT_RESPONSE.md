# Incident Response Runbook

Scope: A2A-Link organizations running the M1 static federation. This runbook
covers key compromise, revocation propagation and `manual_required` effect
triage. Preserve evidence (signed receipts, audit events, revocation proofs)
before taking destructive action; never delete a `commit_unknown` record.

## Severity ladder

| Severity | Trigger | Target action |
|---|---|---|
| **SEV-1** | Org root or human signing key confirmed compromised; dangerous effects may be forged | Freeze dangerous path, revoke keys, rotate root, notify peers |
| **SEV-2** | Untrusted actor holds a valid capability or approval; revocation lag detected | Revoke capability/principal, bump epoch, fail-closed verification |
| **SEV-3** | `commit_unknown` / `manual_required` effects, reconciliation disputes | Recover from authoritative adapter; escalate to human if unresolved |
| **SEV-4** | Transport partition, outbox backlog, replay rejection | Reconnect, monitor outbox, confirm idempotent replay |

## 1. Key compromise (SEV-1)

1. **Stop the bleeding**: revoke the affected `PrincipalRecord` / `HarnessRecord`
   (`status = revoked`) and publish an online `RevocationProof` for the affected
   subject. Dangerous executions fail closed until a fresh proof returns active.
2. **Rotate**: issue a `KeyRotation` from the current epoch to the next epoch,
   signed by the recovery quorum. Skipped epochs and revoked old keys are rejected
   (`ID_ROTATION_INVALID`, `ID_KEY_REVOKED`).
3. **Bump revocation epochs** in every new `CapabilityGrant`; proofs with a newer
   epoch than the grant are rejected (`CAP_REVOCATION_EPOCH_STALE`).
4. **Notify peers** through the operator channel and re-run admission checks from
   `docs/ONBOARDING.md`; do not rely on the async revocation notice alone — the
   pre-commit query is the authoritative gate.
5. Record the incident timeline, affected key ids, epoch before/after and the new
   genesis fingerprint.

## 2. Revocation propagation (SEV-2)

- Revocation is **monotonic**: an epoch can only move forward. A signed epoch
  rollback is rejected (`ID_REVOCATION_EPOCH_CONFLICT`).
- Unsigned revocation notices are rejected (`ENV_INVALID_SIGNATURE`).
- The pre-commit online query is challenge-bound and dual-organization: a
  missing, stale, expired or unreachable proof fails closed with
  `ID_REVOCATION_STATE_STALE`; a revoked subject returns `ID_SUBJECT_REVOKED`; a
  revoked capability returns `CAP_REVOKED`.
- If a region is partitioned, dangerous commits must be blocked rather than
  allowed on cached/static proofs. Restore the oracle connection, then re-run the
  affected grants.

## 3. `commit_unknown` triage (SEV-3)

`commit_unknown` means the outcome of a commit is not known. **Never replay a
commit** (`RCPT_INVALID_STATE_TRANSITION`); resolve only from the authoritative
adapter.

1. Run recovery for the effect:
   - `recover_pending_unknowns(resource_org, now, recovery_deadline)` sweeps every
     locally tracked `commit_unknown`.
   - `recover(effect_id, effect_idempotency_key, …)` also handles cold starts when
     the local record was lost.
2. Interpret the outcome:

| Authoritative query | Result | Operator action |
|---|---|---|
| `Committed(proof)` | `committed` | Verify `effect_id`, idempotency key and `fencing_token` match; reconcile receipt |
| `NotCommitted` | `not_committed` | Zero side effects; safe to re-drive as a **new** task with new approval/capability |
| `Unknown` / adapter error | retry (`RCPT_EFFECT_UNKNOWN`) | Back off and retry the query; do not guess |
| Deadline exceeded / no authoritative query | `manual_required` | Escalate to a human; inspect the resource ledger out of band |

3. A stale fence never revives an old effect: `not_dispatched → not_committed`
   and `dispatched|unknown → commit_unknown`. Re-driving after a fence change
   always requires a new task, approval and capability.
4. `commit_unknown` effects cannot be compensated directly
   (`RCPT_INVALID_STATE_TRANSITION`); resolve the effect first.

## 4. Reconciliation disputes (SEV-3)

- Missing counter-signature is **not** an error: the receipt stays `committed`
  with `reconciliation_state = pending`.
- An invalid/tampered counter-signature keeps the committed fact and moves
  `reconciliation_state` to `disputed` (`RCPT_INVALID_SIGNATURE` /
  `RCPT_CHAIN_HASH_MISMATCH`). Never roll back the effect.
- A counter-signature must come from an independent counterparty identity and
  key; a receipt author self-signing to fabricate `confirmed` is rejected.
- Resolve a dispute with signed human resolution or a later valid proof, and
  preserve the dispute history.

## 5. Audit evidence to preserve

- Signed `TaskReceipt`s (original + counter-signatures) and `AuditEvent` hash chains.
- The `RevocationProof` used at commit time (challenge nonce, epoch, status).
- Adapter `EffectSnapshot`s showing `state`, `dispatch_state`, `fencing_token`.
- The exact genesis / constitution hash in force during the incident.

## 6. Verification after recovery

```bash
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo test --workspace
cargo run -p a2a-node -- --self-check   # expect online_revocation=verified
```

Close the incident only when the conformance matrix is 82/82 and every affected
effect is in a terminal or explicitly human-owned state.
