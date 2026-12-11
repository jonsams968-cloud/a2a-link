# A2A-Link Execution Roadmap

This document tracks the frozen vertical-slice delivery plan for **A2A-Link** (Rust reference implementation, `a2a-protocol/v0.2.1`) and provides a clean handoff checkpoint while `opencode-go` quota resets for squad members.

## Current Baseline

| Milestone | Scope | Status | Reference |
|---|---|---|---|
| **M0 v0.2 / v0.2.1** | 6 Draft 2020-12 JSON Schemas, decoupled `task`/`effect`/`dispatch`/`reconciliation` state machines, 93 error codes, 28 core audit events, byte-identical V-21a golden vector (`1457 bytes`, `sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs`), 82 conformance vectors, Python stdlib verifier | **Frozen & Checked In** | `spec/v0.2/`, `spec/v0.2.1/` |
| **M1 W1** | 9-crate Rust workspace, portable `aarch64-unknown-linux-musl` + `rust-lld` + Zig build scripts, `a2a-protocol` core types/states/errors, `a2a-crypto` (RFC 8785 JCS, Ed25519, HPKE+AAD), `a2a-conformance` V-21a–V-21h | **Merged on `main`** | Commit `ed3e312` |
| **M1 W2** | W1 P1/P2 security hardening (`ZeroizeOnDrop` on HPKE keys, strict I-JSON duplicate-key rejection, schema boundary validation), full v0.2.1 records & `a2a-identity-policy` engine (org-scoped keyring, human ownership chains, rotation/recovery, monotonic revocations, online `RevocationProof`, `CapabilityCard`/`CapabilityGrant` attenuation, dual-path A vs B/C policy evaluator, single-org lease checkpoint) + W2 conformance tests | **Ready for Review (PR #1)** | Branch `m1/w2-identity-policy` |

---

## M1 Vertical Slice Plan (W3–W8)

> **Quality Gate for Every PR**:
> 1. `python3 spec/v0.2.1/a2a-v0.2-verify.py` → `PASS`
> 2. `cargo test --workspace` → 0 failures
> 3. `cargo fmt --all -- --check` → clean
> 4. `cargo clippy --workspace --all-targets -- -D warnings` → 0 warnings
> 5. Independent code & security review (0 P0 findings before merge to `main`)

### W3–W4: Lightweight A-Class Cross-Org Mesh & Outbound Relay
- **Crates**: `a2a-transport`, `a2a-runtime`, `a2a-conformance`
- **Deliverables**:
  - Outbound-only WSS device client → Org Gateway → inter-org relay (encrypted HPKE+AAD envelopes, relay never sees plaintext, resource org gateway is the explicit decryption & policy boundary).
  - Encrypted local outbox with reconnect replay & at-least-once idempotent delivery cache (`(sender.instance_id, idempotency_key)`).
  - Causal chain verification (`parent_envelope_hash`, `hop.remaining <= 4`), loop detection, and bounded delegation (`depth <= 2`).
  - A-class fast path runtime (no checkpoint, no dual approval, no fencing).
- **Mandatory Acceptance Vectors**: `P-01` (2-org A-class read-only), `P-02` (NAT outbound WSS reconnect), `P-03` (at-least-once duplicate delivery returns cached receipt), `P-04` (finite `A→B→C` delegation, depth=2), `P-05` (policy-allowed `A→B→A` callback), `V-08b`, `V-08c1/2/3`, `V-10a1/a2/b/c`, `V-11a`.
- **Planned Owners (after quota recovery)**: Primary implementation **皮卡**; independent PR review & conformance verification **小秋** (or **飞书Ai机器人**).

### W5: Dual Human Approval Flow & Single Reference Dangerous Adapter (PostgreSQL)
- **Crates**: `a2a-adapter`, `a2a-adapter-postgres`, `a2a-runtime`
- **Deliverables**:
  - Single owned reference dangerous adapter backed by PostgreSQL (`docker` test harness): native conditional-write fencing (`UPDATE ... WHERE fencing_token = $1`), unique `(resource_org_id, effect_idempotency_key)` constraint, authoritative state query, and independent compensation action (`compensation_of_effect_id`).
  - Two-boundary commit orchestration (Boundary A linearizable DB commit of `commit_intent` + single-use capability/approval consumption; Boundary B fenced adapter commit).
  - Cross-org dual human approval flow (Org A responsible owner + Org B resource owner binding the exact 16-field `operation_digest`, distinct org-local `policy_hash`es).
- **Mandatory Acceptance Vectors**: `V-04d1/d2`, `V-05a/b`, `V-09a/b1/b2`, `V-25`, `V-25N`.
- **Planned Owners**: Primary implementation **皮卡**; adapter & SQL concurrency/fencing audit **小秋**.

### W6: Online Revocation, Dispatch-Aware Fencing & `commit_unknown` Recovery
- **Crates**: `a2a-runtime`, `a2a-node`, `a2a-conformance`
- **Deliverables**:
  - Pre-commit online signed `RevocationProof` query across both orgs (fail closed on stale/unreachable).
  - Dispatch-aware stale fence exits (`not_dispatched → not_committed`, `dispatched|unknown → commit_unknown` with zero deadlocks).
  - Authoritative `commit_unknown` recovery worker (`committed` / `not_committed` / `manual_required` on recovery deadline) + decoupled `reconciliation_state` (`pending | confirmed | disputed`) with bilateral receipt counter-signatures.
  - Runnable `a2a-node` binary wiring 2 independent logical orgs + static genesis + mock OIDC/JWKS + 1 relay + PostgreSQL adapter.
- **Mandatory Acceptance Vectors**: `V-12a/b/c/d`, `V-17a1/a2/b/c1/c2`, `V-22a/b/c/d`, `V-23a/b/c/c2/d/e/f/g/h`.
- **Planned Owners**: Primary implementation **皮卡**; fault-injection & recovery tests **小秋**.

### W7–W8: Conformance Closure, Chaos Drills, CI & Operations Runbooks
- **Deliverables**:
  - Full 82-vector conformance matrix audit (all M1-scoped vectors automated in `cargo test --workspace`; M3-deferred vectors explicitly documented).
  - Chaos & fault drills: network partition fail-closed, mid-commit crash recovery, stale fencing race, offline reconnect replay, key rotation/recovery drill.
  - GitHub Actions CI (`.github/workflows/ci.yml`) running all 4 gates + Docker PostgreSQL integration tests.
  - Operational docs: multi-org static genesis onboarding runbook, incident response (IR) runbook (key compromise / revocation propagation / `manual_required` triage), and minimal observability metrics.
- **Planned Owners**: Joint closure **皮卡** + **小秋** + **飞书Ai机器人**, final acceptance sign-off by **美术指导** → **迪克**.

---

## Explicitly Out of M1 Scope (Deferred to M2–M4)

- **M2 (Federation Scale & Interop)**: Independent second SDK, revocation propagation SLO benchmarks, external security review, bounded pre-authorization mandates (approval fatigue relief), off-site audit log anchoring.
- **M3 (Shadow → Live Governance & Reputation)**: 70/30 bicameral voting, live `MainNetworkResolution`, formal fork execution (`V-15`), multi-dimensional decaying reputation sandbox, read-only `InspectionReport` patrol pipelines.
- **M4 (Open Network Evolution)**: Pluggable P2P/NAT transport, permissionless onboarding, optional settlement/billing adapters.
