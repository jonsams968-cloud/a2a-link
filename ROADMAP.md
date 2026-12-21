# A2A-Link Execution Roadmap

This document tracks the vertical-slice delivery plan for **A2A-Link** (Rust reference implementation, `a2a-protocol/v0.2.1`). M0 + M1 (W1–W8) + M2 (M2-1/2/3) + **Wave 1–3** (`PR #12` / `PR #14` / `PR #15` / `PR #16`) are all merged on `main` (`6d30434`, 148 Rust + 21 TypeScript = 169/169 tests passing), while `spec/v0.2.1/` remains strictly frozen.

## Current Baseline

| Milestone | Scope | Status | Reference |
|---|---|---|---|
| **M0 v0.2 / v0.2.1** | 6 Draft 2020-12 JSON Schemas, decoupled `task`/`effect`/`dispatch`/`reconciliation` state machines, 93 error codes, 28 core audit events, byte-identical V-21a golden vector (`1457 bytes`, `sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs`), 82 conformance vectors, Python stdlib verifier | **Frozen & Checked In** | `spec/v0.2/`, `spec/v0.2.1/` |
| **M1 W1** | 9-crate Rust workspace, portable `aarch64-unknown-linux-musl` + `rust-lld` + Zig build scripts, `a2a-protocol` core types/states/errors, `a2a-crypto` (RFC 8785 JCS, Ed25519, HPKE+AAD), `a2a-conformance` V-21a–V-21h | **Merged on `main`** | Commit `ed3e312` |
| **M1 W2** | W1 P1/P2 security hardening (`ZeroizeOnDrop` on HPKE keys, strict I-JSON duplicate-key rejection, schema boundary validation), full v0.2.1 records & `a2a-identity-policy` engine + W2 conformance tests | **Merged on `main`** | PR #1 (`f1e14b9`) |
| **M1 W3** | `a2a-transport`: strict I-JSON codec, outbound WSS, blind relay, encrypted outbox reconnect, idempotent delivery cache, replay isolation | **Merged on `main`** | PR #2 (`7421ccb`) |
| **M1 W4** | `a2a-runtime` A-class lightweight cross-org orchestration (`P-01`/`P-04`/`P-05`/`V-08b/c`/`V-11a/b`, signed receipts, hash audit chain) | **Merged on `main`** | PR #3 (`7d85fa1`) |
| **M1 W5** | `a2a-adapter`, `a2a-adapter-postgres` (real PostgreSQL conditional write, unique idempotency, linearized reference adapter), B/C dual-approval two-boundary commit/compensation | **Merged on `main`** | PR #4 (`2861a21`) |
| **M1 W6** | Online dual-org revocation query enforced on every dangerous commit, dispatch-aware fence exits, authoritative `commit_unknown` recovery, decoupled `reconciliation_state`, runnable dual-org `a2a-node` + compose template | **Merged on `main`** | PR #5 (`1e39b7f`) |
| **M1 W7** | PR #5 residual closure (cold-start recovery fallback, batch recovery sweep, reconciliation persistence, compose hardening), 82/82 conformance matrix, M1 chaos drills, GitHub Actions CI (six gates + PostgreSQL integration), README + onboarding/IR runbooks | **Merged on `main`** | PR #6 (`f850612`) |
| **M1 W8 (L0)** | `CapabilityCard ↔ A2A Agent Card` discovery mapping, `a2a-node` L0 `init/find/call/audit` CLI, thin `a2a-mcp` stdio MCP server, README/ROADMAP updates | **Merged on `main`** | PR #7 (`814b5d6`) |
| **M2-1** | L0/MCP security hardening (`OpenOptionsExt::mode(0o600)`, `ZeroizeOnDrop`, default-locked `a2a-mcp` `--state-dir`), cross-process `a2a-node` blind relay / outbound `serve` / `call --relay` + loopback E2E tests, GitHub Release pipeline | **Merged on `main`** | PR #8 (`df6f433`) |
| **M2-2** | `BoundedPreAuthorization` (`V-06a`, closing conformance to 73/82) + revocation propagation SLO benchmarks, loopback IP-literal and relay live-provider hardening | **Merged on `main`** | PR #9 (`33a2f97`) |
| **M2-3** | Zero-runtime-dep TypeScript SDK (`sdk/typescript/`), byte-identical V-21a–h + RFC 9180 HPKE Base Mode + TS ↔ Rust `a2a-node` blind-relay interop + CI `sdk-interop` job + P1/P2 polish | **Merged on `main`** | PR #10 (`95ff8c6`), PR #11 (`3a1747c`) |
| **Wave 1** | Caller-signed `CapabilityGrant`, Peer Pinning + `KeyRotation` (`assertPeerContinuity`), Relay nonce challenge (`--org-keys`/`--pin-file`, `buildRelayRegistrationProof`), O(1) WAL delivery cache + blobs, O(1) `audit.tail.json` sidecar, `VerifiedRequest` single-parse hot path | **Merged on `main`** | PR #12 (`87ea24f`) |
| **Wave 2A** | Transport concurrency & speed: WebSocket connection pool, mutually authenticated extension session AEAD (`a2a-session-aead-v1`), lock-free/fine-grained `NodeServer` concurrency, lightweight `A2RH` relay routing headers + `./scripts/bench-wave2a.sh` release benchmarks (up to 17.5×) | **Merged on `main`** | PR #14 (`d87333b`) |
| **Wave 2B** | Production security anchors: real HTTP(S) online revocation oracle client (4-way `join_all` + TTL/epoch verification + circuit breaker + `serve` gate), scrypt + ChaCha20-Poly1305 encrypted `keys/keystore.json` + `keys migrate` / `keys rotate` | **Merged on `main`** | PR #15 (`033d229`) |
| **Wave 3** | Surface-scoped Harness Gateway: `SurfaceDescriptor v0.1` (`spec/surface/surface-descriptor-v0.1.json`, 12 required fields), `claimed` vs `attested` provenance (`--data-scope`), sandboxed `surface-worker` read-only data surface (`serve --surface-root <dir>`) | **Merged on `main`** | PR #16 (`6d30434`) |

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
- **W7 (PR #6)** — delivered:
  - PR #5 residual closure: cold-start authoritative recovery fallback, batch
    `recover_pending_unknowns` sweep, reconciliation-state persistence that never
    rewrites a committed effect, hardened local-only compose template.
  - Full 82-vector conformance matrix (`crates/a2a-conformance/tests/conformance_matrix.rs`)
    asserting 82/82 with 72 live-test mappings and 10 frozen M2/M3 deferrals;
    human-readable mirror in `docs/CONFORMANCE_MATRIX.md`.
  - Chaos & fault drills: online revocation unreachable fail-closed, mid-commit
    crash + cold-start recovery convergence, stale fencing, offline reconnect
    replay, key rotation.
  - GitHub Actions CI (`.github/workflows/ci.yml`): six-gate job plus a
    `postgres:16-alpine` service container job running real PostgreSQL migration,
    idempotency and fencing tests.
  - Operational docs: root `README.md`, `docs/ONBOARDING.md` (static genesis +
    OIDC/JWKS), `docs/INCIDENT_RESPONSE.md` (key compromise / revocation /
    `manual_required` triage).
- **W8 (PR #7)** — delivered:
  - `CapabilityCard ↔ A2A Agent Card` discovery mapping in `a2a-protocol`, with
    `x-a2a-link.discoveryOnly = true` and an explicit "not an execution grant"
    notice.
  - `a2a-node` L0 CLI: `init`, `find`, `call` (A-class only, real
    `LightweightGateway` receipts + audit chain), `audit --verify`, and
    `--version`; private keys stored `0600` in `~/.a2a-link` (configurable).
  - `a2a-mcp` thin stdio JSON-RPC MCP server exposing `a2a_find`, `a2a_call`
    (B/C fail-closed) and `a2a_audit`, with end-to-end tests.
  - README L0 quick start and MCP usage examples.
- **Planned Owners**: joint closure **皮卡** + **小秋** + **飞书Ai机器人**, final
  acceptance sign-off by **美术指导** → **迪克**.

---

## M2 Execution Plan (Federation Scale & Interop)

- **M2-1 (PR #8 — Security Hardening, Real Blind-Relay E2E & Release Pipeline)**:
  - Atomic `0o600` private key creation (`OpenOptionsExt::mode(0o600)`) and `ZeroizeOnDrop` on `LoadedState.encryption_private` in `a2a-runtime::l0`.
  - Default-locked `--state-dir` in `a2a-mcp` (tool `state_dir` overrides fail closed with `isError: true` unless `--allow-state-dir-override` is passed).
  - Real cross-process TCP/WebSocket blind relay (`a2a-node relay`), outbound provider (`a2a-node serve --relay`), peer exchange (`peer export/import`), and encrypted caller (`a2a-node call --relay`), enforcing `wss://` by default (`--allow-insecure-loopback` for loopback `ws://127.0.0.1` testing).
  - Automated `.github/workflows/release.yml` building Linux `x86_64` & `aarch64` release tarballs (`a2a-node` + `a2a-mcp`), `spec/v0.2.1` bundle, and `SHA256SUMS.txt`.
- **M2-2 (PR #9 — Bounded Pre-Authorization & SLO Benchmarks)**:
  - M2 extension schema (`spec/m2/bounded-preauth-v0.2.json`) plus dual-org-signed `BoundedPreAuthorization`, `PreAuthorizedTask`, and `PreAuthorizationAudit` records; frozen v0.2.1 files unchanged.
  - Runtime `execute_preauthorized` shares the online revocation gate with `execute_with_revocation`, additionally querying the mandate as a capability subject and failing closed on revoked mandates or stale holder key epochs.
  - `V-06a` closed by a live test (conformance now 73/82 covered, 9 deferred): aggregate usage past `approval_threshold` yields `policy.aggregate_impact` + `require_approval`, hard caps still raise `POLICY_TRACE_BUDGET_EXCEEDED`; Risk C and irreversible side effects are always denied; Risk B opt-in requires native fencing plus authoritative query support.
  - `revocation_slo.rs` covers four-tuple `(org_id, subject_type, subject_id, epoch)` + challenge cache isolation, fail-closed oracle modes, and a machine-readable p50/p95/p99 baseline.
  - Transport P2 hardening: `--allow-insecure-loopback` accepts only loopback IP literals (`127.0.0.0/8`, `::1`), not `localhost`; relay rejects a second live provider registration for the same org.
  - M2-3 (PR #10) remains the next planned work item.
- **M2-3 (PR #10 — Second-Language SDK & Cross-Implementation Interop)**:
  - Zero-runtime-dependency TypeScript SDK (`sdk/typescript/`) using only Node 22 built-in `node:crypto` + `WebSocket`.
  - Strict recursive I-JSON parser, RFC 8785 JCS canonicalization, 16-field `OperationDigestInput` passing the frozen V-21a golden vector byte-for-byte (`1457 bytes`, `sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs`) and `V-21b`–`V-21h`.
  - Ed25519 JCS signing/verification and RFC 9180 HPKE Base Mode (`DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305`, `info="a2a-link/v0.2"`, AAD `a2a-hpke-aad/v0.2`) interoperating directly with Rust `a2a-crypto` / `a2a-transport`.
  - Bidirectional `PeerBundle` exchange and real TS ↔ Rust `a2a-node` blind-relay E2E tests (positive A-class roundtrip, tampered AAD/signature rejection, and client + server B/C fail-closed enforcement), wired into `.github/workflows/ci.yml` (`sdk-interop`).

---

## Architecture Evolution & Hardening Waves (`main@6d30434`)

### Decided Evolution Principle: Hardware Substrate × Reachable Surfaces × Deterministic Guardrails

- **Surface-scoped Harness Gateway (not a narrow static Skill RPC server)**: A2A-Link exposes a device's **non-replicable hardware substrate** (local GPU/compute, sensors, physical custody) and **reachable surfaces** (data, compute, network, credential, physical/UI) under deterministic guardrails, rather than wrapping individual software skills as static RPC routes.
- **Separation of discovery, planning, and side effects**: Local harnesses plan freely inside per-surface sandboxes, while every external side effect must cross the deterministic policy gateway with `OperationDigest` parameter binding and fail-closed enforcement.
- **Frozen core preserved**: `spec/v0.2.1/` remains zero-touch; extension schemas (such as `SurfaceDescriptor v0.1`) link into `CapabilityCard` / `CapabilityGrant` / `DecisionRequest` via `(network_id, resource_org_id, resource)`.

### Wave Execution Roadmap

- **Wave 1 (PR #12 — `87ea24f`, Merged on `main`)**:
  - **Caller-signed `CapabilityGrant`**: Removed provider self-signing on remote A-class calls (`RemoteRequestPayload` + `a2a-l0-caller-grant/v1`); provider validates every grant field and caller org signature.
  - **Peer Pinning & `KeyRotation`**: `peer import` persists `.pin` fingerprints atomically; key changes require a valid `KeyRotation` chain (`assertPeerContinuity` in TS). Pre-Wave-1 state dirs missing `.pin` fail closed until `peer import` is re-run.
  - **Challenge-Authenticated Relay**: `relay` issues one-time 32-byte nonces (`a2a-relay-register-v1`) verified against `--org-keys` or persistent `--pin-file` (`relay-pins.json`).
  - **O(1) WAL & Hot-Path Caching**: `DeliveryCache` uses append-only `delivery-cache.wal` + validated hex `.blob` files (reclaimed via `compact()`); `NodeServer` caches verified state/peers, parses each envelope once via `VerifiedRequest`, and maintains O(1) `audit.tail.json` (`audit --verify` remains full-chain).
- **Wave 2A (PR #14 — `d87333b`, Merged on `main`)**:
  - Client WebSocket `ConnectionPool` with reconnect; extension-namespace `a2a-session-aead-v1` mutually Ed25519-authenticated X25519+HKDF+ChaCha20-Poly1305 session AEAD with monotonic nonces, `allows → aead_open → record` 64-entry replay window, low-order X25519 rejection, and `ZeroizeOnDrop` (single-shot HPKE preserved).
  - Removed `NodeServer` global `Mutex` bottleneck; `DeliveryInflightGuard` RAII + lock-free/double-checked TOFU relay pin persistence (`--pin-file` defaults inside `--state-dir`); `A2RH` light routing header forwarding + `./scripts/bench-wave2a.sh` release benchmark (up to **17.5×** throughput).
- **Wave 2B (PR #15 — `033d229`, Merged on `main`)**:
  - Real HTTP(S) online revocation oracle client (`--revocation-oracle` / `A2A_REVOCATION_ORACLE_URL`, loopback-only `http://` with `--allow-insecure-loopback`, IPv6 literal & chunked HTTP support), 4-way `join_all` concurrent checks (`PrecommitRevocationGuard` bounded FIFO), strict binding + Ed25519 signature verification before `verified_epochs`/cache/circuit-breaker updates, and lock-free `NodeServer` oracle I/O.
  - Encrypted private keys at rest in `keys/keystore.json` (`0600`, scrypt + random salt/nonce + ChaCha20-Poly1305 + AAD, `Zeroizing` key buffers), failing closed on any residual plaintext `keys/*.key` with crash-safe `keys migrate` and passphrase rotation `keys rotate --new-passphrase-env <VAR>`.
- **Wave 3 (PR #16 — `6d30434`, Merged on `main`)**:
  - Standalone 12-field `SurfaceDescriptor v0.1` (`spec/surface/surface-descriptor-v0.1.json`, `a2a-surface/v0.1`) signed with Ed25519 JCS and projected into `A2A Agent Card` (`x-a2a-link.surface`, `discoveryOnly: true`); near-zero config via `a2a-node serve --surface-root <dir>` (with `--surface-max-output-bytes`, `--surface-timeout-ms`, `--data-scope`).
  - Explicit `claimed` vs `attested` `ProofProvenance` (`ProofAttestation` + `attestation_ref`): `attested:` / `high_sensitivity:` scopes fail closed without valid third-party attestation.
  - Scenario A restricted read-only data surface (`a2a-node surface-worker`) executing every `list`/`read` in an `env_clear()` child process with canonicalized root confinement, symlink/traversal rejection, output cap, and timeout kill; Scenario B (local GPU/compute surface) remains the next hardware extension target.

---

## Remaining Scope (M3–M4)

- **M3 (Shadow → Live Governance & Reputation)**: 70/30 bicameral voting, live `MainNetworkResolution`, formal fork execution (`V-15`), multi-dimensional decaying reputation sandbox, read-only `InspectionReport` patrol pipelines.
- **M4 (Open Network Evolution)**: Pluggable P2P/NAT transport, permissionless onboarding, optional settlement/billing adapters.
