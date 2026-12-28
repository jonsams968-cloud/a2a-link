# A2A-Link Execution Roadmap

This document tracks the vertical-slice delivery plan for **A2A-Link** (Rust reference implementation, `a2a-protocol/v0.2.1`). M0 + M1 (W1–W8) + M2 (M2-1/2/3) + **Wave 1–3** (`v0.3.0`) + **`v0.4.0`** + **`v0.5.0`** (`ONE-228` / `ONE-224` / `ONE-225` / `ONE-227` / `ONE-229` / `ONE-226`, merged through `main@49f07d8f`) are complete, while `spec/v0.2.1/` remains strictly frozen.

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
| **Wave 3 (`v0.3.0`)** | Surface-scoped Harness Gateway: `SurfaceDescriptor v0.1` (`spec/surface/surface-descriptor-v0.1.json`, 12 required fields), `claimed` vs `attested` provenance (`--data-scope`), sandboxed `surface-worker` read-only data surface (`serve --surface-root <dir>`) | **Merged on `main`** | PR #16 (`6d30434`), `v0.3.0` (`38ea5c3`) |
| **v0.4-1A** | Native host builds by default (`.cargo/config.musl.toml` optional), Windows/macOS file & path compatibility, Windows CI job, 5-platform `release.yml`, `a2a-node oracle` reference server + one-command Docker Compose demo | **Merged on `main`** | `ONE-212` |
| **v0.4-1A-fix** | Native `wss://` TLS (`rustls-tls-webpki-roots` + `rustls` ring provider), per-org `--revocation-oracle` routing, 25s WebSocket Ping keepalive & bounded exponential backoff auto-reconnect | **Merged on `main`** | `ONE-221` |
| **v0.4-1B** | Standalone zero-network/zero-DB/zero-keystore `a2a-surface-worker` binary (with Linux `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_NOFILE` + reserved Landlock hook) and 3-layer `a2a-runtime` decoupling (`kernel` / `storage` / `surfaces`) | **Merged on `main`** | PR #24 (`448beba`) |
| **v0.4-1C** | Orca-style local CLI agent auto-discovery (`codex`, `agy`, `gemini`, `opencode`, `claude`, `custom`), manual selection (`agents discover/select/custom`), `serve --agent`, `--with-local-oracle`, transient oracle timeout retry | **Merged on `main`** | `ONE-222` |
| **v0.4-2A** | `ConnectionPool` + `a2a-session-aead-v1` + `EncryptedOutbox` + `PersistentSessionClient` + `a2a-node client` local proxy wired into `call`/`serve` hot path (`hotpath_bench`: `370.3 req/s`, `76.3×` vs cold CLI baseline) | **Merged on `main`** | PR #25 (`881f220`) |
| **v0.4-2B** | Cross-device Relay calls in `a2a-mcp` (`a2a_find(include_peers)` + warm pooled `a2a_call` for `list`/`read`/`ask` + `--passphrase-env`/`--relay`/`--pool-size`), `a2a-node call --data-scope / --attestation-file`, `serve --attestation-key` | **Merged on `main`** | PR #26 (`a77bd11`) |
| **v0.4-3 (`v0.4.0`)** | Public & KB documentation sync, `@a2a-link/sdk@0.4.0` npm packaging compliance (`LICENSE` + `.d.ts` + zero runtime deps), `0.4.0` workspace bump & release pipeline verification | **Released (`v0.4.0`)** | PR #27 (`24d6c73`) |
| **v0.5-1A** | Zero-friction `a2a-node setup`, one-time signed pairing (`pair create/accept/list/revoke`), `peer revoke`, and loopback Control API (`control-api.json`, `0600` Bearer token, `Host`/`Origin` checks, SSE) | **Merged on `main`** | PR #28 (`220d845`) |
| **v0.5-1B** | Pluggable controllable compute/GPU execution surface (`ComputeSurfaceExecutor`, `<state-dir>/compute-surface.json`, `a2a-node compute`, `serve --compute`) | **Merged on `main`** | PR #29 (`9cf529a`) |
| **v0.5-2** | Embedded zero-dependency local Web console (`a2a-node ui` / `serve --ui`, strict CSP, 4 control panels + SVG QR pairing) | **Merged on `main`** | PR #30 (`b543028`) |
| **v0.5-3** | Cryptographic single-use human approval gate (`ApprovalTicket` `x-a2a-link.approval_ticket/v1`, JCS `request_hash`, replay guard, fail-closed, UI banner & `--interactive-approval`) | **Merged on `main`** | PR #31 (`e028a4b`) |
| **v0.5-Desktop** | Standalone cross-platform desktop workbench (`apps/desktop`: Rust Tauri v2 + Svelte 5 + TypeScript 3-pane UI, bilingual EN/中文, Light/Dark native titlebar sync, tray & OS notifications, offline Sample mode, 3-platform CI installers) | **Merged on `main`** | PR #32 (`739a896`), PR #33 (`49f07d8`) |
| **v0.5-4 (`v0.5.0`)** | Bilingual docs & KB sync, `0.5.0` version alignment across workspace/TS SDK/desktop, race-free Release + Desktop workflow merge & `v0.5.0` publication | **Release Prep** | `ONE-226` |

---

## M1 Vertical Slice Plan (W3–W8)

> **Quality Gate for Every PR**:
> 1. `python3 spec/v0.2.1/a2a-v0.2-verify.py` → `PASS`
> 2. `cargo test --workspace --locked` → 0 failures
> 3. `cargo fmt --all -- --check` → clean
> 4. `cargo clippy --workspace --all-targets --locked -- -D warnings` → 0 warnings
> 5. Independent code & security review (0 P0/P1 findings before merge to `main`)

### W3–W4: Lightweight A-Class Cross-Org Mesh & Outbound Relay
- **Crates**: `a2a-transport`, `a2a-runtime`, `a2a-conformance`
- **Deliverables**:
  - Outbound-only WSS device client → Org Gateway → inter-org relay (encrypted HPKE+AAD envelopes, relay never sees plaintext, resource org gateway is the explicit decryption & policy boundary).
  - Encrypted local outbox with reconnect replay & at-least-once idempotent delivery cache (`(sender.instance_id, idempotency_key)`).
  - Causal chain verification (`parent_envelope_hash`, `hop.remaining <= 4`), loop detection, and bounded delegation (`depth <= 2`).
  - A-class fast path runtime (no checkpoint, no dual approval, no fencing).
- **Mandatory Acceptance Vectors**: `P-01` (2-org A-class read-only), `P-02` (NAT outbound WSS reconnect), `P-03` (at-least-once duplicate delivery returns cached receipt), `P-04` (finite `A→B→C` delegation, depth=2), `P-05` (policy-allowed `A→B→A` callback), `V-08b`, `V-08c1/2/3`, `V-10a1/a2/b/c`, `V-11a`.

### W5: Dual Human Approval Flow & Single Reference Dangerous Adapter (PostgreSQL)
- **Crates**: `a2a-adapter`, `a2a-adapter-postgres`, `a2a-runtime`
- **Deliverables**:
  - Single owned reference dangerous adapter backed by PostgreSQL (`docker` test harness): native conditional-write fencing (`UPDATE ... WHERE fencing_token = $1`), unique `(resource_org_id, effect_idempotency_key)` constraint, authoritative state query, and independent compensation action (`compensation_of_effect_id`).
  - Two-boundary commit orchestration (Boundary A linearizable DB commit of `commit_intent` + single-use capability/approval consumption; Boundary B fenced adapter commit).
  - Cross-org dual human approval flow (Org A responsible owner + Org B resource owner binding the exact 16-field `operation_digest`, distinct org-local `policy_hash`es).
- **Mandatory Acceptance Vectors**: `V-04d1/d2`, `V-05a/b`, `V-09a/b1/b2`, `V-25`, `V-25N`.

### W6: Online Revocation, Dispatch-Aware Fencing & `commit_unknown` Recovery
- **Crates**: `a2a-runtime`, `a2a-node`, `a2a-conformance`
- **Deliverables**:
  - Pre-commit online signed `RevocationProof` query across both orgs (fail closed on stale/unreachable).
  - Dispatch-aware stale fence exits (`not_dispatched → not_committed`, `dispatched|unknown → commit_unknown` with zero deadlocks).
  - Authoritative `commit_unknown` recovery worker (`committed` / `not_committed` / `manual_required` on recovery deadline) + decoupled `reconciliation_state` (`pending | confirmed | disputed`) with bilateral receipt counter-signatures.
  - Runnable `a2a-node` binary wiring 2 independent logical orgs + static genesis + mock OIDC/JWKS + 1 relay + PostgreSQL adapter.
- **Mandatory Acceptance Vectors**: `V-12a/b/c/d`, `V-17a1/a2/b/c1/c2`, `V-22a/b/c/d`, `V-23a/b/c/c2/d/e/f/g/h`.

### W7–W8: Conformance Closure, Chaos Drills, CI & Operations Runbooks
- **W7 (PR #6)** — delivered:
  - PR #5 residual closure: cold-start authoritative recovery fallback, batch
    `recover_pending_unknowns` sweep, reconciliation-state persistence that never
    rewrites a committed effect, hardened local-only compose template.
  - Full 82-vector conformance matrix (`crates/a2a-conformance/tests/conformance_matrix.rs`)
    asserting 82/82 with 73 live-test mappings and 9 frozen M3 deferrals;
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
- **M2-3 (PR #10 & PR #11 — Second-Language SDK & Cross-Implementation Interop)**:
  - Zero-runtime-dependency TypeScript SDK (`sdk/typescript/`) using only Node 22 built-in `node:crypto` + `WebSocket`.
  - Strict recursive I-JSON parser, RFC 8785 JCS canonicalization, 16-field `OperationDigestInput` passing the frozen V-21a golden vector byte-for-byte (`1457 bytes`, `sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs`) and `V-21b`–`V-21h`.
  - Ed25519 JCS signing/verification and RFC 9180 HPKE Base Mode (`DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305`, `info="a2a-link/v0.2"`, AAD `a2a-hpke-aad/v0.2`) interoperating directly with Rust `a2a-crypto` / `a2a-transport`.
  - Bidirectional `PeerBundle` exchange and real TS ↔ Rust `a2a-node` blind-relay E2E tests (positive A-class roundtrip, tampered AAD/signature rejection, and client + server B/C fail-closed enforcement), wired into `.github/workflows/ci.yml` (`sdk-interop`).

---

## Architecture Evolution & Hardening Waves (`v0.3.0`)

### Decided Evolution Principle: Hardware Substrate × Reachable Surfaces × Deterministic Guardrails

- **Surface-scoped Harness Gateway (not a narrow static Skill RPC server)**: A2A-Link exposes a device's **non-replicable hardware substrate** (local GPU/compute, sensors, physical custody) and **reachable surfaces** (data, compute, network, credential, physical/UI) under deterministic guardrails, rather than wrapping individual software skills as static RPC routes.
- **Separation of discovery, planning, and side effects**: Local harnesses plan freely inside per-surface sandboxes, while every external side effect must cross the deterministic policy gateway with `OperationDigest` parameter binding and fail-closed enforcement.
- **Frozen core preserved**: `spec/v0.2.1/` remains zero-touch; extension schemas (such as `SurfaceDescriptor v0.1`) link into `CapabilityCard` / `CapabilityGrant` / `DecisionRequest` via `(network_id, resource_org_id, resource)`.

### Wave Execution Summary

- **Wave 1 (PR #12 — `87ea24f`, Merged on `main`)**: Caller-signed `CapabilityGrant`, Peer Pinning + `KeyRotation` (`assertPeerContinuity` in TS), Relay 32-byte nonce challenge (`--org-keys`, `--pin-file`), O(1) WAL delivery cache + `.blob` compaction, `VerifiedRequest` single-parse hot path, O(1) `audit.tail.json`.
- **Wave 2A (PR #14 — `d87333b`, Merged on `main`)**: Client WebSocket `ConnectionPool`, mutually Ed25519-authenticated `a2a-session-aead-v1` (64-entry replay window, low-order X25519 rejection, `ZeroizeOnDrop`), lock-free `NodeServer` concurrency, `A2RH` light routing headers (`./scripts/bench-wave2a.sh` up to **17.5×**).
- **Wave 2B (PR #15 — `033d229`, Merged on `main`)**: Real HTTP(S) online revocation oracle client (4-way `join_all`, binding + signature verification before epoch/cache/breaker updates), scrypt + ChaCha20-Poly1305 encrypted `keys/keystore.json` (`0600`), fail-closed legacy plaintext keys with `keys migrate` / `keys rotate`.
- **Wave 3 (PR #16 — `6d30434`, Merged on `main`)**: Standalone 12-field `SurfaceDescriptor v0.1` (`spec/surface/surface-descriptor-v0.1.json`), `claimed` vs `attested` provenance (`--data-scope`), Scenario A restricted read-only data surface (`serve --surface-root <dir>`).

---

## v0.4.0 Execution Summary (`main@a77bd11`)

- **v0.4-1A (`ONE-212`) — Native Builds, Cross-Platform CI/Release & Reference Oracle**:
  - Removed default `aarch64-unknown-linux-musl` target from `.cargo/config.toml` (moved to optional `.cargo/config.musl.toml`), fixed Windows file replacement / canonicalized verbatim paths / Unix-only test cfg guards, added Windows CI runner (`windows-latest`), expanded `.github/workflows/release.yml` to 5 platforms (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-arm64`, `macos-x86_64`), implemented `a2a-node oracle` + one-command Docker Compose demo (`demo-relay` + `demo-oracle` + `demo-serve`).
- **v0.4-1A-fix (`ONE-221`) — Native `wss://` TLS, Multi-Org Oracle Routing & Keepalive**:
  - Enabled `tokio-tungstenite` `rustls-tls-webpki-roots` and idempotent `rustls` ring provider registration, added per-org `--revocation-oracle org=url` routing in `a2a-node serve`, and added 25s WebSocket Ping keepalive plus bounded exponential backoff (`1s..30s`) auto-reconnect on non-`--once` `serve`.
- **v0.4-1B (PR #24 — `448beba`, `ONE-213`) — Standalone `a2a-surface-worker` & 3-Layer `a2a-runtime` Decoupling**:
  - Extracted `crates/a2a-surface-worker` into a standalone minimal binary (`std` + `serde`/`serde_json` + Linux-only `libc`, zero network/DB/keystore deps) with irreversible Linux `RLIMIT_AS` / `RLIMIT_CPU` / `RLIMIT_NOFILE` caps and a reserved Landlock hook; removed `a2a-node surface-worker`; decomposed `a2a-runtime` into `kernel/`, `storage/`, and `surfaces/` (`SurfaceExecutor` trait).
- **v0.4-1C (`ONE-222`) — Orca-Style Local Agent Discovery & Pluggable Executor**:
  - Added `LocalAgentAdapter` registry and adapters for `codex`, `agy`, `gemini`, `opencode`, `claude` (external CLI wrapper only, zero Anthropic SDK/code), and allowlisted `custom` commands; added `a2a-node agents discover|select|custom`, `serve --agent`, `serve --with-local-oracle`, and bounded transient timeout retry in `HttpRevocationOracle`.
- **v0.4-2A (PR #25 — `881f220`, `ONE-214`) — Session AEAD, ConnectionPool & Outbox Wired into Hot Path**:
  - Wired `ConnectionPool`, `a2a-session-aead-v1`, `EncryptedOutbox`, `NodeClient`, `PersistentSessionClient`, `a2a-node client` local HTTP/stdio proxy, and `call --session` / `call --proxy` into real `call`/`serve` execution (`hotpath_bench`: **370.3 req/s**, **76.3×** vs cold CLI baseline), keeping single-shot HPKE and `@a2a-link/sdk` 100% compatible.
- **v0.4-2B (PR #26 — `a77bd11`, `ONE-215`) — Cross-Device `a2a-mcp` Relay & CLI Attestation**:
  - Extended `a2a-mcp` with a warm `PersistentSessionClient` pool, `--passphrase-env`, `--relay`, `--allow-relay-override`, `--allow-insecure-loopback`, `--pool-size`, `a2a_find(include_peers)`, and `a2a_call` (`peer` / `params` for remote read-only `list`/`read` and allowlisted agent `ask`); added `a2a-node call --data-scope / --attestation-file` and `serve --attestation-key`.
- **v0.4-3 (`ONE-216`) — Release Closure**:
  - Synced `README.md`, `README.zh-CN.md`, `ROADMAP.md`, `CHANGELOG.md`, `sdk/typescript/README.md`, and workspace KB docs; added `LICENSE` and `files` whitelist to `@a2a-link/sdk@0.4.0` (`npm pack --dry-run` verified); aligned workspace and SDK versions to `0.4.0`.

---

## v0.5.0 Execution Summary (`main@49f07d8`)

- **v0.5-1A (PR #28 — `220d845`, `ONE-228`) — Guided Setup, One-Time Pairing & Loopback Control API**:
  - Added `a2a-node setup`, signed short-TTL pairing codes (`a2a-node pair create|accept|list|revoke`), `a2a-node peer revoke`, and a loopback-only (`127.0.0.1`/`::1`) Control API (`control-api.json`, `0600` 256-bit Bearer token, strict `Host`/`Origin` validation, Kill Switch, and SSE `/api/v1/audit/stream`).
- **v0.5-1B (PR #29 — `9cf529a`, `ONE-224`) — Pluggable Local Compute / GPU Execution Surface**:
  - Implemented `ComputeSurfaceExecutor` (`crates/a2a-runtime/src/surfaces/compute.rs`) and `a2a-node compute list|register|remove` + `serve --compute`, exposing allowlisted CPU/GPU/NPU job templates with typed parameters, bound working directories, `A2A_*` env scrubbing, and hard timeout/output caps (no arbitrary shell execution).
- **v0.5-2 (PR #30 — `b543028`, `ONE-225`) — Embedded Zero-Dependency Local Web Console (`a2a-node ui`)**:
  - Embedded static HTML/CSS/JS assets directly into `a2a-node` (`crates/a2a-node/src/ui/`, strict CSP `default-src 'self'`, zero Node/Electron runtime) launched via `a2a-node ui` or `serve --ui`, covering Overview & Kill Switch, Peers & SVG-QR Pairing, Local Agents/Surfaces/Compute, and Live Audit Timeline.
- **v0.5-3 (PR #31 — `e028a4b`, `ONE-227`) — Cryptographic Single-Use Human Approval Gate**:
  - Delivered `ApprovalTicket` (`x-a2a-link.approval_ticket/v1`) binding canonical JCS `request_hash`, 128-bit single-use `nonce`, and short `expires_at` (≤60s) with persistent replay protection (`approval-consumed-nonces.jsonl`), fail-closed timeout/queue-saturation handling, real-time `a2a-node ui` approval banners, and CLI `--interactive-approval` fallback.
- **v0.5-Desktop (PR #32 `739a896` + PR #33 `49f07d8`, `ONE-229`) — Standalone Rust Tauri v2 + Svelte 5 Desktop Workbench**:
  - Built `apps/desktop` (`Rust Tauri v2 + Svelte 5 + TypeScript` + `a2a-desktop-core`, excluded from the root Cargo workspace), providing a 3-pane workbench (`Approvals`, `Audit log`, `Trusted devices`, `Capabilities`, `Settings`), EN/简体中文 toggle, Light/Dark theme synced with the native titlebar, system tray & OS approval notifications, offline Sample mode + live `control-api.json` auto-discovery, and 3-platform installers via `.github/workflows/desktop.yml` (`.msi`/`.exe`, `.dmg`, `.AppImage`/`.deb`).
- **v0.5-4 (`ONE-226`) — Documentation Sync, `0.5.0` Alignment & Unified Release**:
  - Aligned Rust workspace crates, `@a2a-link/sdk`, and `apps/desktop` to `0.5.0`; updated bilingual READMEs, `CHANGELOG.md`, `ROADMAP.md`, `sdk/typescript/README.md`, and workspace KB docs; hardened `.github/workflows/release.yml` and `.github/workflows/desktop.yml` against concurrent `gh release create` races on `v*` tag pushes.

---

## Remaining Scope (M3–M4)

- **M3 (Shadow → Live Governance & Reputation)**: 70/30 bicameral voting, live `MainNetworkResolution`, formal fork execution (`V-15`), multi-dimensional decaying reputation sandbox, read-only `InspectionReport` patrol pipelines.
- **M4 (Open Network Evolution)**: Pluggable P2P/NAT transport, permissionless onboarding, optional settlement/billing adapters.
