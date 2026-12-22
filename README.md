# A2A-Link

[![CI](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml/badge.svg)](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.3.0-blue.svg)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.3.0)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**A2A-Link** is a **Surface-scoped Harness Gateway** for cross-device and
cross-organization agent collaboration. Rather than wrapping individual tools as
static RPC endpoints, it exposes a device's hardware substrate and reachable
surfaces (starting with restricted read-only data surfaces) under deterministic
guardrails: blind-relay HPKE+AAD envelopes, 17.5×-throughput mutually
authenticated session AEAD, human principal attribution, live online revocation
gates, and isolated subprocess execution.

The frozen protocol core is `a2a-protocol/v0.2.1` (`spec/v0.2.1/`): Draft 2020-12
JSON Schemas, decoupled `task` / `effect` / `dispatch` / `reconciliation` state
machines, 93 error codes, 28 core audit events, and 82 conformance vectors,
paired with extension schemas `spec/m2/bounded-preauth-v0.2.json` and
`spec/surface/surface-descriptor-v0.1.json`.

## Key Capabilities

- **End-to-End Blind Relay & High-Throughput Session AEAD**: Outbound WebSocket connections punch through NAT with no public IP required. Envelopes use HPKE+AAD (`hpke-x25519-chacha20poly1305`) plus extension-namespace mutually Ed25519-authenticated session AEAD (`a2a-session-aead-v1`, 17.5× throughput with `ConnectionPool` and `A2RH` header-only routing).
- **Human Accountability & Dual-Boundary Dangerous Execution**: Every capability chain traces back to a cryptographic human `principal_id`. A-class `resource.read` takes the fast path; B/C dangerous operations enforce 16-field `OperationDigestInput` (RFC 8785 JCS) binding, dual human approvals (or signed `BoundedPreAuthorization`), 4-way concurrent HTTP(S) revocation checks (`--revocation-oracle`), native conditional-write fencing (`a2a-adapter-postgres`), and authoritative `commit_unknown` recovery.
- **Sandboxed Read-Only Data Surface**: `a2a-node serve --surface-root <dir>` derives a 12-field signed `SurfaceDescriptor` (`a2a-surface/v0.1`), distinguishes `claimed` vs `attested` provenance (`--data-scope`), and executes file `list`/`read` calls inside an isolated `a2a-node surface-worker` subprocess (`env_clear()`, canonicalized root confinement, traversal/symlink/FIFO rejection, byte caps, and hard timeout kills).
- **Encrypted Keystore & Pin Continuity**: Private keys are stored encrypted in `keys/keystore.json` (`0600`, scrypt + ChaCha20-Poly1305 + AAD) unlocked via `$A2A_KEY_PASSPHRASE` / `--passphrase-env`, with atomic peer key pinning (`.pin`), `KeyRotation` verification, and passphrase rotation (`keys rotate`).
- **Zero-Runtime-Dep TypeScript SDK & MCP Integration**: Thin stdio MCP server (`a2a-mcp`, default-locked `--state-dir`) and `@a2a-link/sdk` (`sdk/typescript/`, Node 22 built-ins only) interoperating cleanly with Rust `a2a-node`.

## Install & 3-Minute Quick Start

### 1. Download prebuilt binaries (recommended)

Grab the latest `v0.3.0` release archives (`linux-x86_64` / `linux-aarch64`, with `SHA256SUMS.txt` verification) from [GitHub Releases](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.3.0):

```bash
tar -xzf a2a-link-v0.3.0-linux-x86_64.tar.gz
export PATH="$PWD/a2a-link-v0.3.0-linux-x86_64:$PATH"
a2a-node --version   # a2a-node 0.3.0 (protocol 0.2.1)
```

Or build from source:

```bash
cargo build --release -p a2a-node -p a2a-mcp
export PATH="$PWD/target/release:$PATH"
```

### 2. Local L0 roundtrip (no OIDC / no PostgreSQL required)

L0 runs A-class `resource.read` locally and persists keys under `~/.a2a-link` (override with `--state-dir` or `A2A_STATE_DIR`). Legacy plaintext `keys/*.key` files fail closed until `a2a-node keys migrate` encrypts and removes them.

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# 1) Initialize human identity, encrypted keystore (0600), and signed capability card
a2a-node init --org org-a --principal alice --harness harness-a

# 2) Inspect discovery card (carries x-a2a-link.discoveryOnly = true)
a2a-node find --format a2a-agent-card

# 3) Execute an A-class read through LightweightGateway (signed TaskReceipt + audit chain)
a2a-node call \
  --capability cap-org-a-harness-a \
  --operation resource.read \
  --resource a2a://org-a.local \
  --params '{"entry_id":"e1"}'

# 4) Verify every audit event signature and previous_event_hash link
a2a-node audit --verify
```

To migrate a legacy plaintext directory or rotate your keystore passphrase:

```bash
a2a-node keys migrate
export A2A_KEY_PASSPHRASE_NEW='choose-another-strong-passphrase'
a2a-node keys rotate --new-passphrase-env A2A_KEY_PASSPHRASE_NEW
```

## Architecture at a Glance

```
harness A ── a2a-node ─┐                      ┌─ a2a-node ── surface-worker / harness B
   (Org A caller)      │  outbound WSS        │  (Org B provider)
                       ├── blind relay ───────┤  · 4-way HTTP(S) revocation oracle
                       │  HPKE+AAD /          │  · peer .pin & KeyRotation continuity
                       │  session AEAD        │  · O(1) WAL delivery cache & audit chain
                                              │  · B/C dual approval + PG fencing
```

| Crate / Package | Responsibility |
|---|---|
| `a2a-protocol` | v0.2.1 records, states, error codes, audit events, `SurfaceDescriptor`, `ProofAttestation` |
| `a2a-crypto` | RFC 8785 JCS, Ed25519, HPKE+AAD |
| `a2a-identity-policy` | ownership chains, rotation/recovery, revocation, capability cards/grants, provenance policy |
| `a2a-adapter` | dangerous-adapter contract (`prepare`/`commit`/`query`/`compensate`/`fence`) |
| `a2a-adapter-postgres` | reference PostgreSQL conditional-write fencing + linearized memory mirror |
| `a2a-runtime` | lightweight gateway, B/C runtime, 4-way HTTP(S) revocation oracle, encrypted keystore, `surface-worker` sandbox |
| `a2a-transport` | strict I-JSON codec, `ConnectionPool`, session AEAD (`a2a-session-aead-v1`), `A2RH` blind relay, O(1) WAL delivery cache |
| `a2a-node` | runnable node CLI (`init/find/call/audit`, `keys migrate/rotate`, `peer`, `relay`, `serve`, `surface-worker`, `--self-check`) |
| `a2a-mcp` | thin stdio MCP server exposing `a2a_find`, `a2a_call`, `a2a_audit` |
| `a2a-conformance` | 82-vector conformance matrix (73 live + 9 M3 deferred) and surface/digest/identity vectors |
| `sdk/typescript` | Zero-runtime-dep TypeScript SDK (`@a2a-link/sdk` `0.3.0`, Node 22+ built-ins only) |

## Cross-Node Blind Relay & Read-Only Surface Gateway

Two independent `a2a-node` instances communicate through a stateless blind relay (`a2a-node relay`) that routes strictly by `recipient.org_id` / `A2RH` headers and never sees plaintext or private keys. `wss://` and `https://` are required by default; `--allow-insecure-loopback` restricts plaintext `ws://` / `http://` to `127.0.0.1` / `[::1]` IP literals for local testing.

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# 1) Initialize both nodes and exchange public-only peer bundles (records <state_dir>/peers/<org>.pin)
a2a-node --state-dir /tmp/org-a init --org org-a --principal alice --harness harness-a
a2a-node --state-dir /tmp/org-b init --org org-b --principal bob --harness harness-b
a2a-node --state-dir /tmp/org-a peer export --out /tmp/peer-a.json
a2a-node --state-dir /tmp/org-b peer export --out /tmp/peer-b.json
a2a-node --state-dir /tmp/org-a peer import --file /tmp/peer-b.json
a2a-node --state-dir /tmp/org-b peer import --file /tmp/peer-a.json

# 2) Prepare a read-only data surface directory on Org B
mkdir -p /tmp/org-b-surface/reports
echo "hello from a2a surface" > /tmp/org-b-surface/reports/summary.txt

# 3) Terminal 1: Start blind relay (defaults to <state_dir>/relay-pins.json; optional --org-keys org=hex,...)
a2a-node --state-dir /tmp/relay relay --listen 127.0.0.1:9000

# 4) Terminal 2: Start the reference revocation oracle (in-memory; HTTP is for loopback demos only)
A2A_ORACLE_ADMIN_TOKEN='choose-an-admin-token' a2a-node --state-dir /tmp/org-a oracle \
  --listen 127.0.0.1:8080 --issuer org-b=/tmp/org-b \
  --admin-token-env A2A_ORACLE_ADMIN_TOKEN
# Admin endpoints stay disabled unless --admin-token-env is set; add --allow-non-loopback only for explicit non-loopback exposure.
# Revoke/reactivate a subject or advance an epoch:
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}' \
#     http://127.0.0.1:8080/revocation/admin/revoke
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","advance":1}' http://127.0.0.1:8080/revocation/admin/epoch

# 5) Terminal 3: Start Org B provider bound to the oracle & isolated surface worker
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --revocation-oracle http://127.0.0.1:8080/revocation/query \
  --surface-root /tmp/org-b-surface \
  --surface-max-output-bytes 65536 \
  --surface-timeout-ms 1000 \
  --allow-insecure-loopback
# For cross-machine setups where each org keeps its own oracle private key,
# route per org via repeated flags or comma-separated `org=url` mappings (plus
# an optional default `<url>`):
#   --revocation-oracle org-a=https://oracle-a.example.com/revocation/query \
#   --revocation-oracle org-b=http://127.0.0.1:8082/revocation/query
# `serve` sends WebSocket Ping keepalives every 25s and auto-reconnects with
# bounded exponential backoff (1s..30s) on transient disconnects unless `--once` is passed.
# Require external third-party ProofAttestation for high-sensitivity scopes:
#   --data-scope attested:surface.read

# 6) Terminal 4: Inspect surface projection and run caller-signed list/read via the blind relay
a2a-node --state-dir /tmp/org-b find --format a2a-agent-card
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"list","path":"."}'
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"read","path":"reports/summary.txt"}'
a2a-node --state-dir /tmp/org-a audit --verify
a2a-node --state-dir /tmp/org-b audit --verify
```

One-command container demo (relay + oracle + Org B surface provider):

```bash
docker compose up --build demo-relay demo-oracle demo-serve
# Host loopback: relay ws://127.0.0.1:9000, oracle http://127.0.0.1:8787/revocation/query
# Default demo admin token: a2a-demo-admin-token (override A2A_DEMO_ORACLE_ADMIN_TOKEN)
```

Every `list`/`read` runs in an isolated `a2a-node surface-worker` subprocess with `env_clear()` (zero access to `$A2A_KEY_PASSPHRASE` or key paths), canonicalized root confinement (`..`, absolute paths, symlinks, and FIFOs rejected), output byte limits, and hard timeout enforcement. Without `--surface-root`, `serve` runs the standard lightweight A-class handler. B/C operations fail closed.

## MCP Server (`a2a-mcp`)

`a2a-mcp` speaks newline-framed JSON-RPC 2.0 over stdio and exposes `a2a_find`, `a2a_call` (A-class only), and `a2a_audit`. By default it locks the startup `--state-dir` and rejects per-call `state_dir` overrides with `isError: true` (pass `--allow-state-dir-override` only in trusted local setups).

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a2a_find","arguments":{"format":"a2a-agent-card"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_audit","arguments":{"verify":true}}}' \
  | A2A_KEY_PASSPHRASE="$A2A_KEY_PASSPHRASE" a2a-mcp --state-dir ~/.a2a-link
```

## TypeScript SDK (`sdk/typescript`)

`@a2a-link/sdk` (`0.3.0`) requires Node.js >= 22 with zero third-party runtime dependencies (`node:crypto` + `WebSocket`), passing 21/21 unit and Rust cross-implementation E2E tests. See [`sdk/typescript/README.md`](sdk/typescript/README.md) for API examples and installation details.

## Security & Performance

- **Safety invariants**: Dangerous (B/C) operations execute exclusively through `execute_with_revocation` / `execute_preauthorized` with 4-way concurrent revocation proofs (`join_all`) verified by signature and challenge binding before updating verified epochs or circuit-breaker state. `commit_unknown` resolves authoritatively or enters `manual_required`; reconciliation state never rewrites committed effects.
- **Release transport benchmark**: Run `./scripts/bench-wave2a.sh` to compare short-connection single-packet HPKE against pooled connections + mutually authenticated `a2a-session-aead-v1` + 16-concurrency execution (up to **17.5×** throughput).

## Development & Verification

`cargo build` / `cargo test` target the host natively on Linux, macOS and Windows. The optional
aarch64-musl cross-build configuration lives in `.cargo/config.musl.toml`; after running
`scripts/bootstrap-aarch64.sh`, copy it to `.cargo/config.toml` only for an explicit cross build.

```bash
# Full verification suite (179/179 tests: 158 Rust + 21 TypeScript)
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p a2a-node --locked -- --self-check
docker compose config --quiet
(cd sdk/typescript && npm ci && npm run typecheck && npm test)

# Optional PostgreSQL 16 integration tests (requires Docker)
docker compose up -d postgres
export A2A_TEST_DATABASE_URL=postgres://a2a:a2a-local-only@127.0.0.1:5432/a2a_link
cargo test -p a2a-adapter-postgres
```

Release artifacts are built by `.github/workflows/release.yml` when pushing a `v*` tag or running `workflow_dispatch`:
- `a2a-link-<tag>-linux-x86_64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-linux-aarch64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-windows-x86_64.zip` (`a2a-node.exe`, `a2a-mcp.exe`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-macos-arm64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-macos-x86_64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-spec-v0.2.1.tar.gz` (`spec/v0.2.1/`)
- `SHA256SUMS.txt` (all release archives)

## Documentation

- [`ROADMAP.md`](ROADMAP.md) — milestone execution history and remaining M3–M4 roadmap.
- [`docs/CONFORMANCE_MATRIX.md`](docs/CONFORMANCE_MATRIX.md) — 82/82 vector conformance matrix.
- [`docs/ONBOARDING.md`](docs/ONBOARDING.md) — multi-org static genesis and OIDC/JWKS onboarding.
- [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md) — key compromise, revocation, and `manual_required` triage.

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)**
(`LicenseRef-MITNC-1.0`) — see [`LICENSE`](LICENSE). Permissive MIT-style terms
for everyone except Anthropic, PBC and its affiliates as defined in Section 2
of `LICENSE`.
