# A2A-Link

[![CI](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml/badge.svg)](https://github.com/jonsams968-cloud/a2a-link/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.7.3-blue.svg)](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.7.3)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**A2A-Link** is a **Surface-scoped Harness Gateway** for cross-device and
cross-organization agent collaboration. Rather than wrapping individual tools as
static RPC endpoints, it exposes a device's hardware substrate and reachable
surfaces (restricted read-only data surfaces and allowlisted local CLI agents)
under deterministic guardrails: blind-relay HPKE+AAD envelopes, mutually
authenticated session AEAD over pooled WebSockets (`a2a-session-aead-v1`), human
principal attribution, live online revocation gates, and isolated subprocess
execution.

The frozen protocol core is `a2a-protocol/v0.2.1` (`spec/v0.2.1/`): Draft 2020-12
JSON Schemas, decoupled `task` / `effect` / `dispatch` / `reconciliation` state
machines, 93 error codes, 28 core audit events, and 82 conformance vectors,
paired with extension schemas `spec/m2/bounded-preauth-v0.2.json`,
`spec/surface/surface-descriptor-v0.1.json`, `spec/surface/surface-descriptor-v0.2.json`,
`spec/surface/trust-circle-v0.1.json`, and `spec/surface/sealed-drop-v0.1.json`.

## Key Capabilities

- **End-to-End Blind Relay & High-Throughput Session AEAD**: Outbound `wss://` WebSocket connections punch through NAT with no public IP required, send 25s Ping keepalives, and auto-reconnect with bounded exponential backoff (`1s..30s`). Calls support single-shot HPKE+AAD (`hpke-x25519-chacha20poly1305`) plus pooled mutually Ed25519-authenticated session AEAD (`a2a-session-aead-v1`, `ConnectionPool`, `EncryptedOutbox`, and `A2RH` header-only routing via `a2a-node client` proxy, `call --session`, or `a2a-mcp` — benchmarked at **370.3 req/s**, **76.3×** faster than cold CLI calls).
- **Human Accountability & Dual-Boundary Dangerous Execution**: Every capability chain traces back to a cryptographic human `principal_id`. A-class `resource.read` takes the fast path; B/C dangerous operations enforce 16-field `OperationDigestInput` (RFC 8785 JCS) binding, dual human approvals (or signed `BoundedPreAuthorization`), 4-way concurrent HTTP(S) revocation checks (`--revocation-oracle` with per-org routing and `--with-local-oracle`), native conditional-write fencing (`a2a-adapter-postgres`), and authoritative `commit_unknown` recovery.
- **Standalone Sandboxed Data Surface (`a2a-surface-worker`)**: `a2a-node serve --surface-root <dir>` derives a 12-field signed `SurfaceDescriptor` (`a2a-surface/v0.1`), enforces `claimed` vs `attested` provenance (`--data-scope`, `--attestation-file`, `--attestation-key`), and executes file `list`/`read` calls inside the standalone zero-network/zero-DB/zero-keystore `a2a-surface-worker` binary (`env_clear()`, canonicalized root confinement, traversal/symlink/FIFO rejection, Linux `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_NOFILE` hard limits, byte caps, and hard timeout kills).
- **Orca-Style Local Agent Surface (BYOS)**: `a2a-node agents discover` probes installed local CLI agents (`codex`, `agy`, `gemini`, `opencode`, `claude`, or allowlisted `custom` commands); `a2a-node agents select` persists user choices and `--workdir`; `a2a-node serve --agent ...` lets trusted peers send `{"op":"ask","prompt":"..."}` to selected local agents via direct `Command::new` (no shell), scrubbing `A2A_*` secrets and enforcing timeouts and output caps.
- **Encrypted Keystore & Pin Continuity**: Private keys are stored encrypted in `keys/keystore.json` (`0600`, scrypt + ChaCha20-Poly1305 + AAD) unlocked via `$A2A_KEY_PASSPHRASE` / `--passphrase-env`, with atomic peer key pinning (`.pin`), `KeyRotation` verification, and passphrase rotation (`keys rotate`).
- **Zero-Friction Setup, Pairing & Loopback Control API**: `a2a-node setup` guided initialization, short-TTL signed one-time pairing codes (`a2a-node pair create|accept|list|revoke`), `a2a-node peer revoke`, and a loopback-only (`127.0.0.1` / `::1`) Control API (`control-api.json`, `0600` 256-bit Bearer token, strict `Host`/`Origin` validation, Kill Switch, and SSE `/api/v1/audit/stream`).
- **Embedded Local Web Console (`a2a-node ui`) & Standalone Tauri v2 Desktop App (`apps/desktop`)**:
  - `a2a-node ui` / `serve --ui`: zero-dependency static SPA compiled directly into `a2a-node` (`include_str!`, zero Node/Electron runtime, strict CSP `default-src 'self'`) with Overview & Kill Switch, Peers & SVG-QR Pairing, Local Agents/Surfaces/Compute, and Live Audit Timeline.
  - `apps/desktop`: lightweight cross-platform desktop workbench built with **Rust Tauri v2 + Svelte 5 + TypeScript**, bundling native `a2a-node`, `a2a-surface-worker`, and `a2a-mcp` sidecars for zero-CLI install-and-connect onboarding (2-step setup, passphrase unlock with relay mode switcher, Local Quickstart or Cross-Device `wss://` relay selector in Settings, managed lifecycle cleanup, and one-click `a2a-mcp` host config copy), featuring a spatial 3-view canvas (`Overview` with end-to-end topology strip, in-place approval focus card, recent activity & quick capability switches; `Access` unifying trusted devices, QR pairing & local capability boundaries; and full-width `Audit` log), single-row floating `TopNav` (`1`/`2`/`3` & `⌘K`), frosted-glass slide-over detail/settings sheets, bilingual English / 简体中文 switcher, Light/Dark theme synced with the native window titlebar, and system tray & OS approval notifications.
- **Pluggable Controllable Compute / GPU Surface & Cryptographic Approval Gate**: `a2a-node compute list|register|remove` + `serve --compute` exposes explicitly allowlisted CPU/GPU/NPU job templates (`<state-dir>/compute-surface.json`) with typed parameter validation, bound `workdir`, `A2A_*` env scrubbing, and hard timeout/output caps (no arbitrary shell execution). High-risk remote compute or B/C actions require a cryptographically bound single-use `ApprovalTicket` (`x-a2a-link.approval_ticket/v1`, canonical JCS `request_hash`, 128-bit nonce, ≤60s TTL, fail-closed) approved in `a2a-node ui`, the desktop app, or `serve --interactive-approval`.
- **Three-Circle Trust, Fail-Closed Per-Peer ACL & Stranger Doorbell (`Knock`)**: Differentiates `self_device`, `friend`, and `guest` peers with fail-closed `PeerPolicy` (surface allowlists, call/byte budgets, TTL expiry, guest auto-reclaim), signed Scoped Invites, zero-leak Public Agent Cards, and anti-abuse Doorbell (`doorbell_enabled = false` default, persistent blocklist, cooldown, 4-way owner disposition).
- **Universal Controlled Agent Surface + Local Egress Policy Proxy + Sealed Drop Multi-Hop**: Unifies 5 standard surfaces (`data`, `controlled_agent`, `transfer`, `storage_drop`, `compute`) under `SurfaceDescriptor v0.2`, enforces deterministic anti-SSRF/anti-LAN/anti-DNS-Rebinding outbound proxying, isolated browser profile validation, and output credential redaction, and enables pure-star 4-node orchestration (`a2a_operate`, `a2a_drop_create`, `a2a_transfer_run` with streaming ChaCha20-Poly1305 `A2SD` v1 AEAD, `a2a_drop_claim`, `a2a_job_status`, `a2a_job_cancel`) with zero-knowledge local drop storage.
- **Cross-Device MCP Gateway & Zero-Runtime-Dep TypeScript SDK**: Warm stdio MCP server (`a2a-mcp`, default-locked `--state-dir`, dynamic `node-profile.json` relay following, high-level `a2a_ask_peer` / `a2a_list_files` / `a2a_read_file` tools, `circle`/`surface_kind` discovery filters, and 4-node star Sealed Drop orchestration), plus `@a2a-link/sdk` `0.7.3` (`sdk/typescript/`, Node 22+ built-ins only).

## Install & 3-Minute Quick Start

### 1. Download Desktop Installers or Prebuilt CLI Binaries (recommended)

Grab the latest `v0.7.3` release assets from [GitHub Releases](https://github.com/jonsams968-cloud/a2a-link/releases/tag/v0.7.3):

- **Desktop App Installers (Rust Tauri v2 + Svelte 5, bundled with native `a2a-node` + `a2a-surface-worker` + `a2a-mcp`, `SHA256SUMS-desktop.txt`)**:
  - **Windows (`x64`)**: `A2A-Link_0.7.3_x64_en-US.msi` / `A2A-Link_0.7.3_x64-setup.exe`
  - **macOS (`arm64`)**: `A2A-Link_0.7.3_aarch64.dmg`
  - **Linux (`x64`)**: `A2A-Link_0.7.3_amd64.AppImage` / `A2A-Link_0.7.3_amd64.deb`
  - **Zero-CLI out-of-the-box**: install and open the desktop app with no terminal setup required—complete the 2-step setup (memory-only `Zeroize` passphrase + Local Quickstart or Cross-Device `wss://` relay) to launch the bundled node automatically, unlock an existing keystore, or attach automatically to a running local `a2a-node`.
- **5-Platform CLI Archives (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-arm64`, `macos-x86_64`, with `SHA256SUMS.txt`)**: each archive bundles `a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, and `LICENSE`:

```bash
tar -xzf a2a-link-v0.7.3-linux-x86_64.tar.gz
export PATH="$PWD/a2a-link-v0.7.3-linux-x86_64:$PATH"
a2a-node --version             # a2a-node 0.7.3 (protocol 0.2.1)
a2a-surface-worker --version   # a2a-surface-worker 0.7.3
```

Or build natively from source on Linux, macOS, or Windows:

```bash
cargo build --release --locked -p a2a-node -p a2a-mcp -p a2a-surface-worker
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
harness A / a2a-mcp ── a2a-node ─┐                      ┌─ a2a-node ── a2a-surface-worker (files)
   (Org A caller /               │  outbound WSS        │  (Org B provider)  └─ local CLI agent (BYOS)
    client proxy / session AEAD) ├── blind relay ───────┤  · 4-way HTTP(S) revocation oracle (--with-local-oracle)
                                 │  HPKE+AAD /          │  · peer .pin & KeyRotation continuity
                                 │  a2a-session-aead-v1 │  · O(1) WAL delivery cache & audit chain
                                                        │  · B/C dual approval + PG fencing
```

| Crate / Package | Responsibility |
|---|---|
| `a2a-protocol` | v0.2.1 records, states, error codes, audit events, `SurfaceDescriptor`, `ProofAttestation` |
| `a2a-crypto` | RFC 8785 JCS, Ed25519, HPKE+AAD |
| `a2a-identity-policy` | ownership chains, rotation/recovery, revocation, capability cards/grants, provenance policy |
| `a2a-adapter` | dangerous-adapter contract (`prepare`/`commit`/`query`/`compensate`/`fence`) |
| `a2a-adapter-postgres` | reference PostgreSQL conditional-write fencing + linearized memory mirror |
| `a2a-runtime` | 3-layer decoupled runtime: `kernel/` (policy, B/C, recovery, revocation), `storage/` (encrypted keystore, L0, pairing, relay client/server, reference oracle), `surfaces/` (pluggable `SurfaceExecutor`, file/agent/compute surfaces & `ApprovalTicket` gate) |
| `a2a-transport` | strict I-JSON codec, `ConnectionPool`, `EncryptedOutbox`, session AEAD (`a2a-session-aead-v1`), `A2RH` blind relay, O(1) WAL delivery cache, native `wss://` TLS |
| `a2a-surface-worker` | standalone zero-network/zero-DB/zero-keystore read-only file sandbox worker binary (with Linux `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_NOFILE`) |
| `a2a-node` | runnable node CLI (`setup/init/find/call/client/control/ui/audit`, `keys`, `pair`, `peer`, `agents`, `compute`, `relay`, `oracle`, `serve`, `--self-check`) |
| `a2a-mcp` | warm stdio MCP server exposing `a2a_find`, `a2a_call` (local + cross-Relay `list`/`read`/`ask`), `a2a_audit` |
| `a2a-conformance` | 82-vector conformance matrix (73 live + 9 M3 deferred) and surface/digest/identity vectors |
| `apps/desktop` | standalone cross-platform desktop workbench (`Rust Tauri v2 + Svelte 5 + TypeScript` + `a2a-desktop-core`, excluded from root Cargo workspace) |
| `sdk/typescript` | Zero-runtime-dep TypeScript SDK (`@a2a-link/sdk` `0.7.3`, Node 22+ built-ins only) |

## Cross-Node Blind Relay, Local Agents & Read-Only Surface Gateway

Two independent `a2a-node` instances communicate through a stateless blind relay (`a2a-node relay`) that routes strictly by `recipient.org_id` / `A2RH` headers and never sees plaintext or private keys. `wss://` and `https://` are required by default; `--allow-insecure-loopback` restricts plaintext `ws://` / `http://` to `127.0.0.1` / `[::1]` IP literals for local testing.

### Single-window provider startup with `--with-local-oracle`

When each machine hosts its own local revocation oracle and connects to a shared relay, start the provider in one window using `--with-local-oracle` (or pass `--revocation-oracle org-a=<url> --revocation-oracle org-b=<url>` to route per organization):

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

# 4) Terminal 2 (optional if using --with-local-oracle): Start standalone reference revocation oracle
#    (in-memory; HTTP is for loopback demos only; admin endpoints stay disabled without --admin-token-env)
A2A_ORACLE_ADMIN_TOKEN='choose-an-admin-token' a2a-node --state-dir /tmp/org-a oracle \
  --listen 127.0.0.1:8080 --issuer org-b=/tmp/org-b \
  --admin-token-env A2A_ORACLE_ADMIN_TOKEN
# Revoke/reactivate a subject or advance an epoch:
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","subject_type":"organization","subject_id":"org-b","revoked":true}' \
#     http://127.0.0.1:8080/revocation/admin/revoke
#   curl -s -X POST -H "Authorization: Bearer $A2A_ORACLE_ADMIN_TOKEN" -H 'Content-Type: application/json' \
#     -d '{"issuer_org_id":"org-b","advance":1}' http://127.0.0.1:8080/revocation/admin/epoch

# 5) Terminal 3: Start Org B provider (auto-locates sibling `a2a-surface-worker` binary)
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --revocation-oracle http://127.0.0.1:8080/revocation/query \
  --surface-root /tmp/org-b-surface \
  --surface-max-output-bytes 65536 \
  --surface-timeout-ms 1000 \
  --allow-insecure-loopback
# Or let `serve` host a local loopback oracle for its own org in a single command (plus optional external org routes):
#   --with-local-oracle --revocation-oracle org-a=https://oracle-a.example.com/revocation/query
# `serve` sends WebSocket Ping keepalives every 25s and auto-reconnects with
# bounded exponential backoff (1s..30s) on transient disconnects unless `--once` is passed.

# 6) Terminal 4: Inspect peer surface projection and run caller-signed list/read via the blind relay
a2a-node --state-dir /tmp/org-a find --peers --format a2a-agent-card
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

### Exposing allowlisted local CLI agents (`agents` + `serve --agent`)

Discover installed local CLI agents (`codex`, `agy`, `gemini`, `opencode`, `claude`), optionally register a custom local command, select the allowed IDs and working directory, and serve them over the same encrypted relay:

```bash
# Discover installed local agents and save a manual selection + controlled workdir
a2a-node --state-dir /tmp/org-b agents discover
a2a-node --state-dir /tmp/org-b agents select codex --workdir /tmp/org-b-surface
# Optional: register a custom allowlisted local agent (e.g., ollama / local script)
# a2a-node --state-dir /tmp/org-b agents custom add \
#   --id local-llm --command /usr/local/bin/my-agent --prompt-mode stdin

# Serve both the read-only file surface and selected local agents in one process
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 \
  --with-local-oracle \
  --surface-root /tmp/org-b-surface \
  --agent selected \
  --agent-timeout-ms 60000 \
  --allow-insecure-loopback

# Ask the remote allowlisted agent (raw files stay on Org B)
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --session --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"ask","agent":"codex","prompt":"Summarize reports/summary.txt"}'
```

`AgentSurfaceRuntime` invokes allowlisted commands directly via `Command::new` (never via `sh -c` or `cmd /C`), rejects unallowlisted agent IDs, scrubs `$A2A_KEY_PASSPHRASE` / `--passphrase-env` / `$A2A_ORACLE_ADMIN_TOKEN` from the child environment, and kills processes that exceed `--agent-timeout-ms` or `--agent-max-output-bytes`.

### Persistent client proxy (`a2a-node client`) & high-sensitivity attestation (`--data-scope`)

```bash
# Start a warm loopback client proxy (reuses scrypt keystore + ConnectionPool + a2a-session-aead-v1)
a2a-node --state-dir /tmp/org-a client --relay ws://127.0.0.1:9000 --allow-insecure-loopback
# Then issue low-latency calls via <state-dir>/client-proxy.json (Bearer token + Origin-checked):
a2a-node --state-dir /tmp/org-a call --proxy auto \
  --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"read","path":"reports/summary.txt"}'
```

For `attested:` or `high_sensitivity:` scopes, configure the provider with `--data-scope attested:surface.read --attestation-key <verified_by>:<key_id>=<hex-or-file>` and pass `--data-scope` + `--attestation-file <path>` on the caller (`attestation.json` contains `{"grade":"attested","verified_by":"...","key_id":"...","signing_key_env":"A2A_ATTEST_KEY"}`). Missing or invalid third-party attestations fail closed.

### One-command setup, one-time pairing, local Web UI & Desktop Workbench (`v0.5`)

1. **Guided node setup & one-time pairing codes** (replaces manual JSON card copy when bootstrapping peers):

```bash
export A2A_KEY_PASSPHRASE='choose-a-strong-local-passphrase'

# Interactive or non-interactive onboarding (init + profile + agent probe + surface roots)
a2a-node --state-dir /tmp/org-b setup \
  --org org-b --principal bob --harness harness-b \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --surface-root /tmp/org-b-surface --agent auto --agent-workdir /tmp/org-b-surface \
  --allow-insecure-loopback --non-interactive

# Generate a short-lived signed one-time pairing code on Org B and accept on Org A
a2a-node --state-dir /tmp/org-b pair create --ttl 5m --relay ws://127.0.0.1:9000 --allow-insecure-loopback
a2a-node --state-dir /tmp/org-a pair accept "<pairing-code>" --allow-insecure-loopback
a2a-node --state-dir /tmp/org-a pair list
a2a-node --state-dir /tmp/org-a peer revoke org-b   # instant local trust + session revocation
```

2. **Embedded local Web console (`a2a-node ui`) & Standalone Desktop Workbench (`apps/desktop`)**:

```bash
# Open the zero-dependency embedded Web UI (loopback 127.0.0.1 + strict CSP + 0600 control-api.json)
a2a-node --state-dir /tmp/org-b ui
# Or co-host the Control API & Web UI inside `serve` (auto-discovered by the Tauri v2 desktop app):
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --surface-root /tmp/org-b-surface --agent selected --compute \
  --ui --allow-insecure-loopback
```

- **Browser Web UI (`a2a-node ui`)**: 4 panels (Overview & Kill Switch, Peers & SVG-QR Pairing, Local Agents/Surfaces/Compute, Live Audit Timeline) + real-time Approval Gate banner. Pass `--no-open` in headless environments and sign in using the token from `<state-dir>/control-api.json`.
- **Desktop Workbench (`apps/desktop`)**: Native **Rust Tauri v2 + Svelte 5 + TypeScript** 3-pane workspace with **Approvals** (`Y` allow once / `N` deny, collapsible raw payload), **Audit log**, **Trusted devices** (QR pairing modal), **Capabilities** (Agents / Folders / Compute), and **Settings** (Light/Dark theme synced with native titlebar, English/简体中文 toggle, system tray, autostart, and offline Sample mode vs live `control-api.json` auto-probe).

3. **Controllable Compute/GPU Surface & Human Approval Gate (`compute` + `--interactive-approval`)**:

```bash
# Register an allowlisted compute/GPU job template (never arbitrary shell commands)
a2a-node --state-dir /tmp/org-b compute register \
  --id gpu-infer --executable /usr/local/bin/run-infer \
  --workdir /tmp/org-b-surface --device gpu --device-label "RTX-4090" \
  --approval-policy require_approval \
  --arg "--model" --arg "{model}" --param "model:enum:small,medium" \
  --timeout-ms 60000 --max-output-bytes 65536
a2a-node --state-dir /tmp/org-b compute list

# Serve with compute surface and either Web/Desktop UI or terminal interactive approval
a2a-node --state-dir /tmp/org-b serve \
  --relay ws://127.0.0.1:9000 --with-local-oracle \
  --compute --ui --interactive-approval --approval-timeout-ms 60000 --allow-insecure-loopback

# Remote caller lists catalog or triggers a compute job (blocks until single-use ApprovalTicket is granted or fails closed)
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --session --allow-insecure-loopback \
  --capability cap-org-b-harness-b --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"list_jobs"}'
```

### One-command container demo (relay + oracle + Org B surface provider)

```bash
docker compose up --build demo-relay demo-oracle demo-serve
# Host loopback: relay ws://127.0.0.1:9000, oracle http://127.0.0.1:8787/revocation/query
# Default demo admin token: a2a-demo-admin-token (override A2A_DEMO_ORACLE_ADMIN_TOKEN)
```

Every `list`/`read` runs in the standalone `a2a-surface-worker` binary with `env_clear()` (zero access to `$A2A_KEY_PASSPHRASE` or key paths), canonicalized root confinement (`..`, absolute paths, symlinks, and FIFOs rejected), Linux `RLIMIT_AS` / `RLIMIT_CPU` / `RLIMIT_NOFILE` caps, output byte limits, and hard timeout enforcement. Without `--surface-root` or `--agent`, `serve` runs the standard lightweight A-class handler. B/C operations fail closed.

## MCP Server (`a2a-mcp`)

`a2a-mcp` speaks newline-framed JSON-RPC 2.0 over stdio and exposes `a2a_find`, `a2a_call` (A-class only), and `a2a_audit`. By default it locks both `--state-dir` and `--relay` (rejecting per-call `state_dir` / `relay` overrides with `isError: true` unless `--allow-state-dir-override` / `--allow-relay-override` are passed), maintains a warm `PersistentSessionClient` pool (`--pool-size`), and supports cross-device peer discovery (`include_peers: true`) and remote `list` / `read` / `ask` calls:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a2a_find","arguments":{"format":"a2a-agent-card","include_peers":true}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_call","arguments":{"peer":"org-b","capability":"cap-org-b-harness-b","resource":"a2a://org-b.local","params":{"op":"list","path":"."}}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a2a_audit","arguments":{"verify":true}}}' \
  | A2A_KEY_PASSPHRASE="$A2A_KEY_PASSPHRASE" a2a-mcp \
      --state-dir ~/.a2a-link \
      --passphrase-env A2A_KEY_PASSPHRASE \
      --relay wss://relay.example.com
```

For local loopback testing, add `--allow-insecure-loopback` with `ws://127.0.0.1:9000`. Plaintext `--passphrase` CLI flags are rejected, and B/C operations fail closed with `isError: true`.

## TypeScript SDK (`sdk/typescript`)

`@a2a-link/sdk` (`0.7.3`) requires Node.js >= 22 with zero third-party runtime dependencies (`node:crypto` + `WebSocket`), passing 21/21 unit and Rust cross-implementation E2E tests. Verified tarball contents (`npm pack --dry-run`) include compiled `.js` + `.d.ts` declarations, `README.md`, and `LICENSE` (`MITNC-1.0` §1). See [`sdk/typescript/README.md`](sdk/typescript/README.md) for API examples and installation details.

## Security & Performance

- **Safety invariants**: Dangerous (B/C) operations execute exclusively through `execute_with_revocation` / `execute_preauthorized` with 4-way concurrent revocation proofs (`join_all`) verified by signature and challenge binding before updating verified epochs or circuit-breaker state. `commit_unknown` resolves authoritatively or enters `manual_required`; reconciliation state never rewrites committed effects.
- **Hot-path & transport benchmarks**:
  - End-to-end `NodeServer` + encrypted `keystore.json` + online `ReferenceOracle` + `BlindRelay` benchmark: `cargo run --release --locked -p a2a-node --example hotpath_bench` (measured **370.3 req/s**, **76.3×** speedup vs cold CLI calls).
  - Transport-layer comparison (`./scripts/bench-wave2a.sh`): pooled connections + `a2a-session-aead-v1` + 16-concurrency execution (up to **17.5×** throughput).

## Development & Verification

`cargo build` / `cargo test` target the host natively on Linux, macOS and Windows. The optional
aarch64-musl cross-build configuration lives in `.cargo/config.musl.toml`; after running
`scripts/bootstrap-aarch64.sh`, copy it to `.cargo/config.toml` only for an explicit cross build.

```bash
# Core workspace seven-gate verification
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p a2a-node --locked -- --self-check
docker compose config --quiet
(cd sdk/typescript && npm ci && npm run typecheck && npm test && npm pack --dry-run)

# Desktop workbench checks (apps/desktop, excluded from root workspace)
(cd apps/desktop && npm ci && npm run typecheck && npm test && npm run build)
cargo fmt --manifest-path apps/desktop/src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml -p a2a-desktop-core --all-targets --locked -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml -p a2a-desktop-core --locked

# Optional PostgreSQL 16 integration tests (requires Docker)
docker compose up -d postgres
export A2A_TEST_DATABASE_URL=postgres://a2a:a2a-local-only@127.0.0.1:5432/a2a_link
cargo test --locked -p a2a-adapter-postgres
```

Release artifacts are published seamlessly to the same GitHub Release when pushing a `v*` tag by `.github/workflows/release.yml` and `.github/workflows/desktop.yml`:
- **CLI & Spec Archives (`.github/workflows/release.yml`)**:
  - `a2a-link-<tag>-linux-x86_64.tar.gz` (`a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, `LICENSE`)
  - `a2a-link-<tag>-linux-aarch64.tar.gz` (`a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, `LICENSE`)
  - `a2a-link-<tag>-windows-x86_64.zip` (`a2a-node.exe`, `a2a-mcp.exe`, `a2a-surface-worker.exe`, `README.md`, `LICENSE`)
  - `a2a-link-<tag>-macos-arm64.tar.gz` (`a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, `LICENSE`)
  - `a2a-link-<tag>-macos-x86_64.tar.gz` (`a2a-node`, `a2a-mcp`, `a2a-surface-worker`, `README.md`, `LICENSE`)
  - `a2a-link-<tag>-spec-v0.2.1.tar.gz` (`spec/v0.2.1/`)
  - `SHA256SUMS.txt` (CLI & spec archives)
- **3-Platform Desktop Installers (`.github/workflows/desktop.yml`)**:
  - Windows (`x64`): `.msi` + NSIS `.exe`
  - macOS (`arm64`): `.dmg`
  - Linux (`x64`): `.AppImage` + `.deb`
  - `SHA256SUMS-desktop.txt` (desktop installers)

## Documentation

- [`CHANGELOG.md`](CHANGELOG.md) — release history (`v0.7.3`, `v0.7.2`, `v0.7.1`, `v0.7.0`, `v0.6.2`, `v0.6.1`, `v0.6.0`, `v0.5.5`, `v0.5.4`, `v0.5.3`, `v0.5.2`, `v0.5.1`, `v0.5.0`, `v0.4.0`, `v0.3.0`).
- [`ROADMAP.md`](ROADMAP.md) — milestone execution history, `v0.5.0` closure, and M3–M4 roadmap.
- [`docs/CONFORMANCE_MATRIX.md`](docs/CONFORMANCE_MATRIX.md) — 82/82 vector conformance matrix.
- [`docs/ONBOARDING.md`](docs/ONBOARDING.md) — multi-org static genesis and OIDC/JWKS onboarding.
- [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md) — key compromise, revocation, and `manual_required` triage.

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)**
(`LicenseRef-MITNC-1.0`) — see [`LICENSE`](LICENSE). Permissive MIT-style terms
for everyone except Anthropic, PBC and its affiliates as defined in Section 2
of `LICENSE`.
