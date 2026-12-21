# A2A-Link

A2A-Link is the cross-device / cross-organization message-flow middleware that sits
above individual harnesses. It exposes harness capabilities to other agents and
supports Agent-to-Agent invocation loops while keeping every dangerous side effect
provably attributable to a human principal.

The frozen protocol package is `a2a-protocol/v0.2.1` (`spec/v0.2.1/`): JSON Schema
records, decoupled `task` / `effect` / `dispatch` / `reconciliation` state machines,
the 93-code error catalog, the 28 core audit events, and 82 conformance vectors.

## Architecture at a glance

```
harness A ── a2a-node ─┐                      ┌─ a2a-node ── harness B
   (Org A caller)      │  outbound WSS        │  (Org B resource)
                       ├── relay (blind) ─────┤
                       │  HPKE+AAD envelopes  │
              a2a-runtime│                    │a2a-runtime
          A-class fast path                    B/C dangerous path:
          (no approval)                        dual human approval +
                                               online revocation proof +
                                               native fencing +
                                               commit_unknown recovery +
                                               counter-signed receipts
```

## Workspace layout

| Crate | Responsibility |
|---|---|
| `a2a-protocol` | v0.2.1 records, states, error codes, audit events |
| `a2a-crypto` | RFC 8785 JCS, Ed25519, HPKE+AAD |
| `a2a-identity-policy` | ownership chains, rotation/recovery, revocation, capability cards/grants, A vs B/C policy |
| `a2a-adapter` | dangerous-adapter contract (prepare/commit/query/compensate/fence) |
| `a2a-adapter-postgres` | reference adapter: PostgreSQL conditional-write fencing + linear memory mirror |
| `a2a-runtime` | A-class lightweight gateway + B/C dangerous runtime, 4-way HTTP(S) online revocation (`join_all`), scrypt/ChaCha20-Poly1305 encrypted keystore (`keys migrate`/`keys rotate`), `surface-worker` sandbox |
| `a2a-transport` | strict I-JSON codec, outbound WSS transport + `ConnectionPool`, authenticated session AEAD (`a2a-session-aead-v1`), `A2RH` light routing, challenge-authenticated blind relay (`--org-keys`/`--pin-file`), O(1) WAL delivery cache, encrypted outbox |
| `a2a-node` | runnable node, `--self-check` demo, L0 CLI (`init/find/call/audit`, `keys migrate/rotate`), pinned `peer`, `relay`, `serve --revocation-oracle [--surface-root]` / `surface-worker` |
| `a2a-mcp` | thin stdio MCP server exposing `a2a_find` / `a2a_call` / `a2a_audit` |
| `a2a-conformance` | 82-vector conformance matrix (73 live + 9 M3 deferred), digest/identity vectors, and Wave 3 surface/attestation tests |
| `sdk/typescript` | Zero-runtime-dep TypeScript SDK (V-21a–h, Ed25519/HPKE, `assertPeerContinuity`, `buildRelayRegistrationProof`, Rust relay interop) |

Extension schemas outside the frozen core: `spec/m2/bounded-preauth-v0.2.json` and `spec/surface/surface-descriptor-v0.1.json`.

## Quick start

```bash
# Toolchain used by the release cross-build (see scripts/).
rustup target add aarch64-unknown-linux-musl

# Seven gates (169/169 tests passing on main@6d30434: 148 Rust + 21 TypeScript)
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p a2a-node -- --self-check
docker compose config --quiet
(cd sdk/typescript && npm ci && npm run typecheck && npm test)

# Local PostgreSQL adapter tests (optional; requires Docker)
docker compose up -d postgres
export A2A_TEST_DATABASE_URL=postgres://a2a:a2a-local-only@127.0.0.1:5432/a2a_link
cargo test -p a2a-adapter-postgres
```

## L0 in three minutes

L0 is the local, OIDC-free, PostgreSQL-free mode: one host, one agent, A-class
`resource.read` only. Keys are generated locally; private keys are encrypted at
rest in `keys/keystore.json` (`0600`, scrypt + ChaCha20-Poly1305) under
`~/.a2a-link` (override with `--state-dir` or `A2A_STATE_DIR`). Export
`A2A_KEY_PASSPHRASE` before every state-loading command (or select another
variable with `--passphrase-env <VAR>`; passphrases are never accepted as
command-line values). Legacy plaintext `keys/*.key` files fail closed until
`a2a-node --state-dir <path> keys migrate` encrypts and removes them.

```bash
cargo build -p a2a-node
export A2A_KEY_PASSPHRASE='choose-a-local-passphrase'

# 1) Create an identity, keys, signed records and a discovery card.
cargo run -p a2a-node -- init --org org-a --principal alice --harness harness-a

# (If upgrading a pre-Wave-2B directory with plaintext keys/*.key files:)
cargo run -p a2a-node -- keys migrate

# (Rotate the keystore passphrase at any time with a fresh random salt & nonce:)
export A2A_KEY_PASSPHRASE_NEW='choose-another-passphrase'
cargo run -p a2a-node -- keys rotate --new-passphrase-env A2A_KEY_PASSPHRASE_NEW
export A2A_KEY_PASSPHRASE="$A2A_KEY_PASSPHRASE_NEW"

# 2) Verify and inspect the registered capability (JSON or A2A Agent Card view).
cargo run -p a2a-node -- find --format a2a-agent-card

# 3) Read through the real lightweight gateway (signed receipt + audit events).
cargo run -p a2a-node -- call \
  --capability cap-org-a-harness-a \
  --operation resource.read \
  --resource a2a://org-a.local \
  --params '{"entry_id":"e1"}'

# 4) Verify every audit signature and the previous_event_hash chain.
cargo run -p a2a-node -- audit --verify
```

`find` exports discovery only: the A2A Agent Card carries
`x-a2a-link.discoveryOnly = true` and cannot authorize execution. Any B/C
operation is refused by `call`; those require the L1 dual-human approval path.

### MCP server

`a2a-mcp` speaks newline-framed JSON-RPC 2.0 over stdio and exposes
`a2a_find`, `a2a_call` (A-class only) and `a2a_audit`:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a2a_find","arguments":{"format":"a2a-agent-card"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a2a_call","arguments":{"capability":"cap-org-a-harness-a","resource":"a2a://org-a.local"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a2a_audit","arguments":{"verify":true}}}
```

Point it at a state directory with `a2a-mcp --state-dir ~/.a2a-link` (or the
`A2A_STATE_DIR` environment variable) and wire it into any MCP client. By
default `a2a-mcp` locks the startup `--state-dir` and rejects per-call
`state_dir` overrides with `isError: true`; pass `--allow-state-dir-override`
only in trusted multi-workspace local setups.

### Cross-node blind relay (A-class E2E, Wave 1 hardened)

Two independent `a2a-node` processes can communicate over a stateless blind TCP/WebSocket relay (`a2a-node relay`) that routes strictly by `recipient.org_id` and never sees plaintext or private keys. `wss://` is required by default; `--allow-insecure-loopback` permits `ws://127.0.0.1` / `ws://[::1]` IP literals for local testing.

Wave 1 (`main@87ea24f`) security & hot-path hardening:
- **Caller-signed `CapabilityGrant`**: the caller signs and wraps the A-class `CapabilityGrant` inside the HPKE+AAD envelope; the provider verifies all grant fields and never self-signs caller authorization.
- **Peer pinning & `KeyRotation`**: `peer import` writes `<state_dir>/peers/<org_id>.pin` atomically. Silent key swaps are rejected; key changes require a valid signed `KeyRotation` chain. *(Upgrade note: pre-Wave-1 state directories missing `.pin` fail closed on load — re-run `a2a-node peer import --file <peer.json>` once to record the pin.)*
- **Challenge-authenticated relay registration**: `a2a-node serve` answers a per-connection 32-byte nonce challenge (`a2a-relay-register-v1`) with an Ed25519 signature (`register-proof`). `a2a-node relay` supports `--org-keys <org=hex,...>` trust anchors and `--pin-file <path>` (default `relay-pins.json`) to persist TOFU pins across restarts.
- **O(1) WAL delivery cache & O(1) audit tail**: `DeliveryCache` uses an append-only `delivery-cache.wal` + validated `.blob` responses (`compact()` reclaims expired blobs), `NodeServer` caches verified state/peers with single-parse `VerifiedRequest` pass-through, and local calls maintain an O(1) `audit.tail.json` sidecar (`audit --verify` still validates every signature and hash link).

```bash
# 1) Initialize two independent nodes and exchange public peer bundles (records .pin on import).
a2a-node --state-dir /tmp/org-a init --org org-a --principal alice --harness harness-a
a2a-node --state-dir /tmp/org-b init --org org-b --principal bob --harness harness-b
a2a-node --state-dir /tmp/org-a peer export --out /tmp/peer-a.json
a2a-node --state-dir /tmp/org-b peer export --out /tmp/peer-b.json
a2a-node --state-dir /tmp/org-a peer import --file /tmp/peer-b.json
a2a-node --state-dir /tmp/org-b peer import --file /tmp/peer-a.json

# 2) Start the blind relay (persists TOFU pins to --pin-file; optionally lock --org-keys).
a2a-node relay --listen 127.0.0.1:9000 --pin-file /tmp/relay-pins.json
# Or with explicit trust anchors:
# a2a-node relay --listen 127.0.0.1:9000 --org-keys org-b=<org_b_public_hex> --pin-file /tmp/relay-pins.json

# 3) Connect Org B outbound to the relay (answers nonce registration challenge).
#    serve requires an online revocation oracle (https://; plaintext http:// only
#    for loopback IP literals with --allow-insecure-loopback, for local tests).
a2a-node --state-dir /tmp/org-b serve --relay ws://127.0.0.1:9000 \
  --revocation-oracle https://oracle.example/revocation/query \
  --allow-insecure-loopback

# 4) Call Org B from Org A with caller-signed grant + HPKE+AAD encryption and verify both audit logs.
a2a-node --state-dir /tmp/org-a call \
  --relay ws://127.0.0.1:9000 --allow-insecure-loopback \
  --capability cap-org-b-harness-b \
  --operation resource.read \
  --resource a2a://org-b.local \
  --params '{"entry_id":"e1"}'
a2a-node --state-dir /tmp/org-a audit --verify
a2a-node --state-dir /tmp/org-b audit --verify
```

### Transport concurrency & production hardening (Wave 2A & Wave 2B)

- **Wave 2A (`d87333b`) — Connection Pool, Authenticated Session AEAD & Lock-Free Concurrency**:
  - `ConnectionPool` reuses outbound WS sockets; extension namespace `a2a-session-aead-v1` performs mutually Ed25519-authenticated X25519+HKDF+ChaCha20-Poly1305 framing with a 64-entry replay window committed only after AEAD verification (`ZeroizeOnDrop`, low-order X25519 rejection).
  - `BlindRelay` routes `A2RH`-prefixed frames by `recipient.org_id` header without parsing envelopes (`--pin-file` defaults to `<state_dir>/relay-pins.json`). `NodeServer` uses fine-grained/non-blocking locks.
  - Run the reproducible release benchmark: `./scripts/bench-wave2a.sh` (up to **17.5×** throughput vs short-conn baseline).
- **Wave 2B (`033d229`) — Online HTTP(S) Revocation & Encrypted Keystore**:
  - `a2a-node serve` requires `--revocation-oracle <https-url>` (or `A2A_REVOCATION_ORACLE_URL`; plaintext `http://` restricted to loopback IP literals with `--allow-insecure-loopback`), executes 4-way concurrent `join_all` revocation lookups without holding `gateway` locks across remote I/O, and binds + Ed25519-verifies responses before advancing `verified_epochs`, cache, or circuit-breaker resets.
  - Private keys are stored encrypted in `keys/keystore.json` (`0600`, scrypt + ChaCha20-Poly1305 + AAD). Any residual `keys/*.key` file fails closed until `keys migrate` verifies and cleans it; `keys rotate --new-passphrase-env <VAR>` re-encrypts keys atomically.

### Read-only surface gateway (Wave 3)

Adding `--surface-root <dir>` to `serve` derives a signed `SurfaceDescriptor`
(`spec/surface/surface-descriptor-v0.1.json`, 12 required fields,
`spec_version: "a2a-surface/v0.1"`) for the provider's capability card. The
descriptor is written to `<state_dir>/surface-descriptor.json` and projected in
`find --format a2a-agent-card` as `x-a2a-link.surface` with `discoveryOnly: true`.
Without `--surface-root`, `serve` and existing clients behave exactly as before.

```bash
export A2A_KEY_PASSPHRASE='choose-a-local-passphrase'
mkdir -p /srv/org-b-surface/reports && echo "wave3 ok" > /srv/org-b-surface/reports/summary.txt

# Serve a read-only data directory through the isolated surface worker.
a2a-node --state-dir /tmp/org-b serve --relay ws://127.0.0.1:9000 \
  --revocation-oracle http://127.0.0.1:8080/revocation/query \
  --allow-insecure-loopback \
  --surface-root /srv/org-b-surface \
  --surface-max-output-bytes 65536 --surface-timeout-ms 1000
# Optionally enforce attested provenance on high-sensitivity scopes:
#   --data-scope attested:surface.read

# Caller lists the directory or reads one UTF-8 file (within the root only).
a2a-node --state-dir /tmp/org-a call --relay ws://127.0.0.1:9000 \
  --allow-insecure-loopback --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"list","path":"."}'
a2a-node --state-dir /tmp/org-a call --relay ws://127.0.0.1:9000 \
  --allow-insecure-loopback --capability cap-org-b-harness-b \
  --operation resource.read --resource a2a://org-b.local \
  --params '{"op":"read","path":"reports/summary.txt"}'
```

Every read/list executes in a separate `a2a-node surface-worker` process with
`env_clear()` (no `A2A_KEY_PASSPHRASE`, private-key paths, or host secrets).
Paths are canonicalized under the root; absolute paths, `..`, and symlink
escapes are rejected. Output size and per-request timeout are enforced with a
hard kill, and successful surface results still receive signed receipts and
audit-chain events. B/C operations remain fail-closed.

Proof provenance is explicit: `claimed` is a self-signed declaration, while
`attested` requires an external/third-party `ProofAttestation` countersignature
referenced by `attestation_ref`. Policy scopes prefixed with `attested:` or
`high_sensitivity:` fail closed unless valid attested evidence verifies against
a trusted attestation root.

## Releases

Push a `v*` tag or run the **Release** workflow manually (`workflow_dispatch` with a `v*` tag input) in `.github/workflows/release.yml` to build and publish:

- `a2a-link-<tag>-linux-x86_64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-linux-aarch64.tar.gz` (`a2a-node`, `a2a-mcp`, `README.md`, `LICENSE`)
- `a2a-link-<tag>-spec-v0.2.1.tar.gz` (`spec/v0.2.1/`)
- `SHA256SUMS.txt`

## TypeScript SDK (`sdk/typescript`)

Requires Node.js >= 22 (zero runtime dependencies; uses built-in `node:crypto` and `WebSocket`; 21/21 unit & cross-implementation tests passing on `main@6d30434`):

```bash
cargo build -p a2a-node
cd sdk/typescript
npm ci
npm run typecheck
npm test
```

See [`sdk/typescript/README.md`](sdk/typescript/README.md) for `assertPeerContinuity`, `buildRelayRegistrationProof`, `callViaRelay`, and cross-implementation interop details.

## Documentation

- [`ROADMAP.md`](ROADMAP.md) — milestone plan and current baseline.
- [`docs/CONFORMANCE_MATRIX.md`](docs/CONFORMANCE_MATRIX.md) — 82/82 vector coverage map.
- [`docs/ONBOARDING.md`](docs/ONBOARDING.md) — multi-org static genesis and OIDC/JWKS onboarding.
- [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md) — key compromise, revocation and `manual_required` triage.

## Safety posture

Dangerous (B/C) operations are only executed through `execute_with_revocation`,
which enforces a live, challenge-bound online revocation query before commit and
fails closed when the query is stale, unreachable, or reports a revoked subject or
capability. `commit_unknown` is resolved only from the authoritative adapter
(`committed` / `not_committed`), and otherwise fails closed to `manual_required`.
Reconciliation state is stored independently and never rewrites a committed effect.

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)**
(`LicenseRef-MITNC-1.0`) — see [`LICENSE`](LICENSE). Permissive MIT-style terms
for everyone except Anthropic, PBC and its affiliates as defined in Section 2
of `LICENSE`.
