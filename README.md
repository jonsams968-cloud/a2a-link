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
| `a2a-runtime` | A-class lightweight gateway + B/C dangerous runtime, recovery, reconciliation |
| `a2a-transport` | strict I-JSON codec, outbound WSS transport, blind relay, encrypted outbox |
| `a2a-node` | runnable node, `--self-check` demo, and L0 `init/find/call/audit` CLI |
| `a2a-mcp` | thin stdio MCP server exposing `a2a_find` / `a2a_call` / `a2a_audit` |
| `a2a-conformance` | 82-vector conformance matrix and digest/identity vectors |

## Quick start

```bash
# Toolchain used by the release cross-build (see scripts/).
rustup target add aarch64-unknown-linux-musl

# Six gates
python3 spec/v0.2.1/a2a-v0.2-verify.py
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p a2a-node -- --self-check
docker compose config --quiet

# Local PostgreSQL adapter tests (optional; requires Docker)
docker compose up -d postgres
export A2A_TEST_DATABASE_URL=postgres://a2a:a2a-local-only@127.0.0.1:5432/a2a_link
cargo test -p a2a-adapter-postgres
```

## L0 in three minutes

L0 is the local, OIDC-free, PostgreSQL-free mode: one host, one agent, A-class
`resource.read` only. Keys are generated locally; private keys are written with
`0600` permissions under `~/.a2a-link` (override with `--state-dir` or
`A2A_STATE_DIR`).

```bash
cargo build -p a2a-node

# 1) Create an identity, keys, signed records and a discovery card.
cargo run -p a2a-node -- init --org org-a --principal alice --harness harness-a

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
`A2A_STATE_DIR` environment variable) and wire it into any MCP client.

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
