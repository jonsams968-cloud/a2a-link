# `@a2a-link/sdk` (TypeScript)

Zero-runtime-dependency TypeScript SDK (`0.4.0`) for **A2A-Link** (`a2a-protocol/v0.2.1`), built exclusively on Node.js 22 built-ins (`node:crypto` and `WebSocket`).

## Features

- **Strict I-JSON & RFC 8785 JCS**: recursive duplicate-key rejection, IEEE-754 safe-integer checks, UTF-16 code-unit canonicalization.
- **16-field `OperationDigestInput`**: `DecimalString` normalization, explicit whitelisted `normalizeNfc`, unordered UTF-8 byte-ordered `regions` sorting/dedup, strict field/schema checks, byte-identical to `spec/v0.2.1/a2a-v0.2-golden-v21a.json` (`1457 bytes`, `sha256:kh9KHMmTiPT-qRxxC9xdnfhdWbnjgJG2N-9hEpVXdPs`).
- **Ed25519 + RFC 9180 HPKE Base Mode**: `DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305` (`info="a2a-link/v0.2"`, AAD domain `a2a-hpke-aad/v0.2`), wire-compatible with Rust `a2a-crypto` and `a2a-transport` (`a2a-node serve` v0.4.0 preserves 100% single-shot HPKE compatibility alongside `a2a-session-aead-v1`).
- **Rust `a2a-node` Interop**:
  - Bidirectional public-only `PeerBundle` exchange (`exportPeerBundle` / `importPeerBundle`, verifying `lease.instance_public_key` and `harness.signing_keys` consistency) plus **`assertPeerContinuity(previous, incoming)`** enforcing pinned key continuity and full `KeyRotation` chain validation (monotonic `valid_from`, `old_key_id`/`org_key_id` binding, routine/compromise/recovery quorum).
  - Blind-relay **`callViaRelay`** signing and wrapping a caller-signed `CapabilityGrant` (`a2a-l0-caller-grant/v1`) inside the HPKE+AAD envelope (A-class `resource.read` only, including remote read-only data surface `list`/`read` and allowlisted local agent `ask`; B/C fails closed).
  - **`buildRelayRegistrationProof(identity, nonce)`** signing domain-separated `a2a-relay-register-v1` Ed25519 proofs for Relay challenge authentication.
  - `wss://` enforcement (`ws://127.0.0.1` / `ws://[::1]` IP literals only when `allowInsecureLoopback: true`) and `TaskReceipt` signature verification.

## Quick start

```bash
# Build Rust a2a-node and a2a-surface-worker for cross-implementation E2E tests
cargo build --locked -p a2a-node -p a2a-surface-worker

cd sdk/typescript
npm ci
npm run typecheck
npm test            # 21/21 passing: V-21a-h, crypto/pinning/continuity, relay proof & TS-to-Rust E2E interop
npm pack --dry-run  # verifies dist/src/*.js, dist/src/*.d.ts, README.md, LICENSE (MITNC-1.0), zero runtime deps
```

If `a2a-node` is built in a non-default target directory, pass `A2A_NODE_BIN=/path/to/a2a-node npm test`.

## Packaging & Distribution Compliance

- Published tarball includes compiled ESM output (`dist/src/**/*.js`), TypeScript declarations (`dist/src/**/*.d.ts`), `README.md`, `package.json`, and `LICENSE` (`MITNC-1.0` §1 notice and full license text), with zero `"dependencies"`.
- Node.js `>= 22.0.0` is required.

## Usage example

```ts
import { readFileSync, writeFileSync } from "node:fs";
import {
  assertPeerContinuity,
  buildRelayRegistrationProof,
  callViaRelay,
  createLocalIdentity,
  exportPeerBundle,
  importPeerBundle,
} from "@a2a-link/sdk";

// 1. Create a local TS identity and export its public peer bundle (no private keys)
const tsIdentity = createLocalIdentity("org-ts", "alice-ts", "harness-ts");
writeFileSync("/tmp/ts-peer.json", JSON.stringify(exportPeerBundle(tsIdentity), null, 2));
// Import `/tmp/ts-peer.json` on the Rust node with: `a2a-node peer import --file /tmp/ts-peer.json`

// 2. Import the Rust provider's peer bundle exported via `a2a-node peer export --out /tmp/rust-peer.json`
const rustPeer = importPeerBundle(readFileSync("/tmp/rust-peer.json", "utf8"));
// On subsequent imports, enforce key pinning / signed KeyRotation continuity:
// assertPeerContinuity(previousRustPeer, rustPeer);

// 3. Execute an HPKE+AAD encrypted A-class read (with caller-signed CapabilityGrant) across the blind relay
const outcome = await callViaRelay({
  identity: tsIdentity,
  peer: rustPeer,
  relayUrl: "ws://127.0.0.1:9000",
  capability: "cap-org-b-harness-b",
  operation: "resource.read",
  resource: "a2a://org-b.local",
  parameters: { op: "list", path: "." },
  allowInsecureLoopback: true,
});
console.log(outcome.receipt.task_state, outcome.result);

// 4. Optional: build a domain-separated Ed25519 proof when registering a TS provider with `a2a-node relay`
const _registrationProof = buildRelayRegistrationProof(tsIdentity, "<server-nonce>");
```

## License

`@a2a-link/sdk` is licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)**
(`SEE LICENSE IN LICENSE` / `LicenseRef-MITNC-1.0`) — see [`LICENSE`](LICENSE).
