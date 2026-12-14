# Multi-Org Onboarding Runbook

This runbook describes how a new organization joins a static A2A-Link federation
and how its humans, harnesses and capabilities are admitted. It targets the
M1 static-genesis model; permissionless / P2P onboarding arrives in M4.

## 1. Prerequisites

- The frozen spec package `spec/v0.2.1/` (schemas, state machines, error catalog).
- Two Ed25519 organization root keypairs per org: one for signing root records,
  one kept offline as recovery authority.
- An OIDC provider per organization with a JWKS endpoint that publishes the
  human-signing keys as Ed25519 public keys.
- A reachable resource endpoint (`https://…`) exposed through the org gateway.

## 2. Static genesis

Every peer loads the same `StaticGenesis` record before any message is accepted:

| Field | Meaning |
|---|---|
| `network_id` | Network scope; envelopes from another network are rejected (`ENV_NETWORK_MISMATCH`). |
| `constitution_hash` | Binds the network to a frozen constitution revision. |
| `governance_mode` | `static_federation` in M1. |
| `organizations[]` | One `OrganizationRoot` per member (see below). |
| `bootstrap_fingerprints` | Out-of-band fingerprints checked on first contact. |
| `genesis_signatures` | Threshold signatures over the genesis record. |

Each `OrganizationRoot` contains:

- `org_id` — the permanent organization identifier.
- `root_keys` — Ed25519 root public keys.
- `security_officer_principal_ids` — the humans allowed to sign recovery and
  revocation records.
- `oidc` — issuer + JWKS URI used to validate human attestations.

`Keyring::from_genesis` loads org keys and, critically, keeps them **org-scoped**:
a key registered for Org A can never sign as Org B (`ID_CROSS_ORG_AUTHORITY_DENIED`).

## 3. Human principals and OIDC/JWKS binding

1. Create a `PrincipalRecord` with `principal_type = "human"`, `org_id`,
   `authn = { issuer, subject }` matching the human's OIDC claims, and
   `status = active`.
2. Sign `org_attestation` with the organization root key.
3. The human's signing key must be resolvable from the org JWKS; the runtime
   derives the Ed25519 verifying key and inserts it into the human keyring.
4. Harnesses are admitted with a `HarnessRecord` whose
   `owner_principal_id` points at a human and whose `owner_attestation.signer_id`
   must equal that principal (`ID_OWNERSHIP_CHAIN_INVALID` otherwise). The
   attestation either carries a human signature or an organization identity
   broker whose OIDC claims match the principal.

Never reuse a permanent `harness_id` / `principal_id`; reuse is rejected
(`ID_REUSE_FORBIDDEN`).

## 4. Capabilities: discovery versus execution

- A **`CapabilityCard`** is discovery-only. It is signed by the provider key whose
  id equals `provider_key_id`, uses an `https://` endpoint and carries a short
  `lease`. Treat it as an advertisement, never as authorization.
- Execution always requires a fresh **`CapabilityGrant`** bound to the exact
  `operation_digest`, resource, operation, risk class, `revocation_epochs`,
  approvals and a `single_use` nonce. Grants are strictly monotone under
  delegation (`CAP_ATTENUATION_VIOLATION`, `CAP_DELEGATION_DEPTH_EXCEEDED`).

## 5. Dangerous (B/C) path admission checklist

Before allowing a dangerous capability into the network, confirm the provider
adapter:

- [ ] implements native conditional-write fencing (`FenceMode::NativeConditionalWrite`);
- [ ] supports an authoritative effect query (`supports_authoritative_query = true`);
- [ ] supports independent compensation (when `side_effect = compensatable`);
- [ ] is reachable by the online revocation oracle.

A grant missing these fails closed (`RCPT_MANUAL_INTERVENTION_REQUIRED`).

## 6. Verification

Run the local dual-org demo to validate keys, genesis, relay and both paths:

```bash
cargo run -p a2a-node -- --self-check
# SELF-CHECK PASS genesis_orgs=2 relay=org-b ... online_revocation=verified
```

Then run the workspace gates from `README.md`. The conformance matrix
(`docs/CONFORMANCE_MATRIX.md`) must remain 82/82 before any new org is admitted.

## 7. Post-admission checks

- Confirm both orgs publish matching `revocation_epochs` and that online
  `RevocationProof` queries succeed with a fresh challenge nonce.
- Confirm the first dangerous operation produces a counter-signed receipt and a
  `reconciliation_state` that is `pending` or `confirmed` (never silently
  rewritten to `confirmed` without an independent counterparty signature).
- Record the admitted org, genesis hash and key fingerprints in the operator log.
