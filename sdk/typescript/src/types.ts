import type { JsonValue } from "./json.js";

export const SPEC_VERSION = "a2a-protocol/v0.2.1";
export const SPEC_PACKAGE_VERSION = "0.2.1";
export const DIGEST_DOMAIN = "a2a-operation-digest/v0.2";
export const SUPPORTED_NORMALIZATION_VERSIONS = ["postgres-ledger/v1.0.0"] as const;

export type RiskClass = "A" | "B" | "C";
export type SideEffect = "none" | "reversible" | "compensatable" | "irreversible";
export type Action =
  | "resource.read"
  | "resource.prepare"
  | "resource.commit"
  | "resource.compensate";
export type CompensationKind = "none" | "automatic" | "manual";

export interface Signature {
  key_id: string;
  algorithm: "Ed25519" | string;
  value: string;
}

export interface IdentityChain {
  org_id: string;
  principal_id: string;
  harness_id: string;
  instance_id: string;
  key_epoch: number;
}

export interface EndpointRef {
  org_id: string;
  harness_id: string;
  instance_id: string;
}

export interface RateLimit {
  count: number;
  window_seconds: number;
}

export interface NormalizedConstraints {
  max_cost: string;
  currency: null;
  max_effect_count: number;
  rate_limit: RateLimit;
  data_scope: string;
  regions: string[];
  max_delegation_depth: number;
}

export interface CompensationPlan {
  plan_id: string;
  prepare_action: Action | null;
  commit_action: Action;
  compensate_action: Action | null;
  compensation_kind: CompensationKind;
  compensation_deadline: string | null;
  irreversibility_notice: string | null;
}

export interface OperationDigestInput {
  digest_domain: string;
  network_id: string;
  constitution_hash: string;
  trace_id: string;
  task_id: string;
  caller: IdentityChain;
  resource_org_id: string;
  executor: EndpointRef;
  resource: string;
  operation: Action;
  parameters: JsonValue;
  risk_class: RiskClass;
  side_effect: SideEffect;
  normalized_constraints: NormalizedConstraints;
  compensation_plan: CompensationPlan | null;
  normalization_version: string;
}

export interface HpkeEncryption {
  algorithm: string;
  suite: string;
  recipient_key_id: string;
  encapsulated_key: string;
  aad_hash: string;
}

export interface EncryptedPayload {
  media_type: string;
  encryption: HpkeEncryption;
  ciphertext: string;
  plaintext_hash: string;
}

export interface Hop {
  remaining: number;
  path_hash: string[];
}

export interface Envelope {
  spec_version: string;
  network_id: string;
  constitution_hash: string;
  message_id: string;
  message_type: string;
  trace_id: string;
  causation_id: string | null;
  parent_envelope_hash: string | null;
  sender: IdentityChain;
  recipient: EndpointRef;
  issued_at: string;
  expires_at: string;
  deadline: string;
  nonce: string;
  idempotency_key: string;
  hop: Hop;
  capability_id: string | null;
  payload: EncryptedPayload;
  critical_extensions: string[];
  signature: Signature;
}

export interface TraceBudget {
  budget_hash: string;
  max_cost: string;
  currency: string | null;
  max_effect_count: number;
  max_affected_upper_bound: number;
  impact_scope: string;
  root_signature: Signature;
}

export interface DecisionRequest {
  record_type: "DecisionRequest";
  network_id: string;
  task_id: string;
  trace_id: string;
  requester: IdentityChain;
  resource_org_id: string;
  resource: string;
  operation: Action;
  parameters: JsonValue;
  trace_budget: TraceBudget;
  impact_checkpoint: null;
  parent_capability_id: string | null;
}

export interface PublicKey {
  key_id: string;
  algorithm: string;
  public_key: string;
  status: string;
}

export interface RevocationEpoch {
  org_id: string;
  epoch: number;
}

export interface RevocationEpochPair {
  caller_org: RevocationEpoch;
  resource_org: RevocationEpoch;
}

export interface CapabilityGrant {
  record_type: "CapabilityGrant";
  spec_version: string;
  capability_id: string;
  network_id: string;
  constitution_hash: string;
  issuer: EndpointRef;
  audience: EndpointRef;
  subject: IdentityChain;
  resource: string;
  operation: Action;
  risk_class: RiskClass;
  side_effect: SideEffect;
  constraints: NormalizedConstraints;
  task_id: string;
  trace_budget_hash: string;
  operation_digest: string;
  approval_refs: string[];
  dual_control_group_id: string | null;
  revocation_epochs: RevocationEpochPair;
  revocation_proofs: unknown[];
  execution_fence: unknown | null;
  single_use: boolean;
  nonce: string;
  not_before: string;
  expires_at: string;
  parent_capability_id: string | null;
  issuer_signature: Signature;
}

export interface KeyRotation {
  record_type: "KeyRotation";
  harness_id: string;
  old_key_id: string;
  new_key: PublicKey;
  new_epoch: number;
  valid_from: string;
  reason: "routine" | "suspected_compromise" | "recovery";
  old_key_signature: Signature | null;
  new_key_signature: Signature;
  recovery_attestations: Signature[];
}

export interface PrincipalRecord {
  record_type: "PrincipalRecord";
  principal_id: string;
  principal_type: string;
  org_id: string;
  authn: {
    issuer: string;
    subject: string;
  };
  status: string;
  valid_from: string;
  org_attestation: Signature;
}

export interface OwnerAttestation {
  signer_type: string;
  signer_id: string;
  oidc_issuer: string | null;
  oidc_subject: string | null;
  statement_hash: string;
  signature: Signature;
}

export interface HarnessRecord {
  record_type: "HarnessRecord";
  harness_id: string;
  owner_principal_id: string;
  org_id: string;
  signing_keys: PublicKey[];
  encryption_keys: PublicKey[];
  key_epoch: number;
  valid_from: string;
  owner_attestation: OwnerAttestation;
  record_signature: Signature | null;
}

export interface InstanceLease {
  record_type: "InstanceLease";
  instance_id: string;
  harness_id: string;
  device_public_key_hash: string;
  instance_public_key: PublicKey;
  issued_at: string;
  expires_at: string;
  lease_epoch: number;
  harness_signature: Signature;
}

export interface CapabilityCard {
  record_type: "CapabilityCard";
  card_id: string;
  network_id: string;
  provider: EndpointRef;
  resource: string;
  actions: Action[];
  input_schema_hash: string;
  output_schema_hash: string;
  risk_class: RiskClass;
  side_effect: SideEffect;
  supports_prepare: boolean;
  supports_compensation: boolean;
  requires_human_approval: boolean;
  fence_mode: string;
  supports_authoritative_query: boolean;
  endpoint: string;
  lease: {
    issued_at: string;
    expires_at: string;
    lease_epoch: number;
  };
  provider_key_id: string;
  card_signature: Signature;
}

export interface PeerBundle {
  version: string;
  network_id: string;
  constitution_hash: string;
  org_id: string;
  principal_id: string;
  harness_id: string;
  instance_id: string;
  org_key_id: string;
  human_key_id: string;
  instance_key_id: string;
  org_public_key: string;
  human_public_key: string;
  instance_public_key: string;
  encryption_public_key: string;
  principal: PrincipalRecord;
  harness: HarnessRecord;
  lease: InstanceLease;
  cards: CapabilityCard[];
  key_rotations?: KeyRotation[];
}

export interface TaskReceipt {
  record_type: "TaskReceipt";
  receipt_id: string;
  network_id: string;
  task_id: string;
  sequence: number;
  previous_receipt_hash: string | null;
  task_state: string;
  actor: IdentityChain;
  occurred_at: string;
  result_hash: string | null;
  error: unknown;
  effect: unknown;
  reconciliation_state: string;
  evidence_hashes: string[];
  counter_signature: Signature | null;
  signature: Signature;
}
