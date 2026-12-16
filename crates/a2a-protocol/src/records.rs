use crate::{
    Action, DecimalString, DispatchState, EffectState, EndpointRef, IdentityChain,
    NormalizedConstraints, ReconciliationState, RiskClass, SideEffect, StructuredError, TaskState,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SPEC_VERSION: &str = "a2a-protocol/v0.2.1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub key_id: String,
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key: String,
    pub status: KeyStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Retired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProvider {
    pub issuer: String,
    pub jwks_uri: String,
    pub audience: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationRoot {
    pub org_id: String,
    pub root_keys: Vec<PublicKey>,
    pub security_officer_principal_ids: Vec<String>,
    pub oidc: OidcProvider,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticGenesis {
    pub record_type: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub created_at: String,
    pub governance_mode: String,
    pub organizations: Vec<OrganizationRoot>,
    pub bootstrap_fingerprints: Vec<String>,
    pub genesis_signatures: Vec<Signature>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub spec_version: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub message_id: String,
    pub message_type: String,
    pub trace_id: String,
    pub causation_id: Option<String>,
    pub parent_envelope_hash: Option<String>,
    pub sender: IdentityChain,
    pub recipient: EndpointRef,
    pub issued_at: String,
    pub expires_at: String,
    pub deadline: String,
    pub nonce: String,
    pub idempotency_key: String,
    pub hop: Hop,
    pub capability_id: Option<String>,
    pub payload: EncryptedPayload,
    pub critical_extensions: Vec<String>,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hop {
    pub remaining: u8,
    pub path_hash: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedPayload {
    pub media_type: String,
    pub encryption: HpkeEncryption,
    pub ciphertext: String,
    pub plaintext_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpkeEncryption {
    pub algorithm: String,
    pub suite: String,
    pub recipient_key_id: String,
    pub encapsulated_key: String,
    pub aad_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRecord {
    pub record_type: String,
    pub principal_id: String,
    pub principal_type: String,
    pub org_id: String,
    pub authn: OidcSubject,
    pub status: SubjectStatus,
    pub valid_from: String,
    pub org_attestation: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcSubject {
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectStatus {
    Active,
    Suspended,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessRecord {
    pub record_type: String,
    pub harness_id: String,
    pub owner_principal_id: String,
    pub org_id: String,
    pub signing_keys: Vec<PublicKey>,
    pub encryption_keys: Vec<PublicKey>,
    pub key_epoch: u64,
    pub valid_from: String,
    pub owner_attestation: OwnerAttestation,
    pub record_signature: Option<Signature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerAttestation {
    pub signer_type: OwnerSignerType,
    pub signer_id: String,
    pub oidc_issuer: Option<String>,
    pub oidc_subject: Option<String>,
    pub statement_hash: String,
    pub signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerSignerType {
    Human,
    OrganizationIdentityBroker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceLease {
    pub record_type: String,
    pub instance_id: String,
    pub harness_id: String,
    pub device_public_key_hash: String,
    pub instance_public_key: PublicKey,
    pub issued_at: String,
    pub expires_at: String,
    pub lease_epoch: u64,
    pub harness_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRotation {
    pub record_type: String,
    pub harness_id: String,
    pub old_key_id: String,
    pub new_key: PublicKey,
    pub new_epoch: u64,
    pub valid_from: String,
    pub reason: RotationReason,
    pub old_key_signature: Option<Signature>,
    pub new_key_signature: Signature,
    pub recovery_attestations: Vec<Signature>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationReason {
    Routine,
    SuspectedCompromise,
    Recovery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRecord {
    pub record_type: String,
    pub revocation_id: String,
    pub network_id: String,
    pub issuer_org_id: String,
    pub subject_type: RevocationSubjectType,
    pub subject_id: String,
    pub scope: RevocationScope,
    pub mode: RevocationMode,
    pub reason_code: String,
    pub evidence_hashes: Vec<String>,
    pub effective_at: String,
    pub expires_at: Option<String>,
    pub revocation_epoch: u64,
    pub appeal_id: Option<String>,
    pub signatures: Vec<Signature>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationSubjectType {
    Principal,
    Harness,
    Instance,
    Key,
    Capability,
    Task,
    Organization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationScope {
    LocalOrg,
    Federation,
    Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    Quarantine,
    Suspend,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationProof {
    pub record_type: String,
    pub proof_id: String,
    pub network_id: String,
    pub issuer_org_id: String,
    pub subject_type: RevocationSubjectType,
    pub subject_id: String,
    pub status: SubjectStatus,
    pub revocation_epoch: u64,
    pub as_of: String,
    pub expires_at: String,
    pub nonce: String,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityCard {
    pub record_type: String,
    pub card_id: String,
    pub network_id: String,
    pub provider: EndpointRef,
    pub resource: String,
    pub actions: Vec<Action>,
    pub input_schema_hash: String,
    pub output_schema_hash: String,
    pub risk_class: RiskClass,
    pub side_effect: SideEffect,
    pub supports_prepare: bool,
    pub supports_compensation: bool,
    pub requires_human_approval: bool,
    pub fence_mode: FenceMode,
    pub supports_authoritative_query: bool,
    pub endpoint: String,
    pub lease: CapabilityLease,
    pub provider_key_id: String,
    pub card_signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceMode {
    NativeConditionalWrite,
    ExclusiveGateway,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityLease {
    pub issued_at: String,
    pub expires_at: String,
    pub lease_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrant {
    pub record_type: String,
    pub spec_version: String,
    pub capability_id: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub issuer: EndpointRef,
    pub audience: EndpointRef,
    pub subject: IdentityChain,
    pub resource: String,
    pub operation: Action,
    pub risk_class: RiskClass,
    pub side_effect: SideEffect,
    pub constraints: NormalizedConstraints,
    pub task_id: String,
    pub trace_budget_hash: String,
    pub operation_digest: String,
    pub approval_refs: Vec<String>,
    pub dual_control_group_id: Option<String>,
    pub revocation_epochs: RevocationEpochPair,
    pub revocation_proofs: Vec<RevocationProof>,
    pub execution_fence: Option<ExecutionFence>,
    pub single_use: bool,
    pub nonce: String,
    pub not_before: String,
    pub expires_at: String,
    pub parent_capability_id: Option<String>,
    pub issuer_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationEpochPair {
    pub caller_org: RevocationEpoch,
    pub resource_org: RevocationEpoch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationEpoch {
    pub org_id: String,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFence {
    pub resource_org_id: String,
    pub resource: String,
    pub fencing_token: u64,
    pub fence_mode: FenceMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceBudget {
    pub budget_hash: String,
    pub max_cost: DecimalString,
    pub currency: Option<()>,
    pub max_effect_count: u32,
    pub max_affected_upper_bound: u32,
    pub impact_scope: String,
    pub root_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub cost: DecimalString,
    pub effect_count: u32,
    pub affected_upper_bound: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImpactCheckpoint {
    pub record_type: String,
    pub checkpoint_id: String,
    pub network_id: String,
    pub resource_org_id: String,
    pub trace_id: String,
    pub sequence: u64,
    pub usage_before: Usage,
    pub requested_delta: Usage,
    pub state: CheckpointState,
    pub lease: CheckpointLease,
    pub checkpoint_signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointState {
    Reserved,
    Committed,
    Released,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointLease {
    pub reserved_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    pub record_type: String,
    pub network_id: String,
    pub task_id: String,
    pub trace_id: String,
    pub requester: IdentityChain,
    pub resource_org_id: String,
    pub resource: String,
    pub operation: Action,
    pub parameters: Value,
    pub trace_budget: TraceBudget,
    pub impact_checkpoint: Option<ImpactCheckpoint>,
    pub parent_capability_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub record_type: String,
    pub decision_id: String,
    pub decision: DecisionKind,
    pub risk_class: RiskClass,
    pub aggregate_risk_class: RiskClass,
    pub policy_hash: String,
    pub operation_digest: String,
    pub trace_budget_hash: String,
    pub checkpoint_id: Option<String>,
    pub usage_after: Option<Usage>,
    pub constraints: NormalizedConstraints,
    pub reason_codes: Vec<String>,
    pub decided_at: String,
    pub resource_org_signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allow,
    Deny,
    RequireApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub record_type: String,
    pub approval_id: String,
    pub network_id: String,
    pub task_id: String,
    pub approver: Approver,
    pub decision: ApprovalDecision,
    pub operation_digest: String,
    pub policy_hash: String,
    pub trace_budget_hash: String,
    pub risk_class: RiskClass,
    pub dual_control_group_id: String,
    pub revocation_epochs: RevocationEpochPair,
    pub constraints: NormalizedConstraints,
    pub issued_at: String,
    pub expires_at: String,
    pub single_use_nonce: String,
    pub human_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    pub principal_id: String,
    pub org_id: String,
    pub role: ApproverRole,
    pub authn_context: AuthnContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproverRole {
    ResponsibleOwner,
    ResourceOwner,
    SecurityOfficer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthnContext {
    pub issuer: String,
    pub subject: String,
    pub amr: Vec<String>,
    pub assertion_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectSnapshot {
    pub effect_id: String,
    pub effect_idempotency_key: String,
    pub state: EffectState,
    pub dispatch_state: DispatchState,
    pub fencing_token: Option<u64>,
    pub external_reference: Option<String>,
    pub attempt: u32,
    pub compensation_of_effect_id: Option<String>,
    pub committed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CounterSignature {
    pub receipt_hash: String,
    pub signer: IdentityChain,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReceipt {
    pub record_type: String,
    pub receipt_id: String,
    pub network_id: String,
    pub task_id: String,
    pub sequence: u64,
    pub previous_receipt_hash: Option<String>,
    pub task_state: TaskState,
    pub actor: IdentityChain,
    pub occurred_at: String,
    pub result_hash: Option<String>,
    pub error: Option<StructuredError>,
    pub effect: Option<EffectSnapshot>,
    pub reconciliation_state: ReconciliationState,
    pub evidence_hashes: Vec<String>,
    pub counter_signature: Option<CounterSignature>,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub record_type: String,
    pub catalog_version: String,
    pub event_id: String,
    pub network_id: String,
    pub trace_id: String,
    pub task_id: Option<String>,
    pub event_name: String,
    pub actor: IdentityChain,
    pub occurred_at: String,
    pub event_payload_hash: String,
    pub previous_event_hash: Option<String>,
    pub retention_class: String,
    pub signature: Signature,
}

pub const M2_SPEC_VERSION: &str = "a2a-m2/v0.2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundedPreAuthorization {
    pub record_type: String,
    pub spec_version: String,
    pub preauth_id: String,
    pub mandate_hash: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub issuer: EndpointRef,
    pub resource_org_id: String,
    pub resource: String,
    pub holder: IdentityChain,
    pub allowed_actions: Vec<Action>,
    pub risk_ceiling: RiskClass,
    pub risk_b_opt_in: bool,
    pub side_effect_ceiling: SideEffect,
    pub per_task_caps: NormalizedConstraints,
    pub aggregate_caps: Usage,
    pub approval_threshold: Usage,
    pub max_uses: u32,
    pub not_before: String,
    pub expires_at: String,
    pub issued_at: String,
    pub approval_refs: Vec<String>,
    pub dual_control_group_id: Option<String>,
    pub policy_hash: String,
    pub revocation_epochs: RevocationEpochPair,
    pub parent_capability_id: Option<String>,
    pub delegation_depth: u8,
    pub nonce: String,
    pub issuer_signature: Signature,
    pub resource_org_signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreAuthorizedTask {
    pub record_type: String,
    pub spec_version: String,
    pub preauth_id: String,
    pub mandate_hash: String,
    pub operation_digest: String,
    pub use_sequence: u64,
    pub usage_before: Usage,
    pub requested_delta: Usage,
    pub approval_threshold: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreAuthorizationAudit {
    pub record_type: String,
    pub spec_version: String,
    pub preauth_id: String,
    pub mandate_hash: String,
    pub operation_digest: String,
    pub use_sequence: u64,
    pub decision: DecisionKind,
    pub audit_event: String,
    pub reason_codes: Vec<String>,
    pub usage_before: Usage,
    pub requested_delta: Usage,
    pub usage_after: Usage,
    pub approval_threshold: Usage,
    pub aggregate_caps: Usage,
    pub decided_at: String,
}
