//! Cross-node L0 networking helpers: public peer trust bundles, encrypted
//! remote A-class call construction/verification, and the provider-side
//! `LightweightGateway` handler used by `a2a-node serve`.

use crate::kernel::lightweight::{
    envelope_hash, LightweightExecution, LightweightGateway, OwnershipContext,
    SignedResourcePolicy, VerifiedRequest,
};
use crate::kernel::recovery::{
    authorize_concurrent, OnlineRevocationOracle, PrecommitRevocationGuard,
};
use crate::kernel::revocation::{OracleClientConfig, RevocationOracleRouter};
use crate::storage::doorbell::{
    decode_knock_wire, receive_knock, KnockReceiveOutcome, KNOCK_WIRE_MAGIC,
};
use crate::storage::l0::{
    append_audit_event, append_line, audit_resume, build_signed_lease, default_a_constraints,
    empty_signature, harness_path, hex_decode, hex_encode, load_json, load_state, offset,
    parse_action, principal_path, receipts_path, sign_excluding, unique_suffix, L0CallSummary,
    L0CardFormat, LoadedState,
};
use crate::storage::pairing::{load_node_profile, load_peer_metadata};
use crate::storage::trust::{
    authorize_and_consume_peer_acl, finalize_peer_acl_usage, peer_can_discover_surface,
    PeerApprovalMode, TrustCircle,
};
use crate::support::{
    restrict_dir, validate_identifier, write_atomic_file_restricted, L0Error, L0Result,
};
use crate::surfaces::agents::{load_agent_surface_config, AgentSurfaceRuntime};
use crate::surfaces::approval::HumanApprovalGate;
use crate::surfaces::async_jobs::{AsyncJobManager, AsyncJobsSurfaceExecutor};
use crate::surfaces::compute::{
    load_compute_surface_config, summarize_compute_job, ComputeApprovalGate, ComputeApprovalPolicy,
    ComputeDevice, ComputeJobSpec, ComputeSurfaceExecutor, MAX_COMPUTE_OUTPUT_BYTES,
    MAX_COMPUTE_PARAMS, MAX_COMPUTE_TIMEOUT_MS,
};
use crate::surfaces::executor::{
    SurfaceCallerContext, SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind,
};
use crate::surfaces::files::{
    load_surface_descriptor, new_surface_descriptor, persist_surface_descriptor, SurfaceConfig,
    SurfaceRuntime,
};
use crate::surfaces::guardrails::{load_controlled_agents_config, ControlledAgentExecutor};
use crate::surfaces::storage_drop::{load_storage_drop_config, StorageDropExecutor};
use crate::surfaces::transfer::{load_transfer_config, TransferSurfaceExecutor};
use a2a_crypto::{operation_digest, sha256_jcs};
use a2a_identity_policy::{
    public_key_bytes, sign_surface_descriptor, validate_key_rotation, verify_record,
    verify_surface_descriptor, verifying_key, verifying_key_from_bytes, Keyring,
    RevocationChallenge,
};
use a2a_protocol::{
    A2aAgentCard, A2aComputeJobDiscovery, A2aComputeParamDiscovery, Action, AuditEvent,
    CapabilityCard, CapabilityGrant, DecisionRequest, EncryptedPayload, EndpointRef, Envelope,
    ErrorCode, HarnessRecord, Hop, HpkeEncryption, InstanceLease, KeyRotation,
    OperationDigestInput, PrincipalRecord, ProofAttestation, ProofGrade, ProofProvenance,
    RevocationEpoch, RevocationEpochPair, RevocationProof, RevocationSubjectType, RiskClass,
    SideEffect, Signature, StandardSurfaceKind, SubjectStatus, TaskReceipt, TaskState, TraceBudget,
    DIGEST_DOMAIN, PROOF_SPEC_VERSION, SPEC_PACKAGE_VERSION, SPEC_VERSION,
};
use a2a_transport::{
    decode_envelope, decode_session_handshake_request, decode_session_record, encode_envelope,
    encode_session_error, encode_session_handshake_response, encode_session_record, open_envelope,
    parse_envelope, seal_and_sign_envelope, send_envelope_with_config, session_record_aad,
    verify_envelope, verify_session_envelope, ClientConfig, DeliveryCache, DeliveryInflightGuard,
    DeliveryLookup, EncryptedOutbox, RelayClient, SessionCipher, SessionId, SessionPeer,
    SessionRelayClient, SessionResponder, SESSION_CONFIRM_AAD, SESSION_HANDSHAKE_MAGIC,
    SESSION_RECORD_MAGIC,
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const MAX_PEER_AGENT_SURFACE_AGENTS: usize = 64;
pub const MAX_PEER_COMPUTE_SURFACE_JOBS: usize = 64;

/// Discovery-only parameter schema for a compute job advertised by a peer node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerComputeParam {
    pub name: String,
    pub param_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Discovery-only compute job template metadata advertised by a peer node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerComputeJob {
    pub id: String,
    pub device: ComputeDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub approval_policy: ComputeApprovalPolicy,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<PeerComputeParam>,
}

/// Discovery-only allowlisted compute/GPU job catalog advertised by a peer node,
/// signed by the peer organization key. Never grants execution authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerComputeSurface {
    pub network_id: String,
    pub org_id: String,
    pub jobs: Vec<PeerComputeJob>,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

/// Discovery-only allowlisted CLI agents advertised by a peer node, signed by
/// the peer organization key. Never grants execution authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAgentSurface {
    pub network_id: String,
    pub org_id: String,
    pub selected_agents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

/// Public identity, keys and discovery cards exported by a node for cross-org
/// A-class calls. Never contains private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerBundle {
    pub version: String,
    pub network_id: String,
    pub constitution_hash: String,
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub instance_id: String,
    pub org_key_id: String,
    pub human_key_id: String,
    pub instance_key_id: String,
    pub org_public_key: String,
    pub human_public_key: String,
    pub instance_public_key: String,
    pub encryption_public_key: String,
    pub principal: PrincipalRecord,
    pub harness: HarnessRecord,
    pub lease: InstanceLease,
    pub cards: Vec<CapabilityCard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<KeyRotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_descriptor: Option<a2a_protocol::SurfaceDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_surface: Option<PeerAgentSurface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_surface: Option<PeerComputeSurface>,
}

pub const CALLER_GRANT_EXTENSION: &str = "a2a-l0-caller-grant/v1";
const MAX_PENDING_REVOCATION_CHALLENGES: usize = 512;
const MAX_PENDING_CHALLENGES_PER_PEER: usize = 128;
const REVOCATION_CHALLENGE_TTL_SECS: i64 = 30;
const MAX_INBAND_PROOF_TTL_SECS: i64 = 60;
const MAX_INBAND_PROOF_CLOCK_SKEW_SECS: i64 = 5;
const MAX_INBAND_CHALLENGE_LEN: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteRequestPayload {
    extension: String,
    request: DecisionRequest,
    capability_grant: CapabilityGrant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof_provenance: Option<ProofProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_revocation_proof: Option<RevocationProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller_instance_lease: Option<InstanceLease>,
}

/// Single-use in-band revocation challenge returned by a `--with-local-oracle`
/// provider when no external revocation oracle is configured for the caller org.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationChallengePrompt {
    pub challenge: String,
    pub issuer_org_id: String,
    pub subject_id: String,
    pub subject_type: RevocationSubjectType,
    pub expires_at: String,
}

/// Outcome of processing one remote call response before optional 1-RTT
/// challenge-response retry.
#[derive(Debug, Clone, PartialEq)]
pub enum RemoteCallOutcome {
    Completed(Box<L0CallSummary>),
    RevocationChallenge(RevocationChallengePrompt),
}

/// Prepared encrypted request awaiting transport over a blind relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCallRequest {
    pub envelope_wire: Vec<u8>,
    pub capability_id: String,
    pub operation: String,
    pub resource: String,
    pub task_id: String,
    pub trace_id: String,
    pub peer_org_id: String,
}

/// Outcome of an authenticated remote session call, preserving the resolved
/// remote `peer_org_id` alongside the local [`L0CallSummary`].
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteCallSummary {
    pub peer_org_id: String,
    pub call: L0CallSummary,
}

/// Prepared session call awaiting transport over an authenticated
/// `a2a-session-aead-v1` channel (no per-packet HPKE or Envelope signing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSessionCall {
    pub message_id: String,
    pub plaintext_wire: Vec<u8>,
    pub capability_id: String,
    pub operation: String,
    pub resource: String,
    pub task_id: String,
    pub trace_id: String,
    pub peer_org_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCallRequest {
    envelope: Envelope,
    payload: RemoteRequestPayload,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCallResponse {
    message_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<TaskReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer_org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject_type: Option<RevocationSubjectType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoteResultPayload {
    receipt: TaskReceipt,
    result: Value,
}

#[derive(Debug, Deserialize)]
struct RemoteErrorPayload {
    code: String,
    message: String,
}

/// Write sensitive local state metadata (e.g. client proxy token file)
/// atomically with `0600` permissions on Unix.
pub fn write_restricted_state_file(path: &Path, bytes: &[u8]) -> L0Result<()> {
    write_atomic_file_restricted(path, bytes)?;
    Ok(())
}

pub(crate) fn peers_dir(dir: &Path) -> PathBuf {
    dir.join("peers")
}

pub(crate) fn peer_path(dir: &Path, org_id: &str) -> PathBuf {
    peers_dir(dir).join(format!("{org_id}.json"))
}

pub(crate) fn peer_pin_path(dir: &Path, org_id: &str) -> PathBuf {
    peers_dir(dir).join(format!("{org_id}.pin"))
}

pub(crate) fn peer_key_fingerprint(bundle: &PeerBundle) -> L0Result<String> {
    sha256_jcs(&bundle.org_public_key)
        .map_err(|_| L0Error::State("failed to fingerprint peer org key".into()))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> L0Result<()> {
    crate::support::write_atomic_file(path, bytes)?;
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> L0Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_atomic(path, &bytes)
}

fn validate_rotation_chain(previous: &PeerBundle, incoming: &PeerBundle) -> L0Result<()> {
    if incoming.key_rotations.is_empty()
        || previous.harness.harness_id != incoming.harness.harness_id
    {
        return Err(L0Error::State(format!(
            "peer `{}` org public key changed without a valid KeyRotation chain",
            incoming.org_id
        )));
    }
    let old_key = parse_verifying_key_hex("org_public_key", &previous.org_public_key)?;
    let new_key = parse_verifying_key_hex("org_public_key", &incoming.org_public_key)?;
    let mut previous_harness = previous.harness.clone();
    previous_harness.signing_keys =
        vec![public_key_bytes(&previous.org_key_id, old_key.to_bytes())];
    let mut keyring = Keyring::default();
    keyring.insert_org_key(&previous.org_id, &previous.org_key_id, old_key);
    keyring.insert_org_key(&incoming.org_id, &incoming.org_key_id, new_key);
    let mut epoch = previous_harness.key_epoch;
    for rotation in &incoming.key_rotations {
        if rotation.harness_id != previous.harness.harness_id
            || rotation.new_epoch != epoch + 1
            || rotation.old_key_id != previous_harness.signing_keys[0].key_id
        {
            return Err(L0Error::State(
                "peer KeyRotation chain epoch/harness/key-id mismatch".into(),
            ));
        }
        validate_key_rotation(&previous_harness, rotation, &keyring)?;
        let rotated_key = verifying_key(&rotation.new_key)?;
        previous_harness.key_epoch = rotation.new_epoch;
        previous_harness.valid_from = rotation.valid_from.clone();
        previous_harness.signing_keys = vec![public_key_bytes(
            &rotation.new_key.key_id,
            rotated_key.to_bytes(),
        )];
        epoch = rotation.new_epoch;
    }
    if previous_harness.signing_keys.len() != 1
        || verifying_key(&previous_harness.signing_keys[0])? != new_key
        || incoming.harness.key_epoch != epoch
        || incoming.org_key_id != previous_harness.signing_keys[0].key_id
    {
        return Err(L0Error::State(
            "peer KeyRotation chain does not terminate at the new org key".into(),
        ));
    }
    Ok(())
}

fn parse_verifying_key_hex(label: &str, hex: &str) -> L0Result<VerifyingKey> {
    let bytes = hex_decode(hex)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| L0Error::State(format!("invalid {label} length")))?;
    verifying_key_from_bytes(&arr).map_err(L0Error::Protocol)
}

pub(crate) fn verify_peer_bundle(
    bundle: &PeerBundle,
) -> L0Result<(VerifyingKey, VerifyingKey, VerifyingKey, Vec<u8>)> {
    validate_identifier("org", &bundle.org_id)?;
    validate_identifier("principal", &bundle.principal_id)?;
    validate_identifier("harness", &bundle.harness_id)?;
    let org_key = parse_verifying_key_hex("org_public_key", &bundle.org_public_key)?;
    let human_key = parse_verifying_key_hex("human_public_key", &bundle.human_public_key)?;
    let instance_key = parse_verifying_key_hex("instance_public_key", &bundle.instance_public_key)?;
    let encryption_public = hex_decode(&bundle.encryption_public_key)?;
    if encryption_public.len() != 32 {
        return Err(L0Error::State(
            "invalid encryption_public_key length".into(),
        ));
    }

    if bundle.principal.org_id != bundle.org_id
        || bundle.principal.principal_id != bundle.principal_id
    {
        return Err(L0Error::State("peer principal metadata mismatch".into()));
    }
    verify_record(
        &bundle.principal,
        &bundle.principal.org_attestation,
        &["org_attestation"],
        &org_key,
    )?;

    if bundle.harness.org_id != bundle.org_id
        || bundle.harness.harness_id != bundle.harness_id
        || bundle.harness.owner_principal_id != bundle.principal_id
    {
        return Err(L0Error::State("peer harness metadata mismatch".into()));
    }
    let mut harness_value = serde_json::to_value(&bundle.harness)?;
    for field in ["owner_attestation", "record_signature"] {
        harness_value
            .as_object_mut()
            .ok_or_else(|| L0Error::State("peer harness is not an object".into()))?
            .remove(field);
    }
    let expected_hash = sha256_jcs(&harness_value).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if bundle.harness.owner_attestation.statement_hash != expected_hash {
        return Err(L0Error::Protocol(ErrorCode::IdOwnershipChainInvalid));
    }
    verify_record(
        &bundle.harness.owner_attestation,
        &bundle.harness.owner_attestation.signature,
        &["signature"],
        &human_key,
    )?;

    if bundle.lease.harness_id != bundle.harness_id
        || bundle.lease.instance_id != bundle.instance_id
    {
        return Err(L0Error::State("peer lease metadata mismatch".into()));
    }
    if verifying_key(&bundle.lease.instance_public_key)? != instance_key {
        return Err(L0Error::Protocol(ErrorCode::IdOwnershipChainInvalid));
    }
    verify_record(
        &bundle.lease,
        &bundle.lease.harness_signature,
        &["harness_signature"],
        &instance_key,
    )?;

    for card in &bundle.cards {
        if card.provider.org_id != bundle.org_id || card.network_id != bundle.network_id {
            return Err(L0Error::State(
                "peer capability card org/network mismatch".into(),
            ));
        }
        verify_record(card, &card.card_signature, &["card_signature"], &org_key)?;
    }

    if let Some(ref descriptor) = bundle.surface_descriptor {
        if descriptor.org_id != bundle.org_id
            || descriptor.network_id != bundle.network_id
            || descriptor.signature.key_id != bundle.org_key_id
        {
            return Err(L0Error::State(
                "peer surface descriptor org/network/key_id mismatch".into(),
            ));
        }
        descriptor.validate().map_err(L0Error::Protocol)?;
        verify_record(descriptor, &descriptor.signature, &["signature"], &org_key)?;
    }

    if let Some(ref agent_surface) = bundle.agent_surface {
        validate_peer_agent_surface(
            agent_surface,
            &bundle.network_id,
            &bundle.org_id,
            &bundle.org_key_id,
            &org_key,
        )?;
    }

    if let Some(ref compute_surface) = bundle.compute_surface {
        validate_peer_compute_surface(
            compute_surface,
            &bundle.network_id,
            &bundle.org_id,
            &bundle.org_key_id,
            &org_key,
        )?;
    }

    Ok((org_key, human_key, instance_key, encryption_public))
}

fn validate_peer_agent_surface(
    agent_surface: &PeerAgentSurface,
    expected_network_id: &str,
    expected_org_id: &str,
    expected_key_id: &str,
    org_key: &VerifyingKey,
) -> L0Result<()> {
    if agent_surface.network_id != expected_network_id || agent_surface.org_id != expected_org_id {
        return Err(L0Error::State(
            "peer agent_surface org/network mismatch".into(),
        ));
    }
    if agent_surface.signature.key_id != expected_key_id {
        return Err(L0Error::State(
            "peer agent_surface signature key_id mismatch".into(),
        ));
    }
    if agent_surface.selected_agents.is_empty()
        || agent_surface.selected_agents.len() > MAX_PEER_AGENT_SURFACE_AGENTS
    {
        return Err(L0Error::State(format!(
            "peer agent_surface selected_agents must contain 1..={MAX_PEER_AGENT_SURFACE_AGENTS} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for id in &agent_surface.selected_agents {
        validate_identifier("agent", id)?;
        if !seen.insert(id.as_str()) {
            return Err(L0Error::State(format!(
                "duplicate agent `{id}` in peer agent_surface"
            )));
        }
    }
    if let Some(ref def) = agent_surface.default_agent {
        if !agent_surface.selected_agents.iter().any(|item| item == def) {
            return Err(L0Error::State(
                "peer agent_surface default_agent must be in selected_agents".into(),
            ));
        }
    }
    let issued = OffsetDateTime::parse(&agent_surface.issued_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let expires = OffsetDateTime::parse(&agent_surface.expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if expires <= issued {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    verify_record(
        agent_surface,
        &agent_surface.signature,
        &["signature"],
        org_key,
    )?;
    Ok(())
}

fn validate_peer_compute_surface(
    compute_surface: &PeerComputeSurface,
    expected_network_id: &str,
    expected_org_id: &str,
    expected_key_id: &str,
    org_key: &VerifyingKey,
) -> L0Result<()> {
    if compute_surface.network_id != expected_network_id
        || compute_surface.org_id != expected_org_id
    {
        return Err(L0Error::State(
            "peer compute_surface org/network mismatch".into(),
        ));
    }
    if compute_surface.signature.key_id != expected_key_id {
        return Err(L0Error::State(
            "peer compute_surface signature key_id mismatch".into(),
        ));
    }
    if compute_surface.jobs.is_empty() || compute_surface.jobs.len() > MAX_PEER_COMPUTE_SURFACE_JOBS
    {
        return Err(L0Error::State(format!(
            "peer compute_surface jobs must contain 1..={MAX_PEER_COMPUTE_SURFACE_JOBS} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for job in &compute_surface.jobs {
        validate_identifier("compute job", &job.id)?;
        if !seen.insert(job.id.as_str()) {
            return Err(L0Error::State(format!(
                "duplicate compute job `{}` in peer compute_surface",
                job.id
            )));
        }
        if job.timeout_ms == 0 || job.timeout_ms > MAX_COMPUTE_TIMEOUT_MS {
            return Err(L0Error::State(format!(
                "invalid timeout_ms in peer compute_surface job `{}`",
                job.id
            )));
        }
        if job.max_output_bytes == 0 || job.max_output_bytes > MAX_COMPUTE_OUTPUT_BYTES {
            return Err(L0Error::State(format!(
                "invalid max_output_bytes in peer compute_surface job `{}`",
                job.id
            )));
        }
        if let Some(ref label) = job.device_label {
            if label.trim().is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
                return Err(L0Error::State(format!(
                    "invalid device_label in peer compute_surface job `{}`",
                    job.id
                )));
            }
        }
        if let Some(ref desc) = job.description {
            if desc.len() > 512 || desc.chars().any(char::is_control) {
                return Err(L0Error::State(format!(
                    "invalid description in peer compute_surface job `{}`",
                    job.id
                )));
            }
        }
        if job.parameters.len() > MAX_COMPUTE_PARAMS {
            return Err(L0Error::State(format!(
                "peer compute_surface job `{}` exceeds maximum of {MAX_COMPUTE_PARAMS} parameters",
                job.id
            )));
        }
        let mut seen_params = BTreeSet::new();
        for param in &job.parameters {
            validate_identifier("compute parameter", &param.name)?;
            if !seen_params.insert(param.name.as_str()) {
                return Err(L0Error::State(format!(
                    "duplicate parameter `{}` in peer compute_surface job `{}`",
                    param.name, job.id
                )));
            }
            if !matches!(
                param.param_type.as_str(),
                "identifier" | "integer" | "number" | "boolean" | "enum" | "relative_path" | "text"
            ) {
                return Err(L0Error::State(format!(
                    "unsupported param_type `{}` in peer compute_surface job `{}`",
                    param.param_type, job.id
                )));
            }
            if let Some(ref desc) = param.description {
                if desc.len() > 256 || desc.chars().any(char::is_control) {
                    return Err(L0Error::State(format!(
                        "invalid parameter description in peer compute_surface job `{}`",
                        job.id
                    )));
                }
            }
        }
    }
    let issued = OffsetDateTime::parse(&compute_surface.issued_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let expires = OffsetDateTime::parse(&compute_surface.expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if expires <= issued {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    verify_record(
        compute_surface,
        &compute_surface.signature,
        &["signature"],
        org_key,
    )?;
    Ok(())
}

pub(crate) fn compute_jobs_to_discovery(jobs: &[PeerComputeJob]) -> Vec<A2aComputeJobDiscovery> {
    jobs.iter()
        .map(|job| A2aComputeJobDiscovery {
            id: job.id.clone(),
            device: job.device.as_str().to_string(),
            device_label: job.device_label.clone(),
            approval_policy: job.approval_policy.as_str().to_string(),
            timeout_ms: job.timeout_ms,
            max_output_bytes: job.max_output_bytes,
            description: job.description.clone(),
            parameters: job
                .parameters
                .iter()
                .map(|p| A2aComputeParamDiscovery {
                    name: p.name.clone(),
                    param_type: p.param_type.clone(),
                    required: p.required,
                    description: p.description.clone(),
                })
                .collect(),
        })
        .collect()
}

pub(crate) fn peer_compute_jobs_from_config(
    cfg: &crate::surfaces::compute::ComputeSurfaceConfig,
) -> Vec<PeerComputeJob> {
    cfg.jobs
        .iter()
        .map(|job| {
            let summary = summarize_compute_job(job);
            PeerComputeJob {
                id: summary.id,
                device: summary.device,
                device_label: summary.device_label,
                approval_policy: summary.approval_policy,
                timeout_ms: summary.timeout_ms,
                max_output_bytes: summary.max_output_bytes,
                description: summary.description,
                parameters: summary
                    .params
                    .into_iter()
                    .map(|p| PeerComputeParam {
                        name: p.name,
                        param_type: p.param_type,
                        required: p.required,
                        description: p.description,
                    })
                    .collect(),
            }
        })
        .collect()
}

fn require_live_window(now: &str, issued_at: &str, expires_at: &str) -> L0Result<()> {
    let now_ts = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let issued_ts = OffsetDateTime::parse(issued_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let expires_ts = OffsetDateTime::parse(expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if now_ts < issued_ts {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    if now_ts >= expires_ts {
        return Err(L0Error::Protocol(ErrorCode::EnvExpired));
    }
    Ok(())
}

/// Export the local node's public identity, signed records, fresh instance
/// lease, encryption public key and discovery cards.
pub fn export_peer(dir: &Path, now: &str) -> L0Result<PeerBundle> {
    let state = load_state(dir)?;
    let issued_at = offset(now, -60)?;
    let expires_at = offset(now, 24 * 60 * 60)?;
    let lease = build_signed_lease(&state, &issued_at, &expires_at)?;
    let principal: PrincipalRecord = load_json(&principal_path(dir))?;
    let harness: HarnessRecord = load_json(&harness_path(dir))?;
    let surface_descriptor = match load_surface_descriptor(dir)? {
        Some(descriptor) => {
            verify_surface_descriptor(&descriptor, now, &state.keyring())?;
            Some(descriptor)
        }
        None => None,
    };
    let agent_surface =
        match load_agent_surface_config(dir)?.filter(|cfg| !cfg.selected_agents.is_empty()) {
            Some(cfg) => {
                let mut surface = PeerAgentSurface {
                    network_id: state.config.network_id.clone(),
                    org_id: state.config.org_id.clone(),
                    selected_agents: cfg.selected_agents,
                    default_agent: cfg.default_agent,
                    issued_at: issued_at.clone(),
                    expires_at: expires_at.clone(),
                    signature: empty_signature(&state.config.org_key_id),
                };
                surface.signature = sign_excluding(
                    &surface,
                    &["signature"],
                    &state.org_key,
                    &state.config.org_key_id,
                )?;
                Some(surface)
            }
            None => None,
        };
    let compute_surface = match load_compute_surface_config(dir)?.filter(|cfg| !cfg.jobs.is_empty())
    {
        Some(cfg) => {
            let mut surface = PeerComputeSurface {
                network_id: state.config.network_id.clone(),
                org_id: state.config.org_id.clone(),
                jobs: peer_compute_jobs_from_config(&cfg),
                issued_at: issued_at.clone(),
                expires_at: expires_at.clone(),
                signature: empty_signature(&state.config.org_key_id),
            };
            surface.signature = sign_excluding(
                &surface,
                &["signature"],
                &state.org_key,
                &state.config.org_key_id,
            )?;
            Some(surface)
        }
        None => None,
    };

    Ok(PeerBundle {
        version: SPEC_PACKAGE_VERSION.into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        org_id: state.config.org_id.clone(),
        principal_id: state.config.principal_id.clone(),
        harness_id: state.config.harness_id.clone(),
        instance_id: state.config.instance_id.clone(),
        org_key_id: state.config.org_key_id.clone(),
        human_key_id: state.config.human_key_id.clone(),
        instance_key_id: state.config.instance_key_id.clone(),
        org_public_key: hex_encode(&state.org_key.verifying_key().to_bytes()),
        human_public_key: hex_encode(&state.human_key.verifying_key().to_bytes()),
        instance_public_key: hex_encode(&state.instance_key.verifying_key().to_bytes()),
        encryption_public_key: hex_encode(&state.encryption_public),
        principal,
        harness,
        lease,
        cards: state.cards,
        key_rotations: Vec::new(),
        surface_descriptor,
        agent_surface,
        compute_surface,
    })
}

/// Verify and persist a peer's public bundle under `<state_dir>/peers/<org_id>.json`.
pub fn import_peer(dir: &Path, bundle: &PeerBundle) -> L0Result<PathBuf> {
    let state = load_state(dir)?;
    if bundle.network_id != state.config.network_id
        || bundle.constitution_hash != state.config.constitution_hash
    {
        return Err(L0Error::Protocol(ErrorCode::EnvNetworkMismatch));
    }
    if bundle.org_id == state.config.org_id {
        return Err(L0Error::State(format!(
            "cannot import peer `{}`: matches local org_id",
            bundle.org_id
        )));
    }
    verify_peer_bundle(bundle)?;

    let peers = peers_dir(dir);
    fs::create_dir_all(&peers)?;
    restrict_dir(&peers)?;
    let path = peer_path(dir, &bundle.org_id);
    let pin_path = peer_pin_path(dir, &bundle.org_id);
    let incoming_fingerprint = peer_key_fingerprint(bundle)?;
    let pinned = if pin_path.exists() {
        Some(fs::read_to_string(&pin_path)?.trim().to_string())
    } else if path.exists() {
        let existing: PeerBundle = load_json(&path)?;
        verify_peer_bundle(&existing)?;
        Some(peer_key_fingerprint(&existing)?)
    } else {
        None
    };
    if let Some(pinned) = pinned {
        if pinned != incoming_fingerprint {
            let existing: PeerBundle = load_json(&path).map_err(|_| {
                L0Error::State(format!(
                    "peer `{}` is pinned to a different org public key",
                    bundle.org_id
                ))
            })?;
            verify_peer_bundle(&existing)?;
            validate_rotation_chain(&existing, bundle)?;
        }
    }

    write_json_atomic(&path, bundle)?;
    write_atomic(&pin_path, incoming_fingerprint.as_bytes())?;
    Ok(path)
}

/// Load and verify all imported peers in `<state_dir>/peers`.
pub fn load_peers(dir: &Path) -> L0Result<Vec<PeerBundle>> {
    let peers = peers_dir(dir);
    if !peers.exists() {
        return Ok(Vec::new());
    }
    let mut bundles = Vec::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(&peers)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    entries.sort();
    for path in entries {
        let bundle: PeerBundle = load_json(&path)?;
        verify_peer_bundle(&bundle)?;
        let pin_path = peer_pin_path(dir, &bundle.org_id);
        if !pin_path.exists() {
            return Err(L0Error::State(format!(
                "peer `{}` pin file is missing; re-import the peer bundle",
                bundle.org_id
            )));
        }
        if fs::read_to_string(&pin_path)?.trim() != peer_key_fingerprint(&bundle)? {
            return Err(L0Error::State(format!(
                "peer `{}` org public key does not match its pinned fingerprint",
                bundle.org_id
            )));
        }
        bundles.push(bundle);
    }
    Ok(bundles)
}

fn load_peer_by_org(dir: &Path, org_id: &str) -> L0Result<PeerBundle> {
    validate_identifier("org", org_id)?;
    let path = peer_path(dir, org_id);
    if !path.exists() {
        return Err(L0Error::State(format!(
            "unknown peer `{org_id}`; import its peer bundle with `peer import --file <path>` first"
        )));
    }
    let bundle: PeerBundle = load_json(&path)?;
    if bundle.org_id != org_id {
        return Err(L0Error::State("peer bundle org_id mismatch".into()));
    }
    verify_peer_bundle(&bundle)?;
    let pin_path = peer_pin_path(dir, org_id);
    if !pin_path.exists() {
        return Err(L0Error::State(format!(
            "peer `{org_id}` pin file is missing; re-import the peer bundle"
        )));
    }
    if fs::read_to_string(&pin_path)?.trim() != peer_key_fingerprint(&bundle)? {
        return Err(L0Error::State(format!(
            "peer `{org_id}` org public key does not match its pinned fingerprint"
        )));
    }
    Ok(bundle)
}

/// Verify and render local discovery cards, optionally including imported peer cards.
pub fn find_with_peers(dir: &Path, format: L0CardFormat, include_peers: bool) -> L0Result<String> {
    find_with_peers_filtered(dir, format, include_peers, None, None)
}

/// Verify and render discovery cards with optional three-circle (`circle_filter`)
/// and standard surface kind (`surface_kind_filter`) filtering.
pub fn find_with_peers_filtered(
    dir: &Path,
    format: L0CardFormat,
    include_peers: bool,
    circle_filter: Option<TrustCircle>,
    surface_kind_filter: Option<StandardSurfaceKind>,
) -> L0Result<String> {
    let state = load_state(dir)?;
    let org_verifying = state.org_key.verifying_key();
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| L0Error::State("failed to read clock".into()))?;
    let local_surface = match load_surface_descriptor(dir)? {
        Some(descriptor) => {
            verify_surface_descriptor(&descriptor, &now, &state.keyring())?;
            Some(descriptor)
        }
        None => None,
    };
    let local_agents = load_agent_surface_config(dir)?
        .filter(|cfg| !cfg.selected_agents.is_empty())
        .map(|cfg| (cfg.selected_agents, cfg.default_agent));
    let local_compute = load_compute_surface_config(dir)?
        .filter(|cfg| !cfg.jobs.is_empty())
        .map(|cfg| compute_jobs_to_discovery(&peer_compute_jobs_from_config(&cfg)));
    let local_has_controlled = load_controlled_agents_config(dir)
        .map(|c| !c.profiles.is_empty())
        .unwrap_or(false);
    let local_has_transfer = load_transfer_config(dir)
        .map(|c| c.enabled)
        .unwrap_or(false);
    let local_has_drop = load_storage_drop_config(dir)
        .map(|c| c.enabled)
        .unwrap_or(false);

    struct DiscoveryCardEntry {
        card: CapabilityCard,
        surface: Option<a2a_protocol::SurfaceDescriptor>,
        agents: Option<(Vec<String>, Option<String>)>,
        compute: Option<Vec<A2aComputeJobDiscovery>>,
    }

    let matches_surface_kind = |kind: StandardSurfaceKind,
                                has_data: bool,
                                has_agent: bool,
                                has_compute: bool,
                                has_transfer: bool,
                                has_drop: bool| {
        match kind {
            StandardSurfaceKind::Data => has_data,
            StandardSurfaceKind::ControlledAgent => has_agent,
            StandardSurfaceKind::Compute => has_compute,
            StandardSurfaceKind::Transfer => has_transfer,
            StandardSurfaceKind::StorageDrop => has_drop,
        }
    };

    let mut entries: Vec<DiscoveryCardEntry> = Vec::new();
    let include_local = circle_filter.is_none() || circle_filter == Some(TrustCircle::SelfDevice);
    let local_kind_ok = surface_kind_filter.is_none_or(|kind| {
        matches_surface_kind(
            kind,
            local_surface.is_some(),
            local_agents.is_some() || local_has_controlled,
            local_compute.is_some(),
            local_has_transfer,
            local_has_drop,
        )
    });
    if include_local && local_kind_ok {
        for card in &state.cards {
            verify_record(
                card,
                &card.card_signature,
                &["card_signature"],
                &org_verifying,
            )?;
            entries.push(DiscoveryCardEntry {
                card: card.clone(),
                surface: local_surface.clone(),
                agents: local_agents.clone(),
                compute: local_compute.clone(),
            });
        }
    }
    if include_peers {
        for peer in load_peers(dir)? {
            let meta = load_peer_metadata(dir, &peer.org_id);
            if let Some(target_circle) = circle_filter {
                if meta.circle != target_circle {
                    continue;
                }
            }
            let (peer_org_key, _, _, _) = verify_peer_bundle(&peer)?;
            let peer_surface = match peer.surface_descriptor {
                Some(descriptor) => {
                    let mut peer_keyring = Keyring::default();
                    peer_keyring.insert_org_key(&peer.org_id, &peer.org_key_id, peer_org_key);
                    verify_surface_descriptor(&descriptor, &now, &peer_keyring)?;
                    Some(descriptor)
                }
                None => None,
            };
            let peer_agents = match peer.agent_surface {
                Some(agent_surface) => {
                    validate_peer_agent_surface(
                        &agent_surface,
                        &peer.network_id,
                        &peer.org_id,
                        &peer.org_key_id,
                        &peer_org_key,
                    )?;
                    require_live_window(&now, &agent_surface.issued_at, &agent_surface.expires_at)?;
                    Some((agent_surface.selected_agents, agent_surface.default_agent))
                }
                None => None,
            };
            let peer_compute = match peer.compute_surface {
                Some(compute_surface) => {
                    validate_peer_compute_surface(
                        &compute_surface,
                        &peer.network_id,
                        &peer.org_id,
                        &peer.org_key_id,
                        &peer_org_key,
                    )?;
                    require_live_window(
                        &now,
                        &compute_surface.issued_at,
                        &compute_surface.expires_at,
                    )?;
                    Some(compute_jobs_to_discovery(&compute_surface.jobs))
                }
                None => None,
            };
            if let Some(target_kind) = surface_kind_filter {
                let policy_allows = meta
                    .policy
                    .as_ref()
                    .is_some_and(|p| p.allowed_surface_kinds.contains(&target_kind));
                let bundle_advertises = matches_surface_kind(
                    target_kind,
                    peer_surface.is_some(),
                    peer_agents.is_some(),
                    peer_compute.is_some(),
                    false,
                    false,
                );
                if !bundle_advertises && !policy_allows {
                    continue;
                }
            }
            for card in peer.cards {
                entries.push(DiscoveryCardEntry {
                    card,
                    surface: peer_surface.clone(),
                    agents: peer_agents.clone(),
                    compute: peer_compute.clone(),
                });
            }
        }
    }

    let value = match format {
        L0CardFormat::Json => {
            let cards: Vec<CapabilityCard> = entries.into_iter().map(|entry| entry.card).collect();
            serde_json::to_value(&cards)?
        }
        L0CardFormat::A2aAgentCard => {
            let views: Vec<A2aAgentCard> = entries
                .iter()
                .map(|entry| {
                    let view = A2aAgentCard::from_capability_card_with_surface(
                        &entry.card,
                        entry.surface.as_ref(),
                    );
                    let view = match &entry.agents {
                        Some((selected_agents, default_agent)) => {
                            view.with_agent_surface(selected_agents.clone(), default_agent.clone())
                        }
                        None => view,
                    };
                    match &entry.compute {
                        Some(jobs) => view.with_compute_surface(jobs.clone()),
                        None => view,
                    }
                })
                .collect();
            if views.len() == 1 {
                serde_json::to_value(&views[0])?
            } else {
                serde_json::to_value(views)?
            }
        }
    };
    Ok(serde_json::to_string_pretty(&value)?)
}

fn resolve_target_peer_and_card_cached(
    dir: &Path,
    peers_cache: Option<&RwLock<BTreeMap<String, CachedPeer>>>,
    peer_org: Option<&str>,
    capability: &str,
) -> L0Result<(
    PeerBundle,
    VerifyingKey,
    VerifyingKey,
    VerifyingKey,
    Vec<u8>,
    CapabilityCard,
)> {
    if let Some(org_id) = peer_org {
        let cached = if let Some(cache) = peers_cache {
            load_cached_peer(dir, cache, org_id)?
        } else {
            let bundle = load_peer_by_org(dir, org_id)?;
            let (org_key, human_key, instance_key, encryption_public) =
                verify_peer_bundle(&bundle)?;
            CachedPeer {
                modified: None,
                bundle,
                org_key,
                human_key,
                instance_key,
                encryption_public,
            }
        };
        let card = cached
            .bundle
            .cards
            .iter()
            .find(|card| card.card_id == capability)
            .cloned()
            .ok_or_else(|| {
                L0Error::State(format!(
                    "capability `{capability}` not found on peer `{org_id}`"
                ))
            })?;
        return Ok((
            cached.bundle,
            cached.org_key,
            cached.human_key,
            cached.instance_key,
            cached.encryption_public,
            card,
        ));
    }
    for peer in load_peers(dir)? {
        if let Some(card) = peer.cards.iter().find(|card| card.card_id == capability) {
            let card = card.clone();
            let (org_key, human_key, instance_key, encryption_public) = verify_peer_bundle(&peer)?;
            return Ok((
                peer,
                org_key,
                human_key,
                instance_key,
                encryption_public,
                card,
            ));
        }
    }
    Err(L0Error::State(format!(
        "capability `{capability}` not found in any imported peer; import a peer bundle or pass --peer <org>"
    )))
}

struct RemoteCallDraft {
    envelope: Envelope,
    payload: RemoteRequestPayload,
    capability_id: String,
    operation: String,
    resource: String,
    task_id: String,
    trace_id: String,
    peer_org_id: String,
    peer_encryption_public: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn build_remote_call_draft(
    dir: &Path,
    state: &LoadedState,
    peers_cache: Option<&RwLock<BTreeMap<String, CachedPeer>>>,
    peer_org: Option<&str>,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    now: &str,
    caller_epoch: u64,
    resource_epoch: u64,
    data_scope: Option<&str>,
    proof_grade: Option<ProofGrade>,
    attestation_signer: Option<(&SigningKey, &str, &str)>,
    caller_revocation_proof: Option<RevocationProof>,
) -> L0Result<RemoteCallDraft> {
    let action = parse_action(operation)?;
    let (peer, _org_key, _human_key, _instance_key, peer_encryption_public, card) =
        resolve_target_peer_and_card_cached(dir, peers_cache, peer_org, capability)?;

    if action != Action::Read
        || card.risk_class != RiskClass::A
        || card.side_effect != SideEffect::None
        || card.requires_human_approval
        || !card.actions.contains(&action)
    {
        return Err(L0Error::Unsupported(format!(
            "refusing `{operation}` on `{capability}`: L0 only executes A-class `resource.read`. \
             B/C or side-effecting operations require the L1 dual-human approval path and a \
             CapabilityGrant; discovery cards never authorize execution."
        )));
    }
    if resource != card.resource {
        return Err(L0Error::State(format!(
            "resource `{resource}` is outside capability `{capability}` (bound to `{}`)",
            card.resource
        )));
    }
    let parameters: Value = if params.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(params)
            .map_err(|error| L0Error::State(format!("invalid --params JSON: {error}")))?
    };
    if !parameters.is_object() {
        return Err(L0Error::State("--params must be a JSON object".into()));
    }

    let not_before = offset(now, -60)?;
    let expires_at = offset(now, 300)?;
    let unique = unique_suffix(now);
    let task_id = format!("task-net-{unique}");
    let trace_id = format!("trace-net-{unique}");
    let grant_id = format!("grant-{unique}");
    let identity = state.identity();

    let mut budget = TraceBudget {
        budget_hash: "sha256:l0-budget".into(),
        max_cost: a2a_protocol::DecimalString::new("10")
            .map_err(|_| L0Error::State("failed to build trace budget".into()))?,
        currency: None,
        max_effect_count: 1,
        max_affected_upper_bound: 1,
        impact_scope: card.resource.clone(),
        root_signature: empty_signature(&state.config.human_key_id),
    };
    budget.root_signature = sign_excluding(
        &budget,
        &["root_signature"],
        &state.human_key,
        &state.config.human_key_id,
    )?;

    let request = DecisionRequest {
        record_type: "DecisionRequest".into(),
        network_id: state.config.network_id.clone(),
        task_id: task_id.clone(),
        trace_id: trace_id.clone(),
        requester: identity.clone(),
        resource_org_id: peer.org_id.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        parameters,
        trace_budget: budget,
        impact_checkpoint: None,
        parent_capability_id: None,
    };

    let mut constraints = default_a_constraints(&card.resource)?;
    if let Some(scope) = data_scope {
        constraints.data_scope = scope.to_string();
    }
    let executor = EndpointRef {
        org_id: peer.org_id.clone(),
        harness_id: peer.harness_id.clone(),
        instance_id: peer.instance_id.clone(),
    };
    let digest_input = OperationDigestInput {
        digest_domain: DIGEST_DOMAIN.into(),
        normalization_version: "postgres-ledger/v1.0.0".into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        trace_id: trace_id.clone(),
        task_id: task_id.clone(),
        caller: identity.clone(),
        resource_org_id: peer.org_id.clone(),
        executor: executor.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        parameters: request.parameters.clone(),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        normalized_constraints: constraints.clone(),
        compensation_plan: None,
    };
    let digest = operation_digest(&digest_input)
        .map_err(|_| L0Error::Protocol(ErrorCode::PolicyDigestInputInvalid))?;
    let mut capability_grant = CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: SPEC_VERSION.into(),
        capability_id: grant_id.clone(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        issuer: state.endpoint(),
        audience: executor,
        subject: identity.clone(),
        resource: card.resource.clone(),
        operation: Action::Read,
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        constraints: constraints.clone(),
        task_id: task_id.clone(),
        trace_budget_hash: request.trace_budget.budget_hash.clone(),
        operation_digest: digest.clone(),
        approval_refs: vec![],
        dual_control_group_id: None,
        revocation_epochs: RevocationEpochPair {
            caller_org: RevocationEpoch {
                org_id: state.config.org_id.clone(),
                epoch: caller_epoch,
            },
            resource_org: RevocationEpoch {
                org_id: peer.org_id.clone(),
                epoch: resource_epoch,
            },
        },
        revocation_proofs: vec![],
        execution_fence: None,
        single_use: false,
        nonce: format!("grant-nonce-{unique}"),
        not_before: not_before.clone(),
        expires_at: expires_at.clone(),
        parent_capability_id: None,
        issuer_signature: empty_signature(&state.config.org_key_id),
    };
    capability_grant.issuer_signature = sign_excluding(
        &capability_grant,
        &["issuer_signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    let proof_provenance = proof_grade
        .map(|grade| {
            let scope = constraints.data_scope.clone();
            let attestation = (grade == ProofGrade::Attested).then(|| {
                let (signer, key_id, verified_by) = attestation_signer.ok_or_else(|| {
                    L0Error::State("attested proof grading requires an external root".into())
                })?;
                let mut attestation = ProofAttestation {
                    record_type: "ProofAttestation".into(),
                    spec_version: PROOF_SPEC_VERSION.into(),
                    attestation_id: format!("att-{unique}"),
                    network_id: state.config.network_id.clone(),
                    subject_org_id: state.config.org_id.clone(),
                    scope: scope.clone(),
                    statement_hash: digest.clone(),
                    verified_by: verified_by.to_string(),
                    issued_at: not_before.clone(),
                    expires_at: expires_at.clone(),
                    signature: empty_signature(key_id),
                };
                attestation.signature =
                    sign_excluding(&attestation, &["signature"], signer, key_id)?;
                Ok::<_, L0Error>(attestation)
            });
            let mut attestation = attestation.transpose()?;
            let mut provenance = ProofProvenance {
                grade,
                network_id: state.config.network_id.clone(),
                subject_org_id: state.config.org_id.clone(),
                scope: scope.clone(),
                statement_hash: digest.clone(),
                issued_at: not_before.clone(),
                expires_at: expires_at.clone(),
                attestation_ref: attestation
                    .as_ref()
                    .map(|value| value.attestation_id.clone()),
                attestation: attestation.take(),
                statement_signature: empty_signature(&state.config.org_key_id),
            };
            provenance.statement_signature = sign_excluding(
                &provenance,
                &["statement_signature", "attestation"],
                &state.org_key,
                &state.config.org_key_id,
            )?;
            Ok::<_, L0Error>(provenance)
        })
        .transpose()?;
    let lease_issued_at = offset(now, -60)?;
    let lease_expires_at = offset(now, 24 * 60 * 60)?;
    let caller_instance_lease = Some(build_signed_lease(
        state,
        &lease_issued_at,
        &lease_expires_at,
    )?);
    let payload = RemoteRequestPayload {
        extension: CALLER_GRANT_EXTENSION.into(),
        request,
        capability_grant,
        proof_provenance,
        caller_revocation_proof,
        caller_instance_lease,
    };

    let envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        message_id: format!("message-net-{unique}"),
        message_type: "task.offer".into(),
        trace_id: trace_id.clone(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: identity,
        recipient: EndpointRef {
            org_id: peer.org_id.clone(),
            harness_id: peer.harness_id.clone(),
            instance_id: peer.instance_id.clone(),
        },
        issued_at: not_before,
        expires_at,
        deadline: offset(now, 240)?,
        nonce: format!("nonce-{unique}"),
        idempotency_key: format!("idem-{unique}"),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: Some(grant_id),
        payload: EncryptedPayload {
            media_type: String::new(),
            encryption: HpkeEncryption {
                algorithm: String::new(),
                suite: String::new(),
                recipient_key_id: format!("{}-encryption", peer.org_id),
                encapsulated_key: String::new(),
                aad_hash: String::new(),
            },
            ciphertext: String::new(),
            plaintext_hash: String::new(),
        },
        critical_extensions: vec![],
        signature: empty_signature(&state.config.instance_key_id),
    };

    Ok(RemoteCallDraft {
        envelope,
        payload,
        capability_id: capability.into(),
        operation: operation.into(),
        resource: card.resource,
        task_id,
        trace_id,
        peer_org_id: peer.org_id,
        peer_encryption_public,
    })
}

fn finalize_hpke_remote_call(
    state: &LoadedState,
    draft: RemoteCallDraft,
) -> L0Result<RemoteCallRequest> {
    let envelope = seal_and_sign_envelope(
        draft.envelope,
        &serde_json::to_vec(&draft.payload)?,
        &draft.peer_encryption_public,
        &state.instance_key,
        &state.config.instance_key_id,
    )?;
    let envelope_wire = encode_envelope(&envelope)?;
    Ok(RemoteCallRequest {
        envelope_wire,
        capability_id: draft.capability_id,
        operation: draft.operation,
        resource: draft.resource,
        task_id: draft.task_id,
        trace_id: draft.trace_id,
        peer_org_id: draft.peer_org_id,
    })
}

fn finalize_session_call(draft: RemoteCallDraft) -> L0Result<PreparedSessionCall> {
    let message_id = draft.envelope.message_id.clone();
    let request = SessionCallRequest {
        envelope: draft.envelope,
        payload: draft.payload,
    };
    let plaintext_wire = serde_json::to_vec(&request)?;
    Ok(PreparedSessionCall {
        message_id,
        plaintext_wire,
        capability_id: draft.capability_id,
        operation: draft.operation,
        resource: draft.resource,
        task_id: draft.task_id,
        trace_id: draft.trace_id,
        peer_org_id: draft.peer_org_id,
    })
}

/// Build an HPKE+AAD encrypted and Ed25519-signed `Envelope` for an A-class
/// cross-node call via a blind relay. B/C operations fail closed before any
/// envelope is built.
pub fn prepare_remote_call(
    dir: &Path,
    peer_org: Option<&str>,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    now: &str,
) -> L0Result<RemoteCallRequest> {
    prepare_remote_call_with_epochs(
        dir, peer_org, capability, operation, resource, params, now, 1, 1,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_remote_call_with_epochs(
    dir: &Path,
    peer_org: Option<&str>,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    now: &str,
    caller_epoch: u64,
    resource_epoch: u64,
) -> L0Result<RemoteCallRequest> {
    prepare_remote_call_with_proof(
        dir,
        peer_org,
        capability,
        operation,
        resource,
        params,
        now,
        caller_epoch,
        resource_epoch,
        None,
        None,
        None,
    )
}

/// Build a remote call whose caller grant uses an explicit data scope and,
/// optionally, explicit proof provenance countersigned by an external root.
#[allow(clippy::too_many_arguments)]
pub fn prepare_remote_call_with_proof(
    dir: &Path,
    peer_org: Option<&str>,
    capability: &str,
    operation: &str,
    resource: &str,
    params: &str,
    now: &str,
    caller_epoch: u64,
    resource_epoch: u64,
    data_scope: Option<&str>,
    proof_grade: Option<ProofGrade>,
    attestation_signer: Option<(&SigningKey, &str, &str)>,
) -> L0Result<RemoteCallRequest> {
    let state = load_state(dir)?;
    let draft = build_remote_call_draft(
        dir,
        &state,
        None,
        peer_org,
        capability,
        operation,
        resource,
        params,
        now,
        caller_epoch,
        resource_epoch,
        data_scope,
        proof_grade,
        attestation_signer,
        None,
    )?;
    finalize_hpke_remote_call(&state, draft)
}

/// Verify an encrypted response envelope from a remote node, validate the
/// provider's `TaskReceipt` signature, persist the receipt and append a signed
/// local audit event.
pub fn complete_remote_call(
    dir: &Path,
    prepared: &RemoteCallRequest,
    response_wire: &[u8],
    now: &str,
) -> L0Result<L0CallSummary> {
    let state = load_state(dir)?;
    let peer = load_peer_by_org(dir, &prepared.peer_org_id)?;
    let (peer_org_verifying, _, peer_instance_verifying, _) = verify_peer_bundle(&peer)?;
    match complete_hpke_call_with_loaded(
        dir,
        &state,
        &peer.org_id,
        &peer_org_verifying,
        &peer_instance_verifying,
        prepared,
        response_wire,
        now,
    )? {
        RemoteCallOutcome::Completed(summary) => Ok(*summary),
        RemoteCallOutcome::RevocationChallenge(_) => Err(L0Error::State(
            "unexpected revocation_challenge response (use NodeClient 1-RTT challenge retry)"
                .into(),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_hpke_call_with_loaded(
    dir: &Path,
    state: &LoadedState,
    peer_org_id: &str,
    peer_org_verifying: &VerifyingKey,
    peer_instance_verifying: &VerifyingKey,
    prepared: &RemoteCallRequest,
    response_wire: &[u8],
    now: &str,
) -> L0Result<RemoteCallOutcome> {
    if let Ok(value) = serde_json::from_slice::<Value>(response_wire) {
        if value.get("error").is_some() && value.get("spec_version").is_none() {
            let code = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("REMOTE_ERROR");
            let message = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("remote relay/node returned an error");
            return Err(L0Error::State(format!("{code}: {message}")));
        }
    }

    let verified = decode_envelope(response_wire, peer_instance_verifying, now)?;
    let plaintext = open_envelope(&verified, state.encryption_private.as_slice())?;
    let envelope = verified.into_inner();
    if envelope.sender.org_id != peer_org_id || envelope.recipient.org_id != state.config.org_id {
        return Err(L0Error::Protocol(ErrorCode::EnvNetworkMismatch));
    }

    if envelope.message_type == "task.error" {
        let err: RemoteErrorPayload = serde_json::from_slice(&plaintext)?;
        if err.code == "PolicyRiskEscalationDenied" {
            return Err(L0Error::Unsupported(err.message));
        }
        return Err(L0Error::State(format!("{}: {}", err.code, err.message)));
    }
    if envelope.message_type == "revocation_challenge" {
        let prompt: RevocationChallengePrompt = serde_json::from_slice(&plaintext)?;
        return Ok(RemoteCallOutcome::RevocationChallenge(prompt));
    }
    if envelope.message_type != "task.result" {
        return Err(L0Error::State(format!(
            "unexpected response message_type `{}`",
            envelope.message_type
        )));
    }

    let payload: RemoteResultPayload = serde_json::from_slice(&plaintext)?;
    let summary = record_call_completion(
        dir,
        state,
        peer_org_verifying,
        &prepared.capability_id,
        &prepared.operation,
        &prepared.resource,
        &prepared.task_id,
        &prepared.trace_id,
        payload.receipt,
        payload.result,
        now,
    )?;
    Ok(RemoteCallOutcome::Completed(Box::new(summary)))
}

#[allow(clippy::too_many_arguments)]
fn record_call_completion(
    dir: &Path,
    state: &LoadedState,
    peer_org_verifying: &VerifyingKey,
    capability_id: &str,
    operation: &str,
    resource: &str,
    task_id: &str,
    trace_id: &str,
    receipt: TaskReceipt,
    result: Value,
    now: &str,
) -> L0Result<L0CallSummary> {
    verify_record(
        &receipt,
        &receipt.signature,
        &["signature", "counter_signature"],
        peer_org_verifying,
    )?;
    if receipt.task_id != task_id || receipt.task_state != TaskState::Succeeded {
        return Err(L0Error::State(
            "remote receipt task_id or task_state mismatch".into(),
        ));
    }

    append_line(&receipts_path(dir), &serde_json::to_vec(&receipt)?)?;
    let prev_hash = audit_resume(dir)?.map(|(hash, _)| hash);
    let mut audit_event = AuditEvent {
        record_type: "AuditEvent".into(),
        catalog_version: "a2a-audit/v0.2".into(),
        event_id: format!("audit-net-{}", unique_suffix(now)),
        network_id: state.config.network_id.clone(),
        trace_id: trace_id.to_string(),
        task_id: Some(task_id.to_string()),
        event_name: "policy.decision_recorded".into(),
        actor: state.identity(),
        occurred_at: now.into(),
        event_payload_hash: sha256_jcs(&receipt).map_err(|_| ErrorCode::AuditWriteFailed)?,
        previous_event_hash: prev_hash,
        retention_class: "standard".into(),
        signature: empty_signature(&state.config.org_key_id),
    };
    audit_event.signature = sign_excluding(
        &audit_event,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    append_audit_event(dir, &audit_event)?;

    Ok(L0CallSummary {
        capability_id: capability_id.to_string(),
        operation: operation.to_string(),
        resource: resource.to_string(),
        task_id: task_id.to_string(),
        receipt,
        result,
    })
}

/// Warm caller-side L0 context that decrypts `keys/keystore.json` once and
/// caches verified peer bundles, avoiding repeated scrypt KDF on hot paths.
pub struct NodeClient {
    dir: PathBuf,
    state: LoadedState,
    peers: RwLock<BTreeMap<String, CachedPeer>>,
    audit_lock: Mutex<()>,
}

impl NodeClient {
    pub fn load(dir: &Path) -> L0Result<Self> {
        let state = load_state(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            state,
            peers: RwLock::new(BTreeMap::new()),
            audit_lock: Mutex::new(()),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn org_id(&self) -> &str {
        &self.state.config.org_id
    }

    pub fn principal_id(&self) -> &str {
        &self.state.config.principal_id
    }

    pub fn network_id(&self) -> &str {
        &self.state.config.network_id
    }

    pub fn org_signing_key(&self) -> SigningKey {
        self.state.org_key.clone()
    }

    /// Validate a server-issued `revocation_challenge` prompt against this
    /// node's identity and sign a short-lived `spec/v0.2.1` `RevocationProof`.
    pub fn sign_inband_revocation_proof(
        &self,
        prompt: &RevocationChallengePrompt,
        now: &str,
        revocation_epoch: u64,
    ) -> L0Result<RevocationProof> {
        if prompt.subject_type != RevocationSubjectType::Principal
            || prompt.issuer_org_id != self.state.config.org_id
            || prompt.subject_id != self.state.config.principal_id
            || prompt.challenge.trim().is_empty()
            || prompt.challenge.len() > MAX_INBAND_CHALLENGE_LEN
        {
            return Err(L0Error::Protocol(ErrorCode::IdRevocationStateStale));
        }
        let _ = OffsetDateTime::parse(&prompt.expires_at, &Rfc3339)
            .map_err(|_| L0Error::Protocol(ErrorCode::IdRevocationStateStale))?;
        if revocation_epoch == 0 {
            return Err(L0Error::Protocol(ErrorCode::IdRevocationStateStale));
        }
        // Keep the proof's total validity window strictly <= 60s while giving
        // cross-device callers +15s / -44s clock-skew tolerance against peers.
        let issued_at = offset(now, -15)?;
        let expires_at = offset(now, 45)?;
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-inband-{}", unique_suffix(now)),
            network_id: self.state.config.network_id.clone(),
            issuer_org_id: self.state.config.org_id.clone(),
            subject_type: RevocationSubjectType::Principal,
            subject_id: self.state.config.principal_id.clone(),
            status: SubjectStatus::Active,
            revocation_epoch,
            as_of: issued_at,
            expires_at,
            nonce: prompt.challenge.clone(),
            signature: empty_signature(&self.state.config.org_key_id),
        };
        proof.signature = sign_excluding(
            &proof,
            &["signature"],
            &self.state.org_key,
            &self.state.config.org_key_id,
        )?;
        Ok(proof)
    }

    pub fn peer_for_org(&self, peer_org: &str) -> L0Result<SessionPeer> {
        let cached = load_cached_peer(&self.dir, &self.peers, peer_org)?;
        Ok(SessionPeer {
            org_id: cached.bundle.org_id,
            verifying_key: cached.org_key,
        })
    }

    pub fn session_peer(&self, peer_org: Option<&str>, capability: &str) -> L0Result<SessionPeer> {
        let (peer, org_key, _, _, _, _) = resolve_target_peer_and_card_cached(
            &self.dir,
            Some(&self.peers),
            peer_org,
            capability,
        )?;
        Ok(SessionPeer {
            org_id: peer.org_id,
            verifying_key: org_key,
        })
    }

    pub fn prepare_remote_call(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
    ) -> L0Result<RemoteCallRequest> {
        self.prepare_remote_call_with_options(
            peer_org, capability, operation, resource, params, now, 1, 1, None, None, None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_remote_call_with_options(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
        caller_epoch: u64,
        resource_epoch: u64,
        data_scope: Option<&str>,
        proof_grade: Option<ProofGrade>,
        attestation_signer: Option<(&SigningKey, &str, &str)>,
        caller_revocation_proof: Option<RevocationProof>,
    ) -> L0Result<RemoteCallRequest> {
        let draft = build_remote_call_draft(
            &self.dir,
            &self.state,
            Some(&self.peers),
            peer_org,
            capability,
            operation,
            resource,
            params,
            now,
            caller_epoch,
            resource_epoch,
            data_scope,
            proof_grade,
            attestation_signer,
            caller_revocation_proof,
        )?;
        finalize_hpke_remote_call(&self.state, draft)
    }

    pub fn complete_remote_call(
        &self,
        prepared: &RemoteCallRequest,
        response_wire: &[u8],
        now: &str,
    ) -> L0Result<L0CallSummary> {
        match self.complete_remote_call_step(prepared, response_wire, now)? {
            RemoteCallOutcome::Completed(summary) => Ok(*summary),
            RemoteCallOutcome::RevocationChallenge(_) => Err(L0Error::State(
                "unexpected revocation_challenge response after retry limit".into(),
            )),
        }
    }

    pub fn complete_remote_call_step(
        &self,
        prepared: &RemoteCallRequest,
        response_wire: &[u8],
        now: &str,
    ) -> L0Result<RemoteCallOutcome> {
        let cached = load_cached_peer(&self.dir, &self.peers, &prepared.peer_org_id)?;
        let _audit_guard = self.audit_lock.lock().expect("client audit lock");
        complete_hpke_call_with_loaded(
            &self.dir,
            &self.state,
            &cached.bundle.org_id,
            &cached.org_key,
            &cached.instance_key,
            prepared,
            response_wire,
            now,
        )
    }

    /// Execute a single-packet HPKE call over a relay, handling at most one
    /// in-band `revocation_challenge` round-trip automatically.
    #[allow(clippy::too_many_arguments)]
    pub async fn call_remote_with_proof(
        &self,
        relay_url: &str,
        config: ClientConfig,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
        caller_epoch: u64,
        resource_epoch: u64,
        data_scope: Option<&str>,
        proof_grade: Option<ProofGrade>,
        attestation_signer: Option<(&SigningKey, &str, &str)>,
    ) -> L0Result<RemoteCallSummary> {
        let prepared = self.prepare_remote_call_with_options(
            peer_org,
            capability,
            operation,
            resource,
            params,
            now,
            caller_epoch,
            resource_epoch,
            data_scope,
            proof_grade,
            attestation_signer,
            None,
        )?;
        let response_wire =
            send_envelope_with_config(relay_url, prepared.envelope_wire.clone(), config)
                .await
                .map_err(|error| L0Error::State(format!("relay transport error: {error}")))?;
        let reply_now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| now.to_string());
        match self.complete_remote_call_step(&prepared, &response_wire, &reply_now)? {
            RemoteCallOutcome::Completed(call) => Ok(RemoteCallSummary {
                peer_org_id: prepared.peer_org_id,
                call: *call,
            }),
            RemoteCallOutcome::RevocationChallenge(prompt) => {
                let retry_now = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .unwrap_or(reply_now);
                let caller_proof =
                    self.sign_inband_revocation_proof(&prompt, &retry_now, caller_epoch)?;
                let retry_prepared = self.prepare_remote_call_with_options(
                    Some(prepared.peer_org_id.as_str()),
                    capability,
                    operation,
                    resource,
                    params,
                    &retry_now,
                    caller_epoch,
                    resource_epoch,
                    data_scope,
                    proof_grade,
                    attestation_signer,
                    Some(caller_proof),
                )?;
                let retry_wire = send_envelope_with_config(
                    relay_url,
                    retry_prepared.envelope_wire.clone(),
                    config,
                )
                .await
                .map_err(|error| L0Error::State(format!("relay transport error: {error}")))?;
                let retry_reply_now = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .unwrap_or(retry_now);
                let call =
                    self.complete_remote_call(&retry_prepared, &retry_wire, &retry_reply_now)?;
                Ok(RemoteCallSummary {
                    peer_org_id: retry_prepared.peer_org_id,
                    call,
                })
            }
        }
    }

    pub fn prepare_session_call(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
    ) -> L0Result<PreparedSessionCall> {
        self.prepare_session_call_with_proof(
            peer_org, capability, operation, resource, params, now, 1, 1, None, None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_session_call_with_proof(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
        caller_epoch: u64,
        resource_epoch: u64,
        data_scope: Option<&str>,
        proof_grade: Option<ProofGrade>,
        attestation_signer: Option<(&SigningKey, &str, &str)>,
    ) -> L0Result<PreparedSessionCall> {
        self.prepare_session_call_with_options(
            peer_org,
            capability,
            operation,
            resource,
            params,
            now,
            caller_epoch,
            resource_epoch,
            data_scope,
            proof_grade,
            attestation_signer,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_session_call_with_options(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
        caller_epoch: u64,
        resource_epoch: u64,
        data_scope: Option<&str>,
        proof_grade: Option<ProofGrade>,
        attestation_signer: Option<(&SigningKey, &str, &str)>,
        caller_revocation_proof: Option<RevocationProof>,
    ) -> L0Result<PreparedSessionCall> {
        let draft = build_remote_call_draft(
            &self.dir,
            &self.state,
            Some(&self.peers),
            peer_org,
            capability,
            operation,
            resource,
            params,
            now,
            caller_epoch,
            resource_epoch,
            data_scope,
            proof_grade,
            attestation_signer,
            caller_revocation_proof,
        )?;
        finalize_session_call(draft)
    }

    pub fn complete_session_call(
        &self,
        prepared: &PreparedSessionCall,
        response_bytes: &[u8],
        now: &str,
    ) -> L0Result<L0CallSummary> {
        match self.complete_session_call_step(prepared, response_bytes, now)? {
            RemoteCallOutcome::Completed(summary) => Ok(*summary),
            RemoteCallOutcome::RevocationChallenge(_) => Err(L0Error::State(
                "unexpected revocation_challenge response after retry limit".into(),
            )),
        }
    }

    pub fn complete_session_call_step(
        &self,
        prepared: &PreparedSessionCall,
        response_bytes: &[u8],
        now: &str,
    ) -> L0Result<RemoteCallOutcome> {
        let response: SessionCallResponse = serde_json::from_slice(response_bytes)?;
        if response.message_type == "task.error" {
            let code = response.code.as_deref().unwrap_or("REMOTE_ERROR");
            let message = response
                .message
                .as_deref()
                .unwrap_or("remote node returned an error");
            if code == "PolicyRiskEscalationDenied" {
                return Err(L0Error::Unsupported(message.to_string()));
            }
            return Err(L0Error::State(format!("{code}: {message}")));
        }
        if response
            .message_id
            .as_deref()
            .is_some_and(|id| id != prepared.message_id)
        {
            return Err(L0Error::State(
                "session response message_id mismatch".into(),
            ));
        }
        if response.message_type == "revocation_challenge" {
            let challenge = response
                .challenge
                .ok_or_else(|| L0Error::State("revocation_challenge missing challenge".into()))?;
            let issuer_org_id = response.issuer_org_id.ok_or_else(|| {
                L0Error::State("revocation_challenge missing issuer_org_id".into())
            })?;
            let subject_id = response
                .subject_id
                .ok_or_else(|| L0Error::State("revocation_challenge missing subject_id".into()))?;
            let subject_type = response.subject_type.ok_or_else(|| {
                L0Error::State("revocation_challenge missing subject_type".into())
            })?;
            let expires_at = response
                .expires_at
                .ok_or_else(|| L0Error::State("revocation_challenge missing expires_at".into()))?;
            return Ok(RemoteCallOutcome::RevocationChallenge(
                RevocationChallengePrompt {
                    challenge,
                    issuer_org_id,
                    subject_id,
                    subject_type,
                    expires_at,
                },
            ));
        }
        if response.message_type != "task.result" {
            return Err(L0Error::State(format!(
                "unexpected session response message_type `{}`",
                response.message_type
            )));
        }
        let receipt = response
            .receipt
            .ok_or_else(|| L0Error::State("session response missing TaskReceipt".into()))?;
        let result = response
            .result
            .ok_or_else(|| L0Error::State("session response missing result".into()))?;
        let cached = load_cached_peer(&self.dir, &self.peers, &prepared.peer_org_id)?;
        let _audit_guard = self.audit_lock.lock().expect("client audit lock");
        let summary = record_call_completion(
            &self.dir,
            &self.state,
            &cached.org_key,
            &prepared.capability_id,
            &prepared.operation,
            &prepared.resource,
            &prepared.task_id,
            &prepared.trace_id,
            receipt,
            result,
            now,
        )?;
        Ok(RemoteCallOutcome::Completed(Box::new(summary)))
    }
}

/// Persistent caller combining a warm [`NodeClient`], a pooled
/// [`SessionRelayClient`], and [`EncryptedOutbox`] idempotent reconnect retry.
pub struct PersistentSessionClient {
    client: Arc<NodeClient>,
    session_client: SessionRelayClient,
}

impl PersistentSessionClient {
    pub fn new(
        client: Arc<NodeClient>,
        relay_url: &str,
        config: ClientConfig,
        pool_size: usize,
    ) -> std::io::Result<Self> {
        let session_client = SessionRelayClient::with_pool(
            relay_url,
            config,
            pool_size,
            client.org_id(),
            client.org_signing_key(),
        )?;
        Ok(Self {
            client,
            session_client,
        })
    }

    pub fn with_relay_client(
        client: Arc<NodeClient>,
        transport: Arc<dyn RelayClient>,
        pool_size: usize,
    ) -> Self {
        let session_client = SessionRelayClient::new(
            transport,
            client.org_id(),
            client.org_signing_key(),
            pool_size,
        );
        Self {
            client,
            session_client,
        }
    }

    pub fn node_client(&self) -> &Arc<NodeClient> {
        &self.client
    }

    pub fn session_client(&self) -> &SessionRelayClient {
        &self.session_client
    }

    pub async fn call(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
    ) -> L0Result<RemoteCallSummary> {
        self.call_with_proof(
            peer_org, capability, operation, resource, params, now, 1, 1, None, None, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_with_proof(
        &self,
        peer_org: Option<&str>,
        capability: &str,
        operation: &str,
        resource: &str,
        params: &str,
        now: &str,
        caller_epoch: u64,
        resource_epoch: u64,
        data_scope: Option<&str>,
        proof_grade: Option<ProofGrade>,
        attestation_signer: Option<(&SigningKey, &str, &str)>,
    ) -> L0Result<RemoteCallSummary> {
        let prepared = self.client.prepare_session_call_with_options(
            peer_org,
            capability,
            operation,
            resource,
            params,
            now,
            caller_epoch,
            resource_epoch,
            data_scope,
            proof_grade,
            attestation_signer,
            None,
        )?;
        let peer = self.client.peer_for_org(&prepared.peer_org_id)?;
        let response_bytes = self
            .session_client
            .send_session_with_outbox(
                &peer,
                &prepared.message_id,
                &prepared.plaintext_wire,
                3,
                Duration::from_millis(50),
            )
            .await
            .map_err(|error| L0Error::State(format!("relay session error: {error}")))?;
        let reply_now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| now.to_string());
        match self
            .client
            .complete_session_call_step(&prepared, &response_bytes, &reply_now)?
        {
            RemoteCallOutcome::Completed(call) => Ok(RemoteCallSummary {
                peer_org_id: prepared.peer_org_id,
                call: *call,
            }),
            RemoteCallOutcome::RevocationChallenge(prompt) => {
                let retry_now = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .unwrap_or(reply_now);
                let caller_proof =
                    self.client
                        .sign_inband_revocation_proof(&prompt, &retry_now, caller_epoch)?;
                let retry_prepared = self.client.prepare_session_call_with_options(
                    Some(prepared.peer_org_id.as_str()),
                    capability,
                    operation,
                    resource,
                    params,
                    &retry_now,
                    caller_epoch,
                    resource_epoch,
                    data_scope,
                    proof_grade,
                    attestation_signer,
                    Some(caller_proof),
                )?;
                let retry_response_bytes = self
                    .session_client
                    .send_session_with_outbox(
                        &peer,
                        &retry_prepared.message_id,
                        &retry_prepared.plaintext_wire,
                        3,
                        Duration::from_millis(50),
                    )
                    .await
                    .map_err(|error| L0Error::State(format!("relay session error: {error}")))?;
                let retry_reply_now = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .unwrap_or(retry_now);
                let call = self.client.complete_session_call(
                    &retry_prepared,
                    &retry_response_bytes,
                    &retry_reply_now,
                )?;
                Ok(RemoteCallSummary {
                    peer_org_id: retry_prepared.peer_org_id,
                    call,
                })
            }
        }
    }

    pub async fn flush_prepared_outbox(
        &self,
        outbox: &mut EncryptedOutbox,
        prepared: &[PreparedSessionCall],
        now: &str,
    ) -> L0Result<Vec<RemoteCallSummary>> {
        let mut summaries = Vec::with_capacity(prepared.len());
        let pending = outbox.pending()?;
        let by_id: BTreeMap<&str, &PreparedSessionCall> = prepared
            .iter()
            .map(|item| (item.message_id.as_str(), item))
            .collect();
        for entry in pending {
            let item = by_id.get(entry.message_id.as_str()).ok_or_else(|| {
                L0Error::State(format!(
                    "outbox entry `{}` missing PreparedSessionCall metadata",
                    entry.message_id
                ))
            })?;
            let peer = self.client.peer_for_org(&item.peer_org_id)?;
            let reply = self
                .session_client
                .send_session(&peer, &entry.wire)
                .await
                .map_err(|error| L0Error::State(format!("relay session error: {error}")))?;
            outbox.acknowledge(&entry.message_id);
            let call = self.client.complete_session_call(item, &reply, now)?;
            summaries.push(RemoteCallSummary {
                peer_org_id: item.peer_org_id.clone(),
                call,
            });
        }
        Ok(summaries)
    }
}

const MAX_SERVER_SESSIONS: usize = 4096;
const MAX_SESSIONS_PER_PEER: usize = 256;

struct ServerSession {
    session_id: SessionId,
    peer_org_id: String,
    peer_org_key: VerifyingKey,
    aad: Vec<u8>,
    cipher: Mutex<SessionCipher>,
}

#[derive(Default)]
struct ServerSessionTable {
    by_id: BTreeMap<SessionId, Arc<ServerSession>>,
    by_peer: BTreeMap<String, VecDeque<SessionId>>,
    order: VecDeque<SessionId>,
}

impl ServerSessionTable {
    fn insert(&mut self, session: Arc<ServerSession>) {
        if self.by_id.contains_key(&session.session_id) {
            return;
        }
        let peer_queue = self.by_peer.entry(session.peer_org_id.clone()).or_default();
        while peer_queue.len() >= MAX_SESSIONS_PER_PEER {
            if let Some(evicted_id) = peer_queue.pop_front() {
                self.by_id.remove(&evicted_id);
                self.order.retain(|entry| entry != &evicted_id);
            } else {
                break;
            }
        }
        while self.by_id.len() >= MAX_SERVER_SESSIONS {
            if let Some(oldest) = self.order.pop_front() {
                if let Some(removed) = self.by_id.remove(&oldest) {
                    if let Some(queue) = self.by_peer.get_mut(&removed.peer_org_id) {
                        queue.retain(|id| id != &oldest);
                    }
                }
            } else {
                break;
            }
        }
        let id = session.session_id;
        let peer_org_id = session.peer_org_id.clone();
        self.by_id.insert(id, session);
        self.by_peer.entry(peer_org_id).or_default().push_back(id);
        self.order.push_back(id);
    }

    fn get(&self, id: &SessionId) -> Option<Arc<ServerSession>> {
        self.by_id.get(id).cloned()
    }

    fn remove(&mut self, id: &SessionId) {
        if let Some(removed) = self.by_id.remove(id) {
            if let Some(queue) = self.by_peer.get_mut(&removed.peer_org_id) {
                queue.retain(|entry| entry != id);
            }
            self.order.retain(|entry| entry != id);
        }
    }

    fn len(&self) -> usize {
        self.by_id.len()
    }

    fn remove_peer(&mut self, org_id: &str) -> usize {
        let Some(ids) = self.by_peer.remove(org_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for id in &ids {
            if self.by_id.remove(id).is_some() {
                removed += 1;
            }
        }
        self.order.retain(|id| !ids.contains(id));
        removed
    }

    fn clear(&mut self) -> usize {
        let count = self.by_id.len();
        self.by_id.clear();
        self.by_peer.clear();
        self.order.clear();
        count
    }
}

#[derive(Debug, Clone)]
struct PendingRevocationChallenge {
    caller_org_id: String,
    subject_principal_id: String,
    expires_at: OffsetDateTime,
}

#[derive(Debug, Default)]
struct PendingRevocationChallengeTable {
    entries: BTreeMap<String, PendingRevocationChallenge>,
    order: VecDeque<String>,
}

impl PendingRevocationChallengeTable {
    fn purge_expired(&mut self, now: OffsetDateTime) {
        let mut expired = Vec::new();
        self.entries.retain(|challenge, entry| {
            if entry.expires_at <= now {
                expired.push(challenge.clone());
                false
            } else {
                true
            }
        });
        if !expired.is_empty() {
            let expired_set: BTreeSet<String> = expired.into_iter().collect();
            self.order.retain(|id| !expired_set.contains(id));
        }
    }

    fn issue(
        &mut self,
        caller_org_id: &str,
        subject_principal_id: &str,
        now: OffsetDateTime,
    ) -> Result<(String, String), ErrorCode> {
        self.purge_expired(now);

        // Per-peer bound so one noisy peer cannot evict other peers' challenges.
        let mut peer_count = self
            .entries
            .values()
            .filter(|entry| entry.caller_org_id == caller_org_id)
            .count();
        if peer_count >= MAX_PENDING_CHALLENGES_PER_PEER {
            let mut evicted = Vec::new();
            for id in &self.order {
                if peer_count < MAX_PENDING_CHALLENGES_PER_PEER {
                    break;
                }
                if self
                    .entries
                    .get(id)
                    .is_some_and(|entry| entry.caller_org_id == caller_org_id)
                {
                    self.entries.remove(id);
                    evicted.push(id.clone());
                    peer_count -= 1;
                }
            }
            if !evicted.is_empty() {
                let evicted_set: BTreeSet<String> = evicted.into_iter().collect();
                self.order.retain(|id| !evicted_set.contains(id));
            }
        }

        while self.entries.len() >= MAX_PENDING_REVOCATION_CHALLENGES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }

        let mut random_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut random_bytes);
        let challenge = format!("rc-{}", hex_encode(&random_bytes));
        let expires_at_dt = now + time::Duration::seconds(REVOCATION_CHALLENGE_TTL_SECS);
        let expires_at = expires_at_dt
            .format(&Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        self.entries.insert(
            challenge.clone(),
            PendingRevocationChallenge {
                caller_org_id: caller_org_id.to_string(),
                subject_principal_id: subject_principal_id.to_string(),
                expires_at: expires_at_dt,
            },
        );
        self.order.push_back(challenge.clone());
        Ok((challenge, expires_at))
    }

    fn consume(
        &mut self,
        challenge: &str,
        caller_org_id: &str,
        subject_principal_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), ErrorCode> {
        let Some(entry) = self.entries.get(challenge) else {
            self.purge_expired(now);
            return Err(ErrorCode::IdRevocationStateStale);
        };
        if entry.caller_org_id != caller_org_id
            || entry.subject_principal_id != subject_principal_id
        {
            self.purge_expired(now);
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let removed = self
            .entries
            .remove(challenge)
            .ok_or(ErrorCode::IdRevocationStateStale)?;
        self.order.retain(|id| id != challenge);
        self.purge_expired(now);
        if now >= removed.expires_at {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        Ok(())
    }

    fn remove_peer(&mut self, caller_org_id: &str) -> usize {
        let mut removed = Vec::new();
        self.entries.retain(|challenge, entry| {
            if entry.caller_org_id == caller_org_id {
                removed.push(challenge.clone());
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            let removed_set: BTreeSet<String> = removed.iter().cloned().collect();
            self.order.retain(|id| !removed_set.contains(id));
        }
        removed.len()
    }

    fn clear(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear();
        self.order.clear();
        count
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Provider-side L0 runtime handling forwarded encrypted envelopes and
/// authenticated `a2a-session-aead-v1` frames from a blind relay via
/// [`LightweightGateway`].
pub struct NodeServer {
    dir: PathBuf,
    org_id: String,
    state: LoadedState,
    gateway: Mutex<LightweightGateway>,
    revocation: RevocationOracleRouter,
    revocation_guard: Mutex<PrecommitRevocationGuard>,
    pending_revocation_challenges: Mutex<PendingRevocationChallengeTable>,
    delivery_cache: Mutex<DeliveryCache>,
    peers: RwLock<BTreeMap<String, CachedPeer>>,
    sessions: Mutex<ServerSessionTable>,
    surface_executors: RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    surface_descriptor: RwLock<Option<a2a_protocol::SurfaceDescriptor>>,
    attestation_keys: BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<String>,
    kill_switch: AtomicBool,
    knock_notify: Arc<tokio::sync::Notify>,
    approval_gate: RwLock<Option<Arc<HumanApprovalGate>>>,
}

#[derive(Clone)]
struct CachedPeer {
    modified: Option<std::time::SystemTime>,
    bundle: PeerBundle,
    org_key: VerifyingKey,
    human_key: VerifyingKey,
    instance_key: VerifyingKey,
    encryption_public: Vec<u8>,
}

struct ReplyContext {
    peer: PeerBundle,
    request_envelope: Envelope,
}

struct WireError {
    code: ErrorCode,
    message: String,
    reply: Option<Box<ReplyContext>>,
}

impl WireError {
    fn plain(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reply: None,
        }
    }
}

impl NodeServer {
    /// Load a provider using the explicitly configured revocation oracle in
    /// the environment. `serve` passes its CLI/URL configuration through this
    /// path and fails closed when no oracle is configured.
    pub fn load(dir: &Path) -> L0Result<Self> {
        let endpoint = std::env::var("A2A_REVOCATION_ORACLE_URL").map_err(|_| {
            L0Error::State(
                "online revocation oracle is required for serve; pass --revocation-oracle <https-url> or set A2A_REVOCATION_ORACLE_URL"
                    .into(),
            )
        })?;
        let allow_insecure_loopback = std::env::var("A2A_REVOCATION_ALLOW_INSECURE_LOOPBACK")
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let config = OracleClientConfig {
            allow_insecure_loopback,
            ..OracleClientConfig::default()
        };
        Self::load_with_revocation(dir, &endpoint, config)
    }

    pub fn load_with_revocation(
        dir: &Path,
        endpoint: &str,
        config: OracleClientConfig,
    ) -> L0Result<Self> {
        Self::load_with_revocation_and_surface(dir, endpoint, config, None)
    }

    /// Load a provider with an optional sandboxed read-only surface. The
    /// signed SurfaceDescriptor is persisted in the provider state dir and
    /// linked to the first capability card by `(network_id, org_id, resource)`.
    pub fn load_with_revocation_and_surface(
        dir: &Path,
        endpoint: &str,
        config: OracleClientConfig,
        surface_config: Option<SurfaceConfig>,
    ) -> L0Result<Self> {
        Self::load_with_revocation_routes_and_surface(
            dir,
            &[endpoint.to_string()],
            config,
            surface_config,
        )
    }

    /// Load a provider with per-organization (and/or default) revocation
    /// oracle endpoints and an optional sandboxed read-only surface.
    pub fn load_with_revocation_routes_and_surface(
        dir: &Path,
        endpoints: &[String],
        config: OracleClientConfig,
        surface_config: Option<SurfaceConfig>,
    ) -> L0Result<Self> {
        let state = load_state(dir)?;
        let revocation = RevocationOracleRouter::from_specs(
            endpoints.iter().map(String::as_str),
            state.config.network_id.clone(),
            config,
        )?;
        let executors = build_surface_executors(surface_config, None)?;
        Self::load_with_router_and_executors(dir, state, revocation, executors)
    }

    /// Load a provider using an already-constructed [`RevocationOracleRouter`],
    /// optional read-only file surface, and optional local agent surface.
    pub fn load_with_router(
        dir: &Path,
        revocation: RevocationOracleRouter,
        surface_config: Option<SurfaceConfig>,
        agent_surface: Option<AgentSurfaceRuntime>,
    ) -> L0Result<Self> {
        let state = load_state(dir)?;
        let executors = build_surface_executors(surface_config, agent_surface)?;
        Self::load_with_router_and_executors(dir, state, revocation, executors)
    }

    /// Load a provider using an already-constructed [`RevocationOracleRouter`]
    /// and a list of pluggable [`SurfaceExecutor`] implementations.
    pub fn load_with_executors(
        dir: &Path,
        revocation: RevocationOracleRouter,
        surface_executors: Vec<Arc<dyn SurfaceExecutor>>,
    ) -> L0Result<Self> {
        let state = load_state(dir)?;
        Self::load_with_router_and_executors(dir, state, revocation, surface_executors)
    }

    fn load_with_router_and_executors(
        dir: &Path,
        state: LoadedState,
        revocation: RevocationOracleRouter,
        surface_executors: Vec<Arc<dyn SurfaceExecutor>>,
    ) -> L0Result<Self> {
        let mut gateway = LightweightGateway::new(state.config.org_id.clone());
        if let Some((hash, sequence)) = audit_resume(dir)? {
            gateway.resume_audit_chain(Some(hash), sequence);
        }
        let cache_path = dir.join("delivery-cache.wal");
        let delivery_cache = DeliveryCache::load_from(&cache_path, 10_000, 3600)
            .map_err(|error| L0Error::State(format!("invalid delivery cache: {error}")))?;
        let surface_descriptor = match surface_executors
            .iter()
            .find_map(|executor| executor.descriptor_spec())
        {
            Some(spec) => {
                let card = state.cards.first().ok_or_else(|| {
                    L0Error::State("cannot derive surface without a capability card".into())
                })?;
                let issued_at = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .map_err(|_| L0Error::State("failed to read clock".into()))?;
                let expires_at = offset(&issued_at, 30 * 24 * 60 * 60)?;
                let mut descriptor = new_surface_descriptor(
                    &state.config.network_id,
                    &state.config.org_id,
                    &card.resource,
                    spec.max_output_bytes,
                    spec.timeout_ms,
                    &issued_at,
                    &expires_at,
                    empty_signature(&state.config.org_key_id),
                );
                sign_surface_descriptor(&mut descriptor, &state.org_key, &state.config.org_key_id)?;
                verify_surface_descriptor(&descriptor, &issued_at, &state.keyring())?;
                persist_surface_descriptor(dir, &descriptor).map_err(|error| {
                    L0Error::State(format!("persist SurfaceDescriptor: {error}"))
                })?;
                Some(descriptor)
            }
            None => None,
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            org_id: state.config.org_id.clone(),
            state,
            gateway: Mutex::new(gateway),
            revocation,
            revocation_guard: Mutex::new(PrecommitRevocationGuard::default()),
            pending_revocation_challenges: Mutex::new(PendingRevocationChallengeTable::default()),
            delivery_cache: Mutex::new(delivery_cache),
            peers: RwLock::new(BTreeMap::new()),
            sessions: Mutex::new(ServerSessionTable::default()),
            surface_executors: RwLock::new(surface_executors),
            surface_descriptor: RwLock::new(surface_descriptor),
            attestation_keys: BTreeMap::new(),
            remote_data_scope: None,
            kill_switch: AtomicBool::new(false),
            knock_notify: Arc::new(tokio::sync::Notify::new()),
            approval_gate: RwLock::new(None),
        })
    }

    pub fn org_verifying_key(&self) -> VerifyingKey {
        self.state.org_key.verifying_key()
    }

    pub fn set_kill_switch(&self, active: bool) {
        self.kill_switch.store(active, Ordering::SeqCst);
        if active {
            let _ = self.clear_all_sessions();
            let _ = self
                .pending_revocation_challenges
                .lock()
                .expect("pending challenges lock")
                .clear();
        }
    }

    pub fn is_kill_switch_active(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().expect("server session lock").len()
    }

    pub fn pending_revocation_challenge_count(&self) -> usize {
        self.pending_revocation_challenges
            .lock()
            .expect("pending challenges lock")
            .len()
    }

    /// Immediately evict `org_id` from the in-memory peer cache and terminate
    /// all active `a2a-session-aead-v1` sessions and pending revocation
    /// challenges belonging to that peer.
    pub fn invalidate_peer(&self, org_id: &str) -> usize {
        self.peers.write().expect("peer cache lock").remove(org_id);
        let _ = self
            .pending_revocation_challenges
            .lock()
            .expect("pending challenges lock")
            .remove_peer(org_id);
        self.sessions
            .lock()
            .expect("server session lock")
            .remove_peer(org_id)
    }

    /// Terminate all active `a2a-session-aead-v1` sessions (e.g. Kill Switch).
    pub fn clear_all_sessions(&self) -> usize {
        self.sessions.lock().expect("server session lock").clear()
    }

    pub fn has_cached_peer_or_load(&self, org_id: &str) -> bool {
        self.cached_peer(org_id).is_ok()
    }

    /// Inject an external proof root, scoped to the attesting organization and
    /// key id, for validating `attested:` and `high_sensitivity:` grants.
    pub fn insert_attestation_key(&mut self, verified_by: &str, key_id: &str, key: VerifyingKey) {
        self.attestation_keys
            .entry(verified_by.into())
            .or_default()
            .insert(key_id.into(), key);
    }

    /// Configure the local policy data scope enforced for remote grants.
    /// Callers must present matching proof provenance for `attested:` or
    /// `high_sensitivity:` scopes.
    pub fn set_remote_data_scope(&mut self, scope: impl Into<String>) {
        self.remote_data_scope = Some(scope.into());
    }

    pub fn register_surface_executor(&mut self, executor: Arc<dyn SurfaceExecutor>) {
        self.surface_executors
            .write()
            .expect("surface executors lock")
            .push(executor);
    }

    pub fn surface_executors(&self) -> Vec<Arc<dyn SurfaceExecutor>> {
        self.surface_executors
            .read()
            .expect("surface executors lock")
            .clone()
    }

    pub fn set_agent_surface(&mut self, agent_surface: AgentSurfaceRuntime) {
        self.update_agent_surface(Some(agent_surface));
    }

    /// Live-reload or clear the allowlisted local CLI agent surface.
    pub fn update_agent_surface(&self, agent_surface: Option<AgentSurfaceRuntime>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|executor| executor.kind() != SurfaceKind::LocalAgent);
        if let Some(surface) = agent_surface {
            guard.push(Arc::new(surface));
        }
    }

    pub fn set_compute_surface(&mut self, compute_surface: ComputeSurfaceExecutor) {
        self.update_compute_surface(Some(compute_surface));
    }

    /// Live-reload or clear the allowlisted local compute/GPU execution surface.
    pub fn update_compute_surface(&self, compute_surface: Option<ComputeSurfaceExecutor>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|executor| executor.kind() != SurfaceKind::Compute);
        if let Some(surface) = compute_surface {
            guard.push(Arc::new(surface));
        }
    }

    /// Live-reload or clear the universal controlled agent surface.
    pub fn update_controlled_agent_surface(&self, executor: Option<Arc<ControlledAgentExecutor>>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|e| e.kind() != SurfaceKind::ControlledAgent);
        if let Some(exec) = executor {
            guard.push(exec);
        }
    }

    /// Live-reload or clear the high-speed transfer surface.
    pub fn update_transfer_surface(&self, executor: Option<Arc<TransferSurfaceExecutor>>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|e| e.kind() != SurfaceKind::Transfer);
        if let Some(exec) = executor {
            guard.push(exec);
        }
    }

    /// Live-reload or clear the local isolated storage drop surface.
    pub fn update_storage_drop_surface(&self, executor: Option<Arc<StorageDropExecutor>>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|e| e.kind() != SurfaceKind::StorageDrop);
        if let Some(exec) = executor {
            guard.push(exec);
        }
    }

    /// Attach or replace the star-control async job query/cancel surface.
    pub fn update_async_jobs_surface(&self, manager: Arc<AsyncJobManager>) {
        let mut guard = self
            .surface_executors
            .write()
            .expect("surface executors lock");
        guard.retain(|e| e.kind() != SurfaceKind::AsyncJobs);
        guard.push(Arc::new(AsyncJobsSurfaceExecutor::new(manager)));
    }

    pub fn knock_notify(&self) -> &Arc<tokio::sync::Notify> {
        &self.knock_notify
    }

    /// Attach or replace the human approval gate enforced for per-peer
    /// `PeerApprovalMode::AlwaysAsk` / `AutoReadOnly` policies across all surfaces.
    pub fn set_approval_gate(&self, gate: Option<Arc<HumanApprovalGate>>) {
        *self.approval_gate.write().expect("approval gate lock") = gate;
    }

    /// Live-reload or clear the read-only file surface and refresh `surface-descriptor.json`.
    pub fn update_file_surface(
        &self,
        surface_config: Option<SurfaceConfig>,
    ) -> L0Result<Option<a2a_protocol::SurfaceDescriptor>> {
        let new_runtime = match surface_config {
            Some(config) => {
                for root in config.effective_roots() {
                    crate::storage::pairing::validate_surface_root(root, &self.dir)?;
                }
                let runtime = SurfaceRuntime::new(&config)
                    .map_err(|error| L0Error::State(error.to_string()))?;
                Some(Arc::new(runtime))
            }
            None => None,
        };
        let new_descriptor = if let Some(ref runtime) = new_runtime {
            if let Some(spec) = runtime.descriptor_spec() {
                let card = self.state.cards.first().ok_or_else(|| {
                    L0Error::State("cannot derive surface without a capability card".into())
                })?;
                let issued_at = OffsetDateTime::now_utc()
                    .format(&Rfc3339)
                    .map_err(|_| L0Error::State("failed to read clock".into()))?;
                let expires_at = offset(&issued_at, 30 * 24 * 60 * 60)?;
                let mut descriptor = new_surface_descriptor(
                    &self.state.config.network_id,
                    &self.state.config.org_id,
                    &card.resource,
                    spec.max_output_bytes,
                    spec.timeout_ms,
                    &issued_at,
                    &expires_at,
                    empty_signature(&self.state.config.org_key_id),
                );
                sign_surface_descriptor(
                    &mut descriptor,
                    &self.state.org_key,
                    &self.state.config.org_key_id,
                )?;
                verify_surface_descriptor(&descriptor, &issued_at, &self.state.keyring())?;
                persist_surface_descriptor(&self.dir, &descriptor).map_err(|error| {
                    L0Error::State(format!("persist SurfaceDescriptor: {error}"))
                })?;
                Some(descriptor)
            } else {
                None
            }
        } else {
            let desc_path = crate::surfaces::files::surface_descriptor_path(&self.dir);
            if desc_path.exists() {
                let _ = fs::remove_file(&desc_path);
            }
            None
        };
        {
            let mut guard = self
                .surface_executors
                .write()
                .expect("surface executors lock");
            guard.retain(|executor| executor.kind() != SurfaceKind::ReadOnlyData);
            if let Some(runtime) = new_runtime {
                guard.push(runtime);
            }
        }
        *self
            .surface_descriptor
            .write()
            .expect("surface descriptor lock") = new_descriptor.clone();
        Ok(new_descriptor)
    }

    pub fn surface_descriptor(&self) -> Option<a2a_protocol::SurfaceDescriptor> {
        self.surface_descriptor
            .read()
            .expect("surface descriptor lock")
            .clone()
    }

    /// Record a signed control-plane audit event through the same `LightweightGateway`
    /// audit chain used by remote requests so `audit --verify` stays linearizable.
    pub fn record_control_audit_event(
        &self,
        event_name: &str,
        payload: &Value,
        now: &str,
    ) -> L0Result<AuditEvent> {
        let mut guard = self
            .gateway
            .lock()
            .map_err(|_| L0Error::State("gateway lock".into()))?;
        let previous = audit_resume(&self.dir)?;
        let prev_hash = previous.as_ref().map(|(h, _)| h.clone());
        let prev_seq = previous.as_ref().map(|(_, s)| *s).unwrap_or(0);
        guard.resume_audit_chain(prev_hash.clone(), prev_seq);
        let payload_hash =
            sha256_jcs(payload).map_err(|_| L0Error::Protocol(ErrorCode::AuditWriteFailed))?;
        let mut event = AuditEvent {
            record_type: "AuditEvent".into(),
            catalog_version: "a2a-audit/v0.2.1".into(),
            event_id: format!("event-{}", unique_suffix(now)),
            network_id: self.state.config.network_id.clone(),
            trace_id: format!("control-{}", unique_suffix(now)),
            task_id: None,
            event_name: event_name.to_string(),
            actor: self.state.identity(),
            occurred_at: now.to_string(),
            event_payload_hash: payload_hash,
            previous_event_hash: prev_hash,
            retention_class: "standard".into(),
            signature: empty_signature(&self.state.config.org_key_id),
        };
        event.signature = sign_excluding(
            &event,
            &["signature"],
            &self.state.org_key,
            &self.state.config.org_key_id,
        )?;
        append_audit_event(&self.dir, &event)?;
        let new_hash =
            sha256_jcs(&event).map_err(|_| L0Error::Protocol(ErrorCode::AuditWriteFailed))?;
        guard.resume_audit_chain(Some(new_hash), prev_seq + 1);
        Ok(event)
    }

    pub fn revocation_oracle(&self) -> &RevocationOracleRouter {
        &self.revocation
    }

    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    pub fn relay_key_id(&self) -> &str {
        &self.state.config.org_key_id
    }

    pub fn relay_signing_key(&self) -> SigningKey {
        self.state.org_key.clone()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Refresh a cached peer from disk when its file changed, otherwise reuse
    /// the already-verified public key material. The peer map is a read/write
    /// lock so concurrent requests read verified peers without serializing.
    fn cached_peer(&self, org_id: &str) -> L0Result<CachedPeer> {
        load_cached_peer(&self.dir, &self.peers, org_id)
    }

    /// Process one incoming wire frame:
    /// - `A2SH`: mutually authenticated `a2a-session-aead-v1` handshake
    /// - `A2SR`: authenticated session AEAD request record
    /// - otherwise: legacy single-packet HPKE-encrypted & Ed25519-signed envelope
    pub async fn handle_wire(&self, wire: &[u8], now: &str) -> Vec<u8> {
        if self.is_kill_switch_active() {
            if wire.starts_with(SESSION_HANDSHAKE_MAGIC) || wire.starts_with(SESSION_RECORD_MAGIC) {
                return encode_session_error("SERVICE_UNAVAILABLE", "node kill switch is active");
            }
            return serde_json::to_vec(&json!({
                "error": "PolicyDenied",
                "message": "node kill switch is active",
            }))
            .unwrap_or_else(|_| br#"{"error":"PolicyDenied"}"#.to_vec());
        }
        if wire.starts_with(KNOCK_WIRE_MAGIC) {
            return self.handle_knock_wire(wire, now);
        }
        if wire.starts_with(SESSION_HANDSHAKE_MAGIC) {
            return self.handle_session_handshake(wire);
        }
        if wire.starts_with(SESSION_RECORD_MAGIC) {
            return self.handle_session_record(wire, now).await;
        }
        match self.try_handle_wire(wire, now).await {
            Ok(response_wire) => response_wire,
            Err(err) => {
                if let Some(reply) = err.reply {
                    if let Ok(wire) = build_error_envelope(
                        &self.state,
                        &reply.peer,
                        &reply.request_envelope,
                        err.code,
                        &err.message,
                        now,
                    ) {
                        return wire;
                    }
                }
                serde_json::to_vec(&json!({
                    "error": format!("{:?}", err.code),
                    "message": err.message,
                }))
                .unwrap_or_else(|_| br#"{"error":"INTERNAL"}"#.to_vec())
            }
        }
    }

    fn handle_knock_wire(&self, wire: &[u8], now: &str) -> Vec<u8> {
        let knock = match decode_knock_wire(wire) {
            Ok(req) => req,
            Err(_) => {
                return serde_json::to_vec(&json!({
                    "status": "rejected",
                    "error": "malformed knock frame",
                }))
                .unwrap_or_else(|_| br#"{"status":"rejected"}"#.to_vec());
            }
        };
        let sender_org = knock.sender_org_id.clone();
        let sender_fp = knock.sender_key_fingerprint.clone();
        let surface_kind = knock.requested_surface_kind.as_str().to_string();
        let surface_id = knock.requested_surface_id.clone();
        match receive_knock(&self.dir, knock, now) {
            Ok(KnockReceiveOutcome::Accepted { knock_id }) => {
                let _ = self.record_control_audit_event(
                    "knock.received",
                    &json!({
                        "knock_id": knock_id,
                        "sender_org_id": sender_org,
                        "sender_key_fingerprint": sender_fp,
                        "requested_surface_kind": surface_kind,
                        "requested_surface_id": surface_id,
                    }),
                    now,
                );
                self.knock_notify.notify_waiters();
                serde_json::to_vec(&json!({
                    "status": "accepted",
                    "knock_id": knock_id,
                }))
                .unwrap_or_else(|_| br#"{"status":"accepted"}"#.to_vec())
            }
            Ok(KnockReceiveOutcome::SilentlyBlocked) => serde_json::to_vec(&json!({
                "status": "rejected",
            }))
            .unwrap_or_else(|_| br#"{"status":"rejected"}"#.to_vec()),
            Ok(outcome) => {
                let _ = self.record_control_audit_event(
                    "knock.rejected",
                    &json!({
                        "sender_org_id": sender_org,
                        "outcome": outcome,
                    }),
                    now,
                );
                serde_json::to_vec(&outcome)
                    .unwrap_or_else(|_| br#"{"status":"rejected"}"#.to_vec())
            }
            Err(err) => serde_json::to_vec(&json!({
                "status": "rejected",
                "error": err.to_string(),
            }))
            .unwrap_or_else(|_| br#"{"status":"rejected"}"#.to_vec()),
        }
    }

    fn handle_session_handshake(&self, wire: &[u8]) -> Vec<u8> {
        let (_ephemeral_pk, hello) = match decode_session_handshake_request(wire) {
            Ok(parsed) => parsed,
            Err(code) => {
                return encode_session_error(
                    &format!("{code:?}"),
                    "malformed session handshake request",
                )
            }
        };
        if hello.identity == self.org_id {
            return encode_session_error(
                "IdOwnershipChainInvalid",
                "cannot establish session with self org_id",
            );
        }
        let peer_org_key = match self.cached_peer(&hello.identity) {
            Ok(cached) => cached.org_key,
            Err(err) => {
                return encode_session_error("IdOwnershipChainInvalid", &err.to_string());
            }
        };
        let responder = SessionResponder::new(&self.org_id);
        let (responder_hello, mut cipher) =
            match responder.accept(&self.state.org_key, &hello, &peer_org_key, &hello.identity) {
                Ok(accepted) => accepted,
                Err(code) => {
                    return encode_session_error(
                        &format!("{code:?}"),
                        "session handshake authentication failed",
                    );
                }
            };

        let mut session_id = [0u8; a2a_transport::SESSION_ID_LEN];
        OsRng.fill_bytes(&mut session_id);
        let confirm = match cipher.seal(SESSION_CONFIRM_AAD, &session_id) {
            Ok(confirm) => confirm,
            Err(code) => {
                return encode_session_error(
                    &format!("{code:?}"),
                    "failed to seal session confirmation",
                );
            }
        };
        let response =
            match encode_session_handshake_response(&session_id, &responder_hello, &confirm) {
                Ok(bytes) => bytes,
                Err(code) => {
                    return encode_session_error(
                        &format!("{code:?}"),
                        "failed to encode session handshake response",
                    );
                }
            };
        let aad = session_record_aad(&session_id, &hello.identity, &self.org_id);
        self.sessions
            .lock()
            .expect("server session lock")
            .insert(Arc::new(ServerSession {
                session_id,
                peer_org_id: hello.identity,
                peer_org_key,
                aad,
                cipher: Mutex::new(cipher),
            }));
        response
    }

    async fn handle_session_record(&self, wire: &[u8], now: &str) -> Vec<u8> {
        let (session_id, sealed) = match decode_session_record(wire) {
            Ok(parsed) => parsed,
            Err(code) => {
                return encode_session_error(
                    &format!("{code:?}"),
                    "malformed session record frame",
                );
            }
        };
        let Some(session) = self
            .sessions
            .lock()
            .expect("server session lock")
            .get(&session_id)
        else {
            return encode_session_error("SESSION_UNKNOWN", "unknown or expired session");
        };
        match self.cached_peer(&session.peer_org_id) {
            Ok(cached) if cached.org_key == session.peer_org_key => {}
            _ => {
                self.sessions
                    .lock()
                    .expect("server session lock")
                    .remove(&session_id);
                return encode_session_error(
                    "SESSION_UNKNOWN",
                    "peer signing key rotated or unavailable; re-handshake required",
                );
            }
        }
        let plaintext = match session
            .cipher
            .lock()
            .expect("server session cipher lock")
            .open(&session.aad, sealed)
        {
            Ok(bytes) => bytes,
            Err(code) => {
                return encode_session_error(
                    &format!("{code:?}"),
                    "session record AEAD authentication failed",
                );
            }
        };

        let response_bytes = match self
            .try_handle_session_plaintext(&session, &plaintext, now)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => serde_json::to_vec(&SessionCallResponse {
                message_type: "task.error".into(),
                message_id: None,
                task_id: None,
                receipt: None,
                result: None,
                code: Some(format!("{:?}", err.code)),
                message: Some(err.message),
                challenge: None,
                issuer_org_id: None,
                subject_id: None,
                subject_type: None,
                expires_at: None,
            })
            .unwrap_or_else(|_| br#"{"message_type":"task.error","code":"INTERNAL"}"#.to_vec()),
        };

        let sealed_reply = match session
            .cipher
            .lock()
            .expect("server session cipher lock")
            .seal(&session.aad, &response_bytes)
        {
            Ok(bytes) => bytes,
            Err(code) => {
                return encode_session_error(
                    &format!("{code:?}"),
                    "failed to seal session response",
                );
            }
        };
        encode_session_record(&session.session_id, &sealed_reply)
    }

    async fn try_handle_session_plaintext(
        &self,
        session: &ServerSession,
        plaintext: &[u8],
        now: &str,
    ) -> Result<Vec<u8>, WireError> {
        let req: SessionCallRequest = serde_json::from_slice(plaintext).map_err(|_| {
            WireError::plain(ErrorCode::EnvPayloadInvalid, "invalid session call payload")
        })?;
        if req.envelope.sender.org_id != session.peer_org_id {
            return Err(WireError::plain(
                ErrorCode::IdOwnershipChainInvalid,
                format!(
                    "session sender `{}` does not match authenticated peer `{}`",
                    req.envelope.sender.org_id, session.peer_org_id
                ),
            ));
        }
        if req.envelope.recipient.org_id != self.org_id {
            return Err(WireError::plain(
                ErrorCode::EnvNetworkMismatch,
                format!(
                    "envelope targets `{}` instead of `{}`",
                    req.envelope.recipient.org_id, self.org_id
                ),
            ));
        }
        if req.envelope.message_type != "task.offer" {
            return Err(WireError::plain(
                ErrorCode::EnvPayloadInvalid,
                format!(
                    "unexpected session request message_type `{}`",
                    req.envelope.message_type
                ),
            ));
        }
        let verified = verify_session_envelope(req.envelope, now)
            .map_err(|code| WireError::plain(code, format!("request rejected: {code:?}")))?;
        let cached = self
            .cached_peer(&session.peer_org_id)
            .map_err(|err| WireError::plain(ErrorCode::IdOwnershipChainInvalid, err.to_string()))?;
        if cached.org_key != session.peer_org_key {
            return Err(WireError::plain(
                ErrorCode::IdOwnershipChainInvalid,
                "peer signing key rotated; re-handshake required",
            ));
        }

        let ticket = match self
            .delivery_cache
            .lock()
            .expect("delivery cache lock")
            .begin_preverified(plaintext, &verified, plaintext, now)
        {
            Ok(DeliveryLookup::Cached(receipt)) => return Ok(receipt.result.into_bytes()),
            Ok(DeliveryLookup::Fresh(ticket)) => ticket,
            Err(code) => {
                return Err(WireError::plain(
                    code,
                    format!("request rejected: {code:?}"),
                ))
            }
        };

        let guard = DeliveryInflightGuard::new(&self.delivery_cache, &ticket);
        let challenge = match RevocationChallenge::new(format!(
            "serve-{:016x}{:016x}",
            rand08::random::<u64>(),
            rand08::random::<u64>()
        )) {
            Ok(challenge) => challenge,
            Err(code) => {
                guard.abort(ticket);
                return Err(WireError::plain(
                    code,
                    format!("request rejected: {code:?}"),
                ));
            }
        };

        let executed = execute_remote_payload_core(
            &self.dir,
            &self.peers,
            &self.gateway,
            &self.state,
            &cached.bundle,
            cached.org_key,
            cached.human_key,
            &cached.instance_key,
            plaintext,
            verified.envelope(),
            plaintext,
            req.payload,
            now,
            &self.revocation,
            &self.revocation_guard,
            &self.pending_revocation_challenges,
            &challenge,
            &self.surface_executors,
            &self.attestation_keys,
            self.remote_data_scope.as_deref(),
            &self.kill_switch,
            &self.approval_gate,
        )
        .await;

        match executed {
            Ok(PayloadExecution::Completed(completed)) => {
                let (receipt, result) = *completed;
                let response = SessionCallResponse {
                    message_type: "task.result".into(),
                    message_id: Some(verified.envelope().message_id.clone()),
                    task_id: Some(receipt.task_id.clone()),
                    receipt: Some(receipt),
                    result: Some(result),
                    code: None,
                    message: None,
                    challenge: None,
                    issuer_org_id: None,
                    subject_id: None,
                    subject_type: None,
                    expires_at: None,
                };
                let serialized = serde_json::to_string(&response)
                    .map_err(|_| ErrorCode::EnvPayloadInvalid)
                    .map_err(|code| {
                        WireError::plain(code, "failed to encode session call response")
                    })?;
                if let Err(code) = guard.finish(ticket, &serialized) {
                    return Err(WireError::plain(
                        code,
                        format!("request rejected: {code:?}"),
                    ));
                }
                Ok(serialized.into_bytes())
            }
            Ok(PayloadExecution::Challenge(prompt)) => {
                guard.abort(ticket);
                let response = SessionCallResponse {
                    message_type: "revocation_challenge".into(),
                    message_id: Some(verified.envelope().message_id.clone()),
                    task_id: None,
                    receipt: None,
                    result: None,
                    code: None,
                    message: None,
                    challenge: Some(prompt.challenge),
                    issuer_org_id: Some(prompt.issuer_org_id),
                    subject_id: Some(prompt.subject_id),
                    subject_type: Some(prompt.subject_type),
                    expires_at: Some(prompt.expires_at),
                };
                serde_json::to_vec(&response).map_err(|_| {
                    WireError::plain(
                        ErrorCode::EnvPayloadInvalid,
                        "failed to encode revocation challenge response",
                    )
                })
            }
            Err(code) => {
                guard.abort(ticket);
                let message = if code == ErrorCode::PolicyRiskEscalationDenied {
                    "refusing non-A-class operation: L0 only executes A-class `resource.read`; B/C operations require the L1 dual-human approval path".to_string()
                } else {
                    format!("request rejected: {code:?}")
                };
                Err(WireError::plain(code, message))
            }
        }
    }

    async fn try_handle_wire(&self, wire: &[u8], now: &str) -> Result<Vec<u8>, WireError> {
        // Parse once; route, signature verification, envelope opening and
        // delivery replay handling all reuse this parsed envelope.
        let request_envelope = parse_envelope(wire)
            .map_err(|code| WireError::plain(code, format!("invalid envelope: {code:?}")))?;
        if request_envelope.recipient.org_id != self.org_id {
            return Err(WireError::plain(
                ErrorCode::EnvNetworkMismatch,
                format!(
                    "envelope targets `{}` instead of `{}`",
                    request_envelope.recipient.org_id, self.org_id
                ),
            ));
        }
        let sender_org_id = request_envelope.sender.org_id.clone();
        let (peer, peer_org_key, peer_human_key, peer_instance_key, peer_encryption_public) = {
            let cached = self.cached_peer(&sender_org_id).map_err(|err| {
                WireError::plain(ErrorCode::IdOwnershipChainInvalid, err.to_string())
            })?;
            (
                cached.bundle,
                cached.org_key,
                cached.human_key,
                cached.instance_key,
                cached.encryption_public,
            )
        };
        let rejection = |code: ErrorCode| WireError {
            code,
            message: format!("request rejected: {code:?}"),
            reply: Some(Box::new(ReplyContext {
                peer: peer.clone(),
                request_envelope: request_envelope.clone(),
            })),
        };
        let verified = verify_envelope(request_envelope.clone(), &peer_instance_key, now)
            .map_err(rejection)?;
        let plaintext = open_envelope(&verified, self.state.encryption_private.as_slice())
            .map_err(rejection)?;

        let ticket = match self
            .delivery_cache
            .lock()
            .expect("delivery cache lock")
            .begin_preverified(wire, &verified, &plaintext, now)
        {
            Ok(DeliveryLookup::Cached(receipt)) => return Ok(receipt.result.into_bytes()),
            Ok(DeliveryLookup::Fresh(ticket)) => ticket,
            Err(code) => {
                return Err(WireError {
                    code,
                    message: format!("request rejected: {code:?}"),
                    reply: Some(Box::new(ReplyContext {
                        peer,
                        request_envelope,
                    })),
                })
            }
        };

        let guard = DeliveryInflightGuard::new(&self.delivery_cache, &ticket);
        let challenge = match RevocationChallenge::new(format!(
            "serve-{:016x}{:016x}",
            rand08::random::<u64>(),
            rand08::random::<u64>()
        )) {
            Ok(challenge) => challenge,
            Err(code) => {
                guard.abort(ticket);
                return Err(rejection(code));
            }
        };
        let executed = execute_remote_request(
            &self.dir,
            &self.peers,
            &self.gateway,
            &self.state,
            &peer,
            peer_org_key,
            peer_human_key,
            &peer_instance_key,
            &peer_encryption_public,
            wire,
            verified.envelope(),
            &plaintext,
            now,
            &self.revocation,
            &self.revocation_guard,
            &self.pending_revocation_challenges,
            &challenge,
            &self.surface_executors,
            &self.attestation_keys,
            self.remote_data_scope.as_deref(),
            &self.kill_switch,
            &self.approval_gate,
        )
        .await;
        match executed {
            Ok(WireRequestOutcome::Completed(result)) => {
                let persisted = guard.finish(ticket, &result);
                if let Err(code) = persisted {
                    return Err(WireError {
                        code,
                        message: format!("request rejected: {code:?}"),
                        reply: Some(Box::new(ReplyContext {
                            peer,
                            request_envelope,
                        })),
                    });
                }
                Ok(result.into_bytes())
            }
            Ok(WireRequestOutcome::Challenge(challenge_wire)) => {
                guard.abort(ticket);
                Ok(challenge_wire)
            }
            Err(code) => {
                guard.abort(ticket);
                let message = if code == ErrorCode::PolicyRiskEscalationDenied {
                    "refusing non-A-class operation: L0 only executes A-class `resource.read`; B/C operations require the L1 dual-human approval path".to_string()
                } else {
                    format!("request rejected: {code:?}")
                };
                Err(WireError {
                    code,
                    message,
                    reply: Some(Box::new(ReplyContext {
                        peer,
                        request_envelope,
                    })),
                })
            }
        }
    }
}

fn load_cached_peer(
    dir: &Path,
    peers: &RwLock<BTreeMap<String, CachedPeer>>,
    org_id: &str,
) -> L0Result<CachedPeer> {
    let path = peer_path(dir, org_id);
    if !path.exists() {
        peers.write().expect("peer cache lock").remove(org_id);
        return Err(L0Error::State(format!(
            "unknown peer `{org_id}`; import its peer bundle with `peer import --file <path>` first"
        )));
    }
    let modified = fs::metadata(&path)
        .ok()
        .and_then(|meta| meta.modified().ok());
    if let Some(current_modified) = modified {
        let cache = peers.read().expect("peer cache lock");
        if let Some(cached) = cache.get(org_id) {
            if cached.modified == Some(current_modified) {
                return Ok(cached.clone());
            }
        }
    }
    let bundle = match load_peer_by_org(dir, org_id) {
        Ok(bundle) => bundle,
        Err(error) => {
            peers.write().expect("peer cache lock").remove(org_id);
            return Err(error);
        }
    };
    let (org_key, human_key, instance_key, encryption_public) = verify_peer_bundle(&bundle)?;
    let entry = CachedPeer {
        modified,
        bundle,
        org_key,
        human_key,
        instance_key,
        encryption_public,
    };
    peers
        .write()
        .expect("peer cache lock")
        .insert(org_id.to_string(), entry.clone());
    Ok(entry)
}

enum PayloadExecution {
    Completed(Box<(TaskReceipt, Value)>),
    Challenge(RevocationChallengePrompt),
}

enum WireRequestOutcome {
    Completed(String),
    Challenge(Vec<u8>),
}

struct InBandHybridOracle<'a> {
    router: &'a RevocationOracleRouter,
    caller_org_id: &'a str,
    caller_proof: RevocationProof,
}

#[async_trait]
impl OnlineRevocationOracle for InBandHybridOracle<'_> {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        if issuer_org_id == self.caller_org_id
            && subject_type == RevocationSubjectType::Principal
            && subject_id == self.caller_proof.subject_id
        {
            return Ok(self.caller_proof.clone());
        }
        self.router
            .query_revocation_proof(issuer_org_id, subject_id, subject_type, challenge)
            .await
    }

    fn record_verified_proof(&self, proof: &RevocationProof) {
        if proof.issuer_org_id != self.caller_org_id {
            self.router.record_verified_proof(proof);
        }
    }

    fn record_verification_failure(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) {
        if issuer_org_id != self.caller_org_id {
            self.router.record_verification_failure(
                issuer_org_id,
                subject_id,
                subject_type,
                challenge,
            );
        }
    }
}

fn validate_inband_proof_metadata(
    proof: &RevocationProof,
    expected_caller_org: &str,
    expected_principal_id: &str,
    now_dt: OffsetDateTime,
) -> Result<(), ErrorCode> {
    if proof.record_type != "RevocationProof"
        || proof.issuer_org_id != expected_caller_org
        || proof.subject_id != expected_principal_id
        || proof.subject_type != RevocationSubjectType::Principal
        || proof.nonce.trim().is_empty()
    {
        return Err(ErrorCode::IdRevocationStateStale);
    }
    let as_of_dt = OffsetDateTime::parse(&proof.as_of, &Rfc3339)
        .map_err(|_| ErrorCode::IdRevocationStateStale)?;
    let expires_at_dt = OffsetDateTime::parse(&proof.expires_at, &Rfc3339)
        .map_err(|_| ErrorCode::IdRevocationStateStale)?;
    if expires_at_dt <= now_dt || expires_at_dt <= as_of_dt {
        return Err(ErrorCode::IdRevocationStateStale);
    }
    let remaining = expires_at_dt - now_dt;
    let total_span = expires_at_dt - as_of_dt;
    if remaining > time::Duration::seconds(MAX_INBAND_PROOF_TTL_SECS)
        || total_span
            > time::Duration::seconds(MAX_INBAND_PROOF_TTL_SECS + MAX_INBAND_PROOF_CLOCK_SKEW_SECS)
    {
        return Err(ErrorCode::IdRevocationStateStale);
    }
    Ok(())
}

fn validate_fresh_caller_lease(
    fresh: &InstanceLease,
    peer: &PeerBundle,
    pinned_instance_key: &VerifyingKey,
    now: &str,
) -> Result<(), ErrorCode> {
    if fresh.record_type != "InstanceLease"
        || fresh.harness_id != peer.harness_id
        || fresh.instance_id != peer.instance_id
        || fresh.lease_epoch == 0
    {
        return Err(ErrorCode::IdInstanceLeaseExpired);
    }
    let lease_key =
        verifying_key(&fresh.instance_public_key).map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    if lease_key != *pinned_instance_key {
        return Err(ErrorCode::IdInstanceLeaseExpired);
    }
    let now_ts =
        OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    let issued_ts = OffsetDateTime::parse(&fresh.issued_at, &Rfc3339)
        .map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    let expires_ts = OffsetDateTime::parse(&fresh.expires_at, &Rfc3339)
        .map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    if expires_ts <= issued_ts || now_ts < issued_ts || now_ts >= expires_ts {
        return Err(ErrorCode::IdInstanceLeaseExpired);
    }
    verify_record(
        fresh,
        &fresh.harness_signature,
        &["harness_signature"],
        pinned_instance_key,
    )
    .map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    Ok(())
}

fn refresh_peer_lease_if_newer(
    dir: &Path,
    peers_cache: &RwLock<BTreeMap<String, CachedPeer>>,
    org_id: &str,
    fresh_lease: &InstanceLease,
) {
    let Ok(fresh_exp) = OffsetDateTime::parse(&fresh_lease.expires_at, &Rfc3339) else {
        return;
    };
    let path = peer_path(dir, org_id);
    if !path.exists() {
        return;
    }
    let Ok(mut disk_bundle) = load_peer_by_org(dir, org_id) else {
        return;
    };
    if let Ok(current_exp) = OffsetDateTime::parse(&disk_bundle.lease.expires_at, &Rfc3339) {
        if fresh_exp <= current_exp {
            return;
        }
    }
    disk_bundle.lease = fresh_lease.clone();
    if verify_peer_bundle(&disk_bundle).is_err() {
        return;
    }
    if write_json_atomic(&path, &disk_bundle).is_err() {
        return;
    }
    let modified = fs::metadata(&path)
        .ok()
        .and_then(|meta| meta.modified().ok());
    if let Ok(mut cache) = peers_cache.write() {
        if let Some(entry) = cache.get_mut(org_id) {
            entry.bundle.lease = fresh_lease.clone();
            entry.modified = modified;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_request(
    dir: &Path,
    peers_cache: &RwLock<BTreeMap<String, CachedPeer>>,
    gateway: &Mutex<LightweightGateway>,
    state: &LoadedState,
    peer: &PeerBundle,
    peer_org_key: VerifyingKey,
    peer_human_key: VerifyingKey,
    peer_instance_key: &VerifyingKey,
    peer_encryption_public: &[u8],
    wire: &[u8],
    verified_envelope: &Envelope,
    plaintext: &[u8],
    now: &str,
    revocation: &RevocationOracleRouter,
    revocation_guard: &Mutex<PrecommitRevocationGuard>,
    pending_revocation_challenges: &Mutex<PendingRevocationChallengeTable>,
    challenge: &RevocationChallenge,
    surface_executors: &RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    attestation_keys: &BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<&str>,
    kill_switch: &AtomicBool,
    approval_gate: &RwLock<Option<Arc<HumanApprovalGate>>>,
) -> Result<WireRequestOutcome, ErrorCode> {
    let payload: RemoteRequestPayload = match serde_json::from_slice(plaintext) {
        Ok(payload) => payload,
        Err(_) => {
            if let Ok(legacy) = serde_json::from_slice::<DecisionRequest>(plaintext) {
                if legacy.operation != Action::Read {
                    return Err(ErrorCode::PolicyRiskEscalationDenied);
                }
            }
            return Err(ErrorCode::EnvPayloadInvalid);
        }
    };
    match execute_remote_payload_core(
        dir,
        peers_cache,
        gateway,
        state,
        peer,
        peer_org_key,
        peer_human_key,
        peer_instance_key,
        wire,
        verified_envelope,
        plaintext,
        payload,
        now,
        revocation,
        revocation_guard,
        pending_revocation_challenges,
        challenge,
        surface_executors,
        attestation_keys,
        remote_data_scope,
        kill_switch,
        approval_gate,
    )
    .await?
    {
        PayloadExecution::Completed(completed) => {
            let (receipt, result) = *completed;
            let payload_bytes = serde_json::to_vec(&json!({
                "receipt": receipt,
                "result": result,
            }))
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
            let response_wire = seal_response_envelope(
                state,
                peer,
                verified_envelope,
                "task.result",
                &payload_bytes,
                peer_encryption_public,
                now,
            )?;
            let text =
                String::from_utf8(response_wire).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
            Ok(WireRequestOutcome::Completed(text))
        }
        PayloadExecution::Challenge(prompt) => {
            let payload_bytes =
                serde_json::to_vec(&prompt).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
            let response_wire = seal_response_envelope(
                state,
                peer,
                verified_envelope,
                "revocation_challenge",
                &payload_bytes,
                peer_encryption_public,
                now,
            )?;
            Ok(WireRequestOutcome::Challenge(response_wire))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_payload_core(
    dir: &Path,
    peers_cache: &RwLock<BTreeMap<String, CachedPeer>>,
    gateway: &Mutex<LightweightGateway>,
    state: &LoadedState,
    peer: &PeerBundle,
    peer_org_key: VerifyingKey,
    peer_human_key: VerifyingKey,
    peer_instance_key: &VerifyingKey,
    wire: &[u8],
    verified_envelope: &Envelope,
    plaintext: &[u8],
    payload: RemoteRequestPayload,
    now: &str,
    revocation: &RevocationOracleRouter,
    revocation_guard: &Mutex<PrecommitRevocationGuard>,
    pending_revocation_challenges: &Mutex<PendingRevocationChallengeTable>,
    challenge: &RevocationChallenge,
    surface_executors: &RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    attestation_keys: &BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<&str>,
    kill_switch: &AtomicBool,
    approval_gate: &RwLock<Option<Arc<HumanApprovalGate>>>,
) -> Result<PayloadExecution, ErrorCode> {
    if payload.extension != CALLER_GRANT_EXTENSION {
        return Err(ErrorCode::EnvPayloadInvalid);
    }
    let request = payload.request;
    let capability_grant = payload.capability_grant;
    if request.operation != Action::Read {
        return Err(ErrorCode::PolicyRiskEscalationDenied);
    }

    let card = state
        .cards
        .iter()
        .find(|card| {
            card.resource == request.resource
                && card.risk_class == RiskClass::A
                && card.side_effect == SideEffect::None
                && !card.requires_human_approval
                && card.actions.contains(&Action::Read)
        })
        .ok_or(ErrorCode::PolicyRiskEscalationDenied)?;
    verify_record(
        card,
        &card.card_signature,
        &["card_signature"],
        &state.org_key.verifying_key(),
    )?;

    let mut constraints =
        default_a_constraints(&card.resource).map_err(|_| ErrorCode::PolicyDenied)?;
    if let Some(scope) = remote_data_scope {
        constraints.data_scope = scope.to_string();
    }
    let digest_input = OperationDigestInput {
        digest_domain: DIGEST_DOMAIN.into(),
        normalization_version: "postgres-ledger/v1.0.0".into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        trace_id: request.trace_id.clone(),
        task_id: request.task_id.clone(),
        caller: request.requester.clone(),
        resource_org_id: state.config.org_id.clone(),
        executor: state.endpoint(),
        resource: card.resource.clone(),
        operation: Action::Read,
        parameters: request.parameters.clone(),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        normalized_constraints: constraints.clone(),
        compensation_plan: None,
    };
    let digest =
        operation_digest(&digest_input).map_err(|_| ErrorCode::PolicyDigestInputInvalid)?;

    let grant_id = verified_envelope
        .capability_id
        .clone()
        .ok_or(ErrorCode::CapNotFound)?;
    let expected_issuer = EndpointRef {
        org_id: peer.org_id.clone(),
        harness_id: peer.harness_id.clone(),
        instance_id: peer.instance_id.clone(),
    };
    if capability_grant.capability_id != grant_id
        || capability_grant.record_type != "CapabilityGrant"
        || capability_grant.spec_version != SPEC_VERSION
        || capability_grant.network_id != state.config.network_id
        || capability_grant.constitution_hash != state.config.constitution_hash
        || capability_grant.issuer != expected_issuer
        || capability_grant.audience != state.endpoint()
        || capability_grant.subject != request.requester
        || capability_grant.resource != card.resource
        || capability_grant.operation != Action::Read
        || capability_grant.risk_class != RiskClass::A
        || capability_grant.side_effect != SideEffect::None
        || serde_json::to_value(&capability_grant.constraints).ok()
            != serde_json::to_value(&constraints).ok()
        || capability_grant.task_id != request.task_id
        || capability_grant.trace_budget_hash != request.trace_budget.budget_hash
        || capability_grant.operation_digest != digest
        || !capability_grant.approval_refs.is_empty()
        || capability_grant.dual_control_group_id.is_some()
        || capability_grant.execution_fence.is_some()
        || !capability_grant.revocation_proofs.is_empty()
        || capability_grant.single_use
        || capability_grant.parent_capability_id.is_some()
        || capability_grant.revocation_epochs.caller_org.org_id != peer.org_id
        || capability_grant.revocation_epochs.caller_org.epoch == 0
        || capability_grant.revocation_epochs.resource_org.org_id != state.config.org_id
        || capability_grant.revocation_epochs.resource_org.epoch == 0
    {
        return Err(ErrorCode::CapInvalidSignature);
    }

    let mut resource_policy = SignedResourcePolicy {
        org_id: state.config.org_id.clone(),
        policy_hash: "sha256:l0-policy".into(),
        allowed_callbacks: vec![],
        signature: empty_signature(&state.config.org_key_id),
    };
    resource_policy.signature = sign_excluding(
        &resource_policy,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )
    .map_err(|_| ErrorCode::EnvInvalidSignature)?;

    let mut keyring = state.keyring();
    keyring.insert_org_key(&peer.org_id, &peer.org_key_id, peer_org_key);
    keyring.insert_human_key(&peer.principal_id, &peer.org_id, peer_human_key);
    for (verified_by, keys) in attestation_keys {
        for (key_id, key) in keys {
            keyring.insert_attestation_key(verified_by, key_id, *key);
        }
    }

    let fresh_caller_lease = payload.caller_instance_lease.as_ref();
    let active_lease = match fresh_caller_lease {
        Some(fresh) => {
            validate_fresh_caller_lease(fresh, peer, peer_instance_key, now)?;
            fresh
        }
        None => &peer.lease,
    };

    let execution = LightweightExecution {
        wire,
        preverified: Some(VerifiedRequest {
            envelope: verified_envelope,
            plaintext,
            request: Some(&request),
        }),
        sender_verifying_key: peer_instance_key,
        recipient_private_key: state.encryption_private.as_slice(),
        keyring: &keyring,
        ownership: OwnershipContext {
            principal: &peer.principal,
            harness: &peer.harness,
            lease: active_lease,
        },
        resource_signing_key: &state.org_key,
        resource_key_id: &state.config.org_key_id,
        actor: request.requester.clone(),
        grant: &capability_grant,
        digest_input: &digest_input,
        parent: None,
        resource_policy: &resource_policy,
        now,
        proof_provenance: payload.proof_provenance.as_ref(),
    };

    // Release `gateway` and `revocation_guard` locks before awaiting remote
    // HTTP(S) oracle network I/O so concurrent requests run in parallel.
    let prepared = gateway
        .lock()
        .map_err(|_| ErrorCode::PolicyDenied)?
        .prepare_local(&execution)?;
    if let Some(fresh) = fresh_caller_lease {
        refresh_peer_lease_if_newer(dir, peers_cache, &peer.org_id, fresh);
    }
    if kill_switch.load(Ordering::SeqCst) {
        return Err(ErrorCode::PolicyDenied);
    }
    let has_external_caller_oracle = revocation.has_route_for(&peer.org_id);
    if has_external_caller_oracle || !revocation.is_inband_caller_proof_enabled() {
        // Explicit external oracle (per-org or default) or non-local-oracle mode:
        // strictly use the configured RevocationOracleRouter and never accept
        // in-band caller proofs as an override/bypass.
        authorize_concurrent(
            revocation_guard,
            &capability_grant,
            revocation,
            challenge,
            now,
            &keyring,
        )
        .await?;
    } else {
        // `--with-local-oracle` enabled, peer pinned locally, and no external
        // oracle configured for `peer.org_id`: run 1-RTT challenge-response
        // in-band revocation proof for caller Principal while keeping
        // resource_org Organization & Capability checks on the local ReferenceOracle.
        if !peer_path(dir, &peer.org_id).exists() {
            if let Ok(mut pending) = pending_revocation_challenges.lock() {
                pending.remove_peer(&peer.org_id);
            }
            return Err(ErrorCode::IdOwnershipChainInvalid);
        }
        let now_dt =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let Some(caller_proof) = payload.caller_revocation_proof else {
            let (challenge_str, expires_at) = pending_revocation_challenges
                .lock()
                .map_err(|_| ErrorCode::IdRevocationStateStale)?
                .issue(&peer.org_id, &capability_grant.subject.principal_id, now_dt)?;
            return Ok(PayloadExecution::Challenge(RevocationChallengePrompt {
                challenge: challenge_str,
                issuer_org_id: peer.org_id.clone(),
                subject_id: capability_grant.subject.principal_id.clone(),
                subject_type: RevocationSubjectType::Principal,
                expires_at,
            }));
        };
        pending_revocation_challenges
            .lock()
            .map_err(|_| ErrorCode::IdRevocationStateStale)?
            .consume(
                &caller_proof.nonce,
                &peer.org_id,
                &capability_grant.subject.principal_id,
                now_dt,
            )?;
        validate_inband_proof_metadata(
            &caller_proof,
            &peer.org_id,
            &capability_grant.subject.principal_id,
            now_dt,
        )?;
        let inband_challenge = RevocationChallenge::new(caller_proof.nonce.clone())?;
        let hybrid_oracle = InBandHybridOracle {
            router: revocation,
            caller_org_id: &peer.org_id,
            caller_proof,
        };
        authorize_concurrent(
            revocation_guard,
            &capability_grant,
            &hybrid_oracle,
            &inband_challenge,
            now,
            &keyring,
        )
        .await?;
    }
    let response_capability = card.card_id.clone();
    let response_resource = request.resource.clone();
    let requested_op = match request.parameters.get("op") {
        None => None,
        Some(Value::String(op)) => Some(op.as_str()),
        Some(_) => return Err(ErrorCode::PolicyDenied),
    };
    let caller_circle = load_peer_metadata(dir, &peer.org_id).circle;
    let mut executor_request = SurfaceExecutionRequest {
        capability_id: &response_capability,
        resource: &response_resource,
        operation: "resource.read",
        parameters: &request.parameters,
        caller: Some(SurfaceCallerContext {
            org_id: &peer.org_id,
            principal_id: &peer.principal_id,
            harness_id: &peer.harness_id,
            instance_id: &peer.instance_id,
            task_id: &request.task_id,
            trace_id: &request.trace_id,
            circle: Some(caller_circle),
        }),
    };
    let executor_snapshot = surface_executors
        .read()
        .map_err(|_| ErrorCode::PolicyDenied)?
        .clone();
    let req_bytes = plaintext.len() as u64;
    let mut reclaim_guest_after_call = false;
    let mut acl_consumed = false;

    let surface_result = if requested_op == Some("surfaces.discover") {
        let projection = build_acl_filtered_discovery_projection(dir, &peer.org_id, now);
        Some(json!({
            "status": "ok",
            "capability": response_capability,
            "operation": "resource.read",
            "resource": response_resource,
            "data": projection,
        }))
    } else if let Some(executor) = executor_snapshot
        .iter()
        .find(|executor| executor.supports_request(&request.parameters))
    {
        let mut allowed_multi_root_aliases: Option<BTreeSet<String>> = None;
        let acl_target = if executor.kind() == SurfaceKind::ReadOnlyData {
            let root_aliases = executor.data_root_aliases();
            if let Some(resolved_alias) = executor.resolve_data_acl_target(&request.parameters) {
                Some((StandardSurfaceKind::Data, resolved_alias))
            } else if root_aliases.len() > 1 {
                // Multi-root `list "."`: authorize if caller can access >=1 mounted root,
                // and filter the returned `entries` to only caller-authorized root aliases.
                let meta = load_peer_metadata(dir, &peer.org_id);
                if meta.circle == TrustCircle::SelfDevice {
                    Some((StandardSurfaceKind::Data, "data".into()))
                } else {
                    let allowed: BTreeSet<String> = root_aliases
                        .into_iter()
                        .filter(|alias| {
                            peer_can_discover_surface(
                                dir,
                                &peer.org_id,
                                StandardSurfaceKind::Data,
                                alias,
                                now,
                            )
                        })
                        .collect();
                    let first_allowed = allowed
                        .iter()
                        .next()
                        .cloned()
                        .ok_or(ErrorCode::PolicyDenied)?;
                    allowed_multi_root_aliases = Some(allowed);
                    Some((StandardSurfaceKind::Data, first_allowed))
                }
            } else {
                extract_surface_acl_target(executor.kind(), &request.parameters)
            }
        } else {
            extract_surface_acl_target(executor.kind(), &request.parameters)
        };

        let mut peer_decision = None;
        if let Some((std_kind, surface_id)) = acl_target {
            let decision = authorize_and_consume_peer_acl(
                dir,
                &peer.org_id,
                std_kind,
                &surface_id,
                req_bytes,
                now,
            )?;
            if let Some(ref mut caller) = executor_request.caller {
                caller.circle = Some(decision.circle);
            }
            reclaim_guest_after_call = decision.guest_reclaim_after_call;
            acl_consumed = true;
            peer_decision = Some((decision, std_kind, surface_id));
        }

        // Enforce PeerApprovalMode (AlwaysAsk / AutoReadOnly) for friend/guest peers
        // across all surfaces (ControlledAgent enforces its own gate inside guardrails.rs).
        let exec_outcome: Result<Value, ErrorCode> = async {
            if let Some((decision, std_kind, surface_id)) = peer_decision {
                if decision.circle != TrustCircle::SelfDevice
                    && executor.kind() != SurfaceKind::ControlledAgent
                {
                    let is_read_only_op = match executor.kind() {
                        SurfaceKind::ReadOnlyData => true,
                        SurfaceKind::StorageDrop => requested_op == Some("drop.stat"),
                        SurfaceKind::AsyncJobs => requested_op == Some("job.status"),
                        _ => false,
                    };
                    let needs_approval = match decision.approval_mode {
                        PeerApprovalMode::AlwaysAsk => true,
                        PeerApprovalMode::AutoReadOnly => !is_read_only_op,
                        PeerApprovalMode::BoundedBudget => false,
                    };
                    if needs_approval {
                        let gate = approval_gate
                            .read()
                            .map_err(|_| ErrorCode::PolicyDenied)?
                            .clone()
                            .ok_or(ErrorCode::PolicyDenied)?;
                        let mut summary_params = BTreeMap::new();
                        summary_params.insert(
                            "surface_kind".into(),
                            Value::String(std_kind.as_str().into()),
                        );
                        summary_params
                            .insert("surface_id".into(), Value::String(surface_id.clone()));
                        summary_params.insert(
                            "caller_circle".into(),
                            Value::String(decision.circle.as_str().into()),
                        );
                        if let Some(op_name) = requested_op {
                            summary_params.insert("op".into(), Value::String(op_name.into()));
                        }
                        let synthetic_job = ComputeJobSpec {
                            id: format!("{}:{}", std_kind.as_str(), surface_id),
                            executable: PathBuf::from(std_kind.as_str()),
                            args_template: Vec::new(),
                            workdir: dir.to_path_buf(),
                            device: ComputeDevice::Cpu,
                            device_label: Some(format!(
                                "{}:{surface_id}",
                                decision.circle.as_str()
                            )),
                            approval_policy: ComputeApprovalPolicy::RequireApproval,
                            params: Vec::new(),
                            env: BTreeMap::new(),
                            timeout_ms: 60_000,
                            max_output_bytes: 1_048_576,
                            description: Some(format!(
                                "Remote {} call to {} ({})",
                                decision.circle.as_str(),
                                std_kind.as_str(),
                                surface_id
                            )),
                        };
                        gate.authorize_job(
                            Some(&executor_request),
                            &synthetic_job,
                            &summary_params,
                        )
                        .await?;
                    }
                }
            }
            let mut data = executor.execute_surface(&executor_request).await?;
            if let Some(allowed_aliases) = allowed_multi_root_aliases {
                if let Some(entries) = data.get_mut("entries").and_then(Value::as_array_mut) {
                    entries.retain(|entry| {
                        entry
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| allowed_aliases.contains(name))
                    });
                }
            }
            Ok(data)
        }
        .await;

        let data = match exec_outcome {
            Ok(d) => d,
            Err(code) => {
                // Ensure exhausted single-use guest peers are reclaimed even when execution fails.
                if acl_consumed && reclaim_guest_after_call {
                    finalize_peer_acl_usage(dir, &peer.org_id, 0, true);
                }
                return Err(code);
            }
        };
        Some(json!({
            "status": "ok",
            "capability": response_capability,
            "operation": "resource.read",
            "resource": response_resource,
            "data": data,
        }))
    } else if requested_op.is_some() {
        return Err(ErrorCode::PolicyDenied);
    } else {
        let meta = load_peer_metadata(dir, &peer.org_id);
        if meta.circle != TrustCircle::SelfDevice {
            let decision = authorize_and_consume_peer_acl(
                dir,
                &peer.org_id,
                StandardSurfaceKind::Data,
                "data",
                req_bytes,
                now,
            )?;
            reclaim_guest_after_call = decision.guest_reclaim_after_call;
            acl_consumed = true;
            if decision.approval_mode == PeerApprovalMode::AlwaysAsk {
                let gate = approval_gate
                    .read()
                    .map_err(|_| ErrorCode::PolicyDenied)?
                    .clone();
                let Some(gate) = gate else {
                    if reclaim_guest_after_call {
                        finalize_peer_acl_usage(dir, &peer.org_id, 0, true);
                    }
                    return Err(ErrorCode::PolicyDenied);
                };
                let mut summary_params = BTreeMap::new();
                summary_params.insert("surface_kind".into(), Value::String("data".into()));
                summary_params.insert(
                    "caller_circle".into(),
                    Value::String(decision.circle.as_str().into()),
                );
                let synthetic_job = ComputeJobSpec {
                    id: "data:resource.read".into(),
                    executable: PathBuf::from("data"),
                    args_template: Vec::new(),
                    workdir: dir.to_path_buf(),
                    device: ComputeDevice::Cpu,
                    device_label: Some(format!("{}:data", decision.circle.as_str())),
                    approval_policy: ComputeApprovalPolicy::RequireApproval,
                    params: Vec::new(),
                    env: BTreeMap::new(),
                    timeout_ms: 60_000,
                    max_output_bytes: 1_048_576,
                    description: Some("Remote resource.read approval".into()),
                };
                if let Err(code) = gate
                    .authorize_job(Some(&executor_request), &synthetic_job, &summary_params)
                    .await
                {
                    if reclaim_guest_after_call {
                        finalize_peer_acl_usage(dir, &peer.org_id, 0, true);
                    }
                    return Err(code);
                }
            }
        }
        None
    };
    let outcome = {
        if kill_switch.load(Ordering::SeqCst) {
            return Err(ErrorCode::PolicyDenied);
        }
        let mut guard = gateway.lock().map_err(|_| ErrorCode::PolicyDenied)?;
        if let Ok(Some((disk_hash, disk_seq))) = audit_resume(dir) {
            guard.resume_audit_chain(Some(disk_hash), disk_seq);
        }
        let surface_result = surface_result.clone();
        let outcome = guard.commit_prepared(&execution, prepared, move |parameters| {
            if let Some(result) = surface_result.clone() {
                return Ok(result);
            }
            Ok(json!({
                "status": "ok",
                "capability": response_capability,
                "operation": "resource.read",
                "resource": response_resource,
                "parameters": parameters,
            }))
        })?;
        let receipt_bytes =
            serde_json::to_vec(&outcome.receipt).map_err(|_| ErrorCode::AuditWriteFailed)?;
        append_line(&receipts_path(dir), &receipt_bytes)
            .map_err(|_| ErrorCode::AuditWriteFailed)?;
        for event in &outcome.audit_events {
            append_audit_event(dir, event).map_err(|_| ErrorCode::AuditWriteFailed)?;
        }
        outcome
    };
    if acl_consumed {
        let resp_bytes = serde_json::to_vec(&outcome.result)
            .map(|b| b.len() as u64)
            .unwrap_or(0);
        finalize_peer_acl_usage(dir, &peer.org_id, resp_bytes, reclaim_guest_after_call);
    }

    Ok(PayloadExecution::Completed(Box::new((
        outcome.receipt,
        outcome.result,
    ))))
}

fn extract_surface_acl_target(
    kind: SurfaceKind,
    parameters: &Value,
) -> Option<(StandardSurfaceKind, String)> {
    match kind {
        SurfaceKind::ReadOnlyData => {
            let path = parameters
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(".")
                .trim();
            let first = path
                .trim_start_matches(['/', '\\'])
                .split(['/', '\\'])
                .next()
                .filter(|seg| !seg.is_empty() && *seg != ".");
            Some((
                StandardSurfaceKind::Data,
                first.unwrap_or("data").to_string(),
            ))
        }
        SurfaceKind::LocalAgent => {
            let agent = parameters
                .get("agent")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("default");
            Some((StandardSurfaceKind::ControlledAgent, agent.to_string()))
        }
        SurfaceKind::ControlledAgent => {
            let profile_id = parameters
                .get("profile_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            Some((StandardSurfaceKind::ControlledAgent, profile_id.to_string()))
        }
        SurfaceKind::Compute => {
            let job_id = parameters
                .get("job_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            Some((StandardSurfaceKind::Compute, job_id.to_string()))
        }
        SurfaceKind::Transfer => Some((StandardSurfaceKind::Transfer, "transfer".into())),
        SurfaceKind::StorageDrop => Some((StandardSurfaceKind::StorageDrop, "storage_drop".into())),
        SurfaceKind::AsyncJobs | SurfaceKind::Custom(_) => None,
    }
}

/// Project only the local surfaces authorized for `caller_org_id` under its
/// [`TrustCircle`] and [`PeerPolicy`].
pub fn build_acl_filtered_discovery_projection(
    dir: &Path,
    caller_org_id: &str,
    now: &str,
) -> Value {
    let mut visible_surfaces: Vec<Value> = Vec::new();
    if let Ok(Some(profile)) = load_node_profile(dir) {
        for root in &profile.surface_roots {
            let alias = root.file_name().and_then(|n| n.to_str()).unwrap_or("data");
            if peer_can_discover_surface(dir, caller_org_id, StandardSurfaceKind::Data, alias, now)
                || peer_can_discover_surface(
                    dir,
                    caller_org_id,
                    StandardSurfaceKind::Data,
                    "data",
                    now,
                )
            {
                visible_surfaces.push(json!({
                    "surface_kind": "data",
                    "surface_id": alias,
                }));
            }
        }
    }
    if let Ok(Some(agents_cfg)) = load_agent_surface_config(dir) {
        for agent_id in &agents_cfg.selected_agents {
            if peer_can_discover_surface(
                dir,
                caller_org_id,
                StandardSurfaceKind::ControlledAgent,
                agent_id,
                now,
            ) {
                visible_surfaces.push(json!({
                    "surface_kind": "controlled_agent",
                    "surface_id": agent_id,
                }));
            }
        }
    }
    if let Ok(ctrl_cfg) = load_controlled_agents_config(dir) {
        for prof in &ctrl_cfg.profiles {
            if peer_can_discover_surface(
                dir,
                caller_org_id,
                StandardSurfaceKind::ControlledAgent,
                &prof.id,
                now,
            ) {
                visible_surfaces.push(json!({
                    "surface_kind": "controlled_agent",
                    "surface_id": prof.id,
                    "allowed_domains": prof.allowed_domains,
                }));
            }
        }
    }
    if let Ok(Some(comp_cfg)) = load_compute_surface_config(dir) {
        for job in &comp_cfg.jobs {
            if peer_can_discover_surface(
                dir,
                caller_org_id,
                StandardSurfaceKind::Compute,
                &job.id,
                now,
            ) {
                visible_surfaces.push(json!({
                    "surface_kind": "compute",
                    "surface_id": job.id,
                }));
            }
        }
    }
    if load_transfer_config(dir)
        .map(|c| c.enabled)
        .unwrap_or(false)
        && peer_can_discover_surface(
            dir,
            caller_org_id,
            StandardSurfaceKind::Transfer,
            "transfer",
            now,
        )
    {
        visible_surfaces.push(json!({
            "surface_kind": "transfer",
            "surface_id": "transfer",
        }));
    }
    if load_storage_drop_config(dir)
        .map(|c| c.enabled)
        .unwrap_or(false)
        && peer_can_discover_surface(
            dir,
            caller_org_id,
            StandardSurfaceKind::StorageDrop,
            "storage_drop",
            now,
        )
    {
        visible_surfaces.push(json!({
            "surface_kind": "storage_drop",
            "surface_id": "storage_drop",
        }));
    }

    let meta = load_peer_metadata(dir, caller_org_id);
    json!({
        "caller_org_id": caller_org_id,
        "circle": meta.circle.as_str(),
        "surfaces": visible_surfaces,
    })
}

fn build_error_envelope(
    state: &LoadedState,
    peer: &PeerBundle,
    request_envelope: &Envelope,
    code: ErrorCode,
    message: &str,
    now: &str,
) -> Result<Vec<u8>, ErrorCode> {
    let (_, _, _, peer_encryption_public) =
        verify_peer_bundle(peer).map_err(|_| ErrorCode::IdOwnershipChainInvalid)?;
    let payload_bytes = serde_json::to_vec(&json!({
        "code": format!("{code:?}"),
        "message": message,
    }))
    .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    seal_response_envelope(
        state,
        peer,
        request_envelope,
        "task.error",
        &payload_bytes,
        &peer_encryption_public,
        now,
    )
}

fn seal_response_envelope(
    state: &LoadedState,
    peer: &PeerBundle,
    request_envelope: &Envelope,
    message_type: &str,
    plaintext: &[u8],
    peer_encryption_public: &[u8],
    now: &str,
) -> Result<Vec<u8>, ErrorCode> {
    let not_before = offset(now, -60).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let expires_at = offset(now, 300).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let deadline = offset(now, 240).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let unique = unique_suffix(now);
    let parent_hash = envelope_hash(request_envelope)?;

    let envelope = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: state.config.network_id.clone(),
        constitution_hash: state.config.constitution_hash.clone(),
        message_id: format!("resp-{unique}"),
        message_type: message_type.into(),
        trace_id: request_envelope.trace_id.clone(),
        causation_id: Some(request_envelope.message_id.clone()),
        parent_envelope_hash: Some(parent_hash),
        sender: state.identity(),
        recipient: EndpointRef {
            org_id: peer.org_id.clone(),
            harness_id: peer.harness_id.clone(),
            instance_id: peer.instance_id.clone(),
        },
        issued_at: not_before,
        expires_at,
        deadline,
        nonce: format!("resp-nonce-{unique}"),
        idempotency_key: format!("resp-idem-{unique}"),
        hop: Hop {
            remaining: request_envelope.hop.remaining.saturating_sub(1).max(1),
            path_hash: vec![],
        },
        capability_id: request_envelope.capability_id.clone(),
        payload: EncryptedPayload {
            media_type: String::new(),
            encryption: HpkeEncryption {
                algorithm: String::new(),
                suite: String::new(),
                recipient_key_id: format!("{}-encryption", peer.org_id),
                encapsulated_key: String::new(),
                aad_hash: String::new(),
            },
            ciphertext: String::new(),
            plaintext_hash: String::new(),
        },
        critical_extensions: vec![],
        signature: empty_signature(&state.config.instance_key_id),
    };
    let sealed = seal_and_sign_envelope(
        envelope,
        plaintext,
        peer_encryption_public,
        &state.instance_key,
        &state.config.instance_key_id,
    )?;
    encode_envelope(&sealed)
}

fn build_surface_executors(
    surface_config: Option<SurfaceConfig>,
    agent_surface: Option<AgentSurfaceRuntime>,
) -> L0Result<Vec<Arc<dyn SurfaceExecutor>>> {
    let mut executors: Vec<Arc<dyn SurfaceExecutor>> = Vec::new();
    if let Some(config) = surface_config {
        let runtime =
            SurfaceRuntime::new(&config).map_err(|error| L0Error::State(error.to_string()))?;
        executors.push(Arc::new(runtime));
    }
    if let Some(agent) = agent_surface {
        executors.push(Arc::new(agent));
    }
    Ok(executors)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyComputeExecutor;

    #[async_trait::async_trait]
    impl SurfaceExecutor for DummyComputeExecutor {
        fn kind(&self) -> SurfaceKind {
            SurfaceKind::Compute
        }

        fn supports_request(&self, parameters: &Value) -> bool {
            parameters.get("op").and_then(Value::as_str) == Some("compute")
        }

        async fn execute_surface(
            &self,
            request: &SurfaceExecutionRequest<'_>,
        ) -> Result<Value, ErrorCode> {
            Ok(json!({
                "operation": "compute",
                "capability": request.capability_id,
                "echo": request.parameters.get("task").cloned().unwrap_or(Value::Null),
            }))
        }
    }

    #[tokio::test]
    async fn pluggable_surface_executor_dispatches_custom_compute_kind() {
        let exec: Arc<dyn SurfaceExecutor> = Arc::new(DummyComputeExecutor);
        assert_eq!(exec.kind(), SurfaceKind::Compute);
        assert!(exec.descriptor_spec().is_none());
        assert!(exec.supports_request(&json!({"op": "compute", "task": "matmul"})));
        assert!(!exec.supports_request(&json!({"op": "read", "path": "a.txt"})));
        let req = SurfaceExecutionRequest {
            capability_id: "cap-gpu",
            resource: "a2a://gpu.local",
            operation: "resource.read",
            parameters: &json!({"op": "compute", "task": "matmul"}),
            caller: None,
        };
        let out = exec.execute_surface(&req).await.unwrap();
        assert_eq!(out["operation"], "compute");
        assert_eq!(out["echo"], "matmul");
    }

    #[test]
    fn server_session_table_per_peer_eviction_keeps_order_bounded() {
        use a2a_crypto::ed25519_generate_keypair;
        use a2a_transport::{SessionInitiator, SessionResponder};

        let (in_sig, in_ver) = ed25519_generate_keypair();
        let (re_sig, _) = ed25519_generate_keypair();
        let make_session = |idx: usize, peer_org: &str| {
            let initiator = SessionInitiator::new(peer_org);
            let responder = SessionResponder::new("org-b");
            let hello = initiator.hello(&in_sig).unwrap();
            let (_, cipher) = responder
                .accept(&re_sig, &hello, &in_ver, peer_org)
                .unwrap();
            let mut session_id = [0u8; a2a_transport::SESSION_ID_LEN];
            session_id[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            if peer_org != "org-a" {
                session_id[8] = 1;
            }
            Arc::new(ServerSession {
                session_id,
                peer_org_id: peer_org.to_string(),
                peer_org_key: in_ver,
                aad: session_record_aad(&session_id, peer_org, "org-b"),
                cipher: Mutex::new(cipher),
            })
        };

        let mut table = ServerSessionTable::default();
        let other = make_session(0, "org-other");
        let other_id = other.session_id;
        table.insert(other);

        for idx in 0..(MAX_SESSIONS_PER_PEER + 128) {
            table.insert(make_session(idx, "org-a"));
        }

        assert_eq!(table.len(), MAX_SESSIONS_PER_PEER + 1);
        assert_eq!(table.order.len(), MAX_SESSIONS_PER_PEER + 1);
        assert_eq!(table.by_peer["org-a"].len(), MAX_SESSIONS_PER_PEER);
        assert!(table.get(&other_id).is_some());

        // Single-peer table invariant: both `by_id` and `order` stay capped at MAX_SESSIONS_PER_PEER.
        let mut single_peer = ServerSessionTable::default();
        for idx in 0..(MAX_SESSIONS_PER_PEER + 64) {
            single_peer.insert(make_session(idx, "org-a"));
        }
        assert_eq!(single_peer.len(), MAX_SESSIONS_PER_PEER);
        assert_eq!(single_peer.order.len(), MAX_SESSIONS_PER_PEER);
    }

    #[tokio::test]
    async fn node_server_kill_switch_blocks_handle_wire_and_clears_sessions() {
        let dir = std::env::temp_dir().join(format!(
            "a2a-l0net-kill-test-{}-{}",
            std::process::id(),
            unique_suffix("2026-12-27T12:00:00Z")
        ));
        let server = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-kill");
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            crate::storage::l0::init(&dir, "org-k", "alice", "harness-k", "2026-12-27T12:00:00Z")
                .unwrap();

            NodeServer::load_with_revocation(
                &dir,
                "https://oracle.example.test:8443/revocation/query",
                OracleClientConfig::default(),
            )
            .unwrap()
        };

        assert!(!server.is_kill_switch_active());
        server.set_kill_switch(true);
        assert!(server.is_kill_switch_active());

        // Session handshake (`A2SH`) and record (`A2SR`) and plain envelopes fail closed.
        let hs_reply = server
            .handle_wire(SESSION_HANDSHAKE_MAGIC, "2026-12-27T12:00:01Z")
            .await;
        assert!(a2a_transport::decode_session_error(&hs_reply)
            .is_some_and(|(code, _)| code == "SERVICE_UNAVAILABLE"));

        let rec_reply = server
            .handle_wire(SESSION_RECORD_MAGIC, "2026-12-27T12:00:01Z")
            .await;
        assert!(a2a_transport::decode_session_error(&rec_reply)
            .is_some_and(|(code, _)| code == "SERVICE_UNAVAILABLE"));

        let plain_reply: Value =
            serde_json::from_slice(&server.handle_wire(b"{}", "2026-12-27T12:00:01Z").await)
                .unwrap();
        assert_eq!(plain_reply["error"], "PolicyDenied");

        // update_file_surface also rejects `state_dir` overlap.
        assert!(server
            .update_file_surface(Some(SurfaceConfig::new(
                dir.clone(),
                1024,
                Duration::from_millis(500),
                dir.join("nonexistent-worker"),
            )))
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_revocation_challenge_table_enforces_bounds_ttl_binding_and_atomic_consume() {
        let mut table = PendingRevocationChallengeTable::default();
        let t0 = OffsetDateTime::parse("2026-12-28T00:00:00Z", &Rfc3339).unwrap();

        // Global bound: 512 entries across multiple peers.
        let mut first_challenge = String::new();
        for idx in 0..(MAX_PENDING_REVOCATION_CHALLENGES + 16) {
            let org = format!("org-p{}", idx / 64);
            let (ch, _) = table.issue(&org, "alice", t0).unwrap();
            if idx == 0 {
                first_challenge = ch;
            }
        }
        assert_eq!(table.len(), MAX_PENDING_REVOCATION_CHALLENGES);
        assert_eq!(
            table.consume(&first_challenge, "org-p0", "alice", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );

        // Per-peer bound: 128 entries for one noisy peer without evicting others.
        let mut per_peer = PendingRevocationChallengeTable::default();
        let (other_ch, _) = per_peer.issue("org-other", "bob", t0).unwrap();
        for _ in 0..(MAX_PENDING_CHALLENGES_PER_PEER + 10) {
            per_peer.issue("org-noisy", "alice", t0).unwrap();
        }
        assert_eq!(per_peer.len(), MAX_PENDING_CHALLENGES_PER_PEER + 1);
        assert!(per_peer.consume(&other_ch, "org-other", "bob", t0).is_ok());

        // Atomic single-use + binding + TTL checks.
        let (ch, _) = per_peer.issue("org-a", "alice", t0).unwrap();
        assert_eq!(
            per_peer.consume(&ch, "org-b", "alice", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );
        assert_eq!(
            per_peer.consume(&ch, "org-a", "mallory", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );
        assert!(per_peer.consume(&ch, "org-a", "alice", t0).is_ok());
        // Replay rejected.
        assert_eq!(
            per_peer.consume(&ch, "org-a", "alice", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );

        // Expired after 30s TTL.
        let (exp_ch, _) = per_peer.issue("org-a", "alice", t0).unwrap();
        let t_expired = t0 + time::Duration::seconds(REVOCATION_CHALLENGE_TTL_SECS);
        assert_eq!(
            per_peer.consume(&exp_ch, "org-a", "alice", t_expired),
            Err(ErrorCode::IdRevocationStateStale)
        );

        // remove_peer & clear.
        let (c1, _) = per_peer.issue("org-a", "alice", t0).unwrap();
        let (c2, _) = per_peer.issue("org-c", "carol", t0).unwrap();
        assert_eq!(per_peer.remove_peer("org-a"), 1);
        assert_eq!(
            per_peer.consume(&c1, "org-a", "alice", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );
        assert_eq!(per_peer.clear(), 1);
        assert_eq!(
            per_peer.consume(&c2, "org-c", "carol", t0),
            Err(ErrorCode::IdRevocationStateStale)
        );
    }

    #[tokio::test]
    async fn inband_revocation_challenge_response_unit_and_redteam_matrix() {
        use crate::kernel::revocation::HttpRevocationOracle;
        use crate::storage::oracle::{OracleIssuer, ReferenceOracle, ReferenceOracleConfig};
        use a2a_crypto::ed25519_generate_keypair;

        let base = std::env::temp_dir().join(format!(
            "a2a-l0net-inband-test-{}-{}",
            std::process::id(),
            unique_suffix("2026-12-28T12:00:00Z")
        ));
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let now_dt = OffsetDateTime::now_utc();
        let now = now_dt.format(&Rfc3339).unwrap();

        let issuer_b = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-inband");
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&dir_a).unwrap();
            fs::create_dir_all(&dir_b).unwrap();
            crate::storage::l0::init(&dir_a, "org-a", "alice", "harness-a", &now).unwrap();
            crate::storage::l0::init(&dir_b, "org-b", "bob", "harness-b", &now).unwrap();
            let peer_a = export_peer(&dir_a, &now).unwrap();
            let peer_b = export_peer(&dir_b, &now).unwrap();
            import_peer(&dir_a, &peer_b).unwrap();
            import_peer(&dir_b, &peer_a).unwrap();
            OracleIssuer::from_state_dir(&dir_b).unwrap()
        };

        // Local oracle ONLY for org-b (resource_org); org-a has no external route.
        let local_oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: Some(crate::storage::l0::DEFAULT_NETWORK_ID.into()),
            issuers: vec![issuer_b],
            proof_ttl_seconds: 60,
            admin_token: None,
            allow_non_loopback: false,
        })
        .unwrap();
        let bound_oracle = local_oracle.bind("127.0.0.1:0").await.unwrap();
        let local_url = bound_oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = bound_oracle.run().await;
        });

        let local_client = HttpRevocationOracle::with_config(
            &local_url,
            crate::storage::l0::DEFAULT_NETWORK_ID,
            OracleClientConfig {
                allow_insecure_loopback: true,
                ..OracleClientConfig::default()
            },
        )
        .unwrap();
        let mut routes = BTreeMap::new();
        routes.insert("org-b".to_string(), local_client.clone());
        let mut inband_router = RevocationOracleRouter::from_parts(None, routes).unwrap();
        inband_router.set_inband_caller_proof_enabled(true);

        let (server, client_a) = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-inband");
            (
                NodeServer::load_with_router(&dir_b, inband_router, None, None).unwrap(),
                NodeClient::load(&dir_a).unwrap(),
            )
        };

        // Client rejects mismatched challenge prompt (wrong org or wrong subject_id).
        let wrong_org_prompt = RevocationChallengePrompt {
            challenge: "rc-test".into(),
            issuer_org_id: "org-evil".into(),
            subject_id: "alice".into(),
            subject_type: RevocationSubjectType::Principal,
            expires_at: offset(&now, 30).unwrap(),
        };
        assert!(client_a
            .sign_inband_revocation_proof(&wrong_org_prompt, &now, 1)
            .is_err());
        let wrong_sub_prompt = RevocationChallengePrompt {
            issuer_org_id: "org-a".into(),
            subject_id: "mallory".into(),
            ..wrong_org_prompt.clone()
        };
        assert!(client_a
            .sign_inband_revocation_proof(&wrong_sub_prompt, &now, 1)
            .is_err());
        let oversized_challenge_prompt = RevocationChallengePrompt {
            challenge: "x".repeat(MAX_INBAND_CHALLENGE_LEN + 1),
            issuer_org_id: "org-a".into(),
            subject_id: "alice".into(),
            ..wrong_org_prompt.clone()
        };
        assert!(client_a
            .sign_inband_revocation_proof(&oversized_challenge_prompt, &now, 1)
            .is_err());

        // 1. Happy path HPKE 1-RTT challenge-response.
        let req1 = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let resp1 = server.handle_wire(&req1.envelope_wire, &now).await;
        let prompt = match client_a
            .complete_remote_call_step(&req1, &resp1, &now)
            .unwrap()
        {
            RemoteCallOutcome::RevocationChallenge(p) => p,
            RemoteCallOutcome::Completed(_) => panic!("expected revocation challenge"),
        };
        assert_eq!(prompt.issuer_org_id, "org-a");
        assert_eq!(prompt.subject_id, "alice");
        assert_eq!(prompt.subject_type, RevocationSubjectType::Principal);

        let proof = client_a
            .sign_inband_revocation_proof(&prompt, &now, 1)
            .unwrap();
        let req2 = client_a
            .prepare_remote_call_with_options(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
                1,
                1,
                None,
                None,
                None,
                Some(proof.clone()),
            )
            .unwrap();
        let resp2 = server.handle_wire(&req2.envelope_wire, &now).await;
        let summary = client_a.complete_remote_call(&req2, &resp2, &now).unwrap();
        assert_eq!(summary.receipt.task_state, TaskState::Succeeded);

        // 1b. Cross-device clock skew (+10s caller ahead of server) still passes within <= 60s span.
        let skew_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let skew_resp = server.handle_wire(&skew_req.envelope_wire, &now).await;
        let skew_prompt = match client_a
            .complete_remote_call_step(&skew_req, &skew_resp, &now)
            .unwrap()
        {
            RemoteCallOutcome::RevocationChallenge(p) => p,
            RemoteCallOutcome::Completed(_) => panic!("expected revocation challenge"),
        };
        let caller_fast_now = offset(&now, 10).unwrap();
        let skew_proof = client_a
            .sign_inband_revocation_proof(&skew_prompt, &caller_fast_now, 1)
            .unwrap();
        let skew_retry = client_a
            .prepare_remote_call_with_options(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &caller_fast_now,
                1,
                1,
                None,
                None,
                None,
                Some(skew_proof),
            )
            .unwrap();
        let skew_retry_resp = server.handle_wire(&skew_retry.envelope_wire, &now).await;
        let skew_summary = client_a
            .complete_remote_call(&skew_retry, &skew_retry_resp, &caller_fast_now)
            .unwrap();
        assert_eq!(skew_summary.receipt.task_state, TaskState::Succeeded);

        // 2. Replay consumed challenge -> IdRevocationStateStale.
        let req_replay = client_a
            .prepare_remote_call_with_options(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
                1,
                1,
                None,
                None,
                None,
                Some(proof),
            )
            .unwrap();
        let resp_replay = server.handle_wire(&req_replay.envelope_wire, &now).await;
        let err_replay = client_a
            .complete_remote_call(&req_replay, &resp_replay, &now)
            .unwrap_err()
            .to_string();
        assert!(
            err_replay.contains("IdRevocationStateStale"),
            "{err_replay}"
        );

        // 3. Forged signature on valid fresh challenge -> rejected & challenge burned.
        let fresh_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let fresh_resp = server.handle_wire(&fresh_req.envelope_wire, &now).await;
        let fresh_prompt = match client_a
            .complete_remote_call_step(&fresh_req, &fresh_resp, &now)
            .unwrap()
        {
            RemoteCallOutcome::RevocationChallenge(p) => p,
            _ => panic!("expected challenge"),
        };
        let (rogue_key, _) = ed25519_generate_keypair();
        let mut forged = client_a
            .sign_inband_revocation_proof(&fresh_prompt, &now, 1)
            .unwrap();
        forged.signature =
            sign_excluding(&forged, &["signature"], &rogue_key, "org-a-root").unwrap();
        let req_forged = client_a
            .prepare_remote_call_with_options(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
                1,
                1,
                None,
                None,
                None,
                Some(forged),
            )
            .unwrap();
        let resp_forged = server.handle_wire(&req_forged.envelope_wire, &now).await;
        assert!(client_a
            .complete_remote_call(&req_forged, &resp_forged, &now)
            .is_err());

        // 4. Excessive TTL (> 60s) -> IdRevocationStateStale.
        let ttl_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let ttl_resp = server.handle_wire(&ttl_req.envelope_wire, &now).await;
        let ttl_prompt = match client_a
            .complete_remote_call_step(&ttl_req, &ttl_resp, &now)
            .unwrap()
        {
            RemoteCallOutcome::RevocationChallenge(p) => p,
            _ => panic!("expected challenge"),
        };
        let mut long_proof = client_a
            .sign_inband_revocation_proof(&ttl_prompt, &now, 1)
            .unwrap();
        long_proof.expires_at = offset(&now, 120).unwrap();
        long_proof.signature = sign_excluding(
            &long_proof,
            &["signature"],
            &client_a.org_signing_key(),
            "org-a-root",
        )
        .unwrap();
        let req_long = client_a
            .prepare_remote_call_with_options(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
                1,
                1,
                None,
                None,
                None,
                Some(long_proof),
            )
            .unwrap();
        let resp_long = server.handle_wire(&req_long.envelope_wire, &now).await;
        let err_long = client_a
            .complete_remote_call(&req_long, &resp_long, &now)
            .unwrap_err()
            .to_string();
        assert!(err_long.contains("IdRevocationStateStale"), "{err_long}");

        // 5. invalidate_peer and set_kill_switch(true) clear pending challenges immediately.
        let inv_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let _ = server.handle_wire(&inv_req.envelope_wire, &now).await;
        assert_eq!(server.pending_revocation_challenge_count(), 1);
        server.invalidate_peer("org-a");
        assert_eq!(server.pending_revocation_challenge_count(), 0);

        let ks_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                "{}",
                &now,
            )
            .unwrap();
        let _ = server.handle_wire(&ks_req.envelope_wire, &now).await;
        assert_eq!(server.pending_revocation_challenge_count(), 1);
        server.set_kill_switch(true);
        assert_eq!(server.pending_revocation_challenge_count(), 0);

        // 6. Without `inband_caller_proof_enabled`, unmapped org-a fails closed with IdRevocationStateStale.
        let mut strict_routes = BTreeMap::new();
        strict_routes.insert("org-b".to_string(), local_client);
        let strict_router = RevocationOracleRouter::from_parts(None, strict_routes).unwrap();
        let strict_server = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-inband");
            NodeServer::load_with_router(&dir_b, strict_router, None, None).unwrap()
        };
        let strict_resp = strict_server.handle_wire(&req1.envelope_wire, &now).await;
        let strict_err = client_a
            .complete_remote_call(&req1, &strict_resp, &now)
            .unwrap_err()
            .to_string();
        assert!(
            strict_err.contains("IdRevocationStateStale"),
            "{strict_err}"
        );

        oracle_task.abort();
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn instance_lease_auto_renews_past_24h_and_rejects_forged_or_expired_leases() {
        use crate::storage::l0::init;
        use crate::storage::oracle::{OracleIssuer, ReferenceOracle, ReferenceOracleConfig};

        let base = std::env::temp_dir().join(format!(
            "a2a-lease-renewal-{}-{}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let dir_a = base.join("node-a");
        let dir_b = base.join("node-b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let now_dt = OffsetDateTime::now_utc();
        let t_future = now_dt.format(&Rfc3339).unwrap();
        // Pair 72h in the past so the static peer lease (24h TTL) has been expired for 48 hours.
        let t0 = (now_dt - time::Duration::hours(72))
            .format(&Rfc3339)
            .unwrap();

        let (state_a, client_a, ref_oracle) = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-lease-renew");
            init(&dir_a, "org-a", "alice", "harness-a", &t0).unwrap();
            init(&dir_b, "org-b", "bob", "harness-b", &t0).unwrap();
            let bundle_a = export_peer(&dir_a, &t0).unwrap();
            let bundle_b = export_peer(&dir_b, &t0).unwrap();
            import_peer(&dir_a, &bundle_b).unwrap();
            import_peer(&dir_b, &bundle_a).unwrap();
            let state_a = load_state(&dir_a).unwrap();
            let client_a = NodeClient::load(&dir_a).unwrap();
            let issuer_a = OracleIssuer::from_state_dir(&dir_a).unwrap();
            let issuer_b = OracleIssuer::from_state_dir(&dir_b).unwrap();
            let ref_oracle = ReferenceOracle::new(ReferenceOracleConfig {
                listen: "127.0.0.1:0".into(),
                network_id: Some(crate::storage::l0::DEFAULT_NETWORK_ID.into()),
                issuers: vec![issuer_a, issuer_b],
                proof_ttl_seconds: 60,
                admin_token: None,
                allow_non_loopback: false,
            })
            .unwrap();
            (state_a, client_a, ref_oracle)
        };
        let oracle = ref_oracle.bind("127.0.0.1:0").await.unwrap();
        let oracle_url = oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = oracle.run().await;
        });

        let server = {
            let _lock = crate::support::TEST_ENV_LOCK.lock().unwrap();
            std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-lease-renew");
            NodeServer::load_with_revocation(
                &dir_b,
                &oracle_url,
                OracleClientConfig {
                    allow_insecure_loopback: true,
                    ..OracleClientConfig::default()
                },
            )
            .unwrap()
        };

        // 1. Legacy client (no caller_instance_lease attached) fails closed with IdInstanceLeaseExpired at T0+72h.
        let mut legacy_draft = build_remote_call_draft(
            &dir_a,
            &state_a,
            None,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &t_future,
            1,
            1,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        legacy_draft.payload.caller_instance_lease = None;
        let legacy_req = finalize_hpke_remote_call(&state_a, legacy_draft).unwrap();
        let legacy_resp = server
            .handle_wire(&legacy_req.envelope_wire, &t_future)
            .await;
        let legacy_err = client_a
            .complete_remote_call(&legacy_req, &legacy_resp, &t_future)
            .unwrap_err()
            .to_string();
        assert!(
            legacy_err.contains("IdInstanceLeaseExpired"),
            "expected IdInstanceLeaseExpired for legacy client without fresh lease, got: {legacy_err}"
        );

        // 2. Forged signature on fresh lease fails closed with IdInstanceLeaseExpired.
        let mut bad_sig_draft = build_remote_call_draft(
            &dir_a,
            &state_a,
            None,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &t_future,
            1,
            1,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        bad_sig_draft
            .payload
            .caller_instance_lease
            .as_mut()
            .unwrap()
            .harness_signature
            .value = "AAAA".into();
        let bad_sig_req = finalize_hpke_remote_call(&state_a, bad_sig_draft).unwrap();
        let bad_sig_resp = server
            .handle_wire(&bad_sig_req.envelope_wire, &t_future)
            .await;
        let bad_sig_err = client_a
            .complete_remote_call(&bad_sig_req, &bad_sig_resp, &t_future)
            .unwrap_err()
            .to_string();
        assert!(
            bad_sig_err.contains("IdInstanceLeaseExpired"),
            "expected IdInstanceLeaseExpired for forged lease signature, got: {bad_sig_err}"
        );

        // 3. Expired fresh lease fails closed with IdInstanceLeaseExpired.
        let mut expired_fresh_draft = build_remote_call_draft(
            &dir_a,
            &state_a,
            None,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &t_future,
            1,
            1,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        expired_fresh_draft.payload.caller_instance_lease = Some(
            build_signed_lease(
                &state_a,
                &offset(&t0, -60).unwrap(),
                &offset(&t0, 24 * 60 * 60).unwrap(),
            )
            .unwrap(),
        );
        let expired_fresh_req = finalize_hpke_remote_call(&state_a, expired_fresh_draft).unwrap();
        let expired_fresh_resp = server
            .handle_wire(&expired_fresh_req.envelope_wire, &t_future)
            .await;
        let expired_fresh_err = client_a
            .complete_remote_call(&expired_fresh_req, &expired_fresh_resp, &t_future)
            .unwrap_err()
            .to_string();
        assert!(
            expired_fresh_err.contains("IdInstanceLeaseExpired"),
            "expected IdInstanceLeaseExpired for expired fresh lease, got: {expired_fresh_err}"
        );

        // 4. Valid client call carrying fresh dynamically signed lease succeeds at T0+72h
        //    and refreshes peers/org-a.json on disk and in memory!
        let fresh_req = client_a
            .prepare_remote_call(
                Some("org-b"),
                "cap-org-b-harness-b",
                "resource.read",
                "a2a://org-b.local",
                r#"{"check":"post-24h"}"#,
                &t_future,
            )
            .unwrap();
        let fresh_resp = server
            .handle_wire(&fresh_req.envelope_wire, &t_future)
            .await;
        let summary = client_a
            .complete_remote_call(&fresh_req, &fresh_resp, &t_future)
            .expect("call with fresh dynamically signed lease must succeed 72h after pairing");
        assert_eq!(summary.receipt.task_state, TaskState::Succeeded);

        let refreshed_disk = load_peer_by_org(&dir_b, "org-a").unwrap();
        assert_eq!(
            refreshed_disk.lease.expires_at,
            offset(&t_future, 24 * 60 * 60).unwrap()
        );

        // 5. After disk refresh, even a legacy client (no fresh lease) now succeeds at t_future!
        let mut legacy_after = build_remote_call_draft(
            &dir_a,
            &state_a,
            None,
            Some("org-b"),
            "cap-org-b-harness-b",
            "resource.read",
            "a2a://org-b.local",
            "{}",
            &t_future,
            1,
            1,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        legacy_after.payload.caller_instance_lease = None;
        let legacy_after_req = finalize_hpke_remote_call(&state_a, legacy_after).unwrap();
        let legacy_after_resp = server
            .handle_wire(&legacy_after_req.envelope_wire, &t_future)
            .await;
        let legacy_after_summary = client_a
            .complete_remote_call(&legacy_after_req, &legacy_after_resp, &t_future)
            .expect("refreshed peer lease on disk should also allow subsequent calls");
        assert_eq!(
            legacy_after_summary.receipt.task_state,
            TaskState::Succeeded
        );

        oracle_task.abort();
        let _ = fs::remove_dir_all(&base);
    }
}
