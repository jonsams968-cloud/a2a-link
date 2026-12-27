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
use crate::storage::l0::{
    append_audit_event, append_line, audit_resume, build_signed_lease, default_a_constraints,
    empty_signature, harness_path, hex_decode, hex_encode, load_json, load_state, offset,
    parse_action, principal_path, receipts_path, sign_excluding, unique_suffix, L0CallSummary,
    L0CardFormat, LoadedState,
};
use crate::support::{
    restrict_dir, validate_identifier, write_atomic_file_restricted, L0Error, L0Result,
};
use crate::surfaces::agents::{load_agent_surface_config, AgentSurfaceRuntime};
use crate::surfaces::compute::{
    load_compute_surface_config, summarize_compute_job, ComputeApprovalPolicy, ComputeDevice,
    ComputeSurfaceExecutor, MAX_COMPUTE_OUTPUT_BYTES, MAX_COMPUTE_PARAMS, MAX_COMPUTE_TIMEOUT_MS,
};
use crate::surfaces::executor::{
    SurfaceCallerContext, SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind,
};
use crate::surfaces::files::{
    load_surface_descriptor, new_surface_descriptor, persist_surface_descriptor, SurfaceConfig,
    SurfaceRuntime,
};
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
    RevocationEpoch, RevocationEpochPair, RiskClass, SideEffect, Signature, TaskReceipt, TaskState,
    TraceBudget, DIGEST_DOMAIN, PROOF_SPEC_VERSION, SPEC_PACKAGE_VERSION, SPEC_VERSION,
};
use a2a_transport::{
    decode_envelope, decode_session_handshake_request, decode_session_record, encode_envelope,
    encode_session_error, encode_session_handshake_response, encode_session_record, open_envelope,
    parse_envelope, seal_and_sign_envelope, session_record_aad, verify_envelope,
    verify_session_envelope, ClientConfig, DeliveryCache, DeliveryInflightGuard, DeliveryLookup,
    EncryptedOutbox, RelayClient, SessionCipher, SessionId, SessionPeer, SessionRelayClient,
    SessionResponder, SESSION_CONFIRM_AAD, SESSION_HANDSHAKE_MAGIC, SESSION_RECORD_MAGIC,
};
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteRequestPayload {
    extension: String,
    request: DecisionRequest,
    capability_grant: CapabilityGrant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof_provenance: Option<ProofProvenance>,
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

    struct DiscoveryCardEntry {
        card: CapabilityCard,
        surface: Option<a2a_protocol::SurfaceDescriptor>,
        agents: Option<(Vec<String>, Option<String>)>,
        compute: Option<Vec<A2aComputeJobDiscovery>>,
    }

    let mut entries: Vec<DiscoveryCardEntry> = Vec::new();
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
    if include_peers {
        for peer in load_peers(dir)? {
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
    let payload = RemoteRequestPayload {
        extension: CALLER_GRANT_EXTENSION.into(),
        request,
        capability_grant,
        proof_provenance,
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
    complete_hpke_call_with_loaded(
        dir,
        &state,
        &peer.org_id,
        &peer_org_verifying,
        &peer_instance_verifying,
        prepared,
        response_wire,
        now,
    )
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
) -> L0Result<L0CallSummary> {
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
    if envelope.message_type != "task.result" {
        return Err(L0Error::State(format!(
            "unexpected response message_type `{}`",
            envelope.message_type
        )));
    }

    let payload: RemoteResultPayload = serde_json::from_slice(&plaintext)?;
    record_call_completion(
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
    )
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

    pub fn org_signing_key(&self) -> SigningKey {
        self.state.org_key.clone()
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
            1,
            1,
            None,
            None,
            None,
        )?;
        finalize_hpke_remote_call(&self.state, draft)
    }

    pub fn complete_remote_call(
        &self,
        prepared: &RemoteCallRequest,
        response_wire: &[u8],
        now: &str,
    ) -> L0Result<L0CallSummary> {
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
        )?;
        finalize_session_call(draft)
    }

    pub fn complete_session_call(
        &self,
        prepared: &PreparedSessionCall,
        response_bytes: &[u8],
        now: &str,
    ) -> L0Result<L0CallSummary> {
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
        if response.message_type != "task.result" {
            return Err(L0Error::State(format!(
                "unexpected session response message_type `{}`",
                response.message_type
            )));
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
        let receipt = response
            .receipt
            .ok_or_else(|| L0Error::State("session response missing TaskReceipt".into()))?;
        let result = response
            .result
            .ok_or_else(|| L0Error::State("session response missing result".into()))?;
        let cached = load_cached_peer(&self.dir, &self.peers, &prepared.peer_org_id)?;
        let _audit_guard = self.audit_lock.lock().expect("client audit lock");
        record_call_completion(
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
        )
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
        let prepared = self.client.prepare_session_call_with_proof(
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
        let call = self
            .client
            .complete_session_call(&prepared, &response_bytes, &reply_now)?;
        Ok(RemoteCallSummary {
            peer_org_id: prepared.peer_org_id,
            call,
        })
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
    delivery_cache: Mutex<DeliveryCache>,
    peers: RwLock<BTreeMap<String, CachedPeer>>,
    sessions: Mutex<ServerSessionTable>,
    surface_executors: RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    surface_descriptor: RwLock<Option<a2a_protocol::SurfaceDescriptor>>,
    attestation_keys: BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<String>,
    kill_switch: AtomicBool,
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
            delivery_cache: Mutex::new(delivery_cache),
            peers: RwLock::new(BTreeMap::new()),
            sessions: Mutex::new(ServerSessionTable::default()),
            surface_executors: RwLock::new(surface_executors),
            surface_descriptor: RwLock::new(surface_descriptor),
            attestation_keys: BTreeMap::new(),
            remote_data_scope: None,
            kill_switch: AtomicBool::new(false),
        })
    }

    pub fn org_verifying_key(&self) -> VerifyingKey {
        self.state.org_key.verifying_key()
    }

    pub fn set_kill_switch(&self, active: bool) {
        self.kill_switch.store(active, Ordering::SeqCst);
        if active {
            let _ = self.clear_all_sessions();
        }
    }

    pub fn is_kill_switch_active(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().expect("server session lock").len()
    }

    /// Immediately evict `org_id` from the in-memory peer cache and terminate
    /// all active `a2a-session-aead-v1` sessions belonging to that peer.
    pub fn invalidate_peer(&self, org_id: &str) -> usize {
        self.peers.write().expect("peer cache lock").remove(org_id);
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

    /// Live-reload or clear the read-only file surface and refresh `surface-descriptor.json`.
    pub fn update_file_surface(
        &self,
        surface_config: Option<SurfaceConfig>,
    ) -> L0Result<Option<a2a_protocol::SurfaceDescriptor>> {
        let new_runtime = match surface_config {
            Some(config) => {
                crate::storage::pairing::validate_surface_root(&config.root, &self.dir)?;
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
            &challenge,
            &self.surface_executors,
            &self.attestation_keys,
            self.remote_data_scope.as_deref(),
            &self.kill_switch,
        )
        .await;

        match executed {
            Ok((receipt, result)) => {
                let response = SessionCallResponse {
                    message_type: "task.result".into(),
                    message_id: Some(verified.envelope().message_id.clone()),
                    task_id: Some(receipt.task_id.clone()),
                    receipt: Some(receipt),
                    result: Some(result),
                    code: None,
                    message: None,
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
            &challenge,
            &self.surface_executors,
            &self.attestation_keys,
            self.remote_data_scope.as_deref(),
            &self.kill_switch,
        )
        .await;
        match executed {
            Ok(result) => {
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

#[allow(clippy::too_many_arguments)]
async fn execute_remote_request<O>(
    dir: &Path,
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
    oracle: &O,
    revocation_guard: &Mutex<PrecommitRevocationGuard>,
    challenge: &RevocationChallenge,
    surface_executors: &RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    attestation_keys: &BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<&str>,
    kill_switch: &AtomicBool,
) -> Result<String, ErrorCode>
where
    O: OnlineRevocationOracle,
{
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
    let (receipt, result) = execute_remote_payload_core(
        dir,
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
        oracle,
        revocation_guard,
        challenge,
        surface_executors,
        attestation_keys,
        remote_data_scope,
        kill_switch,
    )
    .await?;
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
    String::from_utf8(response_wire).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_payload_core<O>(
    dir: &Path,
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
    oracle: &O,
    revocation_guard: &Mutex<PrecommitRevocationGuard>,
    challenge: &RevocationChallenge,
    surface_executors: &RwLock<Vec<Arc<dyn SurfaceExecutor>>>,
    attestation_keys: &BTreeMap<String, BTreeMap<String, VerifyingKey>>,
    remote_data_scope: Option<&str>,
    kill_switch: &AtomicBool,
) -> Result<(TaskReceipt, Value), ErrorCode>
where
    O: OnlineRevocationOracle,
{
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
            lease: &peer.lease,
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
    authorize_concurrent(
        revocation_guard,
        &capability_grant,
        oracle,
        challenge,
        now,
        &keyring,
    )
    .await?;
    let response_capability = card.card_id.clone();
    let response_resource = request.resource.clone();
    let requested_op = match request.parameters.get("op") {
        None => None,
        Some(Value::String(op)) => Some(op.as_str()),
        Some(_) => return Err(ErrorCode::PolicyDenied),
    };
    let executor_request = SurfaceExecutionRequest {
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
        }),
    };
    let executor_snapshot = surface_executors
        .read()
        .map_err(|_| ErrorCode::PolicyDenied)?
        .clone();
    let surface_result = if let Some(executor) = executor_snapshot
        .iter()
        .find(|executor| executor.supports_request(&request.parameters))
    {
        let data = executor.execute_surface(&executor_request).await?;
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

    Ok((outcome.receipt, outcome.result))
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
}
