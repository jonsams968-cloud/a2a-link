//! Node profile persistence, one-time TTL pairing codes (`setup` / `pair`),
//! peer trust listing/revocation, and local control audit helpers.

use crate::storage::l0::{
    append_audit_event, audit_resume, empty_signature, encryption_public_path, load_config,
    load_json, load_state, offset, sign_excluding, unique_suffix, L0Config, LoadedState,
};
use crate::storage::l0_net::{
    export_peer, load_peers, peer_key_fingerprint, peer_path, peer_pin_path, peers_dir,
    verify_peer_bundle, write_restricted_state_file, PeerAgentSurface, PeerBundle,
    PeerComputeSurface,
};
use crate::storage::trust::{
    normalize_peer_policy, validate_peer_policy, PeerPolicy, ScopedInviteGrant, TrustCircle,
};
use crate::support::{restrict_dir, validate_identifier, L0Error, L0Result};
use crate::surfaces::agents::validate_controlled_workdir;
use a2a_crypto::sha256_jcs;
use a2a_protocol::{AuditEvent, ErrorCode, IdentityChain, Signature};
use a2a_transport::{validate_gateway_url, ClientConfig};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use zeroize::Zeroizing;

pub const PAIRING_OFFER_PREFIX: &str = "a2a-pair-v1.";
pub const PAIRING_ACK_PREFIX: &str = "a2a-pair-ack-v1.";
pub const PAIRING_PROTOCOL_VERSION: &str = "a2a-pair/v1";
pub const DEFAULT_PAIRING_TTL_SECONDS: u64 = 300;
pub const MIN_PAIRING_TTL_SECONDS: u64 = 10;
pub const MAX_PAIRING_TTL_SECONDS: u64 = 86_400;
pub const MAX_PAIRING_CODE_BYTES: usize = 128 * 1024;
const MAX_STORED_PAIRINGS: usize = 256;
const MAX_CONSUMED_PAIRINGS: usize = 1024;
const PROFILE_FILE: &str = "node-profile.json";
const PAIRINGS_FILE: &str = "pairings.json";
const CONSUMED_PAIRINGS_FILE: &str = "consumed-pairings.json";
const PROFILE_VERSION: u32 = 1;
const PAIRINGS_VERSION: u32 = 1;
const CONSUMED_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeProfile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_oracle_urls: Vec<String>,
    #[serde(default)]
    pub with_local_oracle: bool,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surface_roots: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_max_output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_mode: Option<String>,
}

impl Default for NodeProfile {
    fn default() -> Self {
        Self {
            version: PROFILE_VERSION,
            default_relay_url: None,
            revocation_oracle_urls: Vec::new(),
            with_local_oracle: false,
            allow_insecure_loopback: false,
            surface_roots: Vec::new(),
            surface_max_output_bytes: None,
            surface_timeout_ms: None,
            relay_mode: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNodeSummary {
    pub state_dir: PathBuf,
    pub network_id: String,
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub instance_id: String,
    pub org_key_id: String,
    pub org_public_key: String,
    pub org_key_fingerprint: String,
    pub encryption_public_key: String,
    pub created_at: String,
    pub cards_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingKind {
    Offer,
    Ack,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingEndpoints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingBody {
    version: String,
    kind: PairingKind,
    pairing_id: String,
    nonce: String,
    issued_at: String,
    expires_at: String,
    endpoints: PairingEndpoints,
    peer: PeerBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scoped_grant: Option<ScopedInviteGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingEnvelope {
    body: PairingBody,
    digest: String,
    signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    Pending,
    Consumed,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingRecord {
    pub pairing_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    pub kind: PairingKind,
    pub status: PairingStatus,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_org_id: Option<String>,
    pub endpoints: PairingEndpoints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_grant: Option<ScopedInviteGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPublicView {
    pub pairing_id: String,
    pub kind: PairingKind,
    pub status: PairingStatus,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_org_id: Option<String>,
    pub endpoints: PairingEndpoints,
    #[serde(default)]
    pub circle: TrustCircle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PeerPolicy>,
    pub expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCreateSummary {
    pub pairing_id: String,
    pub code: String,
    pub issued_at: String,
    pub expires_at: String,
    pub ttl_seconds: u64,
    pub endpoints: PairingEndpoints,
    #[serde(default)]
    pub circle: TrustCircle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PeerPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingAcceptSummary {
    pub kind: PairingKind,
    pub pairing_id: String,
    pub peer_org_id: String,
    pub imported_cards: usize,
    pub endpoints: PairingEndpoints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_code: Option<String>,
    #[serde(default)]
    pub circle: TrustCircle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PeerPolicy>,
}

/// Cryptographically verified preview of an incoming pairing offer or ack
/// before local trust import is finalized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPreview {
    pub kind: PairingKind,
    pub pairing_id: String,
    pub peer_org_id: String,
    pub peer_principal_id: String,
    pub peer_harness_id: String,
    pub peer_org_public_key: String,
    pub peer_key_fingerprint: String,
    pub cards_count: usize,
    pub issued_at: String,
    pub expires_at: String,
    pub endpoints: PairingEndpoints,
    pub sas: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_id: Option<String>,
    #[serde(default)]
    pub circle: TrustCircle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PeerPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSummary {
    pub org_id: String,
    pub principal_id: String,
    pub harness_id: String,
    pub instance_id: String,
    pub org_key_id: String,
    pub org_public_key: String,
    pub key_fingerprint: String,
    pub cards_count: usize,
    pub card_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_descriptor: Option<a2a_protocol::SurfaceDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_surface: Option<PeerAgentSurface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_surface: Option<PeerComputeSurface>,
    pub metadata: PeerMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRevokeSummary {
    pub org_id: String,
    pub removed_files: Vec<PathBuf>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingStore {
    version: u32,
    records: Vec<PairingRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsumedPairingEntry {
    pairing_id: String,
    nonce: String,
    peer_org_id: String,
    consumed_at: String,
    expires_at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsumedPairingStore {
    version: u32,
    entries: Vec<ConsumedPairingEntry>,
}

pub fn node_profile_path(dir: &Path) -> PathBuf {
    dir.join(PROFILE_FILE)
}

fn pairings_path(dir: &Path) -> PathBuf {
    dir.join(PAIRINGS_FILE)
}

fn consumed_pairings_path(dir: &Path) -> PathBuf {
    dir.join(CONSUMED_PAIRINGS_FILE)
}

fn peer_meta_path(dir: &Path, org_id: &str) -> PathBuf {
    peers_dir(dir).join(format!("{org_id}.meta"))
}

pub fn load_node_profile(dir: &Path) -> L0Result<Option<NodeProfile>> {
    let path = node_profile_path(dir);
    if !path.exists() {
        return Ok(None);
    }
    let profile: NodeProfile = load_json(&path)?;
    if profile.version != PROFILE_VERSION {
        return Err(L0Error::State(format!(
            "unsupported node-profile.json version `{}`",
            profile.version
        )));
    }
    for root in &profile.surface_roots {
        validate_surface_root(root, dir)?;
    }
    Ok(Some(profile))
}

pub fn save_node_profile(dir: &Path, profile: &NodeProfile) -> L0Result<PathBuf> {
    if profile.version != PROFILE_VERSION {
        return Err(L0Error::State(format!(
            "unsupported node-profile.json version `{}`",
            profile.version
        )));
    }
    validate_node_profile(dir, profile)?;
    fs::create_dir_all(dir)?;
    restrict_dir(dir)?;
    let path = node_profile_path(dir);
    let bytes = serde_json::to_vec_pretty(profile)?;
    write_restricted_state_file(&path, &bytes)?;
    Ok(path)
}

pub fn validate_surface_root(root: &Path, state_dir: &Path) -> L0Result<PathBuf> {
    let canonical = validate_controlled_workdir(root, Some(state_dir))
        .map_err(|error| L0Error::State(error.to_string()))?;
    if canonical.parent().is_none() {
        return Err(L0Error::State(
            "refusing filesystem root as --surface-root".into(),
        ));
    }
    Ok(canonical)
}

pub fn update_surface_roots(
    dir: &Path,
    roots: &[PathBuf],
    max_output_bytes: Option<u64>,
    timeout_ms: Option<u64>,
) -> L0Result<NodeProfile> {
    let mut normalized = Vec::new();
    let mut seen = BTreeSet::new();
    for root in roots {
        let canonical = validate_surface_root(root, dir)?;
        if seen.insert(canonical.clone()) {
            normalized.push(canonical);
        }
    }
    if let Some(bytes) = max_output_bytes {
        if bytes == 0 || bytes > 4 * 1024 * 1024 {
            return Err(L0Error::State(
                "surface_max_output_bytes must be between 1 and 4194304".into(),
            ));
        }
    }
    if let Some(ms) = timeout_ms {
        if ms == 0 || ms > 60_000 {
            return Err(L0Error::State(
                "surface_timeout_ms must be between 1 and 60000".into(),
            ));
        }
    }
    let mut profile = load_node_profile(dir)?.unwrap_or_default();
    profile.surface_roots = normalized;
    if max_output_bytes.is_some() {
        profile.surface_max_output_bytes = max_output_bytes;
    }
    if timeout_ms.is_some() {
        profile.surface_timeout_ms = timeout_ms;
    }
    save_node_profile(dir, &profile)?;
    Ok(profile)
}

pub fn validate_node_profile(dir: &Path, profile: &NodeProfile) -> L0Result<()> {
    if let Some(ref relay_url) = profile.default_relay_url {
        validate_relay_url(relay_url, profile.allow_insecure_loopback)?;
    }
    for spec in &profile.revocation_oracle_urls {
        validate_oracle_spec(spec, profile.allow_insecure_loopback)?;
    }
    for root in &profile.surface_roots {
        validate_surface_root(root, dir)?;
    }
    if let Some(bytes) = profile.surface_max_output_bytes {
        if bytes == 0 || bytes > 4 * 1024 * 1024 {
            return Err(L0Error::State(
                "surface_max_output_bytes must be between 1 and 4194304".into(),
            ));
        }
    }
    if let Some(ms) = profile.surface_timeout_ms {
        if ms == 0 || ms > 60_000 {
            return Err(L0Error::State(
                "surface_timeout_ms must be between 1 and 60000".into(),
            ));
        }
    }
    Ok(())
}

pub fn load_local_node_summary(dir: &Path) -> L0Result<LocalNodeSummary> {
    load_local_node_summary_with_key(dir, None)
}

/// Load sanitized local node summary using a pre-loaded `VerifyingKey` when
/// available so read-only status APIs do not decrypt `keystore.json` via `scrypt`.
pub fn load_local_node_summary_with_key(
    dir: &Path,
    org_verifying: Option<&VerifyingKey>,
) -> L0Result<LocalNodeSummary> {
    let config: L0Config = load_config(dir)?;
    let _principal: a2a_protocol::PrincipalRecord =
        load_json(&crate::storage::l0::principal_path(dir))?;
    let _harness: a2a_protocol::HarnessRecord = load_json(&crate::storage::l0::harness_path(dir))?;
    let cards: Vec<a2a_protocol::CapabilityCard> = load_json(&crate::storage::l0::cards_path(dir))?;
    let encryption_public_key = fs::read_to_string(encryption_public_path(dir))?
        .trim()
        .to_string();
    let state_org_public = match org_verifying {
        Some(vk) => {
            let mut buf = String::with_capacity(64);
            for byte in vk.to_bytes() {
                buf.push_str(&format!("{byte:02x}"));
            }
            buf
        }
        None => match load_state(dir) {
            Ok(state) => {
                let mut buf = String::with_capacity(64);
                for byte in state.org_key.verifying_key().to_bytes() {
                    buf.push_str(&format!("{byte:02x}"));
                }
                buf
            }
            Err(_) => String::new(),
        },
    };
    let org_key_fingerprint = if state_org_public.is_empty() {
        String::new()
    } else {
        sha256_jcs(&state_org_public)
            .map_err(|_| L0Error::State("failed to hash org public key".into()))?
    };
    Ok(LocalNodeSummary {
        state_dir: dir.to_path_buf(),
        network_id: config.network_id,
        org_id: config.org_id,
        principal_id: config.principal_id,
        harness_id: config.harness_id,
        instance_id: config.instance_id,
        org_key_id: config.org_key_id,
        org_public_key: state_org_public,
        org_key_fingerprint,
        encryption_public_key,
        created_at: config.created_at,
        cards_count: cards.len(),
    })
}

pub fn parse_ttl_seconds(spec: &str) -> L0Result<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(L0Error::State("pairing --ttl must not be empty".into()));
    }
    let (num_part, multiplier) = if let Some(rest) = trimmed.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = trimmed.strip_suffix('m') {
        (rest, 60u64)
    } else if let Some(rest) = trimmed.strip_suffix('h') {
        (rest, 3600u64)
    } else {
        (trimmed, 1u64)
    };
    let count = num_part
        .parse::<u64>()
        .map_err(|_| L0Error::State(format!("invalid pairing TTL `{spec}`")))?;
    let seconds = count
        .checked_mul(multiplier)
        .ok_or_else(|| L0Error::State(format!("pairing TTL `{spec}` overflows")))?;
    if !(MIN_PAIRING_TTL_SECONDS..=MAX_PAIRING_TTL_SECONDS).contains(&seconds) {
        return Err(L0Error::State(format!(
            "pairing TTL must be between {MIN_PAIRING_TTL_SECONDS}s and {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }
    Ok(seconds)
}

fn validate_relay_url(url: &str, allow_insecure_loopback: bool) -> L0Result<()> {
    validate_gateway_url(
        url,
        ClientConfig {
            allow_insecure_loopback,
        },
    )
    .map_err(|error| L0Error::State(error.to_string()))
}

fn validate_oracle_url(url: &str, allow_insecure_loopback: bool) -> L0Result<()> {
    crate::kernel::revocation::HttpRevocationOracle::new(
        url,
        crate::storage::l0::DEFAULT_NETWORK_ID,
        allow_insecure_loopback,
    )?;
    Ok(())
}

fn validate_oracle_spec(spec: &str, allow_insecure_loopback: bool) -> L0Result<()> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(L0Error::State(
            "revocation oracle endpoint must not be empty".into(),
        ));
    }
    for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let url_part = match item.split_once('=') {
            Some((org, url)) => {
                validate_identifier("org", org.trim())?;
                url.trim()
            }
            None => item,
        };
        validate_oracle_url(url_part, allow_insecure_loopback)?;
    }
    Ok(())
}

fn validate_pairing_endpoints(
    endpoints: &PairingEndpoints,
    allow_insecure_loopback: bool,
) -> L0Result<()> {
    if let Some(ref relay) = endpoints.relay_url {
        validate_relay_url(relay, allow_insecure_loopback)?;
    }
    if let Some(ref oracle) = endpoints.oracle_url {
        validate_oracle_spec(oracle, allow_insecure_loopback)?;
    }
    Ok(())
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes * 2);
    for byte in buf {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn constant_time_eq_str(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut diff = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

fn load_pairing_store(dir: &Path) -> L0Result<PairingStore> {
    let path = pairings_path(dir);
    if !path.exists() {
        return Ok(PairingStore {
            version: PAIRINGS_VERSION,
            records: Vec::new(),
        });
    }
    let store: PairingStore = load_json(&path)?;
    if store.version != PAIRINGS_VERSION {
        return Err(L0Error::State(format!(
            "unsupported pairings.json version `{}`",
            store.version
        )));
    }
    Ok(store)
}

fn save_pairing_store(dir: &Path, store: &mut PairingStore, now: &str) -> L0Result<()> {
    store.version = PAIRINGS_VERSION;
    if store.records.len() > MAX_STORED_PAIRINGS {
        if let Ok(now_ts) = OffsetDateTime::parse(now, &Rfc3339) {
            store.records.retain(|rec| {
                OffsetDateTime::parse(&rec.expires_at, &Rfc3339)
                    .map(|exp| exp > now_ts)
                    .unwrap_or(false)
            });
        }
    }
    if store.records.len() > MAX_STORED_PAIRINGS {
        let excess = store.records.len() - MAX_STORED_PAIRINGS;
        store.records.drain(0..excess);
    }
    let bytes = serde_json::to_vec_pretty(store)?;
    write_restricted_state_file(&pairings_path(dir), &bytes)
}

fn load_consumed_store(dir: &Path) -> L0Result<ConsumedPairingStore> {
    let path = consumed_pairings_path(dir);
    if !path.exists() {
        return Ok(ConsumedPairingStore {
            version: CONSUMED_VERSION,
            entries: Vec::new(),
        });
    }
    let store: ConsumedPairingStore = load_json(&path)?;
    if store.version != CONSUMED_VERSION {
        return Err(L0Error::State(format!(
            "unsupported consumed-pairings.json version `{}`",
            store.version
        )));
    }
    Ok(store)
}

fn save_consumed_store(dir: &Path, store: &mut ConsumedPairingStore, now: &str) -> L0Result<()> {
    store.version = CONSUMED_VERSION;
    if let Ok(now_ts) = OffsetDateTime::parse(now, &Rfc3339) {
        store.entries.retain(|entry| {
            OffsetDateTime::parse(&entry.expires_at, &Rfc3339)
                .map(|exp| exp > now_ts)
                .unwrap_or(false)
        });
    }
    if store.entries.len() > MAX_CONSUMED_PAIRINGS {
        let excess = store.entries.len() - MAX_CONSUMED_PAIRINGS;
        store.entries.drain(0..excess);
    }
    let bytes = serde_json::to_vec_pretty(store)?;
    write_restricted_state_file(&consumed_pairings_path(dir), &bytes)
}

pub fn save_peer_metadata(dir: &Path, org_id: &str, meta: &PeerMetadata) -> L0Result<()> {
    let peers = peers_dir(dir);
    fs::create_dir_all(&peers)?;
    restrict_dir(&peers)?;
    let bytes = serde_json::to_vec_pretty(meta)?;
    write_restricted_state_file(&peer_meta_path(dir, org_id), &bytes)
}

pub(crate) fn remove_peer_metadata(dir: &Path, org_id: &str) {
    let _ = fs::remove_file(peer_meta_path(dir, org_id));
}

pub fn load_peer_metadata(dir: &Path, org_id: &str) -> PeerMetadata {
    let path = peer_meta_path(dir, org_id);
    if !path.exists() {
        return PeerMetadata::default();
    }
    load_json(&path).unwrap_or_default()
}

fn encode_pairing_envelope(
    prefix: &str,
    body: PairingBody,
    state: &LoadedState,
) -> L0Result<String> {
    let digest = sha256_jcs(&body).map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let mut envelope = PairingEnvelope {
        body,
        digest,
        signature: empty_signature(&state.config.org_key_id),
    };
    envelope.signature = sign_excluding(
        &envelope,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    let json = serde_json::to_vec(&envelope)?;
    let encoded = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(json));
    if encoded.len() > MAX_PAIRING_CODE_BYTES {
        return Err(L0Error::State(
            "encoded pairing bundle exceeds maximum allowed size".into(),
        ));
    }
    Ok(encoded)
}

/// Create a short-lived, signed, tamper-evident one-time pairing offer code
/// (`a2a-pair-v1.<base64url>`), defaulting to `circle = self_device`.
pub fn create_pairing_offer(
    dir: &Path,
    ttl_seconds: u64,
    endpoints: PairingEndpoints,
    allow_insecure_loopback: bool,
    now: &str,
) -> L0Result<PairingCreateSummary> {
    create_scoped_pairing_offer(
        dir,
        ttl_seconds,
        endpoints,
        allow_insecure_loopback,
        TrustCircle::SelfDevice,
        None,
        None,
        now,
    )
}

/// Create a scoped pairing offer carrying an explicit trust circle, optional
/// display label, and signed fail-closed [`PeerPolicy`] preview.
#[allow(clippy::too_many_arguments)]
pub fn create_scoped_pairing_offer(
    dir: &Path,
    ttl_seconds: u64,
    endpoints: PairingEndpoints,
    allow_insecure_loopback: bool,
    circle: TrustCircle,
    label: Option<String>,
    policy: Option<PeerPolicy>,
    now: &str,
) -> L0Result<PairingCreateSummary> {
    if !(MIN_PAIRING_TTL_SECONDS..=MAX_PAIRING_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(L0Error::State(format!(
            "pairing TTL must be between {MIN_PAIRING_TTL_SECONDS}s and {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }
    if let Some(ref lbl) = label {
        if lbl.trim().is_empty() || lbl.len() > 128 || lbl.chars().any(char::is_control) {
            return Err(L0Error::State(
                "pairing label must be 1..=128 non-control chars".into(),
            ));
        }
    }
    let normalized_policy = match policy {
        Some(raw) => {
            let norm = normalize_peer_policy(circle, raw);
            validate_peer_policy(circle, &norm, now)?;
            Some(norm)
        }
        None if circle == TrustCircle::Friend => Some(PeerPolicy::default()),
        None if circle == TrustCircle::Guest => {
            return Err(L0Error::State(
                "guest invite requires an explicit scoped PeerPolicy with expires_at".into(),
            ));
        }
        None => None,
    };
    let scoped_grant =
        if circle == TrustCircle::SelfDevice && label.is_none() && normalized_policy.is_none() {
            None
        } else {
            Some(ScopedInviteGrant {
                circle,
                label: label.clone(),
                policy: normalized_policy.clone(),
            })
        };

    let state = load_state(dir)?;
    let profile = load_node_profile(dir)?;
    let effective_loopback =
        allow_insecure_loopback || profile.as_ref().is_some_and(|p| p.allow_insecure_loopback);
    let resolved_endpoints = PairingEndpoints {
        relay_url: endpoints
            .relay_url
            .or_else(|| profile.as_ref().and_then(|p| p.default_relay_url.clone())),
        oracle_url: endpoints.oracle_url.or_else(|| {
            profile
                .as_ref()
                .and_then(|p| p.revocation_oracle_urls.first().cloned())
        }),
    };
    validate_pairing_endpoints(&resolved_endpoints, effective_loopback)?;

    let peer = export_peer(dir, now)?;
    let pairing_id = format!("pair-{}", random_hex(12));
    let nonce = random_hex(16);
    let issued_at = now.to_string();
    let expires_at = offset(now, ttl_seconds as i64)?;
    let body = PairingBody {
        version: PAIRING_PROTOCOL_VERSION.into(),
        kind: PairingKind::Offer,
        pairing_id: pairing_id.clone(),
        nonce: nonce.clone(),
        issued_at: issued_at.clone(),
        expires_at: expires_at.clone(),
        endpoints: resolved_endpoints.clone(),
        peer,
        scoped_grant: scoped_grant.clone(),
    };
    let code = encode_pairing_envelope(PAIRING_OFFER_PREFIX, body, &state)?;

    let mut store = load_pairing_store(dir)?;
    store.records.push(PairingRecord {
        pairing_id: pairing_id.clone(),
        nonce,
        kind: PairingKind::Offer,
        status: PairingStatus::Pending,
        issued_at: issued_at.clone(),
        expires_at: expires_at.clone(),
        consumed_at: None,
        peer_org_id: None,
        endpoints: resolved_endpoints.clone(),
        scoped_grant,
    });
    save_pairing_store(dir, &mut store, now)?;

    Ok(PairingCreateSummary {
        pairing_id,
        code,
        issued_at,
        expires_at,
        ttl_seconds,
        endpoints: resolved_endpoints,
        circle,
        label,
        policy: normalized_policy,
    })
}

const PAIRING_SCRYPT_LOG_N: u8 = 14;
const PAIRING_SCRYPT_R: u32 = 8;
const PAIRING_SCRYPT_P: u32 = 1;
const SAS_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Generate a uniform random 6-digit numeric pairing short code (`000000..=999999`).
pub fn generate_short_pairing_code() -> String {
    // Rejection sampling to avoid modulo bias over 1,000,000.
    const RANGE: u32 = 1_000_000;
    const LIMIT: u32 = (u32::MAX / RANGE) * RANGE;
    loop {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let value = u32::from_be_bytes(buf);
        if value < LIMIT {
            return format!("{:06}", value % RANGE);
        }
    }
}

/// Normalize a user-entered 6-digit pairing short code (stripping spaces, `·`, `-`, `_`).
pub fn normalize_short_pairing_code(raw: &str) -> L0Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|ch| !ch.is_whitespace() && !matches!(ch, '·' | '-' | '_' | '•' | '.'))
        .collect();
    if cleaned.len() != 6 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(L0Error::State(
            "pairing short code must be exactly 6 digits (e.g. 482 · 917)".into(),
        ));
    }
    Ok(cleaned)
}

/// Format a 6-digit pairing short code for human reading (`482 · 917`).
pub fn format_short_pairing_code(digits: &str) -> String {
    if digits.len() == 6 {
        format!("{} · {}", &digits[..3], &digits[3..])
    } else {
        digits.to_string()
    }
}

/// Deterministically derive the blind relay mailbox routing ID from a 6-digit short code.
pub fn pairing_mailbox_id(short_code: &str) -> L0Result<String> {
    let digits = normalize_short_pairing_code(short_code)?;
    let mut hasher = Sha256::new();
    hasher.update(b"a2a-pair-mailbox-v1:");
    hasher.update(digits.as_bytes());
    Ok(sha256_hex_bytes(&hasher.finalize()))
}

/// Generate a random 16-byte hex salt for pairing AEAD key derivation.
pub fn generate_pairing_salt_hex() -> String {
    random_hex(16)
}

/// Generate a high-entropy mailbox owner secret and its SHA-256 hex digest.
pub fn pairing_owner_secret_and_hash() -> (String, String) {
    let secret = random_hex(32);
    let hash = sha256_hex_bytes(secret.as_bytes());
    (secret, hash)
}

fn derive_pairing_aead_key(
    short_code: &str,
    salt_hex: &str,
    purpose: &str,
) -> L0Result<Zeroizing<[u8; 32]>> {
    let digits = normalize_short_pairing_code(short_code)?;
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"a2a-pair-kdf-v1:");
    salt_hasher.update(purpose.as_bytes());
    salt_hasher.update(b":");
    salt_hasher.update(salt_hex.as_bytes());
    let derived_salt = salt_hasher.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    crate::storage::keystore::scrypt(
        digits.as_bytes(),
        &derived_salt,
        PAIRING_SCRYPT_LOG_N,
        PAIRING_SCRYPT_R,
        PAIRING_SCRYPT_P,
        key.as_mut(),
    )?;
    Ok(key)
}

/// End-to-end encrypt a pairing payload (`offer` or `ack`) for a blind relay mailbox.
pub fn encrypt_pairing_mailbox_payload(
    short_code: &str,
    salt_hex: &str,
    mailbox_id: &str,
    purpose: &str,
    plaintext: &[u8],
) -> L0Result<(String, String)> {
    let key = derive_pairing_aead_key(short_code, salt_hex, purpose)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| L0Error::State("failed to initialize pairing AEAD cipher".into()))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("a2a-pair-mailbox-v1:{mailbox_id}:{purpose}");
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| L0Error::State("failed to encrypt pairing mailbox payload".into()))?;
    Ok((
        URL_SAFE_NO_PAD.encode(nonce_bytes),
        URL_SAFE_NO_PAD.encode(ciphertext),
    ))
}

/// Decrypt an end-to-end encrypted pairing payload retrieved from a blind relay mailbox.
pub fn decrypt_pairing_mailbox_payload(
    short_code: &str,
    salt_hex: &str,
    mailbox_id: &str,
    purpose: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> L0Result<Vec<u8>> {
    let key = derive_pairing_aead_key(short_code, salt_hex, purpose)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| L0Error::State("failed to initialize pairing AEAD cipher".into()))?;
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(nonce_b64.trim())
        .map_err(|_| L0Error::State("invalid pairing mailbox nonce".into()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| L0Error::State("invalid pairing mailbox nonce length".into()))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(ciphertext_b64.trim())
        .map_err(|_| L0Error::State("invalid pairing mailbox ciphertext".into()))?;
    let aad = format!("a2a-pair-mailbox-v1:{mailbox_id}:{purpose}");
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            L0Error::State(
                "failed to decrypt pairing payload (wrong 6-digit code or tampered ciphertext)"
                    .into(),
            )
        })
}

/// Compute a deterministic 4-group mutual Short Authentication String (SAS)
/// shared between initiator and responder from `pairing_id` and both org public keys.
pub fn compute_pairing_sas(pairing_id: &str, org_pub_a: &str, org_pub_b: &str) -> String {
    let (first, second) = if org_pub_a <= org_pub_b {
        (org_pub_a, org_pub_b)
    } else {
        (org_pub_b, org_pub_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(b"a2a-pair-sas-v1:");
    hasher.update(pairing_id.as_bytes());
    hasher.update(b":");
    hasher.update(first.as_bytes());
    hasher.update(b":");
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();

    // Encode first 80 bits (10 bytes) into 16 Crockford Base32 characters -> 4 groups of 4.
    let mut chars = String::with_capacity(19);
    let mut bit_buf: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut emitted = 0usize;
    for &byte in &digest[..10] {
        bit_buf = (bit_buf << 8) | u32::from(byte);
        bit_count += 8;
        while bit_count >= 5 && emitted < 16 {
            bit_count -= 5;
            let idx = ((bit_buf >> bit_count) & 0x1f) as usize;
            if emitted > 0 && emitted % 4 == 0 {
                chars.push_str(" · ");
            }
            chars.push(SAS_ALPHABET[idx] as char);
            emitted += 1;
        }
    }
    chars
}

/// Verify a pairing offer or ack without modifying local peer trust state,
/// returning a safe preview including the mutual 4-group SAS verification code.
pub fn inspect_pairing_code(
    dir: &Path,
    code: &str,
    allow_insecure_loopback: bool,
    now: &str,
) -> L0Result<PairingPreview> {
    let trimmed = code.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAIRING_CODE_BYTES {
        return Err(L0Error::State(
            "pairing code is empty or exceeds size limit".into(),
        ));
    }
    let (expected_kind, payload_b64) =
        if let Some(rest) = trimmed.strip_prefix(PAIRING_OFFER_PREFIX) {
            (PairingKind::Offer, rest)
        } else if let Some(rest) = trimmed.strip_prefix(PAIRING_ACK_PREFIX) {
            (PairingKind::Ack, rest)
        } else {
            return Err(L0Error::State(
                "invalid pairing code prefix; expected `a2a-pair-v1.` or `a2a-pair-ack-v1.`".into(),
            ));
        };

    let raw = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| L0Error::State("invalid pairing code base64url encoding".into()))?;
    let envelope: PairingEnvelope = serde_json::from_slice(&raw)
        .map_err(|_| L0Error::State("invalid pairing code payload".into()))?;
    if envelope.body.version != PAIRING_PROTOCOL_VERSION || envelope.body.kind != expected_kind {
        return Err(L0Error::State(
            "pairing code version or kind mismatch".into(),
        ));
    }
    validate_identifier("pairing_id", &envelope.body.pairing_id)?;
    if envelope.body.nonce.len() < 16
        || !envelope
            .body
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(L0Error::State("invalid pairing nonce".into()));
    }

    let expected_digest =
        sha256_jcs(&envelope.body).map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if !constant_time_eq_str(&envelope.digest, &expected_digest) {
        return Err(L0Error::State(
            "pairing code digest verification failed (tampered payload)".into(),
        ));
    }

    let state = load_state(dir)?;
    if envelope.body.peer.org_id == state.config.org_id {
        return Err(L0Error::State(
            "cannot accept pairing code issued by local org_id".into(),
        ));
    }
    if envelope.body.peer.network_id != state.config.network_id
        || envelope.body.peer.constitution_hash != state.config.constitution_hash
    {
        return Err(L0Error::Protocol(ErrorCode::EnvNetworkMismatch));
    }

    let (peer_org_key, _, _, _) = verify_peer_bundle(&envelope.body.peer)?;
    if envelope.signature.key_id != envelope.body.peer.org_key_id {
        return Err(L0Error::State("pairing signature key_id mismatch".into()));
    }
    a2a_identity_policy::verify_record(
        &envelope,
        &envelope.signature,
        &["signature"],
        &peer_org_key,
    )?;

    let now_ts = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let issued_ts = OffsetDateTime::parse(&envelope.body.issued_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let expires_ts = OffsetDateTime::parse(&envelope.body.expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if expires_ts <= issued_ts {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    let max_ttl = Duration::seconds(MAX_PAIRING_TTL_SECONDS as i64);
    if (expires_ts - issued_ts) > max_ttl {
        return Err(L0Error::State(format!(
            "pairing code lifetime exceeds maximum {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }
    if issued_ts > now_ts + Duration::seconds(30) {
        return Err(L0Error::State(
            "pairing code issued_at is too far in the future".into(),
        ));
    }
    if now_ts >= expires_ts {
        return Err(L0Error::State("pairing code has expired".into()));
    }
    if (expires_ts - now_ts) > max_ttl {
        return Err(L0Error::State(format!(
            "pairing code remaining lifetime exceeds maximum {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }

    let profile = load_node_profile(dir)?;
    let effective_loopback =
        allow_insecure_loopback || profile.as_ref().is_some_and(|p| p.allow_insecure_loopback);
    validate_pairing_endpoints(&envelope.body.endpoints, effective_loopback)?;

    match expected_kind {
        PairingKind::Offer => {
            let consumed = load_consumed_store(dir)?;
            if consumed.entries.iter().any(|entry| {
                entry.pairing_id == envelope.body.pairing_id
                    && constant_time_eq_str(&entry.nonce, &envelope.body.nonce)
            }) {
                return Err(L0Error::State(
                    "pairing code has already been used (replay rejected)".into(),
                ));
            }
        }
        PairingKind::Ack => {
            let store = load_pairing_store(dir)?;
            let record = store
                .records
                .iter()
                .find(|rec| rec.pairing_id == envelope.body.pairing_id)
                .ok_or_else(|| {
                    L0Error::State(format!(
                        "unknown pairing_id `{}`: no matching pending offer exists",
                        envelope.body.pairing_id
                    ))
                })?;
            if record.status != PairingStatus::Pending {
                return Err(L0Error::State(format!(
                    "pairing `{}` is already consumed or revoked",
                    envelope.body.pairing_id
                )));
            }
            if !record.nonce.is_empty()
                && !constant_time_eq_str(&record.nonce, &envelope.body.nonce)
            {
                return Err(L0Error::State(
                    "pairing ack nonce does not match local offer".into(),
                ));
            }
        }
    }

    let mut local_org_pub = String::with_capacity(64);
    for byte in state.org_key.verifying_key().to_bytes() {
        local_org_pub.push_str(&format!("{byte:02x}"));
    }
    let sas = compute_pairing_sas(
        &envelope.body.pairing_id,
        &local_org_pub,
        &envelope.body.peer.org_public_key,
    );
    let peer_key_fingerprint = peer_key_fingerprint(&envelope.body.peer)?;

    Ok(PairingPreview {
        kind: expected_kind,
        pairing_id: envelope.body.pairing_id,
        peer_org_id: envelope.body.peer.org_id,
        peer_principal_id: envelope.body.peer.principal_id,
        peer_harness_id: envelope.body.peer.harness_id,
        peer_org_public_key: envelope.body.peer.org_public_key,
        peer_key_fingerprint,
        cards_count: envelope.body.peer.cards.len(),
        issued_at: envelope.body.issued_at,
        expires_at: envelope.body.expires_at,
        endpoints: envelope.body.endpoints,
        sas,
    })
}

/// Accept a signed pairing offer (`a2a-pair-v1.*`) or reciprocal pairing ack
/// (`a2a-pair-ack-v1.*`). Enforces digest integrity, Ed25519 signature,
/// short-lived TTL window, endpoint safety, and one-time replay rejection.
pub fn accept_pairing_code(
    dir: &Path,
    code: &str,
    allow_insecure_loopback: bool,
    now: &str,
) -> L0Result<PairingAcceptSummary> {
    accept_pairing_code_with_options(dir, code, allow_insecure_loopback, now, true)
}

/// Accept a signed pairing offer or ack without directly appending to
/// `audit.jsonl`, allowing callers (e.g. `ControlServer`) to serialize the
/// audit record through `NodeServer::record_control_audit_event`.
pub fn accept_pairing_code_deferred_audit(
    dir: &Path,
    code: &str,
    allow_insecure_loopback: bool,
    now: &str,
) -> L0Result<PairingAcceptSummary> {
    accept_pairing_code_with_options(dir, code, allow_insecure_loopback, now, false)
}

fn accept_pairing_code_with_options(
    dir: &Path,
    code: &str,
    allow_insecure_loopback: bool,
    now: &str,
    emit_audit: bool,
) -> L0Result<PairingAcceptSummary> {
    let trimmed = code.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PAIRING_CODE_BYTES {
        return Err(L0Error::State(
            "pairing code is empty or exceeds size limit".into(),
        ));
    }
    let (expected_kind, payload_b64) =
        if let Some(rest) = trimmed.strip_prefix(PAIRING_OFFER_PREFIX) {
            (PairingKind::Offer, rest)
        } else if let Some(rest) = trimmed.strip_prefix(PAIRING_ACK_PREFIX) {
            (PairingKind::Ack, rest)
        } else {
            return Err(L0Error::State(
                "invalid pairing code prefix; expected `a2a-pair-v1.` or `a2a-pair-ack-v1.`".into(),
            ));
        };

    let raw = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| L0Error::State("invalid pairing code base64url encoding".into()))?;
    let envelope: PairingEnvelope = serde_json::from_slice(&raw)
        .map_err(|_| L0Error::State("invalid pairing code payload".into()))?;
    if envelope.body.version != PAIRING_PROTOCOL_VERSION || envelope.body.kind != expected_kind {
        return Err(L0Error::State(
            "pairing code version or kind mismatch".into(),
        ));
    }
    validate_identifier("pairing_id", &envelope.body.pairing_id)?;
    if envelope.body.nonce.len() < 16
        || !envelope
            .body
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(L0Error::State("invalid pairing nonce".into()));
    }

    let expected_digest =
        sha256_jcs(&envelope.body).map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if !constant_time_eq_str(&envelope.digest, &expected_digest) {
        return Err(L0Error::State(
            "pairing code digest verification failed (tampered payload)".into(),
        ));
    }

    let state = load_state(dir)?;
    if envelope.body.peer.org_id == state.config.org_id {
        return Err(L0Error::State(
            "cannot accept pairing code issued by local org_id".into(),
        ));
    }
    if envelope.body.peer.network_id != state.config.network_id
        || envelope.body.peer.constitution_hash != state.config.constitution_hash
    {
        return Err(L0Error::Protocol(ErrorCode::EnvNetworkMismatch));
    }

    let (peer_org_key, _, _, _) = verify_peer_bundle(&envelope.body.peer)?;
    if envelope.signature.key_id != envelope.body.peer.org_key_id {
        return Err(L0Error::State("pairing signature key_id mismatch".into()));
    }
    a2a_identity_policy::verify_record(
        &envelope,
        &envelope.signature,
        &["signature"],
        &peer_org_key,
    )?;

    let now_ts = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let issued_ts = OffsetDateTime::parse(&envelope.body.issued_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let expires_ts = OffsetDateTime::parse(&envelope.body.expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if expires_ts <= issued_ts {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    let max_ttl = Duration::seconds(MAX_PAIRING_TTL_SECONDS as i64);
    if (expires_ts - issued_ts) > max_ttl {
        return Err(L0Error::State(format!(
            "pairing code lifetime exceeds maximum {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }
    if issued_ts > now_ts + Duration::seconds(30) {
        return Err(L0Error::State(
            "pairing code issued_at is too far in the future".into(),
        ));
    }
    if now_ts >= expires_ts {
        return Err(L0Error::State("pairing code has expired".into()));
    }
    if (expires_ts - now_ts) > max_ttl {
        return Err(L0Error::State(format!(
            "pairing code remaining lifetime exceeds maximum {MAX_PAIRING_TTL_SECONDS}s"
        )));
    }

    let profile = load_node_profile(dir)?;
    let effective_loopback =
        allow_insecure_loopback || profile.as_ref().is_some_and(|p| p.allow_insecure_loopback);
    validate_pairing_endpoints(&envelope.body.endpoints, effective_loopback)?;

    match expected_kind {
        PairingKind::Offer => {
            let mut consumed = load_consumed_store(dir)?;
            if consumed.entries.iter().any(|entry| {
                entry.pairing_id == envelope.body.pairing_id
                    && constant_time_eq_str(&entry.nonce, &envelope.body.nonce)
            }) {
                return Err(L0Error::State(
                    "pairing code has already been used (replay rejected)".into(),
                ));
            }
            let offer_circle = envelope
                .body
                .scoped_grant
                .as_ref()
                .map_or(TrustCircle::SelfDevice, |g| g.circle);
            let offer_label = envelope
                .body
                .scoped_grant
                .as_ref()
                .and_then(|g| g.label.clone());
            let offer_policy = envelope
                .body
                .scoped_grant
                .as_ref()
                .and_then(|g| g.policy.clone());
            // When accepting a friend/guest scoped invite, the acceptor defaults
            // its own inbound policy for the inviter to fail-closed `Friend`
            // (asymmetric: inviter does not gain unrestricted access to acceptor).
            let local_circle = match offer_circle {
                TrustCircle::SelfDevice => TrustCircle::SelfDevice,
                TrustCircle::Friend | TrustCircle::Guest => TrustCircle::Friend,
            };
            let local_policy = match local_circle {
                TrustCircle::SelfDevice => None,
                TrustCircle::Friend | TrustCircle::Guest => Some(PeerPolicy::default()),
            };
            // Zero-grace-window: atomically write PeerMetadata BEFORE import_peer
            // under ACL_MUTATION_LOCK so the peer can never briefly default to SelfDevice.
            crate::storage::trust::install_peer_with_metadata_atomic(
                dir,
                &envelope.body.peer,
                &PeerMetadata {
                    relay_url: envelope.body.endpoints.relay_url.clone(),
                    oracle_url: envelope.body.endpoints.oracle_url.clone(),
                    paired_at: Some(now.to_string()),
                    pairing_id: Some(envelope.body.pairing_id.clone()),
                    circle: local_circle,
                    label: None,
                    policy: local_policy,
                },
            )?;
            consumed.entries.push(ConsumedPairingEntry {
                pairing_id: envelope.body.pairing_id.clone(),
                nonce: envelope.body.nonce.clone(),
                peer_org_id: envelope.body.peer.org_id.clone(),
                consumed_at: now.to_string(),
                expires_at: envelope.body.expires_at.clone(),
            });
            save_consumed_store(dir, &mut consumed, now)?;

            let local_endpoints = PairingEndpoints {
                relay_url: profile
                    .as_ref()
                    .and_then(|p| p.default_relay_url.clone())
                    .or_else(|| envelope.body.endpoints.relay_url.clone()),
                oracle_url: profile
                    .as_ref()
                    .and_then(|p| p.revocation_oracle_urls.first().cloned())
                    .or_else(|| envelope.body.endpoints.oracle_url.clone()),
            };
            let local_peer = export_peer(dir, now)?;
            let ack_body = PairingBody {
                version: PAIRING_PROTOCOL_VERSION.into(),
                kind: PairingKind::Ack,
                pairing_id: envelope.body.pairing_id.clone(),
                nonce: envelope.body.nonce.clone(),
                issued_at: now.to_string(),
                expires_at: envelope.body.expires_at.clone(),
                endpoints: local_endpoints,
                peer: local_peer,
                scoped_grant: None,
            };
            let ack_code = encode_pairing_envelope(PAIRING_ACK_PREFIX, ack_body, &state)?;
            if emit_audit {
                record_local_audit_event_with_state(
                    dir,
                    &state,
                    "peer.paired",
                    &json!({
                        "pairing_id": envelope.body.pairing_id,
                        "peer_org_id": envelope.body.peer.org_id,
                        "kind": "offer",
                        "circle": offer_circle.as_str(),
                    }),
                    now,
                )?;
            }
            Ok(PairingAcceptSummary {
                kind: PairingKind::Offer,
                pairing_id: envelope.body.pairing_id,
                peer_org_id: envelope.body.peer.org_id,
                imported_cards: envelope.body.peer.cards.len(),
                endpoints: envelope.body.endpoints,
                ack_code: Some(ack_code),
                circle: offer_circle,
                label: offer_label,
                policy: offer_policy,
            })
        }
        PairingKind::Ack => {
            let mut store = load_pairing_store(dir)?;
            let record = store
                .records
                .iter_mut()
                .find(|rec| rec.pairing_id == envelope.body.pairing_id)
                .ok_or_else(|| {
                    L0Error::State(format!(
                        "unknown pairing_id `{}`: no matching pending offer exists",
                        envelope.body.pairing_id
                    ))
                })?;
            if record.status != PairingStatus::Pending {
                return Err(L0Error::State(format!(
                    "pairing `{}` is already consumed or revoked",
                    envelope.body.pairing_id
                )));
            }
            if !constant_time_eq_str(&record.nonce, &envelope.body.nonce) {
                return Err(L0Error::State("pairing ack nonce mismatch".into()));
            }
            let record_expires_ts = OffsetDateTime::parse(&record.expires_at, &Rfc3339)
                .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
            if now_ts >= record_expires_ts {
                return Err(L0Error::State("pairing offer has expired".into()));
            }
            let assigned_circle = record
                .scoped_grant
                .as_ref()
                .map_or(TrustCircle::SelfDevice, |g| g.circle);
            let assigned_label = record.scoped_grant.as_ref().and_then(|g| g.label.clone());
            let assigned_policy = record.scoped_grant.as_ref().and_then(|g| g.policy.clone());
            // Atomically write PeerPolicy BEFORE importing peer bundle under ACL lock
            // so there is zero grace window where a friend/guest could execute as self_device.
            crate::storage::trust::install_peer_with_metadata_atomic(
                dir,
                &envelope.body.peer,
                &PeerMetadata {
                    relay_url: envelope.body.endpoints.relay_url.clone(),
                    oracle_url: envelope.body.endpoints.oracle_url.clone(),
                    paired_at: Some(now.to_string()),
                    pairing_id: Some(envelope.body.pairing_id.clone()),
                    circle: assigned_circle,
                    label: assigned_label.clone(),
                    policy: assigned_policy.clone(),
                },
            )?;
            record.status = PairingStatus::Consumed;
            record.consumed_at = Some(now.to_string());
            record.peer_org_id = Some(envelope.body.peer.org_id.clone());
            save_pairing_store(dir, &mut store, now)?;
            if emit_audit {
                record_local_audit_event_with_state(
                    dir,
                    &state,
                    "peer.paired",
                    &json!({
                        "pairing_id": envelope.body.pairing_id,
                        "peer_org_id": envelope.body.peer.org_id,
                        "kind": "ack",
                        "circle": assigned_circle.as_str(),
                    }),
                    now,
                )?;
            }
            Ok(PairingAcceptSummary {
                kind: PairingKind::Ack,
                pairing_id: envelope.body.pairing_id,
                peer_org_id: envelope.body.peer.org_id,
                imported_cards: envelope.body.peer.cards.len(),
                endpoints: envelope.body.endpoints,
                ack_code: None,
                circle: assigned_circle,
                label: assigned_label,
                policy: assigned_policy,
            })
        }
    }
}

pub fn list_pairings(dir: &Path, now: &str) -> L0Result<Vec<PairingPublicView>> {
    let store = load_pairing_store(dir)?;
    let now_ts = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let mut views = Vec::with_capacity(store.records.len());
    for rec in store.records {
        let expired = OffsetDateTime::parse(&rec.expires_at, &Rfc3339)
            .map(|exp| now_ts >= exp)
            .unwrap_or(true);
        views.push(PairingPublicView {
            pairing_id: rec.pairing_id,
            kind: rec.kind,
            status: rec.status,
            issued_at: rec.issued_at,
            expires_at: rec.expires_at,
            consumed_at: rec.consumed_at,
            peer_org_id: rec.peer_org_id,
            endpoints: rec.endpoints,
            circle: rec
                .scoped_grant
                .as_ref()
                .map_or(TrustCircle::SelfDevice, |g| g.circle),
            label: rec.scoped_grant.as_ref().and_then(|g| g.label.clone()),
            policy: rec.scoped_grant.and_then(|g| g.policy),
            expired,
        });
    }
    Ok(views)
}

pub fn revoke_pairing(dir: &Path, pairing_id: &str) -> L0Result<PairingPublicView> {
    validate_identifier("pairing_id", pairing_id)?;
    let mut store = load_pairing_store(dir)?;
    let record = store
        .records
        .iter_mut()
        .find(|rec| rec.pairing_id == pairing_id)
        .ok_or_else(|| L0Error::State(format!("unknown pairing_id `{pairing_id}`")))?;
    if record.status == PairingStatus::Consumed {
        return Err(L0Error::State(format!(
            "pairing `{pairing_id}` is already consumed"
        )));
    }
    record.status = PairingStatus::Revoked;
    let snapshot = PairingPublicView {
        pairing_id: record.pairing_id.clone(),
        kind: record.kind,
        status: record.status,
        issued_at: record.issued_at.clone(),
        expires_at: record.expires_at.clone(),
        consumed_at: record.consumed_at.clone(),
        peer_org_id: record.peer_org_id.clone(),
        endpoints: record.endpoints.clone(),
        circle: record
            .scoped_grant
            .as_ref()
            .map_or(TrustCircle::SelfDevice, |g| g.circle),
        label: record.scoped_grant.as_ref().and_then(|g| g.label.clone()),
        policy: record.scoped_grant.as_ref().and_then(|g| g.policy.clone()),
        expired: false,
    };
    save_pairing_store(dir, &mut store, &now_rfc3339_internal())?;
    Ok(snapshot)
}

fn now_rfc3339_internal() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

pub fn list_peers(dir: &Path) -> L0Result<Vec<PeerSummary>> {
    let bundles = load_peers(dir)?;
    let mut out = Vec::with_capacity(bundles.len());
    for bundle in bundles {
        let key_fingerprint = peer_key_fingerprint(&bundle)?;
        let card_ids = bundle.cards.iter().map(|c| c.card_id.clone()).collect();
        let metadata = load_peer_metadata(dir, &bundle.org_id);
        out.push(PeerSummary {
            org_id: bundle.org_id,
            principal_id: bundle.principal_id,
            harness_id: bundle.harness_id,
            instance_id: bundle.instance_id,
            org_key_id: bundle.org_key_id,
            org_public_key: bundle.org_public_key,
            key_fingerprint,
            cards_count: bundle.cards.len(),
            card_ids,
            surface_descriptor: bundle.surface_descriptor,
            agent_surface: bundle.agent_surface,
            compute_surface: bundle.compute_surface,
            metadata,
        });
    }
    Ok(out)
}

/// Immediately revoke local trust for `org_id` by deleting its peer bundle,
/// TOFU pin, and endpoint metadata, and recording a signed audit event.
pub fn revoke_peer(dir: &Path, org_id: &str, now: &str) -> L0Result<PeerRevokeSummary> {
    let state = load_state(dir)?;
    let summary = revoke_peer_deferred_audit(dir, org_id)?;
    record_local_audit_event_with_state(
        dir,
        &state,
        "peer.revoked",
        &json!({ "revoked_org_id": org_id }),
        now,
    )?;
    Ok(summary)
}

/// Remove `org_id`'s local trust files without decrypting `keystore.json` or
/// appending to `audit.jsonl` (so `ControlServer` can record the audit event
/// through `NodeServer::record_control_audit_event` under lock).
pub fn revoke_peer_deferred_audit(dir: &Path, org_id: &str) -> L0Result<PeerRevokeSummary> {
    validate_identifier("org", org_id)?;
    let candidates = [
        peer_path(dir, org_id),
        peer_pin_path(dir, org_id),
        peer_meta_path(dir, org_id),
    ];
    let mut removed_files = Vec::new();
    for path in candidates {
        if path.exists() {
            fs::remove_file(&path)?;
            removed_files.push(path);
        }
    }
    if removed_files.is_empty() {
        return Err(L0Error::State(format!(
            "unknown peer `{org_id}`; nothing to revoke"
        )));
    }
    Ok(PeerRevokeSummary {
        org_id: org_id.to_string(),
        removed_files,
    })
}

/// Pre-loaded signing context for standalone `ControlServer` audit writes
/// (avoids re-running `scrypt` on `keystore.json` per control event).
#[derive(Clone)]
pub struct LocalAuditSigner {
    network_id: String,
    org_key_id: String,
    org_key: SigningKey,
    identity: IdentityChain,
}

impl LocalAuditSigner {
    pub fn load(dir: &Path) -> L0Result<Self> {
        let state = load_state(dir)?;
        Ok(Self {
            network_id: state.config.network_id.clone(),
            org_key_id: state.config.org_key_id.clone(),
            identity: state.identity(),
            org_key: state.org_key,
        })
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.org_key.verifying_key()
    }

    pub fn record_event(
        &self,
        dir: &Path,
        event_name: &str,
        payload: &Value,
        now: &str,
    ) -> L0Result<AuditEvent> {
        let previous = audit_resume(dir)?;
        let payload_hash =
            sha256_jcs(payload).map_err(|_| L0Error::Protocol(ErrorCode::AuditWriteFailed))?;
        let mut event = AuditEvent {
            record_type: "AuditEvent".into(),
            catalog_version: "a2a-audit/v0.2.1".into(),
            event_id: format!("event-{}", unique_suffix(now)),
            network_id: self.network_id.clone(),
            trace_id: format!("control-{}", unique_suffix(now)),
            task_id: None,
            event_name: event_name.to_string(),
            actor: self.identity.clone(),
            occurred_at: now.to_string(),
            event_payload_hash: payload_hash,
            previous_event_hash: previous.map(|(hash, _)| hash),
            retention_class: "standard".into(),
            signature: empty_signature(&self.org_key_id),
        };
        event.signature = sign_excluding(&event, &["signature"], &self.org_key, &self.org_key_id)?;
        append_audit_event(dir, &event)?;
        Ok(event)
    }
}

pub fn record_local_audit_event(
    dir: &Path,
    event_name: &str,
    payload: &Value,
    now: &str,
) -> L0Result<AuditEvent> {
    let state = load_state(dir)?;
    record_local_audit_event_with_state(dir, &state, event_name, payload, now)
}

fn record_local_audit_event_with_state(
    dir: &Path,
    state: &LoadedState,
    event_name: &str,
    payload: &Value,
    now: &str,
) -> L0Result<AuditEvent> {
    let previous = audit_resume(dir)?;
    let payload_hash =
        sha256_jcs(payload).map_err(|_| L0Error::Protocol(ErrorCode::AuditWriteFailed))?;
    let mut event = AuditEvent {
        record_type: "AuditEvent".into(),
        catalog_version: "a2a-audit/v0.2.1".into(),
        event_id: format!("event-{}", unique_suffix(now)),
        network_id: state.config.network_id.clone(),
        trace_id: format!("control-{}", unique_suffix(now)),
        task_id: None,
        event_name: event_name.to_string(),
        actor: state.identity(),
        occurred_at: now.to_string(),
        event_payload_hash: payload_hash,
        previous_event_hash: previous.map(|(hash, _)| hash),
        retention_class: "standard".into(),
        signature: empty_signature(&state.config.org_key_id),
    };
    event.signature = sign_excluding(
        &event,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    append_audit_event(dir, &event)?;
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::l0::{audit, init};
    use crate::storage::l0_net::{import_peer, NodeServer};
    use crate::support::TEST_ENV_LOCK;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "a2a-pairing-{label}-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pairing_create_accept_offer_and_ack_establishes_mutual_trust_and_blocks_replay() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-pairing");
        let dir_a = temp_dir("org-a");
        let dir_b = temp_dir("org-b");
        let now = "2026-12-27T12:00:00Z";
        init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
        init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();

        let created = create_pairing_offer(
            &dir_a,
            300,
            PairingEndpoints {
                relay_url: Some("wss://relay.example.test:9443".into()),
                oracle_url: Some("https://oracle.example.test:8443".into()),
            },
            false,
            now,
        )
        .unwrap();
        assert!(created.code.starts_with(PAIRING_OFFER_PREFIX));

        let accepted_b =
            accept_pairing_code(&dir_b, &created.code, false, "2026-12-27T12:01:00Z").unwrap();
        assert_eq!(accepted_b.kind, PairingKind::Offer);
        assert_eq!(accepted_b.peer_org_id, "org-a");
        let ack_code = accepted_b.ack_code.expect("reciprocal ack code");
        assert!(ack_code.starts_with(PAIRING_ACK_PREFIX));

        // Replaying the same offer on B fails closed.
        let replay_b = accept_pairing_code(&dir_b, &created.code, false, "2026-12-27T12:01:05Z");
        assert!(replay_b.is_err());

        // A accepts B's reciprocal ack.
        let accepted_a =
            accept_pairing_code(&dir_a, &ack_code, false, "2026-12-27T12:01:10Z").unwrap();
        assert_eq!(accepted_a.kind, PairingKind::Ack);
        assert_eq!(accepted_a.peer_org_id, "org-b");

        // Replaying the same ack on A fails closed.
        let replay_a = accept_pairing_code(&dir_a, &ack_code, false, "2026-12-27T12:01:15Z");
        assert!(replay_a.is_err());

        assert_eq!(list_peers(&dir_a).unwrap().len(), 1);
        assert_eq!(list_peers(&dir_b).unwrap().len(), 1);
        assert!(audit(&dir_a, true).unwrap().0.verified);
        assert!(audit(&dir_b, true).unwrap().0.verified);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn expired_tampered_and_forged_pairing_codes_fail_closed() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-pairing");
        let dir_a = temp_dir("exp-a");
        let dir_b = temp_dir("exp-b");
        let now = "2026-12-27T12:00:00Z";
        init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
        init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();

        let created =
            create_pairing_offer(&dir_a, 60, PairingEndpoints::default(), false, now).unwrap();

        // Expired at T + 60s.
        assert!(accept_pairing_code(&dir_b, &created.code, false, "2026-12-27T12:01:00Z").is_err());

        // Tampered base64 character fails closed.
        let mut chars: Vec<char> = created.code.chars().collect();
        let last = chars.len() - 5;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert!(accept_pairing_code(&dir_b, &tampered, false, "2026-12-27T12:00:10Z").is_err());

        // Cleartext non-loopback relay inside pairing code fails closed.
        assert!(create_pairing_offer(
            &dir_a,
            60,
            PairingEndpoints {
                relay_url: Some("ws://evil.example.com:9000".into()),
                oracle_url: None,
            },
            false,
            now
        )
        .is_err());

        // Self-accept fails closed.
        assert!(accept_pairing_code(&dir_a, &created.code, false, "2026-12-27T12:00:10Z").is_err());

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn peer_revoke_deletes_trust_and_invalidates_node_server_cache() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-pairing");
        let dir_a = temp_dir("rev-a");
        let dir_b = temp_dir("rev-b");
        let now = "2026-12-27T12:00:00Z";
        init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
        init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();
        let peer_b = export_peer(&dir_b, now).unwrap();
        import_peer(&dir_a, &peer_b).unwrap();

        let server = NodeServer::load_with_revocation(
            &dir_a,
            "https://oracle.example.test:8443/revocation/query",
            crate::kernel::revocation::OracleClientConfig::default(),
        )
        .unwrap();
        assert!(server.has_cached_peer_or_load("org-b"));

        revoke_peer(&dir_a, "org-b", "2026-12-27T12:02:00Z").unwrap();
        server.invalidate_peer("org-b");
        assert!(!server.has_cached_peer_or_load("org-b"));
        assert!(list_peers(&dir_a).unwrap().is_empty());
        assert!(audit(&dir_a, true).unwrap().0.verified);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn oversized_ttl_pairing_tampered_profile_and_incremental_audit_behave_safely() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-pairing");
        let dir_a = temp_dir("inc-a");
        let dir_b = temp_dir("inc-b");
        let now = "2026-12-27T12:00:00Z";
        init(&dir_a, "org-a", "alice", "harness-a", now).unwrap();
        init(&dir_b, "org-b", "bob", "harness-b", now).unwrap();

        // 1. Craft a signed pairing offer with TTL > MAX_PAIRING_TTL_SECONDS (e.g. +365 days).
        let state_b = load_state(&dir_b).unwrap();
        let peer_b = export_peer(&dir_b, now).unwrap();
        let body = PairingBody {
            version: PAIRING_PROTOCOL_VERSION.into(),
            kind: PairingKind::Offer,
            pairing_id: "pair-oversized-ttl".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            issued_at: now.into(),
            expires_at: "2028-12-27T12:00:00Z".into(),
            endpoints: PairingEndpoints::default(),
            peer: peer_b,
            scoped_grant: None,
        };
        let oversized_code = encode_pairing_envelope(PAIRING_OFFER_PREFIX, body, &state_b).unwrap();
        assert!(accept_pairing_code(&dir_a, &oversized_code, false, now).is_err());

        // 2. Tampered `node-profile.json` containing `state_dir` in `surface_roots` fails closed.
        let tampered_profile = NodeProfile {
            surface_roots: vec![dir_a.clone()],
            ..NodeProfile::default()
        };
        fs::write(
            node_profile_path(&dir_a),
            serde_json::to_vec_pretty(&tampered_profile).unwrap(),
        )
        .unwrap();
        assert!(load_node_profile(&dir_a).is_err());
        let _ = fs::remove_file(node_profile_path(&dir_a));

        // 3. Incremental audit verification with cached VerifyingKey (zero scrypt).
        let vk = load_state(&dir_a).unwrap().org_key.verifying_key();
        record_local_audit_event(&dir_a, "test.one", &json!({"n": 1}), now).unwrap();
        let inc1 = crate::storage::l0::audit_verify_incremental(&dir_a, &vk, 0, None, 0).unwrap();
        assert_eq!(inc1.total_events, 1);
        assert_eq!(inc1.new_events.len(), 1);

        // No file changes -> zero new events.
        let inc2 = crate::storage::l0::audit_verify_incremental(
            &dir_a,
            &vk,
            inc1.file_len,
            inc1.last_event_hash.as_deref(),
            inc1.total_events,
        )
        .unwrap();
        assert_eq!(inc2.new_events.len(), 0);
        assert_eq!(inc2.file_len, inc1.file_len);

        // Append second event -> verifies only the newly appended event.
        record_local_audit_event(&dir_a, "test.two", &json!({"n": 2}), now).unwrap();
        let inc3 = crate::storage::l0::audit_verify_incremental(
            &dir_a,
            &vk,
            inc2.file_len,
            inc2.last_event_hash.as_deref(),
            inc2.total_events,
        )
        .unwrap();
        assert_eq!(inc3.total_events, 2);
        assert_eq!(inc3.new_events.len(), 1);
        assert_eq!(inc3.new_events[0].1.event_name, "test.two");

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
