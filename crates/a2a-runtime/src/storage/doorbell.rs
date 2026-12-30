//! Stranger Public Agent Card & Doorbell (`Knock`) protocol.
//!
//! Security invariants:
//! - Fail-closed: `doorbell_enabled` defaults to `false`; all incoming knocks
//!   are rejected when disabled.
//! - Public Agent Cards NEVER expose private directories, private agents, host
//!   paths, or private relay credentials — only public identity, fingerprint,
//!   public relay route hint, and explicitly `public_discoverable` surfaces.
//! - Anti-abuse guardrails: persistent `blocked_peers` list (silent drop),
//!   bounded pending queue (`<= 64`), and per-fingerprint cooldown rate limit.
//! - Owner 4-way disposition: `reject`, `block`, `allow_guest_once`
//!   (`max_calls = 1`, `ttl_secs <= 1800`), or `promote_friend` with explicit
//!   fail-closed `PeerPolicy`.

use crate::storage::l0::{
    empty_signature, hex_decode, hex_encode, load_json, load_state, offset, sign_excluding,
};
use crate::storage::l0_net::{verify_peer_bundle, write_restricted_state_file, PeerBundle};
use crate::storage::pairing::{save_peer_metadata, PeerMetadata};
use crate::storage::trust::{
    normalize_peer_policy, validate_peer_policy, PeerApprovalMode, PeerPolicy, TrustCircle,
    DEFAULT_GUEST_MAX_CALLS, MAX_GUEST_TTL_SECS, TRUST_CIRCLE_SPEC_VERSION,
};
use crate::support::{validate_identifier, L0Error, L0Result};
use a2a_crypto::sha256_jcs;
use a2a_identity_policy::{verify_record, verifying_key_from_bytes};
use a2a_protocol::{ErrorCode, Signature, StandardSurfaceKind};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

pub const KNOCK_WIRE_MAGIC: &[u8; 4] = b"A2KN";
pub const MAX_PENDING_KNOCKS: usize = 64;
pub const MAX_SEEN_KNOCK_IDS: usize = 512;
pub const MAX_KNOCK_AGE_SECS: i64 = 300;
pub const MAX_KNOCK_FUTURE_SKEW_SECS: i64 = 60;
pub const DEFAULT_KNOCK_COOLDOWN_SECS: u64 = 60;
const DOORBELL_CONFIG_FILE: &str = "doorbell.json";
const PENDING_KNOCKS_FILE: &str = "knocks.json";
const BLOCKED_PEERS_FILE: &str = "blocked-peers.json";
const DOORBELL_VERSION: u32 = 1;

static DOORBELL_LOCK: Mutex<()> = Mutex::new(());

/// One publicly advertised surface summary on a [`PublicAgentCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicSurfaceEntry {
    pub surface_kind: StandardSurfaceKind,
    pub surface_id: String,
    pub title: String,
    #[serde(default)]
    pub summary: String,
    pub public_discoverable: bool,
}

/// Persisted node doorbell settings (`<state_dir>/doorbell.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoorbellConfig {
    pub version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_relay_hint: Option<String>,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_max_pending")]
    pub max_pending: usize,
    #[serde(default)]
    pub public_surfaces: Vec<PublicSurfaceEntry>,
}

fn default_cooldown_secs() -> u64 {
    DEFAULT_KNOCK_COOLDOWN_SECS
}

fn default_max_pending() -> usize {
    MAX_PENDING_KNOCKS
}

impl Default for DoorbellConfig {
    fn default() -> Self {
        Self {
            version: DOORBELL_VERSION,
            enabled: false,
            public_relay_hint: None,
            cooldown_secs: DEFAULT_KNOCK_COOLDOWN_SECS,
            max_pending: MAX_PENDING_KNOCKS,
            public_surfaces: Vec::new(),
        }
    }
}

/// Publicly shareable stranger discovery card (zero private paths or agents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicAgentCard {
    pub spec_version: String,
    pub record_type: String,
    pub org_id: String,
    pub org_key_id: String,
    pub org_public_key: String,
    pub key_fingerprint: String,
    pub encryption_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_relay_hint: Option<String>,
    pub public_surfaces: Vec<PublicSurfaceEntry>,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

/// Signed stranger knock request delivered over the blind relay or locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnockRequest {
    pub spec_version: String,
    pub record_type: String,
    pub knock_id: String,
    pub sender_org_id: String,
    pub sender_public_key: String,
    pub sender_key_fingerprint: String,
    pub sender_name: String,
    pub message: String,
    pub requested_surface_kind: StandardSurfaceKind,
    pub requested_surface_id: String,
    pub requested_purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_peer_bundle: Option<PeerBundle>,
    pub created_at: String,
    pub signature: Signature,
}

/// Persisted pending knock item awaiting owner decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingKnock {
    pub knock_id: String,
    pub sender_org_id: String,
    pub sender_public_key: String,
    pub sender_key_fingerprint: String,
    pub sender_name: String,
    pub message: String,
    pub requested_surface_kind: StandardSurfaceKind,
    pub requested_surface_id: String,
    pub requested_purpose: String,
    pub received_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_peer_bundle: Option<PeerBundle>,
}

/// Sanitized view exposed over the Control API / UI (omits bulky bundle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnockPublicView {
    pub knock_id: String,
    pub sender_org_id: String,
    pub sender_key_fingerprint: String,
    pub sender_name: String,
    pub message: String,
    pub requested_surface_kind: StandardSurfaceKind,
    pub requested_surface_id: String,
    pub requested_purpose: String,
    pub received_at: String,
    pub has_peer_bundle: bool,
}

impl From<&PendingKnock> for KnockPublicView {
    fn from(k: &PendingKnock) -> Self {
        Self {
            knock_id: k.knock_id.clone(),
            sender_org_id: k.sender_org_id.clone(),
            sender_key_fingerprint: k.sender_key_fingerprint.clone(),
            sender_name: k.sender_name.clone(),
            message: k.message.clone(),
            requested_surface_kind: k.requested_surface_kind,
            requested_surface_id: k.requested_surface_id.clone(),
            requested_purpose: k.requested_purpose.clone(),
            received_at: k.received_at.clone(),
            has_peer_bundle: k.sender_peer_bundle.is_some(),
        }
    }
}

/// Persisted permanently blocked stranger key entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedPeerEntry {
    pub key_fingerprint: String,
    pub org_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    pub blocked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingKnockStore {
    version: u32,
    knocks: Vec<PendingKnock>,
    #[serde(default)]
    last_seen_by_fingerprint: BTreeMap<String, String>,
    #[serde(default)]
    seen_knock_ids: BTreeMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockedPeersStore {
    version: u32,
    entries: Vec<BlockedPeerEntry>,
}

/// Outcome of receiving an incoming [`KnockRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum KnockReceiveOutcome {
    Accepted { knock_id: String },
    RejectedDisabled,
    SilentlyBlocked,
    RateLimited,
    QueueFull,
    SurfaceNotPublic,
}

/// Owner's 4-way disposition of a pending knock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum KnockDecision {
    Reject {
        #[serde(default)]
        reason: Option<String>,
    },
    Block {
        #[serde(default)]
        reason: Option<String>,
    },
    AllowGuestOnce {
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    PromoteFriend {
        #[serde(default)]
        label: Option<String>,
        policy: PeerPolicy,
    },
}

/// Summary returned after an owner decides a pending knock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnockDecisionSummary {
    pub knock_id: String,
    pub sender_org_id: String,
    pub sender_key_fingerprint: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_circle: Option<TrustCircle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

fn doorbell_config_path(dir: &Path) -> PathBuf {
    dir.join(DOORBELL_CONFIG_FILE)
}

fn pending_knocks_path(dir: &Path) -> PathBuf {
    dir.join(PENDING_KNOCKS_FILE)
}

fn blocked_peers_path(dir: &Path) -> PathBuf {
    dir.join(BLOCKED_PEERS_FILE)
}

pub fn load_doorbell_config(dir: &Path) -> L0Result<DoorbellConfig> {
    let path = doorbell_config_path(dir);
    if !path.exists() {
        return Ok(DoorbellConfig::default());
    }
    let cfg: DoorbellConfig = load_json(&path)?;
    if cfg.version != DOORBELL_VERSION {
        return Err(L0Error::State(format!(
            "unsupported doorbell.json version `{}`",
            cfg.version
        )));
    }
    Ok(cfg)
}

pub fn save_doorbell_config(dir: &Path, mut cfg: DoorbellConfig) -> L0Result<DoorbellConfig> {
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cfg.version = DOORBELL_VERSION;
    if cfg.max_pending == 0 || cfg.max_pending > MAX_PENDING_KNOCKS {
        return Err(L0Error::State(format!(
            "doorbell max_pending must be between 1 and {MAX_PENDING_KNOCKS}"
        )));
    }
    if let Some(ref hint) = cfg.public_relay_hint {
        if hint.trim().is_empty() || hint.len() > 256 || hint.chars().any(char::is_control) {
            return Err(L0Error::State("invalid public_relay_hint".into()));
        }
    }
    for entry in &cfg.public_surfaces {
        if entry.surface_id.trim().is_empty()
            || entry.surface_id.len() > 256
            || entry.surface_id.chars().any(char::is_control)
        {
            return Err(L0Error::State(format!(
                "invalid public surface_id `{}`",
                entry.surface_id
            )));
        }
        if entry.title.trim().is_empty()
            || entry.title.len() > 128
            || entry.title.chars().any(char::is_control)
        {
            return Err(L0Error::State("invalid public surface title".into()));
        }
        if entry.summary.len() > 512 || entry.summary.chars().any(char::is_control) {
            return Err(L0Error::State("invalid public surface summary".into()));
        }
    }
    fs::create_dir_all(dir)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    write_restricted_state_file(&doorbell_config_path(dir), &bytes)?;
    Ok(cfg)
}

fn load_blocked_store(dir: &Path) -> L0Result<BlockedPeersStore> {
    let path = blocked_peers_path(dir);
    if !path.exists() {
        return Ok(BlockedPeersStore {
            version: DOORBELL_VERSION,
            entries: Vec::new(),
        });
    }
    load_json(&path)
}

fn save_blocked_store(dir: &Path, store: &BlockedPeersStore) -> L0Result<()> {
    let bytes = serde_json::to_vec_pretty(store)?;
    write_restricted_state_file(&blocked_peers_path(dir), &bytes)
}

fn load_knocks_store(dir: &Path) -> L0Result<PendingKnockStore> {
    let path = pending_knocks_path(dir);
    if !path.exists() {
        return Ok(PendingKnockStore {
            version: DOORBELL_VERSION,
            knocks: Vec::new(),
            last_seen_by_fingerprint: BTreeMap::new(),
            seen_knock_ids: BTreeMap::new(),
        });
    }
    load_json(&path)
}

fn save_knocks_store(dir: &Path, store: &PendingKnockStore) -> L0Result<()> {
    let bytes = serde_json::to_vec_pretty(store)?;
    write_restricted_state_file(&pending_knocks_path(dir), &bytes)
}

pub fn list_blocked_peers(dir: &Path) -> L0Result<Vec<BlockedPeerEntry>> {
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(load_blocked_store(dir)?.entries)
}

pub fn unblock_peer(dir: &Path, key_fingerprint_or_org: &str) -> L0Result<bool> {
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut store = load_blocked_store(dir)?;
    let before = store.entries.len();
    store.entries.retain(|e| {
        e.key_fingerprint != key_fingerprint_or_org && e.org_id != key_fingerprint_or_org
    });
    let removed = store.entries.len() < before;
    if removed {
        save_blocked_store(dir, &store)?;
    }
    Ok(removed)
}

/// Export a signed [`PublicAgentCard`] containing ONLY explicitly
/// `public_discoverable` surfaces when `doorbell.enabled == true`.
pub fn export_public_agent_card(dir: &Path, now: &str) -> L0Result<PublicAgentCard> {
    let cfg = load_doorbell_config(dir)?;
    if !cfg.enabled {
        return Err(L0Error::State(
            "doorbell is disabled; enable doorbell_enabled before exporting a public agent card"
                .into(),
        ));
    }
    let public_surfaces: Vec<PublicSurfaceEntry> = cfg
        .public_surfaces
        .into_iter()
        .filter(|s| s.public_discoverable)
        .collect();
    if public_surfaces.is_empty() {
        return Err(L0Error::State(
            "no public_discoverable surfaces configured; refusing to export empty public agent card"
                .into(),
        ));
    }
    let state = load_state(dir)?;
    let org_public_key = hex_encode(&state.org_key.verifying_key().to_bytes());
    let key_fingerprint = sha256_jcs(&org_public_key)
        .map_err(|_| L0Error::State("failed to fingerprint org public key".into()))?;
    let issued_at = now.to_string();
    let expires_at = offset(now, 7 * 24 * 60 * 60)?;
    let mut card = PublicAgentCard {
        spec_version: TRUST_CIRCLE_SPEC_VERSION.into(),
        record_type: "PublicAgentCard".into(),
        org_id: state.config.org_id.clone(),
        org_key_id: state.config.org_key_id.clone(),
        org_public_key,
        key_fingerprint,
        encryption_public_key: hex_encode(&state.encryption_public),
        public_relay_hint: cfg.public_relay_hint,
        public_surfaces,
        issued_at,
        expires_at,
        signature: empty_signature(&state.config.org_key_id),
    };
    card.signature = sign_excluding(
        &card,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    Ok(card)
}

/// Verify a stranger's [`PublicAgentCard`] signature and fingerprint.
pub fn verify_public_agent_card(card: &PublicAgentCard, now: &str) -> L0Result<()> {
    if card.spec_version != TRUST_CIRCLE_SPEC_VERSION || card.record_type != "PublicAgentCard" {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    validate_identifier("org", &card.org_id)?;
    let pk_bytes = hex_decode(&card.org_public_key)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| L0Error::State("invalid public card org_public_key".into()))?;
    let vk = verifying_key_from_bytes(&pk_arr).map_err(L0Error::Protocol)?;
    let expected_fp = sha256_jcs(&card.org_public_key)
        .map_err(|_| L0Error::State("failed to fingerprint public card".into()))?;
    if card.key_fingerprint != expected_fp {
        return Err(L0Error::State(
            "public agent card fingerprint mismatch".into(),
        ));
    }
    let now_dt = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let exp_dt = OffsetDateTime::parse(&card.expires_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if now_dt >= exp_dt {
        return Err(L0Error::Protocol(ErrorCode::EnvExpired));
    }
    verify_record(card, &card.signature, &["signature"], &vk)?;
    Ok(())
}

/// Create and sign a [`KnockRequest`] from the local node to a stranger node.
#[allow(clippy::too_many_arguments)]
pub fn create_signed_knock(
    dir: &Path,
    sender_name: &str,
    message: &str,
    requested_surface_kind: StandardSurfaceKind,
    requested_surface_id: &str,
    requested_purpose: &str,
    include_peer_bundle: bool,
    now: &str,
) -> L0Result<KnockRequest> {
    if sender_name.trim().is_empty()
        || sender_name.len() > 128
        || sender_name.chars().any(char::is_control)
    {
        return Err(L0Error::State("invalid knock sender_name".into()));
    }
    if message.len() > 1024 || message.chars().any(char::is_control) {
        return Err(L0Error::State("invalid knock message".into()));
    }
    if requested_surface_id.trim().is_empty()
        || requested_surface_id.len() > 256
        || requested_surface_id.chars().any(char::is_control)
    {
        return Err(L0Error::State("invalid requested_surface_id".into()));
    }
    if requested_purpose.trim().is_empty()
        || requested_purpose.len() > 512
        || requested_purpose.chars().any(char::is_control)
    {
        return Err(L0Error::State("invalid requested_purpose".into()));
    }

    let state = load_state(dir)?;
    let sender_public_key = hex_encode(&state.org_key.verifying_key().to_bytes());
    let sender_key_fingerprint = sha256_jcs(&sender_public_key)
        .map_err(|_| L0Error::State("failed to fingerprint sender key".into()))?;
    let mut rnd = [0u8; 12];
    OsRng.fill_bytes(&mut rnd);
    let knock_id = format!("knock-{}", hex_encode(&rnd));
    let sender_peer_bundle = if include_peer_bundle {
        Some(crate::storage::l0_net::export_peer(dir, now)?)
    } else {
        None
    };

    let mut req = KnockRequest {
        spec_version: TRUST_CIRCLE_SPEC_VERSION.into(),
        record_type: "KnockRequest".into(),
        knock_id,
        sender_org_id: state.config.org_id.clone(),
        sender_public_key,
        sender_key_fingerprint,
        sender_name: sender_name.trim().to_string(),
        message: message.to_string(),
        requested_surface_kind,
        requested_surface_id: requested_surface_id.trim().to_string(),
        requested_purpose: requested_purpose.trim().to_string(),
        sender_peer_bundle,
        created_at: now.to_string(),
        signature: empty_signature(&state.config.org_key_id),
    };
    req.signature = sign_excluding(
        &req,
        &["signature"],
        &state.org_key,
        &state.config.org_key_id,
    )?;
    Ok(req)
}

/// Encode a [`KnockRequest`] into a wire frame (`A2KN || json`) suitable for
/// blind relay forwarding via `encode_routed_frame`.
pub fn encode_knock_wire(req: &KnockRequest) -> L0Result<Vec<u8>> {
    let payload = serde_json::to_vec(req)?;
    let mut wire = Vec::with_capacity(KNOCK_WIRE_MAGIC.len() + payload.len());
    wire.extend_from_slice(KNOCK_WIRE_MAGIC);
    wire.extend_from_slice(&payload);
    Ok(wire)
}

/// Decode a `A2KN || json` wire frame into a [`KnockRequest`].
pub fn decode_knock_wire(wire: &[u8]) -> L0Result<KnockRequest> {
    let body = wire
        .strip_prefix(KNOCK_WIRE_MAGIC)
        .ok_or(L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    Ok(serde_json::from_slice(body)?)
}

/// Verify and process an incoming [`KnockRequest`] against doorbell enabled
/// state, persistent blocklist, public surface allowlist, cooldown, and queue
/// bounds.
pub fn receive_knock(dir: &Path, knock: KnockRequest, now: &str) -> L0Result<KnockReceiveOutcome> {
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cfg = load_doorbell_config(dir)?;
    if !cfg.enabled {
        return Ok(KnockReceiveOutcome::RejectedDisabled);
    }

    // Verify request integrity and Ed25519 signature BEFORE checking queue/cooldown.
    if knock.spec_version != TRUST_CIRCLE_SPEC_VERSION || knock.record_type != "KnockRequest" {
        return Err(L0Error::Protocol(ErrorCode::EnvPayloadInvalid));
    }
    validate_identifier("knock_id", &knock.knock_id)?;
    validate_identifier("org", &knock.sender_org_id)?;
    let pk_bytes = hex_decode(&knock.sender_public_key)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| L0Error::State("invalid knock sender_public_key".into()))?;
    let vk = verifying_key_from_bytes(&pk_arr).map_err(L0Error::Protocol)?;
    let expected_fp = sha256_jcs(&knock.sender_public_key)
        .map_err(|_| L0Error::State("failed to hash sender key".into()))?;
    if knock.sender_key_fingerprint != expected_fp {
        return Err(L0Error::State("knock sender fingerprint mismatch".into()));
    }
    verify_record(&knock, &knock.signature, &["signature"], &vk)?;

    if let Some(ref bundle) = knock.sender_peer_bundle {
        if bundle.org_id != knock.sender_org_id || bundle.org_public_key != knock.sender_public_key
        {
            return Err(L0Error::State(
                "knock sender_peer_bundle identity mismatch".into(),
            ));
        }
        verify_peer_bundle(bundle)?;
    }

    // Persistent blocklist -> silent drop without alerting owner.
    let blocked = load_blocked_store(dir)?;
    if blocked.entries.iter().any(|entry| {
        entry.key_fingerprint == knock.sender_key_fingerprint || entry.org_id == knock.sender_org_id
    }) {
        return Ok(KnockReceiveOutcome::SilentlyBlocked);
    }

    // Requested surface must be explicitly marked public_discoverable.
    let surface_is_public = cfg.public_surfaces.iter().any(|entry| {
        entry.public_discoverable
            && entry.surface_kind == knock.requested_surface_kind
            && entry.surface_id == knock.requested_surface_id
    });
    if !surface_is_public {
        return Ok(KnockReceiveOutcome::SurfaceNotPublic);
    }

    let now_dt = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let created_dt = OffsetDateTime::parse(&knock.created_at, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if (now_dt - created_dt) > Duration::seconds(MAX_KNOCK_AGE_SECS)
        || (created_dt - now_dt) > Duration::seconds(MAX_KNOCK_FUTURE_SKEW_SECS)
    {
        return Err(L0Error::Protocol(ErrorCode::EnvExpired));
    }

    let mut store = load_knocks_store(dir)?;

    if store.seen_knock_ids.contains_key(&knock.knock_id)
        || store.knocks.iter().any(|k| k.knock_id == knock.knock_id)
    {
        return Err(L0Error::State(
            "duplicate or replayed knock_id rejected".into(),
        ));
    }

    // Per-fingerprint cooldown rate limit.
    if cfg.cooldown_secs > 0 {
        if let Some(last_seen) = store
            .last_seen_by_fingerprint
            .get(&knock.sender_key_fingerprint)
        {
            if let Ok(last_dt) = OffsetDateTime::parse(last_seen, &Rfc3339) {
                if (now_dt - last_dt) < Duration::seconds(cfg.cooldown_secs as i64) {
                    return Ok(KnockReceiveOutcome::RateLimited);
                }
            }
        }
    }

    let cap = cfg.max_pending.clamp(1, MAX_PENDING_KNOCKS);
    if store.knocks.len() >= cap {
        return Ok(KnockReceiveOutcome::QueueFull);
    }

    let knock_id = knock.knock_id.clone();
    store
        .seen_knock_ids
        .insert(knock_id.clone(), now.to_string());
    while store.seen_knock_ids.len() > MAX_SEEN_KNOCK_IDS {
        if let Some(oldest_key) = store
            .seen_knock_ids
            .iter()
            .min_by(|a, b| a.1.cmp(b.1))
            .map(|(k, _)| k.clone())
        {
            store.seen_knock_ids.remove(&oldest_key);
        } else {
            break;
        }
    }
    store
        .last_seen_by_fingerprint
        .insert(knock.sender_key_fingerprint.clone(), now.to_string());
    store.knocks.push(PendingKnock {
        knock_id: knock.knock_id,
        sender_org_id: knock.sender_org_id,
        sender_public_key: knock.sender_public_key,
        sender_key_fingerprint: knock.sender_key_fingerprint,
        sender_name: knock.sender_name,
        message: knock.message,
        requested_surface_kind: knock.requested_surface_kind,
        requested_surface_id: knock.requested_surface_id,
        requested_purpose: knock.requested_purpose,
        received_at: now.to_string(),
        sender_peer_bundle: knock.sender_peer_bundle,
    });
    save_knocks_store(dir, &store)?;
    Ok(KnockReceiveOutcome::Accepted { knock_id })
}

pub fn list_pending_knocks(dir: &Path) -> L0Result<Vec<KnockPublicView>> {
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let store = load_knocks_store(dir)?;
    Ok(store.knocks.iter().map(KnockPublicView::from).collect())
}

/// Apply the node owner's 4-way decision to a pending knock.
pub fn decide_knock(
    dir: &Path,
    knock_id: &str,
    decision: KnockDecision,
    now: &str,
) -> L0Result<KnockDecisionSummary> {
    validate_identifier("knock_id", knock_id)?;
    let _guard = DOORBELL_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut store = load_knocks_store(dir)?;
    let idx = store
        .knocks
        .iter()
        .position(|k| k.knock_id == knock_id)
        .ok_or_else(|| L0Error::State(format!("pending knock `{knock_id}` not found")))?;
    let knock = store.knocks.remove(idx);

    let summary = match decision {
        KnockDecision::Reject { .. } => KnockDecisionSummary {
            knock_id: knock.knock_id,
            sender_org_id: knock.sender_org_id,
            sender_key_fingerprint: knock.sender_key_fingerprint,
            action: "reject".into(),
            assigned_circle: None,
            expires_at: None,
        },
        KnockDecision::Block { reason } => {
            let mut blocked = load_blocked_store(dir)?;
            if !blocked
                .entries
                .iter()
                .any(|e| e.key_fingerprint == knock.sender_key_fingerprint)
            {
                blocked.entries.push(BlockedPeerEntry {
                    key_fingerprint: knock.sender_key_fingerprint.clone(),
                    org_id: knock.sender_org_id.clone(),
                    public_key: Some(knock.sender_public_key.clone()),
                    blocked_at: now.to_string(),
                    reason,
                });
                save_blocked_store(dir, &blocked)?;
            }
            KnockDecisionSummary {
                knock_id: knock.knock_id,
                sender_org_id: knock.sender_org_id,
                sender_key_fingerprint: knock.sender_key_fingerprint,
                action: "block".into(),
                assigned_circle: None,
                expires_at: None,
            }
        }
        KnockDecision::AllowGuestOnce { ttl_secs } => {
            let ttl = ttl_secs.unwrap_or(MAX_GUEST_TTL_SECS);
            if ttl == 0 || ttl > MAX_GUEST_TTL_SECS {
                return Err(L0Error::State(format!(
                    "guest ttl_secs must be between 1 and {MAX_GUEST_TTL_SECS}"
                )));
            }
            let expires_at = offset(now, ttl as i64)?;
            let policy = normalize_peer_policy(
                TrustCircle::Guest,
                PeerPolicy {
                    allowed_surface_kinds: vec![knock.requested_surface_kind],
                    allowed_surface_ids: vec![knock.requested_surface_id.clone()],
                    approval_mode: PeerApprovalMode::BoundedBudget,
                    max_calls: Some(DEFAULT_GUEST_MAX_CALLS),
                    used_calls: 0,
                    max_bytes: None,
                    used_bytes: 0,
                    expires_at: Some(expires_at.clone()),
                    label: Some(knock.sender_name.clone()),
                },
            );
            validate_peer_policy(TrustCircle::Guest, &policy, now)?;
            let meta = PeerMetadata {
                relay_url: None,
                oracle_url: None,
                paired_at: Some(now.to_string()),
                pairing_id: Some(knock.knock_id.clone()),
                circle: TrustCircle::Guest,
                label: Some(knock.sender_name),
                policy: Some(policy),
            };
            if let Some(ref bundle) = knock.sender_peer_bundle {
                // Zero-grace-window: persist PeerMetadata BEFORE import_peer under ACL lock.
                crate::storage::trust::install_peer_with_metadata_atomic(dir, bundle, &meta)?;
            } else {
                save_peer_metadata(dir, &knock.sender_org_id, &meta)?;
            }
            KnockDecisionSummary {
                knock_id: knock.knock_id,
                sender_org_id: knock.sender_org_id,
                sender_key_fingerprint: knock.sender_key_fingerprint,
                action: "allow_guest_once".into(),
                assigned_circle: Some(TrustCircle::Guest),
                expires_at: Some(expires_at),
            }
        }
        KnockDecision::PromoteFriend { label, policy } => {
            let norm = normalize_peer_policy(TrustCircle::Friend, policy);
            validate_peer_policy(TrustCircle::Friend, &norm, now)?;
            let expires_at = norm.expires_at.clone();
            let resolved_label = label
                .or_else(|| norm.label.clone())
                .or_else(|| Some(knock.sender_name.clone()));
            let meta = PeerMetadata {
                relay_url: None,
                oracle_url: None,
                paired_at: Some(now.to_string()),
                pairing_id: Some(knock.knock_id.clone()),
                circle: TrustCircle::Friend,
                label: resolved_label,
                policy: Some(norm),
            };
            if let Some(ref bundle) = knock.sender_peer_bundle {
                // Zero-grace-window: persist PeerMetadata BEFORE import_peer under ACL lock.
                crate::storage::trust::install_peer_with_metadata_atomic(dir, bundle, &meta)?;
            } else {
                save_peer_metadata(dir, &knock.sender_org_id, &meta)?;
            }
            KnockDecisionSummary {
                knock_id: knock.knock_id,
                sender_org_id: knock.sender_org_id,
                sender_key_fingerprint: knock.sender_key_fingerprint,
                action: "promote_friend".into(),
                assigned_circle: Some(TrustCircle::Friend),
                expires_at,
            }
        }
    };

    save_knocks_store(dir, &store)?;
    Ok(summary)
}
