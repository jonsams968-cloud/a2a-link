//! Three-circle trust model (`self_device` / `friend` / `guest`) and
//! fail-closed per-peer ACL (`PeerPolicy`) persistence & enforcement.
//!
//! Legacy imported peers without circle metadata automatically default to
//! [`TrustCircle::SelfDevice`] for seamless backward compatibility.

use crate::storage::pairing::{load_peer_metadata, save_peer_metadata, PeerMetadata};
use crate::support::{validate_identifier, L0Error, L0Result};
use a2a_protocol::{ErrorCode, StandardSurfaceKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

pub const TRUST_CIRCLE_SPEC_VERSION: &str = "a2a-trust-circle/v0.1";
pub const MAX_GUEST_TTL_SECS: u64 = 1_800;
pub const DEFAULT_GUEST_MAX_CALLS: u64 = 1;

static ACL_MUTATION_LOCK: Mutex<()> = Mutex::new(());

/// Three-circle trust tier for each remote peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustCircle {
    /// Same-sovereignty personal device; inherits enabled local surfaces by default.
    #[default]
    SelfDevice,
    /// Asymmetric collaborator with explicit per-peer ACL policy and optional expiry.
    Friend,
    /// Short-lived / single-use guest ticket; auto-reclaimed on expiry or exhaustion.
    Guest,
}

impl TrustCircle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfDevice => "self_device",
            Self::Friend => "friend",
            Self::Guest => "guest",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "self_device" => Some(Self::SelfDevice),
            "friend" => Some(Self::Friend),
            "guest" => Some(Self::Guest),
            _ => None,
        }
    }
}

/// Approval policy applied to a peer's authorized surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerApprovalMode {
    /// Require human approval on every remote request.
    #[default]
    AlwaysAsk,
    /// Auto-allow read-only A-class operations; require approval for higher-risk ops.
    AutoReadOnly,
    /// Allow up to `max_calls` and `max_bytes`; reject once exhausted.
    BoundedBudget,
}

impl PeerApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysAsk => "always_ask",
            Self::AutoReadOnly => "auto_read_only",
            Self::BoundedBudget => "bounded_budget",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "always_ask" => Some(Self::AlwaysAsk),
            "auto_read_only" => Some(Self::AutoReadOnly),
            "bounded_budget" => Some(Self::BoundedBudget),
            _ => None,
        }
    }
}

/// Fail-closed per-peer authorization policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerPolicy {
    #[serde(default)]
    pub allowed_surface_kinds: Vec<StandardSurfaceKind>,
    #[serde(default)]
    pub allowed_surface_ids: Vec<String>,
    #[serde(default)]
    pub approval_mode: PeerApprovalMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls: Option<u64>,
    #[serde(default)]
    pub used_calls: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            allowed_surface_kinds: Vec::new(),
            allowed_surface_ids: Vec::new(),
            approval_mode: PeerApprovalMode::AlwaysAsk,
            max_calls: None,
            used_calls: 0,
            max_bytes: None,
            used_bytes: 0,
            expires_at: None,
            label: None,
        }
    }
}

/// Signed policy preview embedded inside a scoped pairing invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedInviteGrant {
    pub circle: TrustCircle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PeerPolicy>,
}

/// Result of a successful per-peer ACL authorization check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAclDecision {
    pub circle: TrustCircle,
    pub approval_mode: PeerApprovalMode,
    pub guest_reclaim_after_call: bool,
}

/// Validate a [`PeerPolicy`] under the rules of `circle` at time `now`.
pub fn validate_peer_policy(circle: TrustCircle, policy: &PeerPolicy, now: &str) -> L0Result<()> {
    let now_dt = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    if let Some(ref label) = policy.label {
        if label.trim().is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(L0Error::State(
                "peer policy label must be 1..=128 non-control chars".into(),
            ));
        }
    }
    let mut seen_ids = BTreeSet::new();
    for id in &policy.allowed_surface_ids {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(L0Error::State(format!("invalid allowed_surface_id `{id}`")));
        }
        if !seen_ids.insert(trimmed.to_string()) {
            return Err(L0Error::State(format!(
                "duplicate allowed_surface_id `{id}`"
            )));
        }
    }
    if let Some(max_calls) = policy.max_calls {
        if max_calls == 0 {
            return Err(L0Error::State("peer policy max_calls must be >= 1".into()));
        }
    }
    if let Some(max_bytes) = policy.max_bytes {
        if max_bytes == 0 {
            return Err(L0Error::State("peer policy max_bytes must be >= 1".into()));
        }
    }
    if let Some(ref expires_at) = policy.expires_at {
        let exp_dt = OffsetDateTime::parse(expires_at, &Rfc3339)
            .map_err(|_| L0Error::State(format!("invalid expires_at `{expires_at}`")))?;
        if circle == TrustCircle::Guest {
            let remaining = exp_dt - now_dt;
            if remaining <= Duration::ZERO
                || remaining > Duration::seconds(MAX_GUEST_TTL_SECS as i64)
            {
                return Err(L0Error::State(format!(
                    "guest policy TTL must be between 1s and {MAX_GUEST_TTL_SECS}s"
                )));
            }
        }
    } else if circle == TrustCircle::Guest {
        return Err(L0Error::State(
            "guest peer policy requires expires_at (ttl_secs <= 1800)".into(),
        ));
    }

    if circle == TrustCircle::Guest {
        if policy.allowed_surface_kinds.len() != 1 || policy.allowed_surface_ids.len() != 1 {
            return Err(L0Error::State(
                "guest peer policy must be scoped to exactly one surface kind and one surface id"
                    .into(),
            ));
        }
        if policy.max_calls.unwrap_or(DEFAULT_GUEST_MAX_CALLS) == 0 {
            return Err(L0Error::State("guest max_calls must be >= 1".into()));
        }
    }
    Ok(())
}

/// Normalize a `PeerPolicy` (deduplicating surface kinds/IDs and ensuring guest
/// defaults such as `max_calls = 1`).
pub fn normalize_peer_policy(circle: TrustCircle, mut policy: PeerPolicy) -> PeerPolicy {
    let mut kinds = BTreeSet::new();
    policy
        .allowed_surface_kinds
        .retain(|kind| kinds.insert(*kind));
    let mut ids = BTreeSet::new();
    policy.allowed_surface_ids.retain(|id| {
        let trimmed = id.trim();
        !trimmed.is_empty() && ids.insert(trimmed.to_string())
    });
    if circle == TrustCircle::Guest && policy.max_calls.is_none() {
        policy.max_calls = Some(DEFAULT_GUEST_MAX_CALLS);
    }
    policy
}

/// Update an existing trusted peer's circle, label, and per-peer ACL policy.
pub fn update_peer_policy(
    dir: &Path,
    org_id: &str,
    circle: TrustCircle,
    label: Option<String>,
    policy: Option<PeerPolicy>,
    now: &str,
) -> L0Result<PeerMetadata> {
    validate_identifier("org", org_id)?;
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let bundle_path = crate::storage::l0_net::peer_path(dir, org_id);
    if !bundle_path.exists() {
        return Err(L0Error::State(format!(
            "unknown peer `{org_id}`; import or pair first"
        )));
    }
    if let Some(ref lbl) = label {
        if lbl.trim().is_empty() || lbl.len() > 128 || lbl.chars().any(char::is_control) {
            return Err(L0Error::State(
                "peer label must be 1..=128 non-control chars".into(),
            ));
        }
    }
    let normalized_policy = match policy {
        Some(raw) => {
            let norm = normalize_peer_policy(circle, raw);
            validate_peer_policy(circle, &norm, now)?;
            Some(norm)
        }
        None if circle == TrustCircle::SelfDevice => None,
        None if circle == TrustCircle::Friend => Some(PeerPolicy::default()),
        None => {
            return Err(L0Error::State(
                "guest peer requires an explicit scoped PeerPolicy with expires_at".into(),
            ));
        }
    };
    let mut meta = load_peer_metadata(dir, org_id);
    meta.circle = circle;
    if label.is_some() {
        meta.label = label;
    } else if let Some(ref p) = normalized_policy {
        if p.label.is_some() {
            meta.label = p.label.clone();
        }
    }
    meta.policy = normalized_policy;
    save_peer_metadata(dir, org_id, &meta)?;
    Ok(meta)
}

/// Atomically install a peer bundle with its [`PeerMetadata`] under
/// `ACL_MUTATION_LOCK`, writing `.meta` BEFORE `.peer` so there is ZERO grace
/// window where `load_peer_metadata` could fall back to `TrustCircle::SelfDevice`.
/// If `import_peer` fails, the newly written `.meta` file is rolled back.
pub(crate) fn install_peer_with_metadata_atomic(
    dir: &Path,
    bundle: &crate::storage::l0_net::PeerBundle,
    meta: &PeerMetadata,
) -> L0Result<()> {
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let had_existing_peer = crate::storage::l0_net::peer_path(dir, &bundle.org_id).exists();
    save_peer_metadata(dir, &bundle.org_id, meta)?;
    if let Err(err) = crate::storage::l0_net::import_peer(dir, bundle) {
        if !had_existing_peer {
            crate::storage::pairing::remove_peer_metadata(dir, &bundle.org_id);
        }
        return Err(err);
    }
    Ok(())
}

/// Read-only check of whether `caller_org_id` is allowed to discover/see a
/// specific `(surface_kind, surface_id)` at time `now` (fail-closed).
pub fn peer_can_discover_surface(
    dir: &Path,
    caller_org_id: &str,
    surface_kind: StandardSurfaceKind,
    surface_id: &str,
    now: &str,
) -> bool {
    if !crate::storage::l0_net::peer_path(dir, caller_org_id).exists() {
        return false;
    }
    let meta = load_peer_metadata(dir, caller_org_id);
    check_policy_without_consume(&meta, surface_kind, surface_id, 0, now).is_ok()
}

fn check_policy_without_consume(
    meta: &PeerMetadata,
    surface_kind: StandardSurfaceKind,
    surface_id: &str,
    bytes_estimate: u64,
    now: &str,
) -> Result<PeerApprovalMode, ErrorCode> {
    let now_dt = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    match meta.circle {
        TrustCircle::SelfDevice => {
            if let Some(ref policy) = meta.policy {
                if let Some(ref expires_at) = policy.expires_at {
                    let exp_dt = OffsetDateTime::parse(expires_at, &Rfc3339)
                        .map_err(|_| ErrorCode::PolicyDenied)?;
                    if now_dt >= exp_dt {
                        return Err(ErrorCode::PolicyDenied);
                    }
                }
            }
            Ok(meta
                .policy
                .as_ref()
                .map_or(PeerApprovalMode::AutoReadOnly, |p| p.approval_mode))
        }
        TrustCircle::Friend | TrustCircle::Guest => {
            let Some(ref policy) = meta.policy else {
                return Err(ErrorCode::PolicyDenied);
            };
            if let Some(ref expires_at) = policy.expires_at {
                let exp_dt = OffsetDateTime::parse(expires_at, &Rfc3339)
                    .map_err(|_| ErrorCode::PolicyDenied)?;
                if now_dt >= exp_dt {
                    return Err(ErrorCode::PolicyDenied);
                }
            } else if meta.circle == TrustCircle::Guest {
                return Err(ErrorCode::PolicyDenied);
            }
            if !policy.allowed_surface_kinds.contains(&surface_kind) {
                return Err(ErrorCode::PolicyDenied);
            }
            // Fail-closed: empty allowed_surface_ids always denies friend/guest.
            if policy.allowed_surface_ids.is_empty() {
                return Err(ErrorCode::PolicyDenied);
            }
            let id_matched = policy.allowed_surface_ids.iter().any(|id| {
                id == surface_id || (surface_kind == StandardSurfaceKind::Data && id == "data")
            });
            if !id_matched {
                return Err(ErrorCode::PolicyDenied);
            }
            let effective_max_calls = if meta.circle == TrustCircle::Guest {
                Some(policy.max_calls.unwrap_or(DEFAULT_GUEST_MAX_CALLS))
            } else {
                policy.max_calls
            };
            if let Some(max_calls) = effective_max_calls {
                if policy.used_calls >= max_calls {
                    return Err(ErrorCode::PolicyDenied);
                }
            }
            if let Some(max_bytes) = policy.max_bytes {
                if policy.used_bytes.saturating_add(bytes_estimate) > max_bytes {
                    return Err(ErrorCode::PolicyDenied);
                }
            }
            Ok(policy.approval_mode)
        }
    }
}

/// Enforce per-peer ACL for a live remote surface call, atomically consuming
/// call/byte budgets (and reclaiming expired/exhausted guest records).
pub fn authorize_and_consume_peer_acl(
    dir: &Path,
    caller_org_id: &str,
    surface_kind: StandardSurfaceKind,
    surface_id: &str,
    bytes_estimate: u64,
    now: &str,
) -> Result<PeerAclDecision, ErrorCode> {
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let peer_exists = crate::storage::l0_net::load_peers(dir)
        .map(|peers| peers.iter().any(|p| p.org_id == caller_org_id))
        .unwrap_or(false);
    if !peer_exists {
        return Err(ErrorCode::PolicyDenied);
    }
    let mut meta = load_peer_metadata(dir, caller_org_id);
    let approval_mode =
        match check_policy_without_consume(&meta, surface_kind, surface_id, bytes_estimate, now) {
            Ok(mode) => mode,
            Err(code) => {
                // Auto-reclaim expired or exhausted guest trust records.
                if meta.circle == TrustCircle::Guest {
                    let _ = reclaim_guest_peer_unlocked(dir, caller_org_id);
                }
                return Err(code);
            }
        };

    let mut guest_reclaim_after_call = false;
    if matches!(meta.circle, TrustCircle::Friend | TrustCircle::Guest) {
        if let Some(ref mut policy) = meta.policy {
            policy.used_calls = policy.used_calls.saturating_add(1);
            policy.used_bytes = policy.used_bytes.saturating_add(bytes_estimate);
            if meta.circle == TrustCircle::Guest {
                let max_calls = policy.max_calls.unwrap_or(DEFAULT_GUEST_MAX_CALLS);
                if policy.used_calls >= max_calls {
                    guest_reclaim_after_call = true;
                }
            }
        }
        save_peer_metadata(dir, caller_org_id, &meta).map_err(|_| ErrorCode::PolicyDenied)?;
    }

    Ok(PeerAclDecision {
        circle: meta.circle,
        approval_mode,
        guest_reclaim_after_call,
    })
}

/// Record additional response bytes consumed against a peer's `bounded_budget`
/// policy, and reclaim an exhausted guest record if flagged.
pub fn finalize_peer_acl_usage(
    dir: &Path,
    caller_org_id: &str,
    response_bytes: u64,
    reclaim_guest: bool,
) {
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if reclaim_guest {
        let _ = reclaim_guest_peer_unlocked(dir, caller_org_id);
        return;
    }
    let mut meta = load_peer_metadata(dir, caller_org_id);
    if matches!(meta.circle, TrustCircle::Friend | TrustCircle::Guest) {
        if let Some(ref mut policy) = meta.policy {
            policy.used_bytes = policy.used_bytes.saturating_add(response_bytes);
            let _ = save_peer_metadata(dir, caller_org_id, &meta);
        }
    }
}

/// Remove an expired or exhausted guest peer from `peers/` so it never
/// pollutes the long-term trust store.
pub fn reclaim_guest_peer(dir: &Path, org_id: &str) -> L0Result<()> {
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reclaim_guest_peer_unlocked(dir, org_id)
}

fn reclaim_guest_peer_unlocked(dir: &Path, org_id: &str) -> L0Result<()> {
    let meta = load_peer_metadata(dir, org_id);
    if meta.circle != TrustCircle::Guest {
        return Ok(());
    }
    let _ = crate::storage::pairing::revoke_peer_deferred_audit(dir, org_id);
    Ok(())
}

/// Purge all expired or exhausted guest peers from `peers/` and return the
/// list of reclaimed `org_id`s.
pub fn purge_expired_guests(dir: &Path, now: &str) -> L0Result<Vec<String>> {
    let _guard = ACL_MUTATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let now_dt = OffsetDateTime::parse(now, &Rfc3339)
        .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
    let mut reclaimed = Vec::new();
    for bundle in crate::storage::l0_net::load_peers(dir)? {
        let meta = load_peer_metadata(dir, &bundle.org_id);
        if meta.circle != TrustCircle::Guest {
            continue;
        }
        let expired_or_spent = match meta.policy {
            None => true,
            Some(ref p) => {
                let expired = p
                    .expires_at
                    .as_deref()
                    .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                    .map(|exp| now_dt >= exp)
                    .unwrap_or(true);
                let spent = p.used_calls >= p.max_calls.unwrap_or(DEFAULT_GUEST_MAX_CALLS);
                expired || spent
            }
        };
        if expired_or_spent {
            let _ = crate::storage::pairing::revoke_peer_deferred_audit(dir, &bundle.org_id);
            reclaimed.push(bundle.org_id);
        }
    }
    Ok(reclaimed)
}
