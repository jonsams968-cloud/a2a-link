//! Cryptographic single-use human approval gate (`v0.5-3 Approval Gate`).
//!
//! Defines the extension-namespace [`ApprovalTicket`] bound to a canonical
//! JCS `request_hash` (caller identity + operation + target job + normalized
//! parameters), a 128-bit single-use `nonce`, and a short `expires_at` window
//! (default and maximum 60 seconds), signed by the local node's organization
//! Ed25519 key and atomically consumed before execution.
//!
//! Any timeout, missing responder, explicit human rejection, approval queue
//! saturation, or responder disconnect fails closed and writes a signed audit
//! event.

use crate::support::{
    constant_time_eq, empty_signature, hex_encode, sign_excluding, write_atomic_file_restricted,
    L0Error,
};
use crate::surfaces::compute::{ComputeApprovalGate, ComputeJobSpec};
use crate::surfaces::executor::SurfaceExecutionRequest;
use a2a_crypto::sha256_jcs;
use a2a_identity_policy::verify_record;
use a2a_protocol::{ErrorCode, Signature};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand08::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};
use tokio::sync::{oneshot, Notify};

pub const APPROVAL_TICKET_EXTENSION: &str = "x-a2a-link.approval_ticket/v1";
pub const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 60;
pub const MAX_APPROVAL_TTL_SECONDS: u64 = 60;
pub const DEFAULT_MAX_PENDING_APPROVALS: usize = 32;
pub const MAX_PENDING_APPROVALS_LIMIT: usize = 128;
pub const MAX_CONSUMED_NONCES: usize = 4096;
pub const APPROVAL_CONSUMED_NONCES_FILE: &str = "approval-consumed-nonces.jsonl";
const CLOCK_SKEW_TOLERANCE_SECONDS: i64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionKind {
    AllowOnce,
    Deny,
}

impl ApprovalDecisionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow_once",
            Self::Deny => "deny",
        }
    }
}

/// Canonical request binding context hashed into [`ApprovalTicket::request_hash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequestContext {
    pub node_org_id: String,
    pub caller_org_id: String,
    pub caller_principal_id: String,
    pub caller_harness_id: String,
    pub caller_instance_id: String,
    pub capability_id: String,
    pub resource: String,
    pub operation: String,
    pub target_id: String,
    pub parameters: BTreeMap<String, Value>,
}

#[derive(Serialize)]
struct ApprovalRequestHashInput<'a> {
    extension: &'a str,
    node_org_id: &'a str,
    caller_org_id: &'a str,
    caller_principal_id: &'a str,
    caller_harness_id: &'a str,
    caller_instance_id: &'a str,
    capability_id: &'a str,
    resource: &'a str,
    operation: &'a str,
    target_id: &'a str,
    parameters: &'a BTreeMap<String, Value>,
}

/// Compute the deterministic RFC 8785 JCS SHA-256 request digest binding
/// caller identity, target operation, target job, and normalized parameters.
pub fn compute_approval_request_hash(ctx: &ApprovalRequestContext) -> Result<String, ErrorCode> {
    let input = ApprovalRequestHashInput {
        extension: APPROVAL_TICKET_EXTENSION,
        node_org_id: &ctx.node_org_id,
        caller_org_id: &ctx.caller_org_id,
        caller_principal_id: &ctx.caller_principal_id,
        caller_harness_id: &ctx.caller_harness_id,
        caller_instance_id: &ctx.caller_instance_id,
        capability_id: &ctx.capability_id,
        resource: &ctx.resource,
        operation: &ctx.operation,
        target_id: &ctx.target_id,
        parameters: &ctx.parameters,
    };
    sha256_jcs(&input).map_err(|_| ErrorCode::PolicyDigestInputInvalid)
}

/// Cryptographically signed, single-use human approval ticket in the
/// `x-a2a-link.approval_ticket/v1` extension namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTicket {
    pub extension: String,
    pub ticket_id: String,
    pub approval_id: String,
    pub node_org_id: String,
    pub caller_org_id: String,
    pub caller_principal_id: String,
    pub caller_harness_id: String,
    pub caller_instance_id: String,
    pub capability_id: String,
    pub resource: String,
    pub operation: String,
    pub target_id: String,
    pub request_hash: String,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
    pub decision: ApprovalDecisionKind,
    pub signature: Signature,
}

/// Sanitized view of a pending approval request exposed to `a2a-node ui` and
/// the `--interactive-approval` terminal prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub caller_org_id: String,
    pub caller_principal_id: String,
    pub caller_harness_id: String,
    pub caller_instance_id: String,
    pub capability_id: String,
    pub resource: String,
    pub operation: String,
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    pub params_summary: BTreeMap<String, Value>,
    pub request_hash: String,
    pub created_at: String,
    pub expires_at: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecideError {
    NotFound(String),
    Expired(String),
    Internal(String),
}

impl std::fmt::Display for ApprovalDecideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "pending approval `{id}` not found"),
            Self::Expired(id) => write!(f, "pending approval `{id}` already expired"),
            Self::Internal(msg) => write!(f, "approval error: {msg}"),
        }
    }
}

impl std::error::Error for ApprovalDecideError {}

/// Sink for recording signed audit events emitted by the approval gate.
pub trait ApprovalAuditSink: Send + Sync {
    fn record_event(&self, event_name: &str, payload: &Value, now: &str);
}

/// Live pre-execution guard invoked after approval and right before spawning
/// a compute subprocess to verify kill switch and peer trust are still active.
pub trait ApprovalExecutionPrecheck: Send + Sync {
    fn check_execution_allowed(&self, caller_org_id: Option<&str>) -> Result<(), ErrorCode>;
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedConsumedNonce {
    nonce: String,
    expires_at: String,
}

#[derive(Default)]
struct ConsumedNonceState {
    nonces: HashMap<String, OffsetDateTime>,
    persisted_lines: usize,
}

/// Signs, verifies, and atomically consumes single-use [`ApprovalTicket`]s.
pub struct ApprovalTicketStore {
    node_org_id: String,
    org_key_id: String,
    org_signing_key: SigningKey,
    org_verifying_key: VerifyingKey,
    consumed_log_path: Option<PathBuf>,
    consumed_nonces: Mutex<ConsumedNonceState>,
}

impl ApprovalTicketStore {
    pub fn new(
        node_org_id: impl Into<String>,
        org_key_id: impl Into<String>,
        org_signing_key: SigningKey,
        state_dir: Option<&Path>,
    ) -> Result<Self, L0Error> {
        let org_verifying_key = org_signing_key.verifying_key();
        let consumed_log_path = state_dir.map(|dir| dir.join(APPROVAL_CONSUMED_NONCES_FILE));
        let mut state = ConsumedNonceState::default();
        let mut stale_lines = false;
        if let Some(ref path) = consumed_log_path {
            if let Ok(raw) = fs::read_to_string(path) {
                let now = OffsetDateTime::now_utc();
                let cutoff = now - TimeDuration::seconds(CLOCK_SKEW_TOLERANCE_SECONDS);
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(entry) = serde_json::from_str::<PersistedConsumedNonce>(line) {
                        if let Ok(exp) = OffsetDateTime::parse(&entry.expires_at, &Rfc3339) {
                            if exp >= cutoff {
                                state.nonces.insert(entry.nonce, exp);
                                continue;
                            }
                        }
                    }
                    stale_lines = true;
                }
                state.persisted_lines = state.nonces.len();
                if stale_lines {
                    let _ = compact_consumed_nonce_log(path, &state.nonces);
                }
            }
        }
        Ok(Self {
            node_org_id: node_org_id.into(),
            org_key_id: org_key_id.into(),
            org_signing_key,
            org_verifying_key,
            consumed_log_path,
            consumed_nonces: Mutex::new(state),
        })
    }

    pub fn node_org_id(&self) -> &str {
        &self.node_org_id
    }

    /// Mint and sign a single-use [`ApprovalTicket`] bound to `ctx`.
    pub fn mint_ticket(
        &self,
        approval_id: &str,
        ctx: &ApprovalRequestContext,
        now: OffsetDateTime,
        ttl_seconds: u64,
    ) -> Result<ApprovalTicket, ErrorCode> {
        if ttl_seconds == 0 || ttl_seconds > MAX_APPROVAL_TTL_SECONDS {
            return Err(ErrorCode::PolicyDenied);
        }
        if ctx.node_org_id != self.node_org_id {
            return Err(ErrorCode::EnvNetworkMismatch);
        }
        let request_hash = compute_approval_request_hash(ctx)?;
        let issued_at = now
            .format(&Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let expires_dt = now + TimeDuration::seconds(ttl_seconds as i64);
        let expires_at = expires_dt
            .format(&Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;

        let mut random_bytes = [0u8; 24];
        rand08::rngs::OsRng.fill_bytes(&mut random_bytes);
        let ticket_id = format!("ticket-{}", hex_encode(&random_bytes[..8]));
        let nonce = hex_encode(&random_bytes[8..]);

        let mut ticket = ApprovalTicket {
            extension: APPROVAL_TICKET_EXTENSION.into(),
            ticket_id,
            approval_id: approval_id.to_string(),
            node_org_id: self.node_org_id.clone(),
            caller_org_id: ctx.caller_org_id.clone(),
            caller_principal_id: ctx.caller_principal_id.clone(),
            caller_harness_id: ctx.caller_harness_id.clone(),
            caller_instance_id: ctx.caller_instance_id.clone(),
            capability_id: ctx.capability_id.clone(),
            resource: ctx.resource.clone(),
            operation: ctx.operation.clone(),
            target_id: ctx.target_id.clone(),
            request_hash,
            nonce,
            issued_at,
            expires_at,
            decision: ApprovalDecisionKind::AllowOnce,
            signature: empty_signature(&self.org_key_id),
        };
        ticket.signature = sign_excluding(
            &ticket,
            &["signature"],
            &self.org_signing_key,
            &self.org_key_id,
        )
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
        Ok(ticket)
    }

    /// Cryptographically verify `ticket` against `expected` and `now`, and
    /// atomically consume its single-use `nonce`.
    pub fn verify_and_consume_ticket(
        &self,
        ticket: &ApprovalTicket,
        expected: &ApprovalRequestContext,
        now: OffsetDateTime,
    ) -> Result<(), ErrorCode> {
        if ticket.extension != APPROVAL_TICKET_EXTENSION {
            return Err(ErrorCode::EnvUnsupportedVersion);
        }
        if ticket.decision != ApprovalDecisionKind::AllowOnce {
            return Err(ErrorCode::ApprovalHumanRequired);
        }
        if ticket.node_org_id != self.node_org_id || expected.node_org_id != self.node_org_id {
            return Err(ErrorCode::EnvNetworkMismatch);
        }
        if ticket.nonce.trim().is_empty() || ticket.ticket_id.trim().is_empty() {
            return Err(ErrorCode::CapInvalidSignature);
        }

        // Verify local node Ed25519 signature before trusting any claim.
        verify_record(
            ticket,
            &ticket.signature,
            &["signature"],
            &self.org_verifying_key,
        )
        .map_err(|_| ErrorCode::CapInvalidSignature)?;

        // Enforce strict short TTL (<= MAX_APPROVAL_TTL_SECONDS) and expiration.
        let issued_dt = OffsetDateTime::parse(&ticket.issued_at, &Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let expires_dt = OffsetDateTime::parse(&ticket.expires_at, &Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        if expires_dt <= issued_dt {
            return Err(ErrorCode::ApprovalExpired);
        }
        let ttl = expires_dt - issued_dt;
        if ttl > TimeDuration::seconds(MAX_APPROVAL_TTL_SECONDS as i64) {
            return Err(ErrorCode::ApprovalExpired);
        }
        if issued_dt > now + TimeDuration::seconds(CLOCK_SKEW_TOLERANCE_SECONDS) {
            return Err(ErrorCode::CapNotYetValid);
        }
        if now > expires_dt {
            return Err(ErrorCode::ApprovalExpired);
        }

        // Bind caller identity, operation, target, and canonicalized parameters.
        if ticket.caller_org_id != expected.caller_org_id
            || ticket.caller_principal_id != expected.caller_principal_id
            || ticket.caller_harness_id != expected.caller_harness_id
            || ticket.caller_instance_id != expected.caller_instance_id
            || ticket.capability_id != expected.capability_id
            || ticket.resource != expected.resource
            || ticket.operation != expected.operation
            || ticket.target_id != expected.target_id
        {
            return Err(ErrorCode::ApprovalDigestMismatch);
        }
        let expected_hash = compute_approval_request_hash(expected)?;
        if !constant_time_eq(ticket.request_hash.as_bytes(), expected_hash.as_bytes()) {
            return Err(ErrorCode::ApprovalDigestMismatch);
        }

        // Atomic single-use nonce consumption under lock.
        let mut guard = self
            .consumed_nonces
            .lock()
            .map_err(|_| ErrorCode::PolicyDenied)?;
        let prune_cutoff = now - TimeDuration::seconds(CLOCK_SKEW_TOLERANCE_SECONDS);
        guard.nonces.retain(|_, exp| *exp >= prune_cutoff);

        if guard.nonces.contains_key(&ticket.nonce) {
            return Err(ErrorCode::ApprovalAlreadyConsumed);
        }
        if guard.nonces.len() >= MAX_CONSUMED_NONCES {
            return Err(ErrorCode::EnvRateLimited);
        }
        guard.nonces.insert(ticket.nonce.clone(), expires_dt);
        if let Some(ref path) = self.consumed_log_path {
            if guard.persisted_lines >= MAX_CONSUMED_NONCES / 2
                && guard.persisted_lines > guard.nonces.len().saturating_mul(2)
            {
                compact_consumed_nonce_log(path, &guard.nonces)
                    .map_err(|_| ErrorCode::AuditWriteFailed)?;
                guard.persisted_lines = guard.nonces.len();
            } else {
                let entry = PersistedConsumedNonce {
                    nonce: ticket.nonce.clone(),
                    expires_at: ticket.expires_at.clone(),
                };
                let line =
                    serde_json::to_string(&entry).map_err(|_| ErrorCode::AuditWriteFailed)?;
                let mut file =
                    open_restricted_append(path).map_err(|_| ErrorCode::AuditWriteFailed)?;
                writeln!(file, "{line}").map_err(|_| ErrorCode::AuditWriteFailed)?;
                file.sync_all().map_err(|_| ErrorCode::AuditWriteFailed)?;
                guard.persisted_lines += 1;
            }
        }
        Ok(())
    }
}

fn compact_consumed_nonce_log(
    path: &Path,
    nonces: &HashMap<String, OffsetDateTime>,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut buf = String::new();
    for (nonce, exp) in nonces {
        if let Ok(expires_at) = exp.format(&Rfc3339) {
            let entry = PersistedConsumedNonce {
                nonce: nonce.clone(),
                expires_at,
            };
            if let Ok(line) = serde_json::to_string(&entry) {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
    }
    write_atomic_file_restricted(path, buf.as_bytes())
}

fn open_restricted_append(path: &Path) -> std::io::Result<fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[derive(Debug, Clone)]
pub struct HumanApprovalGateConfig {
    pub ttl: Duration,
    pub max_pending: usize,
    pub ui_or_control_enabled: bool,
    pub interactive_cli_enabled: bool,
}

impl Default for HumanApprovalGateConfig {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(DEFAULT_APPROVAL_TTL_SECONDS),
            max_pending: DEFAULT_MAX_PENDING_APPROVALS,
            ui_or_control_enabled: false,
            interactive_cli_enabled: false,
        }
    }
}

struct PendingEntry {
    view: PendingApprovalView,
    ctx: ApprovalRequestContext,
    expires_instant: Instant,
    expires_at_dt: OffsetDateTime,
    responder: oneshot::Sender<Result<ApprovalTicket, (ErrorCode, String)>>,
}

/// Live Human-in-the-Loop approval gate bridging [`ComputeApprovalGate`],
/// `a2a-node ui` (SSE + loopback Control API), and `--interactive-approval`
/// terminal prompts.
pub struct HumanApprovalGate {
    ticket_store: Arc<ApprovalTicketStore>,
    approval_ttl: Duration,
    max_pending: usize,
    ui_or_control_enabled: AtomicBool,
    interactive_cli_enabled: AtomicBool,
    pending: Mutex<BTreeMap<String, PendingEntry>>,
    state_version: AtomicU64,
    notify: Arc<Notify>,
    audit_sink: Option<Arc<dyn ApprovalAuditSink>>,
    precheck: Option<Arc<dyn ApprovalExecutionPrecheck>>,
}

impl HumanApprovalGate {
    pub fn new(
        ticket_store: Arc<ApprovalTicketStore>,
        config: HumanApprovalGateConfig,
        audit_sink: Option<Arc<dyn ApprovalAuditSink>>,
    ) -> Result<Self, L0Error> {
        let max_ttl = Duration::from_secs(MAX_APPROVAL_TTL_SECONDS);
        if config.ttl.is_zero() || config.ttl > max_ttl {
            return Err(L0Error::State(format!(
                "approval ttl must be between 1ms and {}s",
                MAX_APPROVAL_TTL_SECONDS
            )));
        }
        if config.max_pending == 0 || config.max_pending > MAX_PENDING_APPROVALS_LIMIT {
            return Err(L0Error::State(format!(
                "approval max_pending must be between 1 and {MAX_PENDING_APPROVALS_LIMIT}"
            )));
        }
        Ok(Self {
            ticket_store,
            approval_ttl: config.ttl,
            max_pending: config.max_pending,
            ui_or_control_enabled: AtomicBool::new(config.ui_or_control_enabled),
            interactive_cli_enabled: AtomicBool::new(config.interactive_cli_enabled),
            pending: Mutex::new(BTreeMap::new()),
            state_version: AtomicU64::new(1),
            notify: Arc::new(Notify::new()),
            audit_sink,
            precheck: None,
        })
    }

    pub fn with_execution_precheck(mut self, precheck: Arc<dyn ApprovalExecutionPrecheck>) -> Self {
        self.precheck = Some(precheck);
        self
    }

    pub fn state_version(&self) -> u64 {
        self.state_version.load(Ordering::SeqCst)
    }

    fn bump_state_version(&self) {
        self.state_version.fetch_add(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn notify(&self) -> &Arc<Notify> {
        &self.notify
    }

    pub fn ticket_store(&self) -> &Arc<ApprovalTicketStore> {
        &self.ticket_store
    }

    pub fn ttl_seconds(&self) -> u64 {
        self.approval_ttl.as_secs().max(1)
    }

    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    pub fn ui_or_control_enabled(&self) -> bool {
        self.ui_or_control_enabled.load(Ordering::SeqCst)
    }

    pub fn interactive_cli_enabled(&self) -> bool {
        self.interactive_cli_enabled.load(Ordering::SeqCst)
    }

    pub fn set_ui_or_control_enabled(&self, enabled: bool) {
        self.ui_or_control_enabled.store(enabled, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn set_interactive_cli_enabled(&self, enabled: bool) {
        self.interactive_cli_enabled
            .store(enabled, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn has_interactive_responder(&self) -> bool {
        self.ui_or_control_enabled() || self.interactive_cli_enabled()
    }

    pub fn pending_approvals(&self) -> Vec<PendingApprovalView> {
        let now_inst = Instant::now();
        let mut guard = self.pending.lock().expect("pending approvals lock");
        let mut out = Vec::with_capacity(guard.len());
        let mut expired_ids = Vec::new();
        for (id, entry) in guard.iter() {
            if now_inst >= entry.expires_instant {
                expired_ids.push(id.clone());
                continue;
            }
            let mut view = entry.view.clone();
            view.remaining_ms = entry
                .expires_instant
                .saturating_duration_since(now_inst)
                .as_millis()
                .min(u64::MAX as u128) as u64;
            out.push(view);
        }
        let had_expired = !expired_ids.is_empty();
        for id in expired_ids {
            if let Some(entry) = guard.remove(&id) {
                let _ = entry.responder.send(Err((
                    ErrorCode::ApprovalExpired,
                    "approval timed out".into(),
                )));
            }
        }
        drop(guard);
        if had_expired {
            self.bump_state_version();
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.approval_id.cmp(&b.approval_id))
        });
        out
    }

    /// Resolve a pending approval request by `approval_id`.
    /// When `decision` is [`ApprovalDecisionKind::AllowOnce`], mints and returns
    /// a cryptographic [`ApprovalTicket`] that will be verified and atomically
    /// consumed before job execution.
    pub fn decide_pending(
        &self,
        approval_id: &str,
        decision: ApprovalDecisionKind,
        reason: Option<&str>,
    ) -> Result<Option<ApprovalTicket>, ApprovalDecideError> {
        let entry = {
            let mut guard = self.pending.lock().expect("pending approvals lock");
            guard
                .remove(approval_id)
                .ok_or_else(|| ApprovalDecideError::NotFound(approval_id.to_string()))?
        };
        self.bump_state_version();

        let now = OffsetDateTime::now_utc();
        if Instant::now() >= entry.expires_instant || now > entry.expires_at_dt {
            let _ = entry.responder.send(Err((
                ErrorCode::ApprovalExpired,
                "approval timed out".into(),
            )));
            return Err(ApprovalDecideError::Expired(approval_id.to_string()));
        }

        match decision {
            ApprovalDecisionKind::AllowOnce => {
                if let Some(ref precheck) = self.precheck {
                    if let Err(code) =
                        precheck.check_execution_allowed(Some(&entry.ctx.caller_org_id))
                    {
                        let _ = entry.responder.send(Err((
                            code,
                            "execution blocked by runtime trust or kill switch".into(),
                        )));
                        return Err(ApprovalDecideError::NotFound(approval_id.to_string()));
                    }
                }
                let remaining_secs = ((entry.expires_at_dt - now).whole_seconds().max(1) as u64)
                    .min(MAX_APPROVAL_TTL_SECONDS);
                let ticket = self
                    .ticket_store
                    .mint_ticket(approval_id, &entry.ctx, now, remaining_secs)
                    .map_err(|code| ApprovalDecideError::Internal(format!("{code:?}")))?;
                let ticket_clone = ticket.clone();
                if entry.responder.send(Ok(ticket)).is_err() {
                    return Err(ApprovalDecideError::Expired(approval_id.to_string()));
                }
                Ok(Some(ticket_clone))
            }
            ApprovalDecisionKind::Deny => {
                let msg = reason
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("rejected by local operator")
                    .to_string();
                let _ = entry
                    .responder
                    .send(Err((ErrorCode::ApprovalHumanRequired, msg)));
                Ok(None)
            }
        }
    }

    /// Immediately fail-closed all pending approval requests belonging to
    /// `caller_org_id` (e.g. when `peer revoke` removes trust for that peer).
    pub fn reject_pending_for_caller_org(
        &self,
        caller_org_id: &str,
        code: ErrorCode,
        reason: &str,
    ) -> usize {
        let entries: Vec<(String, PendingEntry)> = {
            let mut guard = self.pending.lock().expect("pending approvals lock");
            let matching_keys: Vec<String> = guard
                .iter()
                .filter(|(_, entry)| entry.ctx.caller_org_id == caller_org_id)
                .map(|(k, _)| k.clone())
                .collect();
            matching_keys
                .into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| (k, v)))
                .collect()
        };
        let count = entries.len();
        if count > 0 {
            let now_str = now_rfc3339();
            for (approval_id, entry) in entries {
                self.emit_audit(
                    "approval.peer_revoked",
                    &json!({
                        "approval_id": approval_id,
                        "caller_org_id": entry.ctx.caller_org_id,
                        "job_id": entry.ctx.target_id,
                        "request_hash": entry.view.request_hash,
                        "reason": reason,
                        "error_code": code.as_str(),
                    }),
                    &now_str,
                );
                let _ = entry.responder.send(Err((code, reason.to_string())));
            }
            self.bump_state_version();
        }
        count
    }

    /// Immediately fail-closed all pending approval requests (e.g. operator
    /// disconnect, kill switch engaged, or server shutdown).
    pub fn reject_all_pending(&self, code: ErrorCode, reason: &str) -> usize {
        let entries: Vec<(String, PendingEntry)> = {
            let mut guard = self.pending.lock().expect("pending approvals lock");
            let keys: Vec<String> = guard.keys().cloned().collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| (k, v)))
                .collect()
        };
        let count = entries.len();
        if count > 0 {
            let now_str = now_rfc3339();
            for (approval_id, entry) in entries {
                self.emit_audit(
                    "approval.disconnected",
                    &json!({
                        "approval_id": approval_id,
                        "caller_org_id": entry.ctx.caller_org_id,
                        "job_id": entry.ctx.target_id,
                        "request_hash": entry.view.request_hash,
                        "reason": reason,
                        "error_code": code.as_str(),
                    }),
                    &now_str,
                );
                let _ = entry.responder.send(Err((code, reason.to_string())));
            }
            self.bump_state_version();
        }
        count
    }

    /// Helper for callers/tests to mint a ticket directly for a context.
    pub fn mint_ticket_for_context(
        &self,
        approval_id: &str,
        ctx: &ApprovalRequestContext,
        now: OffsetDateTime,
        ttl_seconds: u64,
    ) -> Result<ApprovalTicket, ErrorCode> {
        self.ticket_store
            .mint_ticket(approval_id, ctx, now, ttl_seconds)
    }

    fn emit_audit(&self, event_name: &str, payload: &Value, now: &str) {
        if let Some(ref sink) = self.audit_sink {
            sink.record_event(event_name, payload, now);
        }
    }

    pub fn build_request_context(
        &self,
        request: Option<&SurfaceExecutionRequest<'_>>,
        job: &ComputeJobSpec,
        validated_params: &BTreeMap<String, Value>,
    ) -> ApprovalRequestContext {
        let caller = request.and_then(|r| r.caller.as_ref());
        ApprovalRequestContext {
            node_org_id: self.ticket_store.node_org_id().to_string(),
            caller_org_id: caller.map_or_else(|| "local".into(), |c| c.org_id.to_string()),
            caller_principal_id: caller
                .map_or_else(|| "local".into(), |c| c.principal_id.to_string()),
            caller_harness_id: caller.map_or_else(|| "local".into(), |c| c.harness_id.to_string()),
            caller_instance_id: caller
                .map_or_else(|| "local".into(), |c| c.instance_id.to_string()),
            capability_id: request.map_or_else(|| "local".into(), |r| r.capability_id.to_string()),
            resource: request.map_or_else(|| "local".into(), |r| r.resource.to_string()),
            operation: "compute.run_job".into(),
            target_id: job.id.clone(),
            parameters: validated_params.clone(),
        }
    }
}

struct PendingCleanupGuard<'a> {
    gate: &'a HumanApprovalGate,
    approval_id: Option<String>,
    caller_org_id: String,
    job_id: String,
    request_hash: String,
}

impl Drop for PendingCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.approval_id.take() {
            let removed = {
                let mut guard = self.gate.pending.lock().expect("pending approvals lock");
                guard.remove(&id).is_some()
            };
            if removed {
                let now_str = now_rfc3339();
                self.gate.emit_audit(
                    "approval.cancelled",
                    &json!({
                        "approval_id": id,
                        "caller_org_id": self.caller_org_id,
                        "job_id": self.job_id,
                        "request_hash": self.request_hash,
                        "reason": "caller disconnected or future cancelled",
                    }),
                    &now_str,
                );
                self.gate.bump_state_version();
            }
        }
    }
}

#[async_trait]
impl ComputeApprovalGate for HumanApprovalGate {
    async fn precheck_execution(
        &self,
        request: Option<&SurfaceExecutionRequest<'_>>,
    ) -> Result<(), ErrorCode> {
        if let Some(ref precheck) = self.precheck {
            let caller_org = request.and_then(|r| r.caller.as_ref()).map(|c| c.org_id);
            precheck.check_execution_allowed(caller_org)?;
        }
        Ok(())
    }

    async fn authorize_job(
        &self,
        request: Option<&SurfaceExecutionRequest<'_>>,
        job: &ComputeJobSpec,
        validated_params: &BTreeMap<String, Value>,
    ) -> Result<(), ErrorCode> {
        let ctx = self.build_request_context(request, job, validated_params);
        let request_hash = compute_approval_request_hash(&ctx)?;
        let now_dt = OffsetDateTime::now_utc();
        let now_str = now_dt.format(&Rfc3339).unwrap_or_else(|_| now_rfc3339());

        if let Some(ref precheck) = self.precheck {
            let caller_org = request.and_then(|r| r.caller.as_ref()).map(|c| c.org_id);
            precheck.check_execution_allowed(caller_org)?;
        }

        // 1. Explicit single-use `ApprovalTicket` path (never falls back to UI
        //    prompt if a malformed/invalid/replayed/tampered ticket was given).
        if let Some(raw_ticket) = request.and_then(|r| r.parameters.get("approval_ticket")) {
            let parsed_ticket: ApprovalTicket = match raw_ticket {
                Value::String(s) => serde_json::from_str(s).map_err(|_| {
                    self.emit_audit(
                        "approval.rejected",
                        &json!({
                            "reason": "malformed_ticket",
                            "caller_org_id": ctx.caller_org_id,
                            "job_id": job.id,
                            "request_hash": request_hash,
                        }),
                        &now_str,
                    );
                    ErrorCode::CapInvalidSignature
                })?,
                other => serde_json::from_value(other.clone()).map_err(|_| {
                    self.emit_audit(
                        "approval.rejected",
                        &json!({
                            "reason": "malformed_ticket",
                            "caller_org_id": ctx.caller_org_id,
                            "job_id": job.id,
                            "request_hash": request_hash,
                        }),
                        &now_str,
                    );
                    ErrorCode::CapInvalidSignature
                })?,
            };
            return match self
                .ticket_store
                .verify_and_consume_ticket(&parsed_ticket, &ctx, now_dt)
            {
                Ok(()) => {
                    self.emit_audit(
                        "approval.ticket_consumed",
                        &json!({
                            "ticket_id": parsed_ticket.ticket_id,
                            "approval_id": parsed_ticket.approval_id,
                            "caller_org_id": ctx.caller_org_id,
                            "job_id": job.id,
                            "request_hash": request_hash,
                        }),
                        &now_str,
                    );
                    Ok(())
                }
                Err(code) => {
                    self.emit_audit(
                        "approval.rejected",
                        &json!({
                            "ticket_id": parsed_ticket.ticket_id,
                            "approval_id": parsed_ticket.approval_id,
                            "caller_org_id": ctx.caller_org_id,
                            "job_id": job.id,
                            "request_hash": request_hash,
                            "error_code": code.as_str(),
                        }),
                        &now_str,
                    );
                    Err(code)
                }
            };
        }

        // 2. Live interactive approval path (UI / Control API / CLI prompt).
        if !self.has_interactive_responder() {
            self.emit_audit(
                "approval.rejected",
                &json!({
                    "reason": "no_interactive_responder",
                    "caller_org_id": ctx.caller_org_id,
                    "job_id": job.id,
                    "request_hash": request_hash,
                }),
                &now_str,
            );
            return Err(ErrorCode::ApprovalRequired);
        }

        let mut rand_bytes = [0u8; 12];
        rand08::rngs::OsRng.fill_bytes(&mut rand_bytes);
        let approval_id = format!("appr-{}", hex_encode(&rand_bytes));
        let ttl_secs = self.approval_ttl.as_secs().max(1);
        let expires_dt = now_dt
            + TimeDuration::milliseconds(
                i64::try_from(self.approval_ttl.as_millis()).unwrap_or(60_000),
            );
        let expires_at = expires_dt
            .format(&Rfc3339)
            .unwrap_or_else(|_| now_str.clone());
        let expires_instant = Instant::now() + self.approval_ttl;

        let view = PendingApprovalView {
            approval_id: approval_id.clone(),
            caller_org_id: ctx.caller_org_id.clone(),
            caller_principal_id: ctx.caller_principal_id.clone(),
            caller_harness_id: ctx.caller_harness_id.clone(),
            caller_instance_id: ctx.caller_instance_id.clone(),
            capability_id: ctx.capability_id.clone(),
            resource: ctx.resource.clone(),
            operation: ctx.operation.clone(),
            job_id: job.id.clone(),
            device: Some(job.device.as_str().to_string()),
            device_label: job.device_label.clone(),
            params_summary: validated_params.clone(),
            request_hash: request_hash.clone(),
            created_at: now_str.clone(),
            expires_at,
            remaining_ms: ttl_secs * 1000,
        };

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().expect("pending approvals lock");
            // Prune already-expired entries before checking capacity.
            let now_inst = Instant::now();
            let expired_keys: Vec<String> = guard
                .iter()
                .filter(|(_, e)| now_inst >= e.expires_instant)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_keys {
                if let Some(stale) = guard.remove(&k) {
                    let _ = stale.responder.send(Err((
                        ErrorCode::ApprovalExpired,
                        "approval timed out".into(),
                    )));
                }
            }
            if guard.len() >= self.max_pending {
                drop(guard);
                self.emit_audit(
                    "approval.queue_full",
                    &json!({
                        "caller_org_id": ctx.caller_org_id,
                        "job_id": job.id,
                        "request_hash": request_hash,
                        "max_pending": self.max_pending,
                    }),
                    &now_str,
                );
                return Err(ErrorCode::EnvRateLimited);
            }
            guard.insert(
                approval_id.clone(),
                PendingEntry {
                    view,
                    ctx: ctx.clone(),
                    expires_instant,
                    expires_at_dt: expires_dt,
                    responder: tx,
                },
            );
        }

        self.emit_audit(
            "approval.requested",
            &json!({
                "approval_id": approval_id,
                "caller_org_id": ctx.caller_org_id,
                "caller_principal_id": ctx.caller_principal_id,
                "caller_harness_id": ctx.caller_harness_id,
                "job_id": job.id,
                "request_hash": request_hash,
            }),
            &now_str,
        );
        self.bump_state_version();

        let mut cleanup = PendingCleanupGuard {
            gate: self,
            approval_id: Some(approval_id.clone()),
            caller_org_id: ctx.caller_org_id.clone(),
            job_id: job.id.clone(),
            request_hash: request_hash.clone(),
        };

        let decision = tokio::time::timeout(self.approval_ttl, rx).await;
        cleanup.approval_id = None;
        let finish_now_dt = OffsetDateTime::now_utc();
        let finish_now = finish_now_dt
            .format(&Rfc3339)
            .unwrap_or_else(|_| now_rfc3339());

        match decision {
            Ok(Ok(Ok(ticket))) => {
                self.emit_audit(
                    "approval.ticket_issued",
                    &json!({
                        "ticket_id": ticket.ticket_id,
                        "approval_id": approval_id,
                        "caller_org_id": ctx.caller_org_id,
                        "job_id": job.id,
                        "request_hash": request_hash,
                        "expires_at": ticket.expires_at,
                    }),
                    &finish_now,
                );
                if let Some(ref precheck) = self.precheck {
                    let caller_org = request.and_then(|r| r.caller.as_ref()).map(|c| c.org_id);
                    if let Err(code) = precheck.check_execution_allowed(caller_org) {
                        self.emit_audit(
                            "approval.rejected",
                            &json!({
                                "ticket_id": ticket.ticket_id,
                                "approval_id": approval_id,
                                "caller_org_id": ctx.caller_org_id,
                                "job_id": job.id,
                                "request_hash": request_hash,
                                "reason": "precheck failed after approval",
                                "error_code": code.as_str(),
                            }),
                            &finish_now,
                        );
                        self.bump_state_version();
                        return Err(code);
                    }
                }
                match self
                    .ticket_store
                    .verify_and_consume_ticket(&ticket, &ctx, finish_now_dt)
                {
                    Ok(()) => {
                        self.emit_audit(
                            "approval.ticket_consumed",
                            &json!({
                                "ticket_id": ticket.ticket_id,
                                "approval_id": approval_id,
                                "caller_org_id": ctx.caller_org_id,
                                "job_id": job.id,
                                "request_hash": request_hash,
                            }),
                            &finish_now,
                        );
                        self.bump_state_version();
                        Ok(())
                    }
                    Err(code) => {
                        self.emit_audit(
                            "approval.rejected",
                            &json!({
                                "ticket_id": ticket.ticket_id,
                                "approval_id": approval_id,
                                "caller_org_id": ctx.caller_org_id,
                                "job_id": job.id,
                                "request_hash": request_hash,
                                "error_code": code.as_str(),
                            }),
                            &finish_now,
                        );
                        self.bump_state_version();
                        Err(code)
                    }
                }
            }
            Ok(Ok(Err((code, reason)))) => {
                self.emit_audit(
                    "approval.denied",
                    &json!({
                        "approval_id": approval_id,
                        "caller_org_id": ctx.caller_org_id,
                        "job_id": job.id,
                        "request_hash": request_hash,
                        "reason": reason,
                        "error_code": code.as_str(),
                    }),
                    &finish_now,
                );
                self.bump_state_version();
                Err(code)
            }
            Ok(Err(_closed)) => {
                let mut guard = self.pending.lock().expect("pending approvals lock");
                guard.remove(&approval_id);
                drop(guard);
                self.emit_audit(
                    "approval.disconnected",
                    &json!({
                        "approval_id": approval_id,
                        "caller_org_id": ctx.caller_org_id,
                        "job_id": job.id,
                        "request_hash": request_hash,
                    }),
                    &finish_now,
                );
                self.bump_state_version();
                Err(ErrorCode::ApprovalRequired)
            }
            Err(_timeout) => {
                let mut guard = self.pending.lock().expect("pending approvals lock");
                guard.remove(&approval_id);
                drop(guard);
                self.emit_audit(
                    "approval.expired",
                    &json!({
                        "approval_id": approval_id,
                        "caller_org_id": ctx.caller_org_id,
                        "job_id": job.id,
                        "request_hash": request_hash,
                    }),
                    &finish_now,
                );
                self.bump_state_version();
                Err(ErrorCode::ApprovalExpired)
            }
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surfaces::compute::{
        ComputeApprovalPolicy, ComputeDevice, ComputeParamSpec, ComputeParamType,
    };
    use crate::surfaces::executor::SurfaceCallerContext;

    fn test_signing_key() -> SigningKey {
        let mut bytes = [0u8; 32];
        rand08::rngs::OsRng.fill_bytes(&mut bytes);
        SigningKey::from_bytes(&bytes)
    }

    #[derive(Default)]
    struct RecordingAuditSink {
        events: Mutex<Vec<(String, Value)>>,
    }

    impl ApprovalAuditSink for RecordingAuditSink {
        fn record_event(&self, event_name: &str, payload: &Value, _now: &str) {
            self.events
                .lock()
                .unwrap()
                .push((event_name.to_string(), payload.clone()));
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "a2a-approval-{label}-{}-{:016x}",
            std::process::id(),
            rand08::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_job() -> ComputeJobSpec {
        ComputeJobSpec {
            id: "gpu-train".into(),
            executable: PathBuf::from("/usr/bin/true"),
            args_template: vec![
                "--model".into(),
                "{model}".into(),
                "--steps".into(),
                "{steps}".into(),
            ],
            params: vec![
                ComputeParamSpec {
                    name: "model".into(),
                    schema: ComputeParamType::Identifier { max_len: Some(64) },
                    required: true,
                    default: None,
                    description: None,
                },
                ComputeParamSpec {
                    name: "steps".into(),
                    schema: ComputeParamType::Integer {
                        min: Some(1),
                        max: Some(100),
                    },
                    required: true,
                    default: None,
                    description: None,
                },
            ],
            workdir: std::env::temp_dir(),
            device: ComputeDevice::Gpu,
            device_label: Some("cuda:0".into()),
            approval_policy: ComputeApprovalPolicy::RequireApproval,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            description: Some("GPU train".into()),
            env: BTreeMap::new(),
        }
    }

    fn sample_ctx(model: &str, steps: i64, caller_org: &str) -> ApprovalRequestContext {
        let mut parameters = BTreeMap::new();
        parameters.insert("model".into(), json!(model));
        parameters.insert("steps".into(), json!(steps));
        ApprovalRequestContext {
            node_org_id: "org-b".into(),
            caller_org_id: caller_org.into(),
            caller_principal_id: "alice".into(),
            caller_harness_id: "harness-a".into(),
            caller_instance_id: "inst-a".into(),
            capability_id: "cap-b".into(),
            resource: "a2a://org-b.local".into(),
            operation: "compute.run_job".into(),
            target_id: "gpu-train".into(),
            parameters,
        }
    }

    #[test]
    fn approval_ticket_blocks_replay_tampering_expiry_signature_forgery_and_restart_replay() {
        let dir = temp_dir("ticket-redteam");
        let sk = test_signing_key();

        let store = ApprovalTicketStore::new("org-b", "org-b-key", sk.clone(), Some(&dir)).unwrap();
        let now = OffsetDateTime::now_utc();
        let ctx = sample_ctx("llama3-8b", 8, "org-a");

        // 1. Over-long TTL (>60s) is rejected at mint time.
        assert_eq!(
            store.mint_ticket("appr-0", &ctx, now, 61),
            Err(ErrorCode::PolicyDenied)
        );

        let ticket = store.mint_ticket("appr-1", &ctx, now, 30).unwrap();

        // 2. Tampering parameter -> request_hash mismatch.
        let tampered_params_ctx = sample_ctx("llama3-8b", 16, "org-a");
        assert_eq!(
            store.verify_and_consume_ticket(&ticket, &tampered_params_ctx, now),
            Err(ErrorCode::ApprovalDigestMismatch)
        );

        // 3. Different caller org -> request_hash mismatch.
        let wrong_caller_ctx = sample_ctx("llama3-8b", 8, "org-evil");
        assert_eq!(
            store.verify_and_consume_ticket(&ticket, &wrong_caller_ctx, now),
            Err(ErrorCode::ApprovalDigestMismatch)
        );

        // 4. Signature forgery / payload mutation -> CapInvalidSignature.
        let mut forged = ticket.clone();
        forged.nonce = "forged-nonce".into();
        assert_eq!(
            store.verify_and_consume_ticket(&forged, &ctx, now),
            Err(ErrorCode::CapInvalidSignature)
        );

        // 5. Expired ticket -> ApprovalExpired.
        assert_eq!(
            store.verify_and_consume_ticket(&ticket, &ctx, now + TimeDuration::seconds(31)),
            Err(ErrorCode::ApprovalExpired)
        );

        // 6. Valid single-use consumption succeeds once, then replay fails.
        assert_eq!(store.verify_and_consume_ticket(&ticket, &ctx, now), Ok(()));
        assert_eq!(
            store.verify_and_consume_ticket(&ticket, &ctx, now),
            Err(ErrorCode::ApprovalAlreadyConsumed)
        );

        // 7. Re-opening store from state_dir still blocks replay of unexpired consumed nonce.
        let reopened = ApprovalTicketStore::new("org-b", "org-b-key", sk, Some(&dir)).unwrap();
        assert_eq!(
            reopened.verify_and_consume_ticket(&ticket, &ctx, now),
            Err(ErrorCode::ApprovalAlreadyConsumed)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_ticket_consumption_allows_exactly_one_winner() {
        let dir = temp_dir("ticket-race");
        let sk = test_signing_key();

        let store =
            Arc::new(ApprovalTicketStore::new("org-b", "org-b-key", sk, Some(&dir)).unwrap());
        let now = OffsetDateTime::now_utc();
        let ctx = sample_ctx("llama3-8b", 4, "org-a");
        let ticket = store.mint_ticket("appr-race", &ctx, now, 30).unwrap();

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let store = Arc::clone(&store);
            let ticket = ticket.clone();
            let ctx = ctx.clone();
            tasks.push(tokio::spawn(async move {
                store.verify_and_consume_ticket(&ticket, &ctx, now)
            }));
        }
        let mut successes = 0usize;
        let mut replays = 0usize;
        for task in tasks {
            match task.await.unwrap() {
                Ok(()) => successes += 1,
                Err(ErrorCode::ApprovalAlreadyConsumed) => replays += 1,
                Err(other) => panic!("unexpected race error: {other:?}"),
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(replays, 15);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn human_approval_gate_handles_allow_deny_timeout_queue_cap_and_disconnect() {
        let sk = test_signing_key();
        let store = Arc::new(ApprovalTicketStore::new("org-b", "org-b-key", sk, None).unwrap());
        let sink = Arc::new(RecordingAuditSink::default());
        let gate = Arc::new(
            HumanApprovalGate::new(
                store,
                HumanApprovalGateConfig {
                    ttl: Duration::from_millis(250),
                    max_pending: 2,
                    ui_or_control_enabled: true,
                    interactive_cli_enabled: false,
                },
                Some(sink.clone()),
            )
            .unwrap(),
        );
        let job = sample_job();
        let mut validated = BTreeMap::new();
        validated.insert("model".into(), json!("llama3-8b"));
        validated.insert("steps".into(), json!(8));
        let params_val = json!({
            "op": "run_job",
            "job_id": "gpu-train",
            "params": { "model": "llama3-8b", "steps": 8 }
        });
        let req = SurfaceExecutionRequest {
            capability_id: "cap-b",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &params_val,
            caller: Some(SurfaceCallerContext {
                org_id: "org-a",
                principal_id: "alice",
                harness_id: "harness-a",
                instance_id: "inst-a",
                task_id: "task-1",
                trace_id: "trace-1",
                circle: None,
            }),
        };

        // 1. AllowOnce succeeds and clears pending queue.
        let gate_allow = Arc::clone(&gate);
        let job_allow = job.clone();
        let val_allow = validated.clone();
        let allow_task = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-train" });
            let r = SurfaceExecutionRequest {
                capability_id: "cap-b",
                resource: "a2a://org-b.local",
                operation: "resource.read",
                parameters: &p,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-a",
                    principal_id: "alice",
                    harness_id: "harness-a",
                    instance_id: "inst-a",
                    task_id: "task-1",
                    trace_id: "trace-1",
                    circle: None,
                }),
            };
            gate_allow
                .authorize_job(Some(&r), &job_allow, &val_allow)
                .await
        });
        while gate.pending_approvals().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pending = gate.pending_approvals();
        assert_eq!(pending.len(), 1);
        let ticket = gate
            .decide_pending(
                &pending[0].approval_id,
                ApprovalDecisionKind::AllowOnce,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(allow_task.await.unwrap(), Ok(()));
        assert!(gate.pending_approvals().is_empty());

        // Replaying the minted ticket through `parameters.approval_ticket` fails closed!
        let replay_params = json!({
            "op": "run_job",
            "job_id": "gpu-train",
            "approval_ticket": ticket,
        });
        let replay_req = SurfaceExecutionRequest {
            capability_id: "cap-b",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &replay_params,
            caller: req.caller.clone(),
        };
        assert_eq!(
            gate.authorize_job(Some(&replay_req), &job, &validated)
                .await,
            Err(ErrorCode::ApprovalAlreadyConsumed)
        );

        // 2. Deny returns ApprovalHumanRequired.
        let gate_deny = Arc::clone(&gate);
        let job_deny = job.clone();
        let val_deny = validated.clone();
        let deny_task = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-train" });
            let r = SurfaceExecutionRequest {
                capability_id: "cap-b",
                resource: "a2a://org-b.local",
                operation: "resource.read",
                parameters: &p,
                caller: None,
            };
            gate_deny
                .authorize_job(Some(&r), &job_deny, &val_deny)
                .await
        });
        while gate.pending_approvals().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id = gate.pending_approvals()[0].approval_id.clone();
        gate.decide_pending(&id, ApprovalDecisionKind::Deny, Some("nope"))
            .unwrap();
        assert_eq!(
            deny_task.await.unwrap(),
            Err(ErrorCode::ApprovalHumanRequired)
        );

        // 3. Timeout fails closed with ApprovalExpired.
        assert_eq!(
            gate.authorize_job(Some(&req), &job, &validated).await,
            Err(ErrorCode::ApprovalExpired)
        );

        // 4. Queue capacity saturation fails closed with EnvRateLimited (DoS guard).
        let mut saturating = Vec::new();
        for _ in 0..2 {
            let g = Arc::clone(&gate);
            let j = job.clone();
            let v = validated.clone();
            saturating.push(tokio::spawn(async move {
                let p = json!({ "op": "run_job", "job_id": "gpu-train" });
                let r = SurfaceExecutionRequest {
                    capability_id: "cap-b",
                    resource: "a2a://org-b.local",
                    operation: "resource.read",
                    parameters: &p,
                    caller: None,
                };
                g.authorize_job(Some(&r), &j, &v).await
            }));
        }
        while gate.pending_approvals().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            gate.authorize_job(Some(&req), &job, &validated).await,
            Err(ErrorCode::EnvRateLimited)
        );

        // 5. Disconnect / reject_all_pending fails closed immediately.
        assert_eq!(
            gate.reject_all_pending(ErrorCode::ApprovalRequired, "operator disconnected"),
            2
        );
        for task in saturating {
            assert_eq!(task.await.unwrap(), Err(ErrorCode::ApprovalRequired));
        }

        let events = sink.events.lock().unwrap();
        assert!(events.iter().any(|(name, _)| name == "approval.requested"));
        assert!(events
            .iter()
            .any(|(name, _)| name == "approval.ticket_consumed"));
        assert!(events.iter().any(|(name, _)| name == "approval.denied"));
        assert!(events.iter().any(|(name, _)| name == "approval.expired"));
        assert!(events.iter().any(|(name, _)| name == "approval.queue_full"));
        assert!(events
            .iter()
            .any(|(name, _)| name == "approval.disconnected"));
    }

    #[tokio::test]
    async fn reject_pending_for_caller_org_and_execution_precheck_abort_revoked_and_killed_jobs() {
        struct TogglePrecheck {
            kill_switch: AtomicBool,
            revoked_org: Mutex<Option<String>>,
        }

        impl ApprovalExecutionPrecheck for TogglePrecheck {
            fn check_execution_allowed(
                &self,
                caller_org_id: Option<&str>,
            ) -> Result<(), ErrorCode> {
                if self.kill_switch.load(Ordering::SeqCst) {
                    return Err(ErrorCode::PolicyDenied);
                }
                if let (Some(revoked), Some(caller)) =
                    (self.revoked_org.lock().unwrap().as_deref(), caller_org_id)
                {
                    if revoked == caller {
                        return Err(ErrorCode::ApprovalRevoked);
                    }
                }
                Ok(())
            }
        }

        let dir = temp_dir("precheck-revoke");
        let sk = test_signing_key();
        let store =
            Arc::new(ApprovalTicketStore::new("org-b", "org-b-key", sk, Some(&dir)).unwrap());
        let sink = Arc::new(RecordingAuditSink::default());
        let precheck = Arc::new(TogglePrecheck {
            kill_switch: AtomicBool::new(false),
            revoked_org: Mutex::new(None),
        });
        let gate = Arc::new(
            HumanApprovalGate::new(
                Arc::clone(&store),
                HumanApprovalGateConfig {
                    ttl: Duration::from_secs(10),
                    max_pending: 8,
                    ui_or_control_enabled: true,
                    interactive_cli_enabled: false,
                },
                Some(sink.clone()),
            )
            .unwrap()
            .with_execution_precheck(Arc::clone(&precheck) as Arc<dyn ApprovalExecutionPrecheck>),
        );
        let job = sample_job();
        let mut validated = BTreeMap::new();
        validated.insert("model".into(), json!("llama3-8b"));
        validated.insert("steps".into(), json!(8));

        // 1. Pending request from org-a and org-c; revoking org-a rejects ONLY org-a.
        let gate_a = Arc::clone(&gate);
        let job_a = job.clone();
        let val_a = validated.clone();
        let task_a = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-train" });
            let req = SurfaceExecutionRequest {
                capability_id: "cap-b",
                resource: "a2a://org-b.local",
                operation: "resource.read",
                parameters: &p,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-a",
                    principal_id: "alice",
                    harness_id: "h-a",
                    instance_id: "i-a",
                    task_id: "t-a",
                    trace_id: "tr-a",
                    circle: None,
                }),
            };
            gate_a.authorize_job(Some(&req), &job_a, &val_a).await
        });

        let gate_c = Arc::clone(&gate);
        let job_c = job.clone();
        let val_c = validated.clone();
        let task_c = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-train" });
            let req = SurfaceExecutionRequest {
                capability_id: "cap-b",
                resource: "a2a://org-b.local",
                operation: "resource.read",
                parameters: &p,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-c",
                    principal_id: "carol",
                    harness_id: "h-c",
                    instance_id: "i-c",
                    task_id: "t-c",
                    trace_id: "tr-c",
                    circle: None,
                }),
            };
            gate_c.authorize_job(Some(&req), &job_c, &val_c).await
        });

        while gate.pending_approvals().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let v_before = gate.state_version();
        assert_eq!(
            gate.reject_pending_for_caller_org(
                "org-a",
                ErrorCode::ApprovalRevoked,
                "peer trust revoked"
            ),
            1
        );
        assert!(gate.state_version() > v_before);
        assert_eq!(task_a.await.unwrap(), Err(ErrorCode::ApprovalRevoked));
        assert_eq!(gate.pending_approvals().len(), 1);

        // Allow org-c, but engage kill_switch before precheck_execution runs.
        let id_c = gate.pending_approvals()[0].approval_id.clone();
        gate.decide_pending(&id_c, ApprovalDecisionKind::AllowOnce, None)
            .unwrap();
        assert_eq!(task_c.await.unwrap(), Ok(()));

        precheck.kill_switch.store(true, Ordering::SeqCst);
        let p_after = json!({ "op": "run_job", "job_id": "gpu-train" });
        let req_after = SurfaceExecutionRequest {
            capability_id: "cap-b",
            resource: "a2a://org-b.local",
            operation: "resource.read",
            parameters: &p_after,
            caller: Some(SurfaceCallerContext {
                org_id: "org-c",
                principal_id: "carol",
                harness_id: "h-c",
                instance_id: "i-c",
                task_id: "t-c2",
                trace_id: "tr-c2",
                circle: None,
            }),
        };
        assert_eq!(
            gate.precheck_execution(Some(&req_after)).await,
            Err(ErrorCode::PolicyDenied)
        );

        // 2. Expired consumed nonce log entries are compacted on reload.
        let nonce_log = dir.join(APPROVAL_CONSUMED_NONCES_FILE);
        fs::write(
            &nonce_log,
            "{\"nonce\":\"expired-1\",\"expires_at\":\"2020-01-01T00:00:00Z\"}\n",
        )
        .unwrap();
        let _reloaded =
            ApprovalTicketStore::new("org-b", "org-b-key", test_signing_key(), Some(&dir)).unwrap();
        assert!(fs::read_to_string(&nonce_log).unwrap().trim().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
