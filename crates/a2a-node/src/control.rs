//! Loopback-only secure Control Server for `a2a-node` (`serve --control-listen`
//! and `a2a-node control`).
//!
//! Enforces the `ONE-214` security baseline:
//! - Loopback IP listeners only (`127.0.0.1` / `::1`, no non-loopback mode)
//! - `0600` random 256-bit Bearer token written to `control-api.json`
//! - Strict `Host` check (exact bound loopback IP/port literal; blocks DNS rebinding)
//! - Strict `Origin` & `Sec-Fetch-Site` check (blocks cross-origin CSRF)
//! - Bounded header/body sizes, HTTP smuggling guards, concurrency caps & timeouts
//! - Never returns private keys, passphrases, or control tokens in any API payload

use a2a_protocol::{AuditEvent, ErrorCode, SurfaceDescriptor, TaskReceipt};
use a2a_runtime::{
    accept_pairing_code_deferred_audit, audit_verify_incremental, audit_with_verifying_key,
    create_pairing_offer, create_scoped_pairing_offer, decide_knock,
    decrypt_pairing_mailbox_payload, encrypt_pairing_mailbox_payload, export_public_agent_card,
    format_short_pairing_code, generate_pairing_salt_hex, generate_short_pairing_code,
    inspect_compute_jobs, inspect_pairing_code, list_blocked_peers, list_pairings, list_peers,
    list_pending_knocks, load_agent_surface_config, load_compute_surface_config,
    load_controlled_agents_config, load_doorbell_config, load_local_node_summary_with_key,
    load_node_profile, load_storage_drop_config, load_transfer_config,
    normalize_short_pairing_code, pairing_mailbox_id, pairing_owner_secret_and_hash,
    parse_ttl_seconds, resolve_surface_worker_program, revoke_pairing, revoke_peer_deferred_audit,
    save_agent_surface_config, save_controlled_agents_config, save_doorbell_config,
    save_storage_drop_config, save_transfer_config, summarize_compute_job, unblock_peer,
    update_peer_policy, update_surface_roots, validate_controlled_workdir, validate_surface_root,
    write_restricted_state_file, AgentExecutionMode, AgentSurfaceRuntime, ApprovalDecideError,
    ApprovalDecisionKind, AsyncJobManager, ControlledAgentExecutor, ControlledAgentProfile,
    ControlledAgentsConfig, DoorbellConfig, EgressAuditSink, EgressBlockedEvent, HumanApprovalGate,
    KnockDecision, L0Error, LocalAgentRegistry, LocalAuditSigner, LocalDropStorage,
    NativeHttpTransferEngine, NodeServer, PairingEndpoints, PairingPreview, PeerPolicy,
    ProbeContext, PublicSurfaceEntry, StorageDropConfig, StorageDropExecutor, SurfaceConfig,
    SurfaceKind, SurfaceRuntime, TransferConfig, TransferSurfaceExecutor, TrustCircle,
    AGENT_SURFACE_VERSION, BUILTIN_AGENT_IDS, DEFAULT_AGENT_MAX_OUTPUT_BYTES,
    DEFAULT_AGENT_TIMEOUT_MS, DEFAULT_APPROVAL_TTL_SECONDS, DEFAULT_MAX_PENDING_APPROVALS,
    DEFAULT_PAIRING_TTL_SECONDS, DEFAULT_SURFACE_WORKER_BIN_ENV,
};
use a2a_transport::{
    query_relay_peer_presence, relay_pairing_ack, relay_pairing_delete, relay_pairing_get,
    relay_pairing_poll, relay_pairing_put, ClientConfig, RelayPairingPollResult,
    RelayPairingPutRequest, RelayRegistration, SessionRelayClient, MAX_PAIRING_MAILBOX_TTL_SECS,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use zeroize::Zeroizing;

pub const CONTROL_API_FILE: &str = "control-api.json";
const MAX_CONTROL_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 512 * 1024;
const MAX_CONTROL_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_CONTROL_SSE_STREAMS: usize = 8;
const CONTROL_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const SSE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const BOOTSTRAP_CODE_TTL: Duration = Duration::from_secs(60);
const PEER_PRESENCE_CACHE_TTL: Duration = Duration::from_secs(8);
const PEER_PRESENCE_STALE_TTL: Duration = Duration::from_secs(60);
const PEER_PRESENCE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_PRESENCE_COLD_WAIT: Duration = Duration::from_millis(2500);
const MAX_ACTIVE_PAIRING_SESSIONS: usize = 32;

#[derive(Debug, Clone)]
pub struct ActiveRelayPairingSession {
    pub pairing_id: String,
    pub short_code: String,
    pub salt: String,
    pub mailbox_id: String,
    pub owner_secret: String,
    pub relay_url: String,
    pub allow_insecure_loopback: bool,
    pub expires_at: String,
    pub ack_code: Option<String>,
    pub responder_preview: Option<PairingPreview>,
    pub completed: bool,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct PendingResponderLookup {
    pub pairing_id: String,
    pub short_code: String,
    pub salt: String,
    pub mailbox_id: String,
    pub relay_url: String,
    pub allow_insecure_loopback: bool,
    pub offer_code: String,
    pub preview: PairingPreview,
    pub created_at: Instant,
}

#[derive(Debug, Default)]
pub struct PeerPresenceCache {
    pub updated_at: Option<Instant>,
    pub last_attempt_at: Option<Instant>,
    pub states: BTreeMap<String, bool>,
    pub relay_url: Option<String>,
    pub refresh_in_flight: bool,
    pub notify: Arc<Notify>,
}

const UI_INDEX_HTML: &str = include_str!("ui/index.html");
const UI_APP_CSS: &str = include_str!("ui/app.css");
const UI_APP_JS: &str = include_str!("ui/app.js");
const UI_FAVICON_SVG: &str = include_str!("ui/favicon.svg");
const UI_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

#[derive(Debug, Clone, Copy, Default)]
pub struct ControlServerOptions {
    pub ui_enabled: bool,
    pub bootstrap_enabled: bool,
}

struct BootstrapTicket {
    code: Zeroizing<String>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlApiInfo {
    pub url: String,
    pub token: String,
    pub pid: u32,
    pub org_id: String,
    pub started_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelayStatusSnapshot {
    pub configured: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub reconnect_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OracleStatusSnapshot {
    pub configured: bool,
    pub with_local_oracle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_oracle_url: Option<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KillSwitchState {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ControlPlaneState {
    pub relay_status: RelayStatusSnapshot,
    pub kill_switch: KillSwitchState,
}

pub struct ControlRuntimeHandle {
    pub state_dir: PathBuf,
    pub node_server: Option<Arc<NodeServer>>,
    pub session_client: Option<Arc<SessionRelayClient>>,
    pub audit_signer: Option<LocalAuditSigner>,
    pub plane_state: Mutex<ControlPlaneState>,
    pub oracle_status: Mutex<OracleStatusSnapshot>,
    pub kill_switch_tx: Option<watch::Sender<bool>>,
    pub mutation_lock: Mutex<()>,
    pub surface_worker_override: Option<PathBuf>,
    pub surface_max_output_bytes: u64,
    pub surface_timeout_ms: u64,
    pub agent_scrubbed_env_vars: Vec<String>,
    pub agent_timeout_ms: u64,
    pub agent_max_output_bytes: u64,
    pub audit_notify: Arc<Notify>,
    pub approval_gate: Option<Arc<HumanApprovalGate>>,
    pub async_jobs: Arc<AsyncJobManager>,
    pub knock_notify: Arc<Notify>,
    pub drop_storage: Mutex<Option<Arc<LocalDropStorage>>>,
    pub control_api_port: std::sync::atomic::AtomicU16,
    pub allow_insecure_loopback: bool,
    pub pairing_sessions: Mutex<HashMap<String, ActiveRelayPairingSession>>,
    pub responder_previews: Mutex<HashMap<String, PendingResponderLookup>>,
    pub peer_presence_cache: Mutex<PeerPresenceCache>,
}

struct ControlEgressAuditSink {
    node_server: std::sync::Weak<NodeServer>,
    audit_notify: Arc<Notify>,
}

impl EgressAuditSink for ControlEgressAuditSink {
    fn record_egress_blocked(&self, event: EgressBlockedEvent) {
        if let Some(server) = self.node_server.upgrade() {
            let now = now_rfc3339();
            let _ = server.record_control_audit_event(
                "egress.blocked",
                &json!({
                    "profile_id": event.profile_id,
                    "target_host": event.target_host,
                    "target_port": event.target_port,
                    "reason": event.reason,
                    "resolved_ips": event.resolved_ips,
                }),
                &now,
            );
            self.audit_notify.notify_waiters();
        }
    }
}

impl ControlRuntimeHandle {
    pub fn standalone(state_dir: PathBuf) -> Result<Self, (u8, String)> {
        let audit_signer = LocalAuditSigner::load(&state_dir).map_err(|e| (1, e.to_string()))?;
        let profile = load_node_profile(&state_dir).map_err(|e| (1, e.to_string()))?;
        let relay_url = profile.as_ref().and_then(|p| p.default_relay_url.clone());
        let endpoints = profile
            .as_ref()
            .map(|p| p.revocation_oracle_urls.clone())
            .unwrap_or_default();
        let with_local_oracle = profile.as_ref().is_some_and(|p| p.with_local_oracle);
        let allow_insecure_loopback = profile.as_ref().is_some_and(|p| p.allow_insecure_loopback);
        let max_bytes = profile
            .as_ref()
            .and_then(|p| p.surface_max_output_bytes)
            .unwrap_or(a2a_protocol::DEFAULT_SURFACE_MAX_OUTPUT_BYTES as u64);
        let timeout_ms = profile
            .as_ref()
            .and_then(|p| p.surface_timeout_ms)
            .unwrap_or(a2a_protocol::DEFAULT_SURFACE_TIMEOUT_MS);
        Ok(Self {
            state_dir,
            node_server: None,
            session_client: None,
            audit_signer: Some(audit_signer),
            plane_state: Mutex::new(ControlPlaneState {
                relay_status: RelayStatusSnapshot {
                    configured: relay_url.is_some(),
                    state: if relay_url.is_some() {
                        "disconnected".into()
                    } else {
                        "unconfigured".into()
                    },
                    relay_url,
                    reconnect_attempts: 0,
                    last_error: None,
                    updated_at: Some(now_rfc3339()),
                },
                kill_switch: KillSwitchState::default(),
            }),
            oracle_status: Mutex::new(OracleStatusSnapshot {
                configured: with_local_oracle || !endpoints.is_empty(),
                with_local_oracle,
                local_oracle_url: None,
                endpoints,
            }),
            kill_switch_tx: None,
            mutation_lock: Mutex::new(()),
            surface_worker_override: None,
            surface_max_output_bytes: max_bytes,
            surface_timeout_ms: timeout_ms,
            agent_scrubbed_env_vars: Vec::new(),
            agent_timeout_ms: DEFAULT_AGENT_TIMEOUT_MS,
            agent_max_output_bytes: DEFAULT_AGENT_MAX_OUTPUT_BYTES,
            audit_notify: Arc::new(Notify::new()),
            approval_gate: None,
            async_jobs: Arc::new(AsyncJobManager::default()),
            knock_notify: Arc::new(Notify::new()),
            drop_storage: Mutex::new(None),
            control_api_port: std::sync::atomic::AtomicU16::new(0),
            allow_insecure_loopback,
            pairing_sessions: Mutex::new(HashMap::new()),
            responder_previews: Mutex::new(HashMap::new()),
            peer_presence_cache: Mutex::new(PeerPresenceCache::default()),
        })
    }

    pub fn org_verifying_key(&self) -> Option<VerifyingKey> {
        self.node_server
            .as_ref()
            .map(|s| s.org_verifying_key())
            .or_else(|| self.audit_signer.as_ref().map(|s| s.verifying_key()))
    }

    pub fn set_relay_state(
        &self,
        state: &str,
        reconnect_attempts: u32,
        last_error: Option<String>,
    ) {
        let mut guard = self.plane_state.lock().expect("control plane state lock");
        if guard.kill_switch.active && matches!(state, "connected" | "reconnecting" | "connecting")
        {
            return;
        }
        guard.relay_status.state = state.to_string();
        guard.relay_status.reconnect_attempts = reconnect_attempts;
        guard.relay_status.last_error = last_error;
        guard.relay_status.updated_at = Some(now_rfc3339());
    }

    /// Record a control-plane audit event strictly serialized under either
    /// `NodeServer.gateway` or standalone `mutation_lock` (callers in
    /// `ControlRuntimeHandle` hold `mutation_lock`).
    fn record_audit(
        &self,
        event_name: &str,
        payload: &Value,
        now: &str,
    ) -> Result<AuditEvent, L0Error> {
        let event = if let Some(ref server) = self.node_server {
            server.record_control_audit_event(event_name, payload, now)?
        } else if let Some(ref signer) = self.audit_signer {
            signer.record_event(&self.state_dir, event_name, payload, now)?
        } else {
            return Err(L0Error::State(
                "control server has no audit signing context".into(),
            ));
        };
        self.audit_notify.notify_waiters();
        Ok(event)
    }
}

pub struct BoundControlServer {
    listener: TcpListener,
    addr: SocketAddr,
    token: Zeroizing<String>,
    info_path: PathBuf,
    handle: Arc<ControlRuntimeHandle>,
    ui_enabled: bool,
    bootstrap_ticket: Arc<Mutex<Option<BootstrapTicket>>>,
    bootstrap_code_plain: Option<Zeroizing<String>>,
}

struct ControlInfoFileGuard {
    path: PathBuf,
}

impl Drop for ControlInfoFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl BoundControlServer {
    pub async fn bind(
        listen: &str,
        handle: Arc<ControlRuntimeHandle>,
    ) -> Result<Self, (u8, String)> {
        Self::bind_with_options(listen, handle, ControlServerOptions::default()).await
    }

    pub async fn bind_with_options(
        listen: &str,
        handle: Arc<ControlRuntimeHandle>,
        options: ControlServerOptions,
    ) -> Result<Self, (u8, String)> {
        let addr: SocketAddr = listen
            .parse()
            .map_err(|error| (2, format!("invalid --control-listen `{listen}`: {error}")))?;
        if !addr.ip().is_loopback() {
            return Err((
                2,
                format!("control API refuses non-loopback listener `{addr}`"),
            ));
        }
        // Validate local node state using cached verifying key (no repeated scrypt).
        let vk = handle.org_verifying_key();
        let summary = load_local_node_summary_with_key(&handle.state_dir, vk.as_ref())
            .map_err(|error| (1, error.to_string()))?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|error| (1, format!("failed to bind control API on {addr}: {error}")))?;
        let bound_addr = listener.local_addr().map_err(|error| {
            (
                1,
                format!("failed to read control API bound address: {error}"),
            )
        })?;
        if !bound_addr.ip().is_loopback() {
            return Err((
                2,
                format!("control API bound non-loopback address `{bound_addr}`; aborting"),
            ));
        }

        let token = generate_control_token_hex();
        handle
            .control_api_port
            .store(bound_addr.port(), std::sync::atomic::Ordering::SeqCst);
        let url = format!("http://{bound_addr}");
        let info = ControlApiInfo {
            url,
            token: token.as_str().to_string(),
            pid: std::process::id(),
            org_id: summary.org_id,
            started_at: now_rfc3339(),
        };
        let info_path = handle.state_dir.join(CONTROL_API_FILE);
        let bytes = serde_json::to_vec_pretty(&info).map_err(|error| (1, error.to_string()))?;
        write_restricted_state_file(&info_path, &bytes).map_err(|error| (1, error.to_string()))?;

        let (bootstrap_ticket, bootstrap_code_plain) =
            if options.ui_enabled && options.bootstrap_enabled {
                let code = generate_control_token_hex();
                let copy = Zeroizing::new(code.as_str().to_string());
                (
                    Arc::new(Mutex::new(Some(BootstrapTicket {
                        code,
                        expires_at: Instant::now() + BOOTSTRAP_CODE_TTL,
                    }))),
                    Some(copy),
                )
            } else {
                (Arc::new(Mutex::new(None)), None)
            };

        Ok(Self {
            listener,
            addr: bound_addr,
            token,
            info_path,
            handle,
            ui_enabled: options.ui_enabled,
            bootstrap_ticket,
            bootstrap_code_plain,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn take_browser_launch_url(&mut self) -> Zeroizing<String> {
        match self.bootstrap_code_plain.take() {
            Some(code) => Zeroizing::new(format!("{}/#code={}", self.url(), code.as_str())),
            None => Zeroizing::new(self.url()),
        }
    }

    pub fn clear_bootstrap_ticket(&self) {
        *self.bootstrap_ticket.lock().expect("bootstrap ticket lock") = None;
    }

    pub fn info_path(&self) -> &Path {
        &self.info_path
    }

    #[cfg(test)]
    pub(crate) fn token_for_test(&self) -> &str {
        self.token.as_str()
    }

    #[cfg(test)]
    pub(crate) fn bootstrap_code_for_test(&self) -> Option<&str> {
        self.bootstrap_code_plain.as_deref().map(String::as_str)
    }

    pub async fn run_until_shutdown(
        self,
        mut shutdown: Option<watch::Receiver<bool>>,
    ) -> Result<(), (u8, String)> {
        let _cleanup = ControlInfoFileGuard {
            path: self.info_path.clone(),
        };
        let expected_hosts = Arc::new(allowed_hosts_for_addr(self.addr));
        let expected_origin = Arc::new(format!("http://{}", self.addr));
        let expected_token = Arc::new(self.token);
        let ui_enabled = self.ui_enabled;
        let bootstrap_ticket = Arc::clone(&self.bootstrap_ticket);
        let api_semaphore = Arc::new(Semaphore::new(MAX_CONTROL_CONCURRENT_CONNECTIONS));
        let sse_semaphore = Arc::new(Semaphore::new(MAX_CONTROL_SSE_STREAMS));

        loop {
            let accepted = tokio::select! {
                res = self.listener.accept() => res,
                _ = async {
                    if let Some(rx) = shutdown.as_mut() {
                        loop {
                            if *rx.borrow() {
                                return;
                            }
                            if rx.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        }
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    return Ok(());
                }
            };
            let (stream, _) =
                accepted.map_err(|error| (1, format!("control API accept error: {error}")))?;
            let Ok(permit) = api_semaphore.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let handle = Arc::clone(&self.handle);
            let expected_hosts = Arc::clone(&expected_hosts);
            let expected_origin = Arc::clone(&expected_origin);
            let expected_token = Arc::clone(&expected_token);
            let bootstrap_ticket = Arc::clone(&bootstrap_ticket);
            let sse_semaphore = Arc::clone(&sse_semaphore);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_control_connection(
                    stream,
                    handle,
                    &expected_hosts,
                    &expected_origin,
                    expected_token.as_str(),
                    ui_enabled,
                    bootstrap_ticket,
                    sse_semaphore,
                )
                .await;
            });
        }
    }
}

fn allowed_hosts_for_addr(addr: SocketAddr) -> Vec<String> {
    let mut hosts = vec![addr.to_string()];
    if addr.port() == 80 {
        match addr.ip() {
            std::net::IpAddr::V4(ip) => hosts.push(ip.to_string()),
            std::net::IpAddr::V6(ip) => hosts.push(format!("[{ip}]")),
        }
    }
    hosts
}

fn generate_control_token_hex() -> Zeroizing<String> {
    let (signing, _) = a2a_crypto::ed25519_generate_keypair();
    let bytes = Zeroizing::new(signing.to_bytes());
    let mut out = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i).copied().unwrap_or(0);
        let right = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

struct ParsedControlRequest {
    method: String,
    path: String,
    query: Option<String>,
    host: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    auth_header: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

enum ReadControlError {
    Response(u16, &'static str, &'static str),
    Io(std::io::Error),
}

async fn read_control_http_request(
    stream: &mut TcpStream,
) -> Result<Option<ParsedControlRequest>, ReadControlError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_CONTROL_HEADER_BYTES {
                return Err(ReadControlError::Response(
                    431,
                    "Request Header Fields Too Large",
                    "header too large",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_CONTROL_HEADER_BYTES {
            return Err(ReadControlError::Response(
                431,
                "Request Header Fields Too Large",
                "header too large",
            ));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(ReadControlError::Io)?;
        if read == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..read]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|_| {
        ReadControlError::Response(400, "Bad Request", "request headers must be UTF-8")
    })?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || parts.next().is_some()
    {
        return Err(ReadControlError::Response(
            400,
            "Bad Request",
            "malformed HTTP request line",
        ));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };

    let mut content_length: Option<usize> = None;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut content_type: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(ReadControlError::Response(
                400,
                "Bad Request",
                "malformed header",
            ));
        };
        let lower = name.trim().to_ascii_lowercase();
        let trimmed = val.trim().to_string();
        match lower.as_str() {
            "transfer-encoding" => {
                return Err(ReadControlError::Response(
                    501,
                    "Not Implemented",
                    "Transfer-Encoding is not supported",
                ));
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err(ReadControlError::Response(
                        400,
                        "Bad Request",
                        "duplicate Content-Length",
                    ));
                }
                let parsed = trimmed.parse::<usize>().map_err(|_| {
                    ReadControlError::Response(400, "Bad Request", "invalid Content-Length")
                })?;
                content_length = Some(parsed);
            }
            "host" => {
                if host.is_some() {
                    return Err(ReadControlError::Response(
                        400,
                        "Bad Request",
                        "duplicate Host header",
                    ));
                }
                host = Some(trimmed);
            }
            "origin" => {
                if origin.is_some() {
                    return Err(ReadControlError::Response(
                        403,
                        "Forbidden",
                        "duplicate Origin header",
                    ));
                }
                origin = Some(trimmed);
            }
            "sec-fetch-site" => {
                if sec_fetch_site.is_some() {
                    return Err(ReadControlError::Response(
                        403,
                        "Forbidden",
                        "duplicate Sec-Fetch-Site header",
                    ));
                }
                sec_fetch_site = Some(trimmed);
            }
            "authorization" => {
                if auth_header.is_some() {
                    return Err(ReadControlError::Response(
                        400,
                        "Bad Request",
                        "duplicate Authorization header",
                    ));
                }
                auth_header = Some(trimmed);
            }
            "content-type" => {
                if content_type.is_some() {
                    return Err(ReadControlError::Response(
                        400,
                        "Bad Request",
                        "duplicate Content-Type header",
                    ));
                }
                content_type = Some(trimmed);
            }
            _ => {}
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_CONTROL_BODY_BYTES {
        return Err(ReadControlError::Response(
            413,
            "Payload Too Large",
            "payload too large",
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..to_read])
            .await
            .map_err(ReadControlError::Io)?;
        if read == 0 {
            return Err(ReadControlError::Response(
                400,
                "Bad Request",
                "truncated HTTP body",
            ));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);

    Ok(Some(ParsedControlRequest {
        method,
        path,
        query,
        host,
        origin,
        sec_fetch_site,
        auth_header,
        content_type,
        body,
    }))
}

async fn write_static_response(
    stream: &mut TcpStream,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Security-Policy: {UI_CSP_HEADER}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    match tokio::time::timeout(CONTROL_CONNECTION_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        if !head_only {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "control static response write timed out",
        )),
    }
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    match tokio::time::timeout(CONTROL_CONNECTION_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "control response write timed out",
        )),
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        _ => "Error",
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_connection(
    mut stream: TcpStream,
    handle: Arc<ControlRuntimeHandle>,
    expected_hosts: &[String],
    expected_origin: &str,
    expected_token: &str,
    ui_enabled: bool,
    bootstrap_ticket: Arc<Mutex<Option<BootstrapTicket>>>,
    sse_semaphore: Arc<Semaphore>,
) -> std::io::Result<()> {
    let parsed = match tokio::time::timeout(
        CONTROL_CONNECTION_TIMEOUT,
        read_control_http_request(&mut stream),
    )
    .await
    {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(ReadControlError::Response(status, reason, msg))) => {
            return write_json_response(&mut stream, status, reason, &json!({ "error": msg }))
                .await;
        }
        Ok(Err(ReadControlError::Io(err))) => return Err(err),
        Err(_) => {
            return write_json_response(
                &mut stream,
                408,
                "Request Timeout",
                &json!({ "error": "request timeout" }),
            )
            .await;
        }
    };

    // 1. Strict Host header validation (anti-DNS rebinding).
    let Some(ref host) = parsed.host else {
        return write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &json!({ "error": "Host header is required" }),
        )
        .await;
    };
    if !expected_hosts.iter().any(|allowed| allowed == host) {
        return write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "forbidden Host header" }),
        )
        .await;
    }

    // 2. Strict Sec-Fetch-Site allowlist (`same-origin` | `none`) and Origin validation (anti-CSRF).
    if let Some(ref fetch_site) = parsed.sec_fetch_site {
        if !fetch_site.eq_ignore_ascii_case("same-origin")
            && !fetch_site.eq_ignore_ascii_case("none")
        {
            return write_json_response(
                &mut stream,
                403,
                "Forbidden",
                &json!({ "error": "cross-site or same-site foreign requests are forbidden" }),
            )
            .await;
        }
    }
    if let Some(ref origin) = parsed.origin {
        if origin != expected_origin {
            return write_json_response(
                &mut stream,
                403,
                "Forbidden",
                &json!({ "error": "cross-origin requests are forbidden" }),
            )
            .await;
        }
    }

    // 2a. Embedded local Web UI static assets (no Bearer token required, zero secrets/node data).
    if ui_enabled {
        let static_asset = match parsed.path.as_str() {
            "/" => Some(("text/html; charset=utf-8", UI_INDEX_HTML.as_bytes())),
            "/app.css" => Some(("text/css; charset=utf-8", UI_APP_CSS.as_bytes())),
            "/app.js" => Some((
                "application/javascript; charset=utf-8",
                UI_APP_JS.as_bytes(),
            )),
            "/favicon.svg" => Some(("image/svg+xml; charset=utf-8", UI_FAVICON_SVG.as_bytes())),
            _ => None,
        };
        if let Some((content_type, body)) = static_asset {
            return match parsed.method.as_str() {
                "GET" => write_static_response(&mut stream, content_type, body, false).await,
                "HEAD" => write_static_response(&mut stream, content_type, body, true).await,
                _ => {
                    write_json_response(
                        &mut stream,
                        405,
                        "Method Not Allowed",
                        &json!({ "error": "method not allowed" }),
                    )
                    .await
                }
            };
        }

        if parsed.path == "/api/v1/auth/bootstrap" {
            if parsed.method != "POST" {
                return write_json_response(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    &json!({ "error": "method not allowed" }),
                )
                .await;
            }
            if parsed.origin.as_deref() != Some(expected_origin) {
                return write_json_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    &json!({ "error": "Origin header is required for bootstrap" }),
                )
                .await;
            }
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) =
                handle_auth_bootstrap(&parsed.body, &bootstrap_ticket, expected_token);
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
    }

    // 3. Constant-time Bearer token check.
    let presented = parsed
        .auth_header
        .as_deref()
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), expected_token.as_bytes()) {
        return write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "error": "unauthorized" }),
        )
        .await;
    }

    if parsed.method == "GET" && parsed.path == "/api/v1/audit/stream" {
        return handle_audit_sse_stream(stream, &handle, parsed.query.as_deref(), sse_semaphore)
            .await;
    }

    // Async relay-backed control routes (Peer Presence & One-Step Short-Code Pairing).
    match (parsed.method.as_str(), parsed.path.as_str()) {
        ("GET", "/api/v1/peers") => {
            let (status, body) = handle_peers_list_async(&handle).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        ("POST", "/api/v1/pairings/start") => {
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) = handle_pairing_start_async(&handle, &parsed.body).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        ("POST", "/api/v1/pairings/poll") => {
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) = handle_pairing_poll_async(&handle, &parsed.body).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        ("POST", "/api/v1/pairings/confirm") => {
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) = handle_pairing_confirm_async(&handle, &parsed.body).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        ("POST", "/api/v1/pairings/lookup") => {
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) = handle_pairing_lookup_async(&handle, &parsed.body).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        ("POST", "/api/v1/pairings/respond") => {
            if let Err((status, body)) = require_json_body(&parsed) {
                return write_json_response(&mut stream, status, reason_phrase(status), &body)
                    .await;
            }
            let (status, body) = handle_pairing_respond_async(&handle, &parsed.body).await;
            return write_json_response(&mut stream, status, reason_phrase(status), &body).await;
        }
        _ => {}
    }

    let handle_clone = Arc::clone(&handle);
    let (status, body) =
        match tokio::task::spawn_blocking(move || route_control_request(&handle_clone, &parsed))
            .await
        {
            Ok(res) => res,
            Err(err) => (
                500,
                json!({ "error": format!("control worker failed: {err}") }),
            ),
        };
    write_json_response(&mut stream, status, reason_phrase(status), &body).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthBootstrapRequest {
    code: String,
}

fn handle_auth_bootstrap(
    body: &[u8],
    bootstrap_ticket: &Mutex<Option<BootstrapTicket>>,
    expected_token: &str,
) -> (u16, Value) {
    let req: AuthBootstrapRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let mut guard = bootstrap_ticket.lock().expect("bootstrap ticket lock");
    let Some(ref ticket) = *guard else {
        return (401, json!({ "error": "invalid or expired bootstrap code" }));
    };
    if Instant::now() > ticket.expires_at {
        *guard = None;
        return (401, json!({ "error": "invalid or expired bootstrap code" }));
    }
    if !constant_time_eq(req.code.as_bytes(), ticket.code.as_bytes()) {
        return (401, json!({ "error": "invalid or expired bootstrap code" }));
    }
    // Single-use burn on successful verification.
    *guard = None;
    (200, json!({ "token": expected_token }))
}

fn require_json_body(req: &ParsedControlRequest) -> Result<(), (u16, Value)> {
    if req.body.is_empty() {
        return Ok(());
    }
    let media_type = req
        .content_type
        .as_deref()
        .and_then(|ct| ct.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if media_type.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err((
            415,
            json!({ "error": "Content-Type must be application/json" }),
        ))
    }
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(raw) = query else {
        return map;
    };
    for pair in raw.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        } else {
            map.insert(pair.to_string(), "true".to_string());
        }
    }
    map
}

fn route_control_request(
    handle: &ControlRuntimeHandle,
    req: &ParsedControlRequest,
) -> (u16, Value) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => handle_status(handle),
        ("POST", "/api/v1/control/kill") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_kill_switch(handle, &req.body)
        }
        ("POST", "/api/v1/control/resume") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_resume(handle)
        }
        ("GET", "/api/v1/peers") => handle_peers_list(handle),
        ("PUT", "/api/v1/peers/policy") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_peer_policy_put(handle, &req.body)
        }
        ("POST", "/api/v1/peers/revoke") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_peer_revoke(handle, &req.body)
        }
        ("GET", "/api/v1/knocks") => handle_knocks_get(handle),
        ("POST", "/api/v1/knocks/decide") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_knocks_decide(handle, &req.body)
        }
        ("GET", "/api/v1/doorbell") => handle_doorbell_get(handle),
        ("PUT", "/api/v1/doorbell") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_doorbell_put(handle, &req.body)
        }
        ("GET", "/api/v1/controlled-agents") => handle_controlled_agents_get(handle),
        ("PUT", "/api/v1/controlled-agents") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_controlled_agents_put(handle, &req.body)
        }
        ("GET", "/api/v1/transfer") => handle_transfer_get(handle),
        ("PUT", "/api/v1/transfer") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_transfer_put(handle, &req.body)
        }
        ("GET", "/api/v1/storage-drop") => handle_storage_drop_get(handle),
        ("PUT", "/api/v1/storage-drop") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_storage_drop_put(handle, &req.body)
        }
        ("GET", "/api/v1/jobs") => handle_jobs_get(handle),
        ("POST", "/api/v1/jobs/cancel") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_jobs_cancel(handle, &req.body)
        }
        ("GET", "/api/v1/pairings") => handle_pairings_list(handle),
        ("POST", "/api/v1/pairings/create") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_pairing_create(handle, &req.body)
        }
        ("POST", "/api/v1/pairings/accept") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_pairing_accept(handle, &req.body)
        }
        ("POST", "/api/v1/pairings/revoke") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_pairing_revoke(handle, &req.body)
        }
        ("GET", "/api/v1/agents") => handle_agents_list(handle),
        ("PUT", "/api/v1/agents") | ("POST", "/api/v1/agents/select") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_agents_select(handle, &req.body)
        }
        ("GET", "/api/v1/surfaces") => handle_surfaces_get(handle),
        ("PUT", "/api/v1/surfaces") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_surfaces_put(handle, &req.body)
        }
        ("GET", "/api/v1/compute") => handle_compute_get(handle),
        ("GET", "/api/v1/approvals") => handle_approvals_get(handle),
        ("POST", "/api/v1/approvals/decide") => {
            if let Err(err) = require_json_body(req) {
                return err;
            }
            handle_approvals_decide(handle, &req.body)
        }
        ("GET", "/api/v1/audit") => handle_audit_get(handle, req.query.as_deref()),
        (
            _,
            "/api/v1/status"
            | "/api/v1/control/kill"
            | "/api/v1/control/resume"
            | "/api/v1/peers"
            | "/api/v1/peers/policy"
            | "/api/v1/peers/revoke"
            | "/api/v1/knocks"
            | "/api/v1/knocks/decide"
            | "/api/v1/doorbell"
            | "/api/v1/controlled-agents"
            | "/api/v1/transfer"
            | "/api/v1/storage-drop"
            | "/api/v1/jobs"
            | "/api/v1/jobs/cancel"
            | "/api/v1/pairings"
            | "/api/v1/pairings/create"
            | "/api/v1/pairings/start"
            | "/api/v1/pairings/poll"
            | "/api/v1/pairings/confirm"
            | "/api/v1/pairings/lookup"
            | "/api/v1/pairings/respond"
            | "/api/v1/pairings/accept"
            | "/api/v1/pairings/revoke"
            | "/api/v1/agents"
            | "/api/v1/agents/select"
            | "/api/v1/surfaces"
            | "/api/v1/compute"
            | "/api/v1/approvals"
            | "/api/v1/approvals/decide"
            | "/api/v1/audit"
            | "/api/v1/audit/stream",
        ) => (405, json!({ "error": "method not allowed" })),
        _ => (404, json!({ "error": "not found" })),
    }
}

fn map_l0_error(error: L0Error) -> (u16, Value) {
    let status = match error {
        L0Error::State(_) | L0Error::Json(_) | L0Error::Protocol(_) | L0Error::Unsupported(_) => {
            400
        }
        L0Error::Io(_) => 500,
    };
    (status, json!({ "error": error.to_string() }))
}

fn handle_status(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let vk = handle.org_verifying_key();
    let node = match load_local_node_summary_with_key(&handle.state_dir, vk.as_ref()) {
        Ok(summary) => summary,
        Err(err) => return map_l0_error(err),
    };
    let (relay, kill_switch) = {
        let guard = handle.plane_state.lock().expect("control plane state lock");
        (guard.relay_status.clone(), guard.kill_switch.clone())
    };
    let oracle = handle
        .oracle_status
        .lock()
        .expect("oracle status lock")
        .clone();
    let active_server_sessions = handle.node_server.as_ref().map_or(0, |s| s.session_count());
    let peers_count = list_peers(&handle.state_dir).map(|p| p.len()).unwrap_or(0);
    let selected_agents_count = load_agent_surface_config(&handle.state_dir)
        .ok()
        .flatten()
        .map(|c| c.selected_agents.len())
        .unwrap_or(0);
    let surface_roots_count = load_node_profile(&handle.state_dir)
        .ok()
        .flatten()
        .map(|p| p.surface_roots.len())
        .unwrap_or(0);
    let compute_jobs_count = load_compute_surface_config(&handle.state_dir)
        .ok()
        .flatten()
        .map(|c| c.jobs.len())
        .unwrap_or(0);
    let pending_approvals_count = handle
        .approval_gate
        .as_ref()
        .map_or(0, |g| g.pending_approvals().len());
    let pending_knocks_count = list_pending_knocks(&handle.state_dir)
        .map(|k| k.len())
        .unwrap_or(0);
    let active_jobs_count = handle.async_jobs.active_count();
    let controlled_profiles_count = load_controlled_agents_config(&handle.state_dir)
        .map(|c| c.profiles.len())
        .unwrap_or(0);

    (
        200,
        json!({
            "node": node,
            "relay": relay,
            "oracle": oracle,
            "kill_switch": kill_switch,
            "sessions": {
                "active_server_sessions": active_server_sessions,
            },
            "counts": {
                "peers": peers_count,
                "selected_agents": selected_agents_count,
                "surface_roots": surface_roots_count,
                "compute_jobs": compute_jobs_count,
                "pending_approvals": pending_approvals_count,
                "pending_knocks": pending_knocks_count,
                "active_jobs": active_jobs_count,
                "controlled_agent_profiles": controlled_profiles_count,
            }
        }),
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct KillSwitchRequest {
    #[serde(default)]
    reason: Option<String>,
}

fn handle_kill_switch(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: KillSwitchRequest = if body.is_empty() {
        KillSwitchRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
        }
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let (state, invalidated_sessions) = {
        let mut guard = handle.plane_state.lock().expect("control plane state lock");
        guard.kill_switch.active = true;
        guard.kill_switch.reason = req.reason.clone();
        guard.kill_switch.updated_at = Some(now.clone());
        if guard.relay_status.configured {
            guard.relay_status.state = "paused".into();
            guard.relay_status.last_error = Some("paused by kill switch".into());
            guard.relay_status.updated_at = Some(now.clone());
        }
        let invalidated = handle.node_server.as_ref().map_or(0, |s| {
            let count = s.session_count();
            s.set_kill_switch(true);
            count
        });
        if let Some(ref client) = handle.session_client {
            client.clear_sessions();
        }
        if let Some(ref gate) = handle.approval_gate {
            gate.reject_all_pending(ErrorCode::ApprovalRequired, "paused by kill switch");
        }
        if let Some(ref tx) = handle.kill_switch_tx {
            let _ = tx.send(true);
        }
        (guard.kill_switch.clone(), invalidated)
    };
    if let Err(err) = handle.record_audit(
        "control.kill_switch_engaged",
        &json!({
            "reason": req.reason,
            "invalidated_sessions": invalidated_sessions,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "kill_switch": state,
            "invalidated_sessions": invalidated_sessions,
        }),
    )
}

fn handle_resume(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let state = {
        let mut guard = handle.plane_state.lock().expect("control plane state lock");
        guard.kill_switch.active = false;
        guard.kill_switch.reason = None;
        guard.kill_switch.updated_at = Some(now.clone());
        if guard.relay_status.configured && guard.relay_status.state == "paused" {
            guard.relay_status.state = "reconnecting".into();
            guard.relay_status.last_error = None;
            guard.relay_status.updated_at = Some(now.clone());
        }
        if let Some(ref server) = handle.node_server {
            server.set_kill_switch(false);
        }
        if let Some(ref tx) = handle.kill_switch_tx {
            let _ = tx.send(false);
        }
        guard.kill_switch.clone()
    };
    if let Err(err) = handle.record_audit("control.kill_switch_resumed", &json!({}), &now) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "kill_switch": state,
        }),
    )
}

fn handle_peers_list(handle: &ControlRuntimeHandle) -> (u16, Value) {
    match list_peers(&handle.state_dir) {
        Ok(peers) => (200, json!({ "peers": peers })),
        Err(err) => map_l0_error(err),
    }
}

async fn handle_peers_list_async(handle: &Arc<ControlRuntimeHandle>) -> (u16, Value) {
    let dir = handle.state_dir.clone();
    let peers = match tokio::task::spawn_blocking(move || list_peers(&dir)).await {
        Ok(Ok(peers)) => peers,
        Ok(Err(err)) => return map_l0_error(err),
        Err(err) => return (500, json!({ "error": format!("peer list failed: {err}") })),
    };

    let presence_map = query_cached_peer_presence(handle, &peers).await;
    let items: Vec<Value> = peers
        .into_iter()
        .map(|peer| {
            let mut obj = serde_json::to_value(&peer).unwrap_or_else(|_| json!({}));
            if let Some(ref map) = presence_map {
                if let Some(&is_online) = map.get(&peer.org_id) {
                    if let Some(m) = obj.as_object_mut() {
                        m.insert("online".into(), Value::Bool(is_online));
                    }
                }
            }
            obj
        })
        .collect();
    (200, json!({ "peers": items }))
}

fn spawn_peer_presence_refresh(
    handle: Arc<ControlRuntimeHandle>,
    relay_url: String,
    org_ids: Vec<String>,
) {
    tokio::spawn(async move {
        let Some(server) = handle.node_server.as_ref() else {
            if let Ok(mut cache) = handle.peer_presence_cache.lock() {
                cache.refresh_in_flight = false;
                cache.notify.notify_waiters();
            }
            return;
        };

        let org_id = server.org_id().to_string();
        let key_id = server.relay_key_id().to_string();
        let signing_key = server.relay_signing_key();
        let cfg = ClientConfig {
            allow_insecure_loopback: handle.allow_insecure_loopback
                || a2a_transport::is_loopback_url(&relay_url),
        };

        let result = query_relay_peer_presence(
            &relay_url,
            RelayRegistration {
                org_id: &org_id,
                key_id: &key_id,
                signing_key: &signing_key,
            },
            &org_ids,
            cfg,
            PEER_PRESENCE_QUERY_TIMEOUT,
        )
        .await;

        if let Ok(mut cache) = handle.peer_presence_cache.lock() {
            cache.refresh_in_flight = false;
            if let Ok(states) = result {
                if cache.relay_url.as_deref() == Some(relay_url.as_str()) {
                    cache.updated_at = Some(Instant::now());
                    cache.states = states;
                }
            }
            // On transient query timeout/error, intentionally keep the last valid
            // cached snapshot until `PEER_PRESENCE_STALE_TTL` expires so public
            // network jitter does not make online peers flash grey in the GUI.
            cache.notify.notify_waiters();
        }
    });
}

async fn query_cached_peer_presence(
    handle: &Arc<ControlRuntimeHandle>,
    peers: &[a2a_runtime::PeerSummary],
) -> Option<BTreeMap<String, bool>> {
    if peers.is_empty() {
        return None;
    }
    handle.node_server.as_ref()?;
    let (relay_url, relay_connected, kill_active) = {
        let guard = handle.plane_state.lock().expect("control plane state lock");
        (
            guard.relay_status.relay_url.clone(),
            guard.relay_status.state == "connected",
            guard.kill_switch.active,
        )
    };
    if !relay_connected || kill_active {
        if let Ok(mut cache) = handle.peer_presence_cache.lock() {
            cache.updated_at = None;
            cache.last_attempt_at = None;
            cache.states.clear();
            cache.relay_url = None;
        }
        return None;
    }
    let relay_url = relay_url?;
    let org_ids: Vec<String> = peers.iter().map(|p| p.org_id.clone()).collect();

    let (cached_to_return, should_spawn, notify) = {
        let mut cache = handle
            .peer_presence_cache
            .lock()
            .expect("peer presence cache lock");
        if cache.relay_url.as_deref() != Some(relay_url.as_str()) {
            cache.updated_at = None;
            cache.last_attempt_at = None;
            cache.states.clear();
            cache.relay_url = Some(relay_url.clone());
        }
        let all_present = org_ids.iter().all(|id| cache.states.contains_key(id));
        if let Some(updated_at) = cache.updated_at {
            let age = updated_at.elapsed();
            if age < PEER_PRESENCE_CACHE_TTL && all_present {
                return Some(cache.states.clone());
            }
            if age < PEER_PRESENCE_STALE_TTL && all_present {
                // Stale-while-revalidate: return the last known good state
                // immediately without blocking GET /api/v1/peers, and trigger a
                // single-flight background refresh (throttled to at most once
                // per PEER_PRESENCE_CACHE_TTL on repeated transient errors).
                let throttled = cache
                    .last_attempt_at
                    .is_some_and(|t| t.elapsed() < PEER_PRESENCE_CACHE_TTL);
                let spawn = !cache.refresh_in_flight && !throttled;
                if spawn {
                    cache.refresh_in_flight = true;
                    cache.last_attempt_at = Some(Instant::now());
                }
                (Some(cache.states.clone()), spawn, Arc::clone(&cache.notify))
            } else {
                let spawn = !cache.refresh_in_flight;
                if spawn {
                    cache.refresh_in_flight = true;
                    cache.last_attempt_at = Some(Instant::now());
                }
                (None, spawn, Arc::clone(&cache.notify))
            }
        } else {
            let spawn = !cache.refresh_in_flight;
            if spawn {
                cache.refresh_in_flight = true;
                cache.last_attempt_at = Some(Instant::now());
            }
            (None, spawn, Arc::clone(&cache.notify))
        }
    };

    if should_spawn {
        spawn_peer_presence_refresh(Arc::clone(handle), relay_url.clone(), org_ids.clone());
    }

    if let Some(stale) = cached_to_return {
        return Some(stale);
    }

    // Cold cache: register waiter before rechecking so a fast background
    // refresh cannot race past `notified()`, then wait up to
    // `PEER_PRESENCE_COLD_WAIT` without cancelling the 5s background task.
    let notified = notify.notified();
    {
        let cache = handle
            .peer_presence_cache
            .lock()
            .expect("peer presence cache lock");
        if let Some(updated_at) = cache.updated_at {
            if updated_at.elapsed() < PEER_PRESENCE_STALE_TTL
                && org_ids.iter().all(|id| cache.states.contains_key(id))
            {
                return Some(cache.states.clone());
            }
        }
        if !cache.refresh_in_flight {
            return None;
        }
    }

    let _ = tokio::time::timeout(PEER_PRESENCE_COLD_WAIT, notified).await;

    let cache = handle
        .peer_presence_cache
        .lock()
        .expect("peer presence cache lock");
    if let Some(updated_at) = cache.updated_at {
        if updated_at.elapsed() < PEER_PRESENCE_STALE_TTL
            && org_ids.iter().all(|id| cache.states.contains_key(id))
        {
            return Some(cache.states.clone());
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRevokeRequest {
    org_id: String,
}

fn handle_peer_revoke(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: PeerRevokeRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let summary = match revoke_peer_deferred_audit(&handle.state_dir, &req.org_id) {
        Ok(summary) => summary,
        Err(err) => return map_l0_error(err),
    };
    // Always invalidate live server/client caches and sessions immediately after disk removal.
    let invalidated_server_sessions = handle
        .node_server
        .as_ref()
        .map_or(0, |s| s.invalidate_peer(&req.org_id));
    let invalidated_client_sessions = handle
        .session_client
        .as_ref()
        .map_or(0, |c| c.clear_peer_sessions(&req.org_id));
    let rejected_pending_approvals = handle.approval_gate.as_ref().map_or(0, |gate| {
        gate.reject_pending_for_caller_org(
            &req.org_id,
            ErrorCode::ApprovalRevoked,
            "peer trust revoked",
        )
    });
    if let Err(err) = handle.record_audit(
        "peer.revoked",
        &json!({
            "revoked_org_id": req.org_id,
            "rejected_pending_approvals": rejected_pending_approvals,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "revoked_org_id": summary.org_id,
            "removed_files": summary.removed_files,
            "invalidated_server_sessions": invalidated_server_sessions,
            "invalidated_client_sessions": invalidated_client_sessions,
            "rejected_pending_approvals": rejected_pending_approvals,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerPolicyPutRequest {
    org_id: String,
    circle: TrustCircle,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    policy: Option<PeerPolicy>,
}

fn handle_peer_policy_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: PeerPolicyPutRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let updated = match update_peer_policy(
        &handle.state_dir,
        &req.org_id,
        req.circle,
        req.label,
        req.policy,
        &now,
    ) {
        Ok(meta) => meta,
        Err(err) => return map_l0_error(err),
    };
    if let Some(ref server) = handle.node_server {
        let _ = server.invalidate_peer(&req.org_id);
    }
    if let Err(err) = handle.record_audit(
        "peer.policy_updated",
        &json!({
            "org_id": req.org_id,
            "circle": updated.circle.as_str(),
            "label": updated.label,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "org_id": req.org_id,
            "metadata": updated,
        }),
    )
}

fn handle_knocks_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    match list_pending_knocks(&handle.state_dir) {
        Ok(knocks) => (200, json!({ "knocks": knocks })),
        Err(err) => map_l0_error(err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnockDecideRequest {
    knock_id: String,
    #[serde(flatten)]
    decision: KnockDecision,
}

fn handle_knocks_decide(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: KnockDecideRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let summary = match decide_knock(&handle.state_dir, &req.knock_id, req.decision, &now) {
        Ok(s) => s,
        Err(err) => return map_l0_error(err),
    };
    let event_name = format!("knock.{}", summary.action);
    if let Err(err) = handle.record_audit(
        &event_name,
        &json!({
            "knock_id": summary.knock_id,
            "sender_org_id": summary.sender_org_id,
            "sender_key_fingerprint": summary.sender_key_fingerprint,
            "action": summary.action,
            "assigned_circle": summary.assigned_circle,
            "expires_at": summary.expires_at,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    handle.knock_notify.notify_waiters();
    (200, json!({ "ok": true, "decision": summary }))
}

fn handle_doorbell_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let config = match load_doorbell_config(&handle.state_dir) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let blocked_peers = list_blocked_peers(&handle.state_dir).unwrap_or_default();
    let now = now_rfc3339();
    let public_card = if config.enabled {
        export_public_agent_card(&handle.state_dir, &now).ok()
    } else {
        None
    };
    (
        200,
        json!({
            "config": config,
            "blocked_peers": blocked_peers,
            "public_card": public_card,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DoorbellPutRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    public_relay_hint: Option<String>,
    #[serde(default)]
    cooldown_secs: Option<u64>,
    #[serde(default)]
    max_pending: Option<usize>,
    #[serde(default)]
    public_surfaces: Option<Vec<PublicSurfaceEntry>>,
    #[serde(default)]
    unblock: Option<String>,
}

fn handle_doorbell_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: DoorbellPutRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    if let Some(ref target) = req.unblock {
        if let Err(err) = unblock_peer(&handle.state_dir, target) {
            return map_l0_error(err);
        }
    }
    let mut cfg: DoorbellConfig = match load_doorbell_config(&handle.state_dir) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    if let Some(enabled) = req.enabled {
        cfg.enabled = enabled;
    }
    if let Some(hint) = req.public_relay_hint {
        cfg.public_relay_hint = if hint.trim().is_empty() {
            None
        } else {
            Some(hint)
        };
    }
    if let Some(cd) = req.cooldown_secs {
        cfg.cooldown_secs = cd;
    }
    if let Some(mp) = req.max_pending {
        cfg.max_pending = mp;
    }
    if let Some(surfaces) = req.public_surfaces {
        cfg.public_surfaces = surfaces;
    }
    let saved = match save_doorbell_config(&handle.state_dir, cfg) {
        Ok(s) => s,
        Err(err) => return map_l0_error(err),
    };
    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.doorbell_updated",
        &json!({
            "enabled": saved.enabled,
            "public_surfaces": saved.public_surfaces.len(),
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    let blocked_peers = list_blocked_peers(&handle.state_dir).unwrap_or_default();
    let public_card = if saved.enabled {
        export_public_agent_card(&handle.state_dir, &now).ok()
    } else {
        None
    };
    (
        200,
        json!({
            "ok": true,
            "config": saved,
            "blocked_peers": blocked_peers,
            "public_card": public_card,
        }),
    )
}

fn handle_controlled_agents_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let config = match load_controlled_agents_config(&handle.state_dir) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let active_on_node = handle.node_server.as_ref().is_some_and(|s| {
        s.surface_executors()
            .iter()
            .any(|e| e.kind() == SurfaceKind::ControlledAgent)
    });
    (
        200,
        json!({
            "version": config.version,
            "profiles": config.profiles,
            "active_on_node": active_on_node,
            "egress_proxy_enforced": true,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlledAgentsPutRequest {
    profiles: Vec<ControlledAgentProfile>,
}

fn handle_controlled_agents_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: ControlledAgentsPutRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let cfg = ControlledAgentsConfig {
        version: a2a_runtime::CONTROLLED_AGENTS_VERSION.into(),
        profiles: req.profiles,
    };
    let saved = match save_controlled_agents_config(&handle.state_dir, cfg) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let mut live_reloaded = false;
    if let Some(ref server) = handle.node_server {
        if saved.profiles.is_empty() {
            server.update_controlled_agent_surface(None);
            live_reloaded = true;
        } else {
            let mut forbidden_ports = BTreeSet::new();
            let port = handle
                .control_api_port
                .load(std::sync::atomic::Ordering::SeqCst);
            if port > 0 {
                forbidden_ports.insert(port);
            }
            let audit_sink: Arc<dyn EgressAuditSink> = Arc::new(ControlEgressAuditSink {
                node_server: Arc::downgrade(server),
                audit_notify: Arc::clone(&handle.audit_notify),
            });
            match ControlledAgentExecutor::new(
                handle.state_dir.clone(),
                saved.clone(),
                ProbeContext::from_env(),
                forbidden_ports,
                Some(audit_sink),
                handle.approval_gate.clone(),
            ) {
                Ok(exec) => {
                    server.update_controlled_agent_surface(Some(Arc::new(exec)));
                    live_reloaded = true;
                }
                Err(err) => return map_l0_error(err),
            }
        }
    }
    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.controlled_agents_updated",
        &json!({
            "profiles_count": saved.profiles.len(),
            "live_reloaded": live_reloaded,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "profiles": saved.profiles,
            "live_reloaded": live_reloaded,
            "egress_proxy_enforced": true,
        }),
    )
}

fn handle_transfer_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let config = match load_transfer_config(&handle.state_dir) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let active_on_node = handle.node_server.as_ref().is_some_and(|s| {
        s.surface_executors()
            .iter()
            .any(|e| e.kind() == SurfaceKind::Transfer)
    });
    (
        200,
        json!({
            "config": config,
            "active_on_node": active_on_node,
            "engine": "native_rust_http_aead",
        }),
    )
}

fn handle_transfer_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let cfg: TransferConfig = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let saved = match save_transfer_config(&handle.state_dir, cfg) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let mut live_reloaded = false;
    if let Some(ref server) = handle.node_server {
        if saved.enabled {
            let mut forbidden_ports = BTreeSet::new();
            let port = handle
                .control_api_port
                .load(std::sync::atomic::Ordering::SeqCst);
            if port > 0 {
                forbidden_ports.insert(port);
            }
            let engine = Arc::new(NativeHttpTransferEngine::new(
                forbidden_ports,
                saved.allow_loopback_for_test,
            ));
            match TransferSurfaceExecutor::new(
                engine,
                saved.clone(),
                Arc::clone(&handle.async_jobs),
            ) {
                Ok(exec) => {
                    server.update_transfer_surface(Some(Arc::new(exec)));
                    live_reloaded = true;
                }
                Err(err) => return map_l0_error(err),
            }
        } else {
            server.update_transfer_surface(None);
            live_reloaded = true;
        }
    }
    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.transfer_updated",
        &json!({
            "enabled": saved.enabled,
            "max_bytes": saved.max_bytes,
            "max_concurrent": saved.max_concurrent,
            "live_reloaded": live_reloaded,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "config": saved,
            "live_reloaded": live_reloaded,
        }),
    )
}

fn handle_storage_drop_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let config = match load_storage_drop_config(&handle.state_dir) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let active_on_node = handle.node_server.as_ref().is_some_and(|s| {
        s.surface_executors()
            .iter()
            .any(|e| e.kind() == SurfaceKind::StorageDrop)
    });
    let (used_bytes, slots, upload_base_url) = {
        let guard = handle.drop_storage.lock().expect("drop storage lock");
        match guard.as_ref() {
            Some(st) => (st.used_bytes(), st.list_slots(), Some(st.upload_base_url())),
            None => (0, Vec::new(), None),
        }
    };
    (
        200,
        json!({
            "config": config,
            "active_on_node": active_on_node,
            "backend": "local_drop_storage",
            "used_bytes": used_bytes,
            "upload_base_url": upload_base_url,
            "slots": slots,
        }),
    )
}

fn handle_storage_drop_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let cfg: StorageDropConfig = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let saved = match save_storage_drop_config(&handle.state_dir, cfg) {
        Ok(c) => c,
        Err(err) => return map_l0_error(err),
    };
    let mut live_reloaded = false;
    if let Some(ref server) = handle.node_server {
        if saved.enabled {
            if let Some(ref root_dir) = saved.root_dir {
                match LocalDropStorage::new(
                    root_dir.clone(),
                    Some(&handle.state_dir),
                    saved.max_total_bytes,
                    saved.max_slot_bytes,
                    saved.default_ttl_secs,
                ) {
                    Ok(storage) => {
                        let storage = Arc::new(storage);
                        if let Ok(rt) = tokio::runtime::Handle::try_current() {
                            let st_clone = Arc::clone(&storage);
                            let listen = saved.listen_addr.clone();
                            rt.block_on(async move {
                                let _ = st_clone.start_upload_server(&listen).await;
                            });
                        }
                        server.update_storage_drop_surface(Some(Arc::new(
                            StorageDropExecutor::new(
                                Arc::clone(&storage) as Arc<dyn a2a_runtime::DropStorageBackend>
                            ),
                        )));
                        let prev = handle
                            .drop_storage
                            .lock()
                            .expect("drop storage lock")
                            .replace(storage);
                        if let Some(old) = prev {
                            old.shutdown();
                        }
                        live_reloaded = true;
                    }
                    Err(err) => return map_l0_error(err),
                }
            }
        } else {
            if let Some(prev) = handle
                .drop_storage
                .lock()
                .expect("drop storage lock")
                .take()
            {
                prev.shutdown();
            }
            server.update_storage_drop_surface(None);
            live_reloaded = true;
        }
    }
    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.storage_drop_updated",
        &json!({
            "enabled": saved.enabled,
            "max_total_bytes": saved.max_total_bytes,
            "max_slot_bytes": saved.max_slot_bytes,
            "default_ttl_secs": saved.default_ttl_secs,
            "live_reloaded": live_reloaded,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "config": saved,
            "live_reloaded": live_reloaded,
        }),
    )
}

fn handle_jobs_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let jobs = handle.async_jobs.list_jobs();
    (
        200,
        json!({
            "jobs": jobs,
            "active_count": handle.async_jobs.active_count(),
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobCancelRequest {
    job_id: String,
}

fn handle_jobs_cancel(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: JobCancelRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let record = match handle.async_jobs.cancel_job(&req.job_id, None) {
        Ok(rec) => rec,
        Err(code) => {
            return (
                404,
                json!({ "error": format!("job cancel failed: {code:?}") }),
            )
        }
    };
    let now = now_rfc3339();
    let _ = handle.record_audit(
        "job.cancelled",
        &json!({
            "job_id": record.job_id,
            "trace_id": record.trace_id,
            "kind": record.kind.as_str(),
        }),
        &now,
    );
    (200, json!({ "ok": true, "job": record }))
}

fn handle_pairings_list(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let now = now_rfc3339();
    match list_pairings(&handle.state_dir, &now) {
        Ok(pairings) => (200, json!({ "pairings": pairings })),
        Err(err) => map_l0_error(err),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PairingCreateRequest {
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    ttl: Option<String>,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    oracle_url: Option<String>,
    #[serde(default)]
    allow_insecure_loopback: bool,
    #[serde(default)]
    circle: Option<TrustCircle>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    policy: Option<PeerPolicy>,
}

fn is_pairing_eligible_oracle_spec(spec: &str, allow_loopback_oracle: bool) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut saw_any = false;
    for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        saw_any = true;
        let url_part = match item.split_once('=') {
            Some((_, url)) => url.trim(),
            None => item,
        };
        if a2a_transport::is_external_https_url(url_part) {
            continue;
        }
        if allow_loopback_oracle && a2a_transport::is_loopback_url(url_part) {
            continue;
        }
        return false;
    }
    saw_any
}

fn handle_pairing_create(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: PairingCreateRequest = if body.is_empty() {
        PairingCreateRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
        }
    };
    let ttl_seconds = if let Some(ttl_str) = req.ttl.as_deref() {
        match parse_ttl_seconds(ttl_str) {
            Ok(s) => s,
            Err(err) => return map_l0_error(err),
        }
    } else {
        req.ttl_seconds.unwrap_or(DEFAULT_PAIRING_TTL_SECONDS)
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let relay_url = req.relay_url.or_else(|| {
        handle
            .plane_state
            .lock()
            .expect("control plane state lock")
            .relay_status
            .relay_url
            .clone()
    });
    let allow_loopback_oracle = req.allow_insecure_loopback
        && relay_url
            .as_deref()
            .is_some_and(a2a_transport::is_loopback_url);
    let oracle_url = req.oracle_url.or_else(|| {
        let guard = handle.oracle_status.lock().expect("oracle status lock");
        let external_endpoint = guard
            .endpoints
            .iter()
            .find(|spec| is_pairing_eligible_oracle_spec(spec, allow_loopback_oracle))
            .cloned();
        if external_endpoint.is_some() {
            external_endpoint
        } else if allow_loopback_oracle {
            guard.local_oracle_url.clone()
        } else {
            None
        }
    });
    let now = now_rfc3339();
    let circle = req.circle.unwrap_or(TrustCircle::SelfDevice);
    match create_scoped_pairing_offer(
        &handle.state_dir,
        ttl_seconds,
        PairingEndpoints {
            relay_url,
            oracle_url,
        },
        req.allow_insecure_loopback,
        circle,
        req.label,
        req.policy,
        &now,
    ) {
        Ok(created) => (
            200,
            json!({
                "ok": true,
                "pairing_id": created.pairing_id,
                "code": created.code,
                "issued_at": created.issued_at,
                "expires_at": created.expires_at,
                "ttl_seconds": created.ttl_seconds,
                "endpoints": created.endpoints,
                "circle": created.circle,
                "label": created.label,
                "policy": created.policy,
            }),
        ),
        Err(err) => map_l0_error(err),
    }
}

fn prune_old_pairing_sessions(handle: &ControlRuntimeHandle) {
    let max_age = Duration::from_secs(MAX_PAIRING_MAILBOX_TTL_SECS + 60);
    if let Ok(mut sessions) = handle.pairing_sessions.lock() {
        sessions.retain(|_, s| s.created_at.elapsed() < max_age);
        while sessions.len() > MAX_ACTIVE_PAIRING_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
    if let Ok(mut previews) = handle.responder_previews.lock() {
        previews.retain(|_, s| s.created_at.elapsed() < max_age);
        while previews.len() > MAX_ACTIVE_PAIRING_SESSIONS {
            if let Some(oldest_key) = previews
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| k.clone())
            {
                previews.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

async fn handle_pairing_start_async(
    handle: &Arc<ControlRuntimeHandle>,
    body: &[u8],
) -> (u16, Value) {
    let req: PairingCreateRequest = if body.is_empty() {
        PairingCreateRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
        }
    };
    let ttl_seconds = if let Some(ttl_str) = req.ttl.as_deref() {
        match parse_ttl_seconds(ttl_str) {
            Ok(s) => s,
            Err(err) => return map_l0_error(err),
        }
    } else {
        req.ttl_seconds.unwrap_or(DEFAULT_PAIRING_TTL_SECONDS)
    };

    let (relay_url, oracle_url, kill_active) = {
        let plane = handle.plane_state.lock().expect("control plane state lock");
        let relay_url = req
            .relay_url
            .clone()
            .or_else(|| plane.relay_status.relay_url.clone());
        let allow_loopback_oracle = req.allow_insecure_loopback
            && relay_url
                .as_deref()
                .is_some_and(a2a_transport::is_loopback_url);
        let oracle_url = req.oracle_url.clone().or_else(|| {
            let guard = handle.oracle_status.lock().expect("oracle status lock");
            let external_endpoint = guard
                .endpoints
                .iter()
                .find(|spec| is_pairing_eligible_oracle_spec(spec, allow_loopback_oracle))
                .cloned();
            if external_endpoint.is_some() {
                external_endpoint
            } else if allow_loopback_oracle {
                guard.local_oracle_url.clone()
            } else {
                None
            }
        });
        (relay_url, oracle_url, plane.kill_switch.active)
    };

    let handle_bg = Arc::clone(handle);
    let relay_for_offer = relay_url.clone();
    let allow_lb = req.allow_insecure_loopback;
    let created_res = tokio::task::spawn_blocking(move || {
        let _mutation = handle_bg
            .mutation_lock
            .lock()
            .expect("control mutation lock");
        let now = now_rfc3339();
        let vk = handle_bg.org_verifying_key();
        let summary = load_local_node_summary_with_key(&handle_bg.state_dir, vk.as_ref())?;
        let created = create_pairing_offer(
            &handle_bg.state_dir,
            ttl_seconds,
            PairingEndpoints {
                relay_url: relay_for_offer,
                oracle_url,
            },
            allow_lb,
            &now,
        )?;
        Ok::<_, L0Error>((summary, created))
    })
    .await;

    let (summary, created) = match created_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return map_l0_error(err),
        Err(err) => {
            return (
                500,
                json!({ "error": format!("pairing start failed: {err}") }),
            )
        }
    };

    prune_old_pairing_sessions(handle);

    let effective_relay = created.endpoints.relay_url.clone().or(relay_url);
    let mut fallback_reason: Option<String> = None;

    if let Some(ref target_relay) = effective_relay {
        if !kill_active {
            let mailbox_ttl = created.ttl_seconds.min(MAX_PAIRING_MAILBOX_TTL_SECS);
            let cfg = ClientConfig {
                allow_insecure_loopback: req.allow_insecure_loopback
                    || handle.allow_insecure_loopback
                    || a2a_transport::is_loopback_url(target_relay),
            };
            let mut uploaded: Option<ActiveRelayPairingSession> = None;
            for _attempt in 0..3 {
                let short_code = generate_short_pairing_code();
                let salt = generate_pairing_salt_hex();
                let (owner_secret, owner_hash) = pairing_owner_secret_and_hash();
                let Ok(mailbox_id) = pairing_mailbox_id(&short_code) else {
                    break;
                };
                let offer_bytes = created.code.as_bytes().to_vec();
                let sc_clone = short_code.clone();
                let salt_clone = salt.clone();
                let mb_clone = mailbox_id.clone();
                let enc_res = tokio::task::spawn_blocking(move || {
                    encrypt_pairing_mailbox_payload(
                        &sc_clone,
                        &salt_clone,
                        &mb_clone,
                        "offer",
                        &offer_bytes,
                    )
                })
                .await;
                let (nonce, ciphertext) = match enc_res {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => {
                        fallback_reason = Some(err.to_string());
                        break;
                    }
                    Err(err) => {
                        fallback_reason = Some(err.to_string());
                        break;
                    }
                };
                match relay_pairing_put(
                    target_relay,
                    &RelayPairingPutRequest {
                        mailbox_id: mailbox_id.clone(),
                        ttl_seconds: mailbox_ttl,
                        owner_hash,
                        salt: salt.clone(),
                        nonce,
                        ciphertext,
                    },
                    cfg,
                )
                .await
                {
                    Ok(stored) => {
                        uploaded = Some(ActiveRelayPairingSession {
                            pairing_id: created.pairing_id.clone(),
                            short_code,
                            salt,
                            mailbox_id,
                            owner_secret,
                            relay_url: target_relay.clone(),
                            allow_insecure_loopback: cfg.allow_insecure_loopback,
                            expires_at: if stored.expires_at.is_empty() {
                                created.expires_at.clone()
                            } else {
                                stored.expires_at
                            },
                            ack_code: None,
                            responder_preview: None,
                            completed: false,
                            created_at: Instant::now(),
                        });
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        continue;
                    }
                    Err(err) => {
                        fallback_reason = Some(err.to_string());
                        break;
                    }
                }
            }

            if let Some(session) = uploaded {
                let short_code = session.short_code.clone();
                let formatted_short_code = format_short_pairing_code(&short_code);
                let mailbox_expires = session.expires_at.clone();
                handle
                    .pairing_sessions
                    .lock()
                    .expect("pairing sessions lock")
                    .insert(created.pairing_id.clone(), session);
                return (
                    200,
                    json!({
                        "ok": true,
                        "mode": "relay_one_step",
                        "pairing_id": created.pairing_id,
                        "short_code": short_code,
                        "formatted_short_code": formatted_short_code,
                        "code": created.code,
                        "issued_at": created.issued_at,
                        "expires_at": mailbox_expires,
                        "ttl_seconds": mailbox_ttl,
                        "endpoints": created.endpoints,
                        "org_id": summary.org_id,
                        "local_fingerprint": summary.org_key_fingerprint,
                    }),
                );
            }
        } else {
            fallback_reason = Some("node kill switch is active".into());
        }
    } else {
        fallback_reason = Some("no relay configured".into());
    }

    (
        200,
        json!({
            "ok": true,
            "mode": "offline_only",
            "fallback_reason": fallback_reason,
            "pairing_id": created.pairing_id,
            "code": created.code,
            "issued_at": created.issued_at,
            "expires_at": created.expires_at,
            "ttl_seconds": created.ttl_seconds,
            "endpoints": created.endpoints,
            "org_id": summary.org_id,
            "local_fingerprint": summary.org_key_fingerprint,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingSessionIdRequest {
    pairing_id: String,
}

async fn handle_pairing_poll_async(
    handle: &Arc<ControlRuntimeHandle>,
    body: &[u8],
) -> (u16, Value) {
    let req: PairingSessionIdRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let session = {
        let sessions = handle
            .pairing_sessions
            .lock()
            .expect("pairing sessions lock");
        match sessions.get(req.pairing_id.trim()) {
            Some(s) => s.clone(),
            None => {
                return (
                    404,
                    json!({ "error": "pairing session not found or expired" }),
                )
            }
        }
    };
    if session.completed {
        return (
            200,
            json!({
                "ok": true,
                "status": "completed",
                "pairing_id": session.pairing_id,
            }),
        );
    }
    if let Some(ref preview) = session.responder_preview {
        return (
            200,
            json!({
                "ok": true,
                "status": "awaiting_confirm",
                "pairing_id": session.pairing_id,
                "peer": preview,
                "sas": preview.sas,
            }),
        );
    }

    let cfg = ClientConfig {
        allow_insecure_loopback: session.allow_insecure_loopback,
    };
    match relay_pairing_poll(
        &session.relay_url,
        &session.mailbox_id,
        &session.owner_secret,
        cfg,
    )
    .await
    {
        Ok(RelayPairingPollResult::Waiting { expires_at, .. }) => (
            200,
            json!({
                "ok": true,
                "status": "waiting",
                "pairing_id": session.pairing_id,
                "expires_at": expires_at,
            }),
        ),
        Ok(RelayPairingPollResult::AckReady {
            nonce, ciphertext, ..
        }) => {
            let dir = handle.state_dir.clone();
            let sc = session.short_code.clone();
            let salt = session.salt.clone();
            let mb = session.mailbox_id.clone();
            let allow_lb = session.allow_insecure_loopback;
            let decoded = tokio::task::spawn_blocking(move || {
                let plain =
                    decrypt_pairing_mailbox_payload(&sc, &salt, &mb, "ack", &nonce, &ciphertext)?;
                let ack_code = String::from_utf8(plain)
                    .map_err(|_| L0Error::State("pairing ack payload is not valid UTF-8".into()))?;
                let now = now_rfc3339();
                let preview = inspect_pairing_code(&dir, &ack_code, allow_lb, &now)?;
                Ok::<_, L0Error>((ack_code, preview))
            })
            .await;

            match decoded {
                Ok(Ok((ack_code, preview))) => {
                    if let Ok(mut sessions) = handle.pairing_sessions.lock() {
                        if let Some(entry) = sessions.get_mut(&session.pairing_id) {
                            entry.ack_code = Some(ack_code);
                            entry.responder_preview = Some(preview.clone());
                        }
                    }
                    (
                        200,
                        json!({
                            "ok": true,
                            "status": "awaiting_confirm",
                            "pairing_id": session.pairing_id,
                            "peer": preview,
                            "sas": preview.sas,
                        }),
                    )
                }
                Ok(Err(err)) => map_l0_error(err),
                Err(err) => (500, json!({ "error": format!("ack decode failed: {err}") })),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (
            200,
            json!({
                "ok": true,
                "status": "expired",
                "pairing_id": session.pairing_id,
            }),
        ),
        Err(err) => (502, json!({ "error": format!("relay poll failed: {err}") })),
    }
}

async fn handle_pairing_confirm_async(
    handle: &Arc<ControlRuntimeHandle>,
    body: &[u8],
) -> (u16, Value) {
    let req: PairingSessionIdRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let session = {
        let sessions = handle
            .pairing_sessions
            .lock()
            .expect("pairing sessions lock");
        match sessions.get(req.pairing_id.trim()) {
            Some(s) => s.clone(),
            None => {
                return (
                    404,
                    json!({ "error": "pairing session not found or expired" }),
                )
            }
        }
    };
    let Some(ack_code) = session.ack_code.clone() else {
        return (
            409,
            json!({ "error": "responder has not confirmed pairing yet" }),
        );
    };

    let handle_bg = Arc::clone(handle);
    let allow_lb = session.allow_insecure_loopback;
    let accept_res = tokio::task::spawn_blocking(move || {
        let _mutation = handle_bg
            .mutation_lock
            .lock()
            .expect("control mutation lock");
        let now = now_rfc3339();
        let accepted =
            accept_pairing_code_deferred_audit(&handle_bg.state_dir, &ack_code, allow_lb, &now)?;
        handle_bg.record_audit(
            "peer.paired",
            &json!({
                "pairing_id": accepted.pairing_id,
                "peer_org_id": accepted.peer_org_id,
                "kind": "ack",
                "mode": "relay_one_step",
            }),
            &now,
        )?;
        Ok::<_, L0Error>(accepted)
    })
    .await;

    let accepted = match accept_res {
        Ok(Ok(accepted)) => accepted,
        Ok(Err(err)) => return map_l0_error(err),
        Err(err) => return (500, json!({ "error": format!("confirm failed: {err}") })),
    };

    // Best-effort mailbox cleanup on relay now that bidirectional trust is complete.
    let cfg = ClientConfig {
        allow_insecure_loopback: session.allow_insecure_loopback,
    };
    let _ = relay_pairing_delete(
        &session.relay_url,
        &session.mailbox_id,
        &session.owner_secret,
        cfg,
    )
    .await;

    if let Ok(mut sessions) = handle.pairing_sessions.lock() {
        if let Some(entry) = sessions.get_mut(&session.pairing_id) {
            entry.completed = true;
        }
    }
    if let Ok(mut cache) = handle.peer_presence_cache.lock() {
        cache.updated_at = None;
    }

    (
        200,
        json!({
            "ok": true,
            "pairing_id": accepted.pairing_id,
            "peer_org_id": accepted.peer_org_id,
            "imported_cards": accepted.imported_cards,
            "endpoints": accepted.endpoints,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingLookupRequest {
    short_code: String,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    allow_insecure_loopback: bool,
}

async fn handle_pairing_lookup_async(
    handle: &Arc<ControlRuntimeHandle>,
    body: &[u8],
) -> (u16, Value) {
    let req: PairingLookupRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let digits = match normalize_short_pairing_code(&req.short_code) {
        Ok(d) => d,
        Err(err) => return map_l0_error(err),
    };
    let mailbox_id = match pairing_mailbox_id(&digits) {
        Ok(id) => id,
        Err(err) => return map_l0_error(err),
    };
    let relay_url = req.relay_url.or_else(|| {
        handle
            .plane_state
            .lock()
            .expect("control plane state lock")
            .relay_status
            .relay_url
            .clone()
    });
    let Some(relay_url) = relay_url else {
        return (
            400,
            json!({ "error": "no relay configured for 6-digit short-code pairing" }),
        );
    };
    let cfg = ClientConfig {
        allow_insecure_loopback: req.allow_insecure_loopback
            || handle.allow_insecure_loopback
            || a2a_transport::is_loopback_url(&relay_url),
    };
    let offer_box = match relay_pairing_get(&relay_url, &mailbox_id, cfg).await {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                404,
                json!({ "error": "pairing short code not found or expired on current relay" }),
            );
        }
        Err(err) => {
            return (
                502,
                json!({ "error": format!("failed to fetch pairing code from relay: {err}") }),
            );
        }
    };
    if offer_box.acked {
        return (
            409,
            json!({ "error": "this 6-digit pairing code has already been claimed" }),
        );
    }

    let dir = handle.state_dir.clone();
    let digits_bg = digits.clone();
    let salt_bg = offer_box.salt.clone();
    let mb_bg = mailbox_id.clone();
    let nonce_bg = offer_box.nonce.clone();
    let ct_bg = offer_box.ciphertext.clone();
    let allow_lb = cfg.allow_insecure_loopback;
    let decoded = tokio::task::spawn_blocking(move || {
        let plain = decrypt_pairing_mailbox_payload(
            &digits_bg, &salt_bg, &mb_bg, "offer", &nonce_bg, &ct_bg,
        )?;
        let offer_code = String::from_utf8(plain)
            .map_err(|_| L0Error::State("pairing offer payload is not valid UTF-8".into()))?;
        let now = now_rfc3339();
        let preview = inspect_pairing_code(&dir, &offer_code, allow_lb, &now)?;
        Ok::<_, L0Error>((offer_code, preview))
    })
    .await;

    let (offer_code, preview) = match decoded {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return map_l0_error(err),
        Err(err) => {
            return (
                500,
                json!({ "error": format!("offer decode failed: {err}") }),
            )
        }
    };

    prune_old_pairing_sessions(handle);
    handle
        .responder_previews
        .lock()
        .expect("responder previews lock")
        .insert(
            preview.pairing_id.clone(),
            PendingResponderLookup {
                pairing_id: preview.pairing_id.clone(),
                short_code: digits,
                salt: offer_box.salt,
                mailbox_id,
                relay_url,
                allow_insecure_loopback: allow_lb,
                offer_code,
                preview: preview.clone(),
                created_at: Instant::now(),
            },
        );

    (
        200,
        json!({
            "ok": true,
            "pairing_id": preview.pairing_id,
            "peer": preview,
            "sas": preview.sas,
        }),
    )
}

async fn handle_pairing_respond_async(
    handle: &Arc<ControlRuntimeHandle>,
    body: &[u8],
) -> (u16, Value) {
    let req: PairingSessionIdRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let lookup = {
        let previews = handle
            .responder_previews
            .lock()
            .expect("responder previews lock");
        match previews.get(req.pairing_id.trim()) {
            Some(entry) => entry.clone(),
            None => {
                return (
                    404,
                    json!({ "error": "pending pairing preview not found or expired" }),
                )
            }
        }
    };

    let handle_bg = Arc::clone(handle);
    let offer_code = lookup.offer_code.clone();
    let allow_lb = lookup.allow_insecure_loopback;
    let accept_res = tokio::task::spawn_blocking(move || {
        let _mutation = handle_bg
            .mutation_lock
            .lock()
            .expect("control mutation lock");
        let now = now_rfc3339();
        let accepted =
            accept_pairing_code_deferred_audit(&handle_bg.state_dir, &offer_code, allow_lb, &now)?;
        handle_bg.record_audit(
            "peer.paired",
            &json!({
                "pairing_id": accepted.pairing_id,
                "peer_org_id": accepted.peer_org_id,
                "kind": "offer",
                "mode": "relay_one_step",
            }),
            &now,
        )?;
        Ok::<_, L0Error>(accepted)
    })
    .await;

    let accepted = match accept_res {
        Ok(Ok(accepted)) => accepted,
        Ok(Err(err)) => return map_l0_error(err),
        Err(err) => return (500, json!({ "error": format!("respond failed: {err}") })),
    };

    let mut ack_uploaded = false;
    let mut ack_upload_error: Option<String> = None;
    if let Some(ref ack_code) = accepted.ack_code {
        let sc = lookup.short_code.clone();
        let salt = lookup.salt.clone();
        let mb = lookup.mailbox_id.clone();
        let ack_bytes = ack_code.as_bytes().to_vec();
        let enc_res = tokio::task::spawn_blocking(move || {
            encrypt_pairing_mailbox_payload(&sc, &salt, &mb, "ack", &ack_bytes)
        })
        .await;
        match enc_res {
            Ok(Ok((ack_nonce, ack_ciphertext))) => {
                let cfg = ClientConfig {
                    allow_insecure_loopback: lookup.allow_insecure_loopback,
                };
                match relay_pairing_ack(
                    &lookup.relay_url,
                    &lookup.mailbox_id,
                    &ack_nonce,
                    &ack_ciphertext,
                    cfg,
                )
                .await
                {
                    Ok(()) => ack_uploaded = true,
                    Err(err) => ack_upload_error = Some(err.to_string()),
                }
            }
            Ok(Err(err)) => ack_upload_error = Some(err.to_string()),
            Err(err) => ack_upload_error = Some(err.to_string()),
        }
    }

    handle
        .responder_previews
        .lock()
        .expect("responder previews lock")
        .remove(&lookup.pairing_id);
    if let Ok(mut cache) = handle.peer_presence_cache.lock() {
        cache.updated_at = None;
    }

    (
        200,
        json!({
            "ok": true,
            "pairing_id": accepted.pairing_id,
            "peer_org_id": accepted.peer_org_id,
            "imported_cards": accepted.imported_cards,
            "endpoints": accepted.endpoints,
            "sas": lookup.preview.sas,
            "ack_uploaded": ack_uploaded,
            "ack_upload_error": ack_upload_error,
            "ack_code": accepted.ack_code,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingAcceptRequest {
    code: String,
    #[serde(default)]
    allow_insecure_loopback: bool,
}

fn handle_pairing_accept(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: PairingAcceptRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let now = now_rfc3339();
    let accepted = match accept_pairing_code_deferred_audit(
        &handle.state_dir,
        &req.code,
        req.allow_insecure_loopback,
        &now,
    ) {
        Ok(accepted) => accepted,
        Err(err) => return map_l0_error(err),
    };
    let kind_str = match accepted.kind {
        a2a_runtime::PairingKind::Offer => "offer",
        a2a_runtime::PairingKind::Ack => "ack",
    };
    if let Err(err) = handle.record_audit(
        "peer.paired",
        &json!({
            "pairing_id": accepted.pairing_id,
            "peer_org_id": accepted.peer_org_id,
            "kind": kind_str,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }
    (
        200,
        json!({
            "ok": true,
            "kind": accepted.kind,
            "pairing_id": accepted.pairing_id,
            "peer_org_id": accepted.peer_org_id,
            "imported_cards": accepted.imported_cards,
            "endpoints": accepted.endpoints,
            "ack_code": accepted.ack_code,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingRevokeRequest {
    pairing_id: String,
}

fn handle_pairing_revoke(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: PairingRevokeRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    match revoke_pairing(&handle.state_dir, &req.pairing_id) {
        Ok(view) => (200, json!({ "ok": true, "pairing": view })),
        Err(err) => map_l0_error(err),
    }
}

fn handle_agents_list(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let ctx = ProbeContext::from_env();
    let existing = match load_agent_surface_config(&handle.state_dir) {
        Ok(cfg) => cfg,
        Err(err) => return map_l0_error(err),
    };
    let registry = match &existing {
        Some(cfg) => match LocalAgentRegistry::from_config(cfg, ctx.clone()) {
            Ok(reg) => reg,
            Err(err) => return map_l0_error(err),
        },
        None => LocalAgentRegistry::with_builtins(ctx.clone()),
    };
    let agents = registry.discover(&ctx, existing.as_ref());
    (
        200,
        json!({
            "selected_agents": existing.as_ref().map(|c| c.selected_agents.clone()).unwrap_or_default(),
            "default_agent": existing.as_ref().and_then(|c| c.default_agent.clone()),
            "allowed_workdir": existing.as_ref().and_then(|c| c.allowed_workdir.clone()),
            "custom_agents": existing.as_ref().map(|c| c.custom_agents.clone()).unwrap_or_default(),
            "agent_execution_modes": existing.as_ref().map(|c| c.agent_execution_modes.clone()).unwrap_or_default(),
            "agents": agents,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentsSelectRequest {
    #[serde(default)]
    selected_agents: Option<Vec<String>>,
    #[serde(default)]
    default_agent: Option<String>,
    #[serde(default)]
    allowed_workdir: Option<String>,
    #[serde(default)]
    agent_execution_modes: Option<BTreeMap<String, AgentExecutionMode>>,
    #[serde(default)]
    clear: bool,
}

fn handle_agents_select(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: AgentsSelectRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");
    let ctx = ProbeContext::from_env();
    let mut config = match load_agent_surface_config(&handle.state_dir) {
        Ok(cfg) => cfg.unwrap_or_default(),
        Err(err) => return map_l0_error(err),
    };
    let registry = match LocalAgentRegistry::from_config(&config, ctx.clone()) {
        Ok(reg) => reg,
        Err(err) => return map_l0_error(err),
    };

    if req.clear {
        config.selected_agents.clear();
        config.default_agent = None;
    } else if let Some(ids) = req.selected_agents {
        let mut seen = BTreeSet::new();
        let mut deduped = Vec::new();
        for id in ids {
            let trimmed = id.trim();
            if trimmed.is_empty() || registry.get(trimmed).is_none() {
                return (
                    400,
                    json!({ "error": format!("unknown or invalid agent `{id}`") }),
                );
            }
            if seen.insert(trimmed.to_string()) {
                deduped.push(trimmed.to_string());
            }
        }
        config.selected_agents = deduped;
        if req.default_agent.is_none() {
            config.default_agent = config.selected_agents.first().cloned();
        }
    }

    if let Some(default_id) = req.default_agent {
        if !config.selected_agents.iter().any(|id| id == &default_id) {
            return (
                400,
                json!({
                    "error": format!(
                        "default_agent `{default_id}` must be in selected_agents {:?}",
                        config.selected_agents
                    )
                }),
            );
        }
        config.default_agent = Some(default_id);
    }

    if let Some(workdir) = req.allowed_workdir {
        match validate_controlled_workdir(Path::new(&workdir), Some(&handle.state_dir)) {
            Ok(normalized) => config.allowed_workdir = Some(normalized),
            Err(err) => return (400, json!({ "error": err.to_string() })),
        }
    }

    if let Some(modes) = req.agent_execution_modes {
        for (raw_id, mode) in modes {
            let trimmed = raw_id.trim();
            if trimmed.is_empty() || registry.get(trimmed).is_none() {
                return (
                    400,
                    json!({ "error": format!("unknown or invalid agent `{raw_id}` in agent_execution_modes") }),
                );
            }
            if !BUILTIN_AGENT_IDS.contains(&trimmed) {
                if mode == AgentExecutionMode::AutoTools {
                    return (
                        400,
                        json!({
                            "error": format!(
                                "execution mode `auto_tools` is only supported for built-in agents ({BUILTIN_AGENT_IDS:?}); `{trimmed}` is custom"
                            )
                        }),
                    );
                }
                config.agent_execution_modes.remove(trimmed);
                continue;
            }
            match mode {
                AgentExecutionMode::AutoTools => {
                    config
                        .agent_execution_modes
                        .insert(trimmed.to_string(), AgentExecutionMode::AutoTools);
                }
                AgentExecutionMode::Safe => {
                    config.agent_execution_modes.remove(trimmed);
                }
            }
        }
    }

    config.version = AGENT_SURFACE_VERSION.into();

    // Construct live runtime BEFORE persisting to disk so a validation error
    // never leaves disk config and memory runtime out of sync.
    let prepared_runtime = if handle.node_server.is_some() {
        if config.selected_agents.is_empty() {
            Some(None)
        } else {
            let Some(ref workdir) = config.allowed_workdir else {
                return (
                    400,
                    json!({
                        "error": "allowed_workdir is required when selecting agents on a live node"
                    }),
                );
            };
            match AgentSurfaceRuntime::new(
                &registry,
                &config.selected_agents,
                config.default_agent.as_deref(),
                workdir,
                Some(&handle.state_dir),
                Duration::from_millis(handle.agent_timeout_ms),
                handle.agent_max_output_bytes,
                handle.agent_scrubbed_env_vars.clone(),
                &ctx,
            ) {
                Ok(runtime) => Some(Some(
                    runtime.with_execution_modes(config.agent_execution_modes.clone()),
                )),
                Err(err) => return (400, json!({ "error": err.to_string() })),
            }
        }
    } else {
        None
    };

    if let Err(err) = save_agent_surface_config(&handle.state_dir, &config) {
        return map_l0_error(err);
    }

    let mut live_reloaded = false;
    if let (Some(ref server), Some(runtime_opt)) = (&handle.node_server, prepared_runtime) {
        server.update_agent_surface(runtime_opt);
        live_reloaded = true;
    }

    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.agents_updated",
        &json!({
            "selected_agents": config.selected_agents,
            "default_agent": config.default_agent,
            "agent_execution_modes": config.agent_execution_modes,
            "live_reloaded": live_reloaded,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }

    (
        200,
        json!({
            "ok": true,
            "selected_agents": config.selected_agents,
            "default_agent": config.default_agent,
            "allowed_workdir": config.allowed_workdir,
            "agent_execution_modes": config.agent_execution_modes,
            "live_reloaded": live_reloaded,
        }),
    )
}

fn resolve_worker_program_opt(override_path: Option<&Path>) -> Option<PathBuf> {
    let current_exe = std::env::current_exe().ok()?;
    let env_worker = std::env::var_os(DEFAULT_SURFACE_WORKER_BIN_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_surface_worker_program(override_path, env_worker.as_deref(), &current_exe).ok()
}

fn handle_surfaces_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let profile = match load_node_profile(&handle.state_dir) {
        Ok(p) => p.unwrap_or_default(),
        Err(err) => return map_l0_error(err),
    };
    let surface_descriptor: Option<SurfaceDescriptor> = handle
        .node_server
        .as_ref()
        .and_then(|s| s.surface_descriptor())
        .or_else(|| {
            a2a_runtime::load_surface_descriptor(&handle.state_dir)
                .ok()
                .flatten()
        });
    let active_surface_root = profile.surface_roots.first().cloned();
    let worker_available =
        resolve_worker_program_opt(handle.surface_worker_override.as_deref()).is_some();
    (
        200,
        json!({
            "surface_roots": profile.surface_roots,
            "active_surface_root": active_surface_root,
            "max_output_bytes": profile.surface_max_output_bytes.unwrap_or(handle.surface_max_output_bytes),
            "timeout_ms": profile.surface_timeout_ms.unwrap_or(handle.surface_timeout_ms),
            "worker_available": worker_available,
            "multi_root": profile.surface_roots.len() > 1,
            "surface_descriptor": surface_descriptor,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SurfacesUpdateRequest {
    surface_roots: Vec<PathBuf>,
    #[serde(default)]
    max_output_bytes: Option<u64>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn handle_surfaces_put(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let req: SurfacesUpdateRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };

    let _mutation = handle.mutation_lock.lock().expect("control mutation lock");

    let mut validated_roots = Vec::new();
    let mut seen = BTreeSet::new();
    for root in &req.surface_roots {
        let canonical = match validate_surface_root(root, &handle.state_dir) {
            Ok(p) => p,
            Err(err) => return map_l0_error(err),
        };
        if seen.insert(canonical.clone()) {
            validated_roots.push(canonical);
        }
    }

    let existing_profile = match load_node_profile(&handle.state_dir) {
        Ok(p) => p.unwrap_or_default(),
        Err(err) => return map_l0_error(err),
    };
    let effective_max_bytes = req
        .max_output_bytes
        .or(existing_profile.surface_max_output_bytes)
        .unwrap_or(handle.surface_max_output_bytes);
    let effective_timeout_ms = req
        .timeout_ms
        .or(existing_profile.surface_timeout_ms)
        .unwrap_or(handle.surface_timeout_ms);

    let live_cfg = if handle.node_server.is_some() {
        if !validated_roots.is_empty() {
            let Some(prog) = resolve_worker_program_opt(handle.surface_worker_override.as_deref())
            else {
                return (
                    400,
                    json!({
                        "error": "cannot activate surface-root: a2a-surface-worker executable not found"
                    }),
                );
            };
            let cfg = SurfaceConfig::with_roots(
                validated_roots.clone(),
                effective_max_bytes,
                Duration::from_millis(effective_timeout_ms),
                prog,
            );
            // Pre-validate SurfaceRuntime construction BEFORE writing node-profile.json.
            if let Err(err) = SurfaceRuntime::new(&cfg) {
                return (400, json!({ "error": err.to_string() }));
            }
            Some(Some(cfg))
        } else {
            Some(None)
        }
    } else {
        None
    };

    let profile = match update_surface_roots(
        &handle.state_dir,
        &validated_roots,
        req.max_output_bytes,
        req.timeout_ms,
    ) {
        Ok(p) => p,
        Err(err) => return map_l0_error(err),
    };

    let mut live_reloaded = false;
    let mut updated_descriptor = None;
    if let (Some(ref server), Some(cfg)) = (&handle.node_server, live_cfg) {
        match server.update_file_surface(cfg) {
            Ok(desc) => {
                updated_descriptor = desc;
                live_reloaded = true;
            }
            Err(err) => return map_l0_error(err),
        }
    }

    let now = now_rfc3339();
    if let Err(err) = handle.record_audit(
        "control.surfaces_updated",
        &json!({
            "surface_roots": profile.surface_roots,
            "live_reloaded": live_reloaded,
        }),
        &now,
    ) {
        return map_l0_error(err);
    }

    (
        200,
        json!({
            "ok": true,
            "surface_roots": profile.surface_roots,
            "active_surface_root": profile.surface_roots.first(),
            "max_output_bytes": profile.surface_max_output_bytes.unwrap_or(handle.surface_max_output_bytes),
            "timeout_ms": profile.surface_timeout_ms.unwrap_or(handle.surface_timeout_ms),
            "surface_descriptor": updated_descriptor,
            "live_reloaded": live_reloaded,
        }),
    )
}

fn handle_compute_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let config = match load_compute_surface_config(&handle.state_dir) {
        Ok(cfg) => cfg,
        Err(L0Error::Io(_)) => {
            return (
                500,
                json!({ "error": "failed to read compute surface configuration" }),
            );
        }
        Err(_) => {
            return (
                400,
                json!({
                    "error": "invalid compute surface configuration; inspect with `a2a-node compute list`"
                }),
            );
        }
    };
    let active_on_node = handle.node_server.as_ref().is_some_and(|server| {
        server
            .surface_executors()
            .iter()
            .any(|executor| executor.kind() == SurfaceKind::Compute)
    });
    let Some(config) = config else {
        return (
            200,
            json!({
                "configured": false,
                "active_on_node": active_on_node,
                "jobs": [],
            }),
        );
    };
    let ctx = ProbeContext::from_env();
    let views = inspect_compute_jobs(&config, Some(&handle.state_dir), &ctx);
    let sanitized: Vec<Value> = config
        .jobs
        .iter()
        .zip(views.iter())
        .map(|(spec, view)| {
            let summary = summarize_compute_job(spec);
            json!({
                "id": summary.id,
                "device": summary.device,
                "device_label": summary.device_label,
                "approval_policy": summary.approval_policy,
                "timeout_ms": summary.timeout_ms,
                "max_output_bytes": summary.max_output_bytes,
                "description": summary.description,
                "params": summary.params,
                "ready": view.ready,
            })
        })
        .collect();
    (
        200,
        json!({
            "configured": true,
            "active_on_node": active_on_node,
            "jobs": sanitized,
        }),
    )
}

fn handle_approvals_get(handle: &ControlRuntimeHandle) -> (u16, Value) {
    let Some(ref gate) = handle.approval_gate else {
        return (
            200,
            json!({
                "enabled": false,
                "interactive_cli": false,
                "max_pending": DEFAULT_MAX_PENDING_APPROVALS,
                "default_ttl_seconds": DEFAULT_APPROVAL_TTL_SECONDS,
                "pending": [],
            }),
        );
    };
    (
        200,
        json!({
            "enabled": gate.has_interactive_responder(),
            "interactive_cli": gate.interactive_cli_enabled(),
            "max_pending": gate.max_pending(),
            "default_ttl_seconds": gate.ttl_seconds(),
            "pending": gate.pending_approvals(),
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDecideRequest {
    approval_id: String,
    decision: String,
    #[serde(default)]
    reason: Option<String>,
}

fn handle_approvals_decide(handle: &ControlRuntimeHandle, body: &[u8]) -> (u16, Value) {
    let Some(ref gate) = handle.approval_gate else {
        return (
            409,
            json!({ "error": "approval gate is not active on this node" }),
        );
    };
    let req: ApprovalDecideRequest = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return (400, json!({ "error": format!("invalid JSON: {err}") })),
    };
    if req.approval_id.trim().is_empty() {
        return (400, json!({ "error": "approval_id must not be empty" }));
    }
    let decision = match req.decision.as_str() {
        "allow_once" => ApprovalDecisionKind::AllowOnce,
        "deny" => ApprovalDecisionKind::Deny,
        other => {
            return (
                400,
                json!({ "error": format!("unknown decision `{other}`; expected allow_once or deny") }),
            )
        }
    };
    match gate.decide_pending(req.approval_id.trim(), decision, req.reason.as_deref()) {
        Ok(ticket) => {
            handle.audit_notify.notify_waiters();
            (
                200,
                json!({
                    "ok": true,
                    "approval_id": req.approval_id.trim(),
                    "decision": decision.as_str(),
                    "ticket": ticket,
                }),
            )
        }
        Err(ApprovalDecideError::NotFound(id)) => (
            404,
            json!({ "error": format!("pending approval `{id}` not found or already resolved") }),
        ),
        Err(ApprovalDecideError::Expired(id)) => (
            409,
            json!({ "error": format!("pending approval `{id}` already expired") }),
        ),
        Err(ApprovalDecideError::Internal(msg)) => (500, json!({ "error": msg })),
    }
}

fn load_receipt_summaries(state_dir: &Path) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    let path = state_dir.join("receipts.jsonl");
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(receipt) = serde_json::from_str::<TaskReceipt>(line) {
            let error_code = receipt.error.as_ref().map(|e| format!("{:?}", e.code));
            map.insert(
                receipt.task_id,
                json!({
                    "task_state": receipt.task_state,
                    "error_code": error_code,
                }),
            );
        }
    }
    map
}

fn handle_audit_get(handle: &ControlRuntimeHandle, query: Option<&str>) -> (u16, Value) {
    let params = parse_query_params(query);
    let verify = params
        .get("verify")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let after_seq = params
        .get("after_seq")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let desc = params.get("order").is_some_and(|v| v == "desc");

    let vk = handle.org_verifying_key();
    let (summary, events) = match audit_with_verifying_key(&handle.state_dir, verify, vk.as_ref()) {
        Ok(res) => res,
        Err(err) => return map_l0_error(err),
    };
    let receipts = load_receipt_summaries(&handle.state_dir);
    let mut filtered: Vec<(usize, AuditEvent)> = events
        .into_iter()
        .enumerate()
        .map(|(idx, event)| (idx + 1, event))
        .filter(|(seq, _)| *seq > after_seq)
        .collect();
    if desc {
        filtered.reverse();
    }
    let indexed: Vec<Value> = filtered
        .into_iter()
        .take(limit)
        .map(|(seq, event)| {
            let receipt = event
                .task_id
                .as_deref()
                .and_then(|id| receipts.get(id))
                .cloned();
            let mut item = json!({ "sequence": seq, "event": event });
            if let Some(r) = receipt {
                item["receipt"] = r;
            }
            item
        })
        .collect();

    (
        200,
        json!({
            "verified": summary.verified,
            "total_events": summary.events,
            "last_event_hash": summary.last_event_hash,
            "events": indexed,
        }),
    )
}

async fn handle_audit_sse_stream(
    mut stream: TcpStream,
    handle: &ControlRuntimeHandle,
    query: Option<&str>,
    sse_semaphore: Arc<Semaphore>,
) -> std::io::Result<()> {
    let Ok(_permit) = sse_semaphore.try_acquire_owned() else {
        return write_json_response(
            &mut stream,
            429,
            "Too Many Requests",
            &json!({ "error": "too many active audit streams" }),
        )
        .await;
    };
    let Some(verifying_key) = handle.org_verifying_key() else {
        return write_json_response(
            &mut stream,
            500,
            "Internal Server Error",
            &json!({ "error": "audit verifying key unavailable" }),
        )
        .await;
    };
    let params = parse_query_params(query);
    let after_seq = params
        .get("after_seq")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n";
    stream.write_all(headers.as_bytes()).await?;
    stream.flush().await?;

    let mut heartbeat = tokio::time::interval(SSE_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut byte_offset: u64 = 0;
    let mut prev_hash: Option<String> = None;
    let mut prev_seq: usize = 0;
    let mut last_approval_version: Option<u64> = None;
    let mut last_job_version: Option<u64> = None;
    let mut last_knock_digest: Option<String> = None;
    let approval_notify = handle
        .approval_gate
        .as_ref()
        .map(|gate| Arc::clone(gate.notify()));
    let job_notify = Arc::clone(handle.async_jobs.notify());
    let server_knock_notify = handle
        .node_server
        .as_ref()
        .map(|s| Arc::clone(s.knock_notify()));

    loop {
        if let Some(ref gate) = handle.approval_gate {
            let pending = gate.pending_approvals();
            let current_version = gate.state_version();
            if last_approval_version != Some(current_version) {
                let snapshot = serde_json::to_string(&json!({
                    "version": current_version,
                    "pending": pending,
                }))
                .unwrap_or_else(|_| "{\"pending\":[]}".into());
                let frame = format!("event: approval\ndata: {snapshot}\n\n");
                if tokio::time::timeout(Duration::from_secs(5), stream.write_all(frame.as_bytes()))
                    .await
                    .is_err()
                    || stream.flush().await.is_err()
                {
                    return Ok(());
                }
                last_approval_version = Some(current_version);
            }
        }

        // Push real-time job.progress snapshot whenever async job state changes.
        let current_job_ver = handle.async_jobs.state_version();
        if last_job_version != Some(current_job_ver) {
            let jobs = handle.async_jobs.list_jobs();
            let snapshot = serde_json::to_string(&json!({
                "version": current_job_ver,
                "jobs": jobs,
            }))
            .unwrap_or_else(|_| "{\"jobs\":[]}".into());
            let frame = format!("event: job\ndata: {snapshot}\n\n");
            if tokio::time::timeout(Duration::from_secs(5), stream.write_all(frame.as_bytes()))
                .await
                .is_err()
                || stream.flush().await.is_err()
            {
                return Ok(());
            }
            last_job_version = Some(current_job_ver);
        }

        // Push real-time knock snapshot whenever pending doorbell knocks change.
        if let Ok(knocks) = list_pending_knocks(&handle.state_dir) {
            let snapshot = serde_json::to_string(&json!({ "pending": knocks }))
                .unwrap_or_else(|_| "{\"pending\":[]}".into());
            if last_knock_digest.as_deref() != Some(snapshot.as_str()) {
                let frame = format!("event: knock\ndata: {snapshot}\n\n");
                if tokio::time::timeout(Duration::from_secs(5), stream.write_all(frame.as_bytes()))
                    .await
                    .is_err()
                    || stream.flush().await.is_err()
                {
                    return Ok(());
                }
                last_knock_digest = Some(snapshot);
            }
        }

        let dir = handle.state_dir.clone();
        let hash_clone = prev_hash.clone();
        let inc_res = tokio::task::spawn_blocking(move || {
            audit_verify_incremental(
                &dir,
                &verifying_key,
                byte_offset,
                hash_clone.as_deref(),
                prev_seq,
            )
        })
        .await;

        match inc_res {
            Ok(Ok(inc)) => {
                byte_offset = inc.file_len;
                prev_hash = inc.last_event_hash;
                prev_seq = inc.total_events;
                let mut wrote_any = false;
                for (seq, event) in inc.new_events {
                    if seq <= after_seq {
                        continue;
                    }
                    let frame_data = json!({
                        "sequence": seq,
                        "verified": true,
                        "event": event,
                    });
                    let payload = format!("id: {seq}\nevent: audit\ndata: {frame_data}\n\n");
                    if tokio::time::timeout(
                        Duration::from_secs(5),
                        stream.write_all(payload.as_bytes()),
                    )
                    .await
                    .is_err()
                    {
                        return Ok(());
                    }
                    wrote_any = true;
                }
                if wrote_any && stream.flush().await.is_err() {
                    return Ok(());
                }
            }
            Ok(Err(err)) => {
                let payload = format!(
                    "event: error\ndata: {}\n\n",
                    json!({ "verified": false, "error": err.to_string() })
                );
                let _ = stream.write_all(payload.as_bytes()).await;
                let _ = stream.flush().await;
                return Ok(());
            }
            Err(join_err) => {
                let payload = format!(
                    "event: error\ndata: {}\n\n",
                    json!({ "verified": false, "error": join_err.to_string() })
                );
                let _ = stream.write_all(payload.as_bytes()).await;
                let _ = stream.flush().await;
                return Ok(());
            }
        }

        tokio::select! {
            _ = handle.audit_notify.notified() => {}
            _ = handle.knock_notify.notified() => {}
            _ = job_notify.notified() => {}
            _ = async {
                if let Some(ref notify) = server_knock_notify {
                    notify.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref notify) = approval_notify {
                    notify.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = tokio::time::sleep(SSE_POLL_INTERVAL) => {}
            _ = heartbeat.tick() => {
                if stream.write_all(b": keepalive\n\n").await.is_err() || stream.flush().await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a2a_runtime::{create_pairing_offer, init};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_state_dir(label: &str) -> PathBuf {
        let (k, _) = a2a_crypto::ed25519_generate_keypair();
        let suffix: String = k.to_bytes()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = std::env::temp_dir().join(format!(
            "a2a-control-test-{label}-{}-{suffix}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-control");
        init(
            &dir,
            "org-ctrl",
            "alice",
            "harness-ctrl",
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
        dir
    }

    async fn raw_http(addr: SocketAddr, request: &str) -> (u16, String, Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        let status = headers
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap_or(json!({ "raw": body }));
        (status, headers.to_string(), parsed)
    }

    #[tokio::test]
    async fn control_server_refuses_non_loopback_and_enforces_host_origin_and_bearer() {
        let dir = test_state_dir("security");
        let handle = Arc::new(ControlRuntimeHandle::standalone(dir.clone()).unwrap());

        // Non-loopback listener is unconditionally refused.
        assert!(BoundControlServer::bind("0.0.0.0:0", Arc::clone(&handle))
            .await
            .is_err());

        let server = BoundControlServer::bind("127.0.0.1:0", Arc::clone(&handle))
            .await
            .unwrap();
        let addr = server.local_addr();
        let token = server.token_for_test().to_string();
        let info_path = server.info_path().to_path_buf();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&info_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });

        // 1. Missing Bearer token -> 401
        let (status, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 401);

        // 2. Wrong Bearer token -> 401
        let (status, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 401);

        // 3. DNS rebinding Host -> 403
        let (status, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: evil.example.com:{}\r\nAuthorization: Bearer {token}\r\n\r\n", addr.port()),
        )
        .await;
        assert_eq!(status, 403);

        // 4. Cross-origin CSRF Origin -> 403
        let (status, _, _) = raw_http(
            addr,
            &format!("POST /api/v1/control/kill HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example.com\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 403);

        // 5. Same-site foreign port (Sec-Fetch-Site: same-site) -> 403
        let (status, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: same-site\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 403);

        // 6. Malformed HTTP request line with trailing tokens -> 400
        let (status, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1 EXTRA\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 400);

        // 7. Same-origin + valid Bearer token -> 200 and no secrets leaked
        let (status, _, body) = raw_http(
            addr,
            &format!("GET /api/v1/status HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["node"]["org_id"], "org-ctrl");
        let serialized = serde_json::to_string(&body).unwrap();
        assert!(!serialized.contains(&token));
        assert!(!serialized.contains("test-passphrase-for-control"));
        assert!(!serialized.contains("private"));

        // 8. Transfer-Encoding smuggling -> 501
        let (status, _, _) = raw_http(
            addr,
            &format!("POST /api/v1/control/kill HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 501);

        let _ = tx.send(true);
        let _ = task.await;
        assert!(!info_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_pairing_accept_and_kill_resume_do_not_race_or_corrupt_audit() {
        let dir_a = test_state_dir("race-a");
        let dir_b = test_state_dir("race-b");
        let mut dir_b_cfg_path = dir_b.join("config.json");
        let _ = &mut dir_b_cfg_path;
        // Re-init dir_b with distinct org_id `org-peer`.
        let _ = fs::remove_dir_all(&dir_b);
        fs::create_dir_all(&dir_b).unwrap();
        init(
            &dir_b,
            "org-peer",
            "bob",
            "harness-peer",
            "2026-12-27T12:00:00Z",
        )
        .unwrap();

        let created = create_pairing_offer(
            &dir_b,
            300,
            PairingEndpoints::default(),
            false,
            &now_rfc3339(),
        )
        .unwrap();

        let handle = Arc::new(ControlRuntimeHandle::standalone(dir_a.clone()).unwrap());
        let server = BoundControlServer::bind("127.0.0.1:0", Arc::clone(&handle))
            .await
            .unwrap();
        let addr = server.local_addr();
        let token = server.token_for_test().to_string();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });

        // 1. Concurrent `POST /api/v1/pairings/accept` with the same offer:
        //    strictly 1 succeeds (200) and all others fail closed (400).
        let payload = serde_json::to_string(&json!({ "code": created.code })).unwrap();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let req = format!(
                "POST /api/v1/pairings/accept HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            set.spawn(async move { raw_http(addr, &req).await });
        }
        let mut results = Vec::new();
        while let Some(res) = set.join_next().await {
            results.push(res.unwrap());
        }
        let ok_count = results.iter().filter(|(s, _, _)| *s == 200).count();
        let err_count = results.iter().filter(|(s, _, _)| *s == 400).count();
        assert_eq!(
            ok_count, 1,
            "expected exactly 1 accept success: {results:?}"
        );
        assert_eq!(err_count, 7);

        // 2. Concurrent kill/resume storm: audit chain must remain valid.
        let mut kr_set = tokio::task::JoinSet::new();
        for i in 0..16 {
            let path = if i % 2 == 0 {
                "/api/v1/control/kill"
            } else {
                "/api/v1/control/resume"
            };
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            );
            kr_set.spawn(async move { raw_http(addr, &req).await });
        }
        let mut kr_results = Vec::new();
        while let Some(res) = kr_set.join_next().await {
            kr_results.push(res.unwrap());
        }
        assert!(kr_results.iter().all(|(s, _, _)| *s == 200));

        // 3. `audit?verify=true` must verify the entire concurrent chain cleanly.
        let (audit_status, _, audit_body) = raw_http(
            addr,
            &format!("GET /api/v1/audit?verify=true HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"),
        )
        .await;
        assert_eq!(audit_status, 200);
        assert_eq!(audit_body["verified"], true);
        assert_eq!(audit_body["total_events"], 17);

        let _ = tx.send(true);
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    async fn raw_http_text(addr: SocketAddr, request: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        let status = headers
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, headers.to_string(), body.to_string())
    }

    #[test]
    fn embedded_ui_assets_are_self_contained_and_under_100kb() {
        let total_bytes =
            UI_INDEX_HTML.len() + UI_APP_CSS.len() + UI_APP_JS.len() + UI_FAVICON_SVG.len();
        assert!(
            total_bytes < 100 * 1024,
            "embedded UI assets ({total_bytes} bytes) exceed 100KB budget"
        );
        for (name, content) in [
            ("index.html", UI_INDEX_HTML),
            ("app.css", UI_APP_CSS),
            ("app.js", UI_APP_JS),
        ] {
            assert!(
                !content.contains("https://") && !content.contains("cdn."),
                "{name} must not reference external URLs or CDNs"
            );
            assert!(
                !content.contains("innerHTML")
                    && !content.contains("outerHTML")
                    && !content.contains("insertAdjacentHTML")
                    && !content.contains("document.write")
                    && !content.contains("eval("),
                "{name} contains unsafe DOM/eval sink"
            );
        }
        let stripped_js = UI_APP_JS.replace("http://www.w3.org/2000/svg", "");
        assert!(
            !stripped_js.contains("http://"),
            "app.js must not contain external http:// links"
        );
        assert!(
            !UI_INDEX_HTML.contains("http://") && !UI_APP_CSS.contains("http://"),
            "HTML/CSS must not contain external http:// links"
        );
        // Regression assertions for P1 QR format bit order and P2 UI fixes.
        assert!(UI_APP_JS.contains("if (i < 6) mod[i][8] = bit;"));
        assert!(UI_APP_JS.contains("else if (i < 8) mod[i + 1][8] = bit;"));
        assert!(UI_APP_JS.contains("else mod[size - 15 + i][8] = bit;"));
        assert!(UI_APP_JS.contains("desc.descriptor_id"));
        assert!(!UI_APP_JS.contains("desc.surface_id"));
        assert!(UI_APP_JS.contains("if (resp.status === 401)"));
        assert!(UI_APP_JS.contains("SSE stream closed by server"));
        assert!(UI_INDEX_HTML.contains("a2a-pair-v1."));
        assert!(UI_INDEX_HTML.contains("a2a-pair-ack-v1."));
    }

    #[tokio::test]
    async fn embedded_ui_enforces_csp_origin_host_bootstrap_and_compute_sanitization() {
        let dir = test_state_dir("ui-security");
        // Write a compute-surface.json containing sensitive host paths, args_template, and env.
        let secret_workdir = dir
            .parent()
            .unwrap()
            .join(format!("a2a-ui-compute-workdir-{}", std::process::id()));
        fs::create_dir_all(&secret_workdir).unwrap();
        let mock_exe = std::env::current_exe().unwrap();
        let cfg = a2a_runtime::ComputeSurfaceConfig {
            version: a2a_runtime::COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![a2a_runtime::ComputeJobSpec {
                id: "infer-gpu".into(),
                executable: mock_exe,
                args_template: vec!["--secret-flag=do-not-leak".into(), "{prompt}".into()],
                params: vec![a2a_runtime::ComputeParamSpec {
                    name: "prompt".into(),
                    schema: a2a_runtime::ComputeParamType::Text {
                        max_bytes: Some(256),
                    },
                    required: true,
                    default: None,
                    description: Some("Inference prompt".into()),
                }],
                workdir: secret_workdir.clone(),
                device: a2a_runtime::ComputeDevice::Gpu,
                device_label: Some("RTX-Test".into()),
                approval_policy: a2a_runtime::ComputeApprovalPolicy::RequireApproval,
                timeout_ms: 15_000,
                max_output_bytes: 32_768,
                description: Some("Mock GPU template".into()),
                env: BTreeMap::from([("SECRET_MODEL_KEY".into(), "super-secret-value".into())]),
            }],
        };
        a2a_runtime::save_compute_surface_config(&dir, &cfg).unwrap();

        let handle = Arc::new(ControlRuntimeHandle::standalone(dir.clone()).unwrap());
        let mut server = BoundControlServer::bind_with_options(
            "127.0.0.1:0",
            Arc::clone(&handle),
            ControlServerOptions {
                ui_enabled: true,
                bootstrap_enabled: true,
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let token = server.token_for_test().to_string();
        let boot_code = server.bootstrap_code_for_test().unwrap().to_string();
        let launch_url = server.take_browser_launch_url();
        assert!(launch_url.contains("#code="));
        assert!(server.bootstrap_code_for_test().is_none());

        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });

        // 1. Static UI serves with strict CSP and never exposes token.
        let (status, headers, body) = raw_http_text(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: none\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 200);
        let lower_headers = headers.to_ascii_lowercase();
        assert!(lower_headers.contains("content-security-policy: default-src 'self'"));
        assert!(lower_headers.contains("x-frame-options: deny"));
        assert!(lower_headers.contains("x-content-type-options: nosniff"));
        assert!(lower_headers.contains("cache-control: no-store"));
        assert!(!body.contains(&token));
        assert!(!body.contains(&boot_code));

        // 2. Host / Sec-Fetch-Site / Origin gates apply to static UI routes too.
        let (bad_host, _, _) = raw_http_text(
            addr,
            &format!(
                "GET / HTTP/1.1\r\nHost: evil.example.com:{}\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert_eq!(bad_host, 403);

        let (bad_fetch, _, _) = raw_http_text(
            addr,
            &format!("GET /app.js HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: cross-site\r\n\r\n"),
        )
        .await;
        assert_eq!(bad_fetch, 403);

        let (bad_method, _, _) = raw_http_text(
            addr,
            &format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert_eq!(bad_method, 405);

        // 3. One-time bootstrap code exchange: cross-origin rejected, wrong code rejected,
        //    first valid call succeeds, replay rejected.
        let bad_boot_payload = serde_json::to_string(&json!({ "code": "wrong" })).unwrap();
        let (wrong_boot, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                bad_boot_payload.len(),
                bad_boot_payload
            ),
        )
        .await;
        assert_eq!(wrong_boot, 401);

        let boot_payload = serde_json::to_string(&json!({ "code": boot_code })).unwrap();
        let (no_origin_boot, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: none\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                boot_payload.len(),
                boot_payload
            ),
        )
        .await;
        assert_eq!(no_origin_boot, 403);

        let (csrf_boot, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                boot_payload.len(),
                boot_payload
            ),
        )
        .await;
        assert_eq!(csrf_boot, 403);

        let (ok_boot, _, ok_boot_body) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                boot_payload.len(),
                boot_payload
            ),
        )
        .await;
        assert_eq!(ok_boot, 200);
        assert_eq!(ok_boot_body["token"], token);

        let (replay_boot, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                boot_payload.len(),
                boot_payload
            ),
        )
        .await;
        assert_eq!(replay_boot, 401);

        // 4. GET /api/v1/compute returns sanitized job summaries without host paths/args/env.
        let (unauth_compute, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/compute HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        )
        .await;
        assert_eq!(unauth_compute, 401);

        let (compute_status, _, compute_body) = raw_http(
            addr,
            &format!(
                "GET /api/v1/compute HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(compute_status, 200);
        assert_eq!(compute_body["configured"], true);
        assert_eq!(compute_body["jobs"][0]["id"], "infer-gpu");
        assert_eq!(compute_body["jobs"][0]["ready"], true);
        let compute_text = serde_json::to_string(&compute_body).unwrap();
        assert!(!compute_text.contains("executable"));
        assert!(!compute_text.contains("workdir"));
        assert!(!compute_text.contains("args_template"));
        assert!(!compute_text.contains("do-not-leak"));
        assert!(!compute_text.contains("SECRET_MODEL_KEY"));
        assert!(!compute_text.contains("super-secret-value"));
        assert!(!compute_text.contains(&secret_workdir.to_string_lossy().to_string()));

        // 5. Reverse-chronological audit query works.
        let _ = raw_http(
            addr,
            &format!(
                "POST /api/v1/control/kill HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        let _ = raw_http(
            addr,
            &format!(
                "POST /api/v1/control/resume HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        let (audit_status, _, audit_desc) = raw_http(
            addr,
            &format!(
                "GET /api/v1/audit?verify=true&order=desc HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(audit_status, 200);
        assert_eq!(audit_desc["verified"], true);
        assert_eq!(audit_desc["events"][0]["sequence"], 2);
        assert_eq!(audit_desc["events"][1]["sequence"], 1);

        // 6. Malformed compute-surface.json does not leak sensitive paths, args, or env keys in GET /api/v1/compute.
        let bad_compute = json!({
            "version": a2a_runtime::COMPUTE_SURFACE_VERSION,
            "jobs": [{
                "id": "bad-job",
                "executable": "relative/path/secret-bin-name",
                "args_template": ["--secret-flag"],
                "workdir": "/secret/host/workdir/path",
                "device": "cpu",
                "env": { "SECRET_API_KEY_NAME": "secret-val" }
            }]
        });
        fs::write(
            dir.join(a2a_runtime::COMPUTE_SURFACE_CONFIG_FILE),
            serde_json::to_vec(&bad_compute).unwrap(),
        )
        .unwrap();
        let (bad_comp_st, _, bad_comp_body) = raw_http(
            addr,
            &format!(
                "GET /api/v1/compute HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(bad_comp_st, 400);
        let bad_comp_text = serde_json::to_string(&bad_comp_body).unwrap();
        assert!(!bad_comp_text.contains("secret-bin-name"));
        assert!(!bad_comp_text.contains("/secret/host/workdir/path"));
        assert!(!bad_comp_text.contains("SECRET_API_KEY_NAME"));
        assert!(!bad_comp_text.contains("--secret-flag"));

        // 7. SSE audit stream sets strict CSP header.
        let mut sse_stream = TcpStream::connect(addr).await.unwrap();
        sse_stream
            .write_all(
                format!(
                    "GET /api/v1/audit/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut sse_buf = [0u8; 1024];
        let n = sse_stream.read(&mut sse_buf).await.unwrap();
        let sse_head = String::from_utf8_lossy(&sse_buf[..n]).to_ascii_lowercase();
        assert!(sse_head
            .contains("content-security-policy: default-src 'none'; frame-ancestors 'none'"));
        drop(sse_stream);

        let _ = tx.send(true);
        let _ = task.await;
        let _ = fs::remove_dir_all(&secret_workdir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_bootstrap_ticket_invalidates_ticket_when_browser_open_fails() {
        let dir = test_state_dir("boot-clear");
        let handle = Arc::new(ControlRuntimeHandle::standalone(dir.clone()).unwrap());
        let mut server = BoundControlServer::bind_with_options(
            "127.0.0.1:0",
            Arc::clone(&handle),
            ControlServerOptions {
                ui_enabled: true,
                bootstrap_enabled: true,
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let code = server.bootstrap_code_for_test().unwrap().to_string();
        let _launch = server.take_browser_launch_url();
        assert!(server.bootstrap_code_for_test().is_none());
        server.clear_bootstrap_ticket();

        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });
        let payload = serde_json::to_string(&json!({ "code": code })).unwrap();
        let (st, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/auth/bootstrap HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            ),
        )
        .await;
        assert_eq!(st, 401);

        let _ = tx.send(true);
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn approval_api_enforces_auth_csrf_and_handles_allow_deny_sse_and_replay() {
        use a2a_runtime::{
            ApprovalDecisionKind, ApprovalTicket, ApprovalTicketStore, ComputeApprovalGate,
            ComputeApprovalPolicy, ComputeDevice, ComputeJobSpec, ComputeParamSpec,
            ComputeParamType, HumanApprovalGate, HumanApprovalGateConfig, SurfaceCallerContext,
            SurfaceExecutionRequest,
        };

        let dir = test_state_dir("approval-api");
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let summary = a2a_runtime::load_local_node_summary(&dir).unwrap();
        let store =
            Arc::new(ApprovalTicketStore::new(&summary.org_id, "key-1", sk, Some(&dir)).unwrap());
        let gate = Arc::new(
            HumanApprovalGate::new(
                store,
                HumanApprovalGateConfig {
                    ttl: Duration::from_secs(30),
                    max_pending: 4,
                    ui_or_control_enabled: true,
                    interactive_cli_enabled: false,
                },
                None,
            )
            .unwrap(),
        );

        let mut handle = ControlRuntimeHandle::standalone(dir.clone()).unwrap();
        handle.approval_gate = Some(Arc::clone(&gate));
        let handle = Arc::new(handle);

        let server = BoundControlServer::bind_with_options(
            "127.0.0.1:0",
            Arc::clone(&handle),
            ControlServerOptions {
                ui_enabled: true,
                bootstrap_enabled: false,
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let token = server.token_for_test().to_string();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });

        // 1. Auth & CSRF enforcement on /api/v1/approvals and /api/v1/approvals/decide.
        let (unauth_st, _, _) = raw_http(
            addr,
            &format!("GET /api/v1/approvals HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        )
        .await;
        assert_eq!(unauth_st, 401);

        let csrf_body = serde_json::to_string(&json!({
            "approval_id": "appr-1",
            "decision": "allow_once"
        }))
        .unwrap();
        let (csrf_st, _, _) = raw_http(
            addr,
            &format!(
                "POST /api/v1/approvals/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example.com\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                csrf_body.len(),
                csrf_body
            ),
        )
        .await;
        assert_eq!(csrf_st, 403);

        // 2. Open SSE stream and trigger a pending approval.
        let mut sse_stream = TcpStream::connect(addr).await.unwrap();
        sse_stream
            .write_all(
                format!(
                    "GET /api/v1/audit/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let job = ComputeJobSpec {
            id: "gpu-gated".into(),
            executable: PathBuf::from("/usr/bin/true"),
            args_template: vec!["--steps".into(), "{steps}".into()],
            params: vec![ComputeParamSpec {
                name: "steps".into(),
                schema: ComputeParamType::Integer {
                    min: Some(1),
                    max: Some(100),
                },
                required: true,
                default: None,
                description: None,
            }],
            workdir: dir.clone(),
            device: ComputeDevice::Gpu,
            device_label: Some("cuda:0".into()),
            approval_policy: ComputeApprovalPolicy::RequireApproval,
            timeout_ms: 2_000,
            max_output_bytes: 2048,
            description: None,
            env: BTreeMap::new(),
        };
        let mut validated = BTreeMap::new();
        validated.insert("steps".into(), json!(12));

        let gate_allow = Arc::clone(&gate);
        let job_allow = job.clone();
        let val_allow = validated.clone();
        let allow_task = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-gated", "params": { "steps": 12 } });
            let req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &p,
                caller: Some(SurfaceCallerContext {
                    org_id: "org-caller",
                    principal_id: "alice",
                    harness_id: "h-a",
                    instance_id: "i-a",
                    task_id: "t-1",
                    trace_id: "tr-1",
                    circle: None,
                }),
            };
            gate_allow
                .authorize_job(Some(&req), &job_allow, &val_allow)
                .await
        });

        let mut approval_id = String::new();
        for _ in 0..50 {
            let (st, _, body) = raw_http(
                addr,
                &format!(
                    "GET /api/v1/approvals HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(st, 200);
            if let Some(first) = body["pending"].as_array().and_then(|arr| arr.first()) {
                approval_id = first["approval_id"].as_str().unwrap().to_string();
                assert_eq!(first["caller_org_id"], "org-caller");
                assert_eq!(first["job_id"], "gpu-gated");
                assert_eq!(first["params_summary"]["steps"], 12);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!approval_id.is_empty());

        // SSE stream must have received `event: approval` with our job_id.
        let mut sse_buf = vec![0u8; 4096];
        let mut collected = String::new();
        for _ in 0..10 {
            match tokio::time::timeout(Duration::from_millis(300), sse_stream.read(&mut sse_buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => {
                    collected.push_str(&String::from_utf8_lossy(&sse_buf[..n]));
                    if collected.contains("event: approval") && collected.contains(&approval_id) {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(
            collected.contains("event: approval") && collected.contains(&approval_id),
            "SSE stream missed approval event: {collected}"
        );
        drop(sse_stream);

        // 3. Approve once via POST /api/v1/approvals/decide -> returns ticket & resolves task.
        let allow_payload = serde_json::to_string(&json!({
            "approval_id": approval_id,
            "decision": "allow_once",
        }))
        .unwrap();
        let (allow_st, _, allow_body) = raw_http(
            addr,
            &format!(
                "POST /api/v1/approvals/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                allow_payload.len(),
                allow_payload
            ),
        )
        .await;
        assert_eq!(allow_st, 200);
        assert_eq!(allow_body["decision"], "allow_once");
        let minted_ticket: ApprovalTicket =
            serde_json::from_value(allow_body["ticket"].clone()).unwrap();
        assert_eq!(allow_task.await.unwrap(), Ok(()));

        // 4. Replaying minted ticket fails closed with ApprovalAlreadyConsumed.
        let replay_params = json!({
            "op": "run_job",
            "job_id": "gpu-gated",
            "params": { "steps": 12 },
            "approval_ticket": minted_ticket,
        });
        let replay_req = SurfaceExecutionRequest {
            capability_id: "cap-1",
            resource: "a2a://local",
            operation: "resource.read",
            parameters: &replay_params,
            caller: Some(SurfaceCallerContext {
                org_id: "org-caller",
                principal_id: "alice",
                harness_id: "h-a",
                instance_id: "i-a",
                task_id: "t-2",
                trace_id: "tr-2",
                circle: None,
            }),
        };
        assert_eq!(
            gate.authorize_job(Some(&replay_req), &job, &validated)
                .await,
            Err(a2a_protocol::ErrorCode::ApprovalAlreadyConsumed)
        );

        // 5. Embedded UI size invariant (< 100 KB total) & zero inline scripts.
        let total_ui_bytes =
            UI_INDEX_HTML.len() + UI_APP_CSS.len() + UI_APP_JS.len() + UI_FAVICON_SVG.len();
        assert!(
            total_ui_bytes < 100 * 1024,
            "embedded UI assets ({total_ui_bytes} B) exceeded 100KB budget"
        );
        assert!(!UI_INDEX_HTML.contains("<script>"));
        assert!(!UI_APP_JS.contains("innerHTML"));

        // 6. Deny flow via POST /api/v1/approvals/decide.
        let gate_deny = Arc::clone(&gate);
        let job_deny = job.clone();
        let val_deny = validated.clone();
        let deny_task = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-gated", "params": { "steps": 12 } });
            let req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &p,
                caller: None,
            };
            gate_deny
                .authorize_job(Some(&req), &job_deny, &val_deny)
                .await
        });
        while gate.pending_approvals().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let deny_id = gate.pending_approvals()[0].approval_id.clone();
        let deny_payload = serde_json::to_string(&json!({
            "approval_id": deny_id,
            "decision": "deny",
            "reason": "operator denied",
        }))
        .unwrap();
        let (deny_st, _, deny_body) = raw_http(
            addr,
            &format!(
                "POST /api/v1/approvals/decide HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                deny_payload.len(),
                deny_payload
            ),
        )
        .await;
        assert_eq!(deny_st, 200);
        assert_eq!(deny_body["decision"], "deny");
        assert_eq!(
            deny_task.await.unwrap(),
            Err(a2a_protocol::ErrorCode::ApprovalHumanRequired)
        );
        let _ = ApprovalDecisionKind::AllowOnce;

        // 7. Embedded UI uses incremental DOM sync & submitting state guard (never rebuilds buttons on countdown).
        assert!(UI_APP_JS.contains("syncApprovalDom"));
        assert!(UI_APP_JS.contains("updateApprovalCountdowns"));
        assert!(UI_APP_JS.contains("submittingApprovalIds"));

        // 8. SSE stream emits `event: approval` only when `state_version` changes (no 200ms churn).
        let gate_sse = Arc::clone(&gate);
        let job_sse = job.clone();
        let val_sse = validated.clone();
        let sse_req_task = tokio::spawn(async move {
            let p = json!({ "op": "run_job", "job_id": "gpu-gated", "params": { "steps": 12 } });
            let req = SurfaceExecutionRequest {
                capability_id: "cap-1",
                resource: "a2a://local",
                operation: "resource.read",
                parameters: &p,
                caller: None,
            };
            gate_sse.authorize_job(Some(&req), &job_sse, &val_sse).await
        });
        while gate.pending_approvals().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut sse_stream2 = TcpStream::connect(addr).await.unwrap();
        sse_stream2
            .write_all(
                format!(
                    "GET /api/v1/audit/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut collected2 = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(750);
        let mut buf2 = [0u8; 4096];
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(100), sse_stream2.read(&mut buf2)).await
            {
                if n == 0 {
                    break;
                }
                collected2.push_str(&String::from_utf8_lossy(&buf2[..n]));
            }
        }
        let approval_frame_count = collected2.matches("event: approval").count();
        assert_eq!(
            approval_frame_count, 1,
            "expected exactly 1 approval SSE frame over 750ms idle wait, got {approval_frame_count}: {collected2}"
        );
        drop(sse_stream2);
        let sse_id = gate.pending_approvals()[0].approval_id.clone();
        gate.decide_pending(&sse_id, ApprovalDecisionKind::Deny, None)
            .unwrap();
        assert_eq!(
            sse_req_task.await.unwrap(),
            Err(a2a_protocol::ErrorCode::ApprovalHumanRequired)
        );

        let _ = tx.send(true);
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pairing_create_never_injects_local_loopback_oracle_on_cross_device_wss_relay() {
        let dir = test_state_dir("pair-wss-no-loopback-oracle");
        let handle = Arc::new(ControlRuntimeHandle::standalone(dir.clone()).unwrap());
        {
            let mut plane = handle.plane_state.lock().unwrap();
            plane.relay_status.configured = true;
            plane.relay_status.state = "connected".into();
            plane.relay_status.relay_url = Some("wss://relay.example.com/ws".into());
        }
        {
            let mut oracle = handle.oracle_status.lock().unwrap();
            oracle.configured = true;
            oracle.with_local_oracle = true;
            oracle.local_oracle_url = Some("http://127.0.0.1:45678/revocation/query".into());
            oracle.endpoints.clear();
        }

        let server = BoundControlServer::bind("127.0.0.1:0", Arc::clone(&handle))
            .await
            .unwrap();
        let addr = server.local_addr();
        let token = server.token_for_test().to_string();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = server.run_until_shutdown(Some(rx)).await;
        });

        let payload = serde_json::to_string(&json!({
            "ttl": "5m",
            "allow_insecure_loopback": false
        }))
        .unwrap();
        let req = format!(
            "POST /api/v1/pairings/create HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        let (status, _, body) = raw_http(addr, &req).await;
        assert_eq!(status, 200, "unexpected body: {body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["endpoints"]["relay_url"], "wss://relay.example.com/ws");
        assert!(
            body["endpoints"].get("oracle_url").is_none()
                || body["endpoints"]["oracle_url"].is_null(),
            "cross-device wss:// pairing must never leak 127.0.0.1 local_oracle_url: {body}"
        );

        let payload_lb = serde_json::to_string(&json!({
            "ttl": "5m",
            "allow_insecure_loopback": true
        }))
        .unwrap();
        let req_lb = format!(
            "POST /api/v1/pairings/create HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload_lb.len(),
            payload_lb
        );
        let (status_lb, _, body_lb) = raw_http(addr, &req_lb).await;
        assert_eq!(status_lb, 200, "unexpected body: {body_lb}");
        assert!(
            body_lb["endpoints"].get("oracle_url").is_none()
                || body_lb["endpoints"]["oracle_url"].is_null(),
            "wss:// relay must not embed local_oracle_url even with allow_insecure_loopback=true: {body_lb}"
        );

        {
            let mut plane = handle.plane_state.lock().unwrap();
            plane.relay_status.relay_url = Some("ws://127.0.0.1:9000".into());
        }
        let (status_local, _, body_local) = raw_http(addr, &req_lb).await;
        assert_eq!(status_local, 200, "unexpected body: {body_local}");
        assert_eq!(
            body_local["endpoints"]["oracle_url"],
            "http://127.0.0.1:45678/revocation/query"
        );

        {
            let mut plane = handle.plane_state.lock().unwrap();
            plane.relay_status.relay_url = Some("wss://relay.example.com/ws".into());
            let mut oracle = handle.oracle_status.lock().unwrap();
            oracle.endpoints = vec!["https://oracle.example.com/revocation/query".into()];
        }
        let (status_ext, _, body_ext) = raw_http(addr, &req).await;
        assert_eq!(status_ext, 200, "unexpected body: {body_ext}");
        assert_eq!(
            body_ext["endpoints"]["oracle_url"],
            "https://oracle.example.com/revocation/query"
        );

        let _ = tx.send(true);
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn control_api_one_step_short_code_pairing_and_live_peer_presence_roundtrip() {
        use a2a_runtime::{NodeServer, OracleIssuer, ReferenceOracle, ReferenceOracleConfig};
        use a2a_transport::{bind_blind_relay, serve_outbound_relay_with_shutdown};

        let relay = bind_blind_relay("127.0.0.1:0").await.unwrap();
        let relay_url = format!("ws://{}", relay.local_addr());
        let relay_task = tokio::spawn(async move {
            let _ = relay.run().await;
        });

        let dir_a = test_state_dir("onestep-a");
        let dir_b = test_state_dir("onestep-b");
        let _ = fs::remove_dir_all(&dir_b);
        fs::create_dir_all(&dir_b).unwrap();
        init(
            &dir_b,
            "org-responder",
            "bob",
            "harness-responder",
            "2026-12-27T12:00:00Z",
        )
        .unwrap();

        let handle_a = Arc::new(ControlRuntimeHandle::standalone(dir_a.clone()).unwrap());
        let handle_b = Arc::new(ControlRuntimeHandle::standalone(dir_b.clone()).unwrap());
        for h in [&handle_a, &handle_b] {
            let mut plane = h.plane_state.lock().unwrap();
            plane.relay_status.configured = true;
            plane.relay_status.state = "connected".into();
            plane.relay_status.relay_url = Some(relay_url.clone());
        }

        let srv_a = BoundControlServer::bind("127.0.0.1:0", Arc::clone(&handle_a))
            .await
            .unwrap();
        let addr_a = srv_a.local_addr();
        let tok_a = srv_a.token_for_test().to_string();
        let (tx_a, rx_a) = watch::channel(false);
        let task_a = tokio::spawn(async move {
            let _ = srv_a.run_until_shutdown(Some(rx_a)).await;
        });

        let srv_b = BoundControlServer::bind("127.0.0.1:0", Arc::clone(&handle_b))
            .await
            .unwrap();
        let addr_b = srv_b.local_addr();
        let tok_b = srv_b.token_for_test().to_string();
        let (tx_b, rx_b) = watch::channel(false);
        let task_b = tokio::spawn(async move {
            let _ = srv_b.run_until_shutdown(Some(rx_b)).await;
        });

        let post_json = |addr: SocketAddr, tok: &str, path: &str, body: Value| {
            let payload = serde_json::to_string(&body).unwrap();
            format!(
                "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            )
        };

        // 1. Node A starts one-step short-code pairing over relay.
        let (st, _, started) = raw_http(
            addr_a,
            &post_json(
                addr_a,
                &tok_a,
                "/api/v1/pairings/start",
                json!({ "ttl": "5m", "allow_insecure_loopback": true }),
            ),
        )
        .await;
        assert_eq!(st, 200, "{started}");
        assert_eq!(started["mode"], "relay_one_step");
        let short_code = started["short_code"].as_str().unwrap().to_string();
        let pairing_id = started["pairing_id"].as_str().unwrap().to_string();
        assert_eq!(short_code.len(), 6);

        // 2. Node A polls before Node B joins -> waiting.
        let (st, _, poll1) = raw_http(
            addr_a,
            &post_json(
                addr_a,
                &tok_a,
                "/api/v1/pairings/poll",
                json!({ "pairing_id": pairing_id }),
            ),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(poll1["status"], "waiting");

        // 3. Node B enters formatted 6-digit code -> decrypts offer & computes SAS.
        let formatted = format!("{} · {}", &short_code[..3], &short_code[3..]);
        let (st, _, lookup) = raw_http(
            addr_b,
            &post_json(
                addr_b,
                &tok_b,
                "/api/v1/pairings/lookup",
                json!({ "short_code": formatted, "allow_insecure_loopback": true }),
            ),
        )
        .await;
        assert_eq!(st, 200, "{lookup}");
        assert_eq!(lookup["peer"]["peer_org_id"], "org-ctrl");
        let responder_sas = lookup["sas"].as_str().unwrap().to_string();
        assert_eq!(responder_sas.split(" · ").count(), 4);

        // 4. Node B clicks Confirm Trust -> imports Node A & uploads encrypted ack to relay.
        let (st, _, responded) = raw_http(
            addr_b,
            &post_json(
                addr_b,
                &tok_b,
                "/api/v1/pairings/respond",
                json!({ "pairing_id": pairing_id }),
            ),
        )
        .await;
        assert_eq!(st, 200, "{responded}");
        assert_eq!(responded["peer_org_id"], "org-ctrl");
        assert_eq!(responded["ack_uploaded"], true);

        // 5. Node A polls -> receives Node B identity + EXACT SAME 4-group SAS!
        let (st, _, poll2) = raw_http(
            addr_a,
            &post_json(
                addr_a,
                &tok_a,
                "/api/v1/pairings/poll",
                json!({ "pairing_id": pairing_id }),
            ),
        )
        .await;
        assert_eq!(st, 200, "{poll2}");
        assert_eq!(poll2["status"], "awaiting_confirm");
        assert_eq!(poll2["peer"]["peer_org_id"], "org-responder");
        assert_eq!(poll2["sas"].as_str().unwrap(), responder_sas);

        // 6. Node A clicks Confirm Trust -> completes bidirectional trust & deletes mailbox!
        let (st, _, confirmed) = raw_http(
            addr_a,
            &post_json(
                addr_a,
                &tok_a,
                "/api/v1/pairings/confirm",
                json!({ "pairing_id": pairing_id }),
            ),
        )
        .await;
        assert_eq!(st, 200, "{confirmed}");
        assert_eq!(confirmed["peer_org_id"], "org-responder");

        // Verify both nodes now trust each other.
        assert_eq!(list_peers(&dir_a).unwrap().len(), 1);
        assert_eq!(list_peers(&dir_b).unwrap().len(), 1);

        // 7. Live Peer Presence via GET /api/v1/peers when node_server is connected to relay.
        let issuer_a = OracleIssuer::from_state_dir(&dir_a).unwrap();
        let ref_oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: Some(a2a_runtime::DEFAULT_NETWORK_ID.into()),
            issuers: vec![issuer_a],
            proof_ttl_seconds: 60,
            admin_token: None,
            allow_non_loopback: false,
        })
        .unwrap();
        let bound_oracle = ref_oracle.bind("127.0.0.1:0").await.unwrap();
        let oracle_url = bound_oracle.query_url();
        let oracle_task = tokio::spawn(async move {
            let _ = bound_oracle.run().await;
        });

        let node_a = Arc::new(
            NodeServer::load_with_revocation(
                &dir_a,
                &oracle_url,
                a2a_runtime::OracleClientConfig {
                    allow_insecure_loopback: true,
                    ..a2a_runtime::OracleClientConfig::default()
                },
            )
            .unwrap(),
        );
        let node_b = Arc::new(
            NodeServer::load_with_revocation(
                &dir_b,
                &oracle_url,
                a2a_runtime::OracleClientConfig {
                    allow_insecure_loopback: true,
                    ..a2a_runtime::OracleClientConfig::default()
                },
            )
            .unwrap(),
        );

        let (r_tx_a, r_rx_a) = watch::channel(false);
        let (r_tx_b, r_rx_b) = watch::channel(false);
        let (ready_a_tx, ready_a_rx) = tokio::sync::oneshot::channel();
        let (ready_b_tx, ready_b_rx) = tokio::sync::oneshot::channel();
        let u_a = relay_url.clone();
        let na = Arc::clone(&node_a);
        let t_ra = tokio::spawn(async move {
            let _ = serve_outbound_relay_with_shutdown(
                &u_a,
                RelayRegistration {
                    org_id: na.org_id(),
                    key_id: na.relay_key_id(),
                    signing_key: &na.relay_signing_key(),
                },
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                None,
                None,
                Some(r_rx_a),
                move || {
                    let _ = ready_a_tx.send(());
                },
                |w| async move { w },
            )
            .await;
        });
        let u_b = relay_url.clone();
        let nb = Arc::clone(&node_b);
        let t_rb = tokio::spawn(async move {
            let _ = serve_outbound_relay_with_shutdown(
                &u_b,
                RelayRegistration {
                    org_id: nb.org_id(),
                    key_id: nb.relay_key_id(),
                    signing_key: &nb.relay_signing_key(),
                },
                ClientConfig {
                    allow_insecure_loopback: true,
                },
                None,
                None,
                Some(r_rx_b),
                move || {
                    let _ = ready_b_tx.send(());
                },
                |w| async move { w },
            )
            .await;
        });
        ready_a_rx.await.unwrap();
        ready_b_rx.await.unwrap();

        let live_handle_a = Arc::new(ControlRuntimeHandle {
            state_dir: dir_a.clone(),
            node_server: Some(Arc::clone(&node_a)),
            session_client: None,
            audit_signer: None,
            plane_state: Mutex::new(ControlPlaneState {
                relay_status: RelayStatusSnapshot {
                    configured: true,
                    state: "connected".into(),
                    relay_url: Some(relay_url.clone()),
                    reconnect_attempts: 0,
                    last_error: None,
                    updated_at: Some(now_rfc3339()),
                },
                kill_switch: KillSwitchState::default(),
            }),
            oracle_status: Mutex::new(OracleStatusSnapshot::default()),
            kill_switch_tx: None,
            mutation_lock: Mutex::new(()),
            surface_worker_override: None,
            surface_max_output_bytes: 262_144,
            surface_timeout_ms: 15_000,
            agent_scrubbed_env_vars: Vec::new(),
            agent_timeout_ms: DEFAULT_AGENT_TIMEOUT_MS,
            agent_max_output_bytes: DEFAULT_AGENT_MAX_OUTPUT_BYTES,
            audit_notify: Arc::new(Notify::new()),
            approval_gate: None,
            async_jobs: Arc::new(AsyncJobManager::default()),
            knock_notify: Arc::new(Notify::new()),
            drop_storage: Mutex::new(None),
            control_api_port: std::sync::atomic::AtomicU16::new(0),
            allow_insecure_loopback: true,
            pairing_sessions: Mutex::new(HashMap::new()),
            responder_previews: Mutex::new(HashMap::new()),
            peer_presence_cache: Mutex::new(PeerPresenceCache::default()),
        });
        let (st, peers_online) = handle_peers_list_async(&live_handle_a).await;
        assert_eq!(st, 200);
        assert_eq!(peers_online["peers"][0]["online"], true);

        // Disconnect Node B and clear cache -> online flips to false!
        let _ = r_tx_b.send(true);
        let _ = t_rb.await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        live_handle_a.peer_presence_cache.lock().unwrap().updated_at = None;
        let (st, peers_offline) = handle_peers_list_async(&live_handle_a).await;
        assert_eq!(st, 200);
        assert_eq!(peers_offline["peers"][0]["online"], false);

        // Verify v0.7.2 timeout and stale-while-revalidate retention:
        // 1) Public wss:// presence timeout is 5s (not 1.2s).
        assert_eq!(PEER_PRESENCE_QUERY_TIMEOUT, Duration::from_secs(5));
        // 2) Seed cache as stale (>8s, <60s) and abort relay to simulate transient
        //    public network hiccup: GET /api/v1/peers must return immediately
        //    without blocking AND preserve the cached `online: true` snapshot
        //    instead of flashing grey.
        relay_task.abort();
        {
            let mut cache = live_handle_a.peer_presence_cache.lock().unwrap();
            cache.updated_at = Some(Instant::now() - Duration::from_secs(12));
            cache.last_attempt_at = None;
            cache.states.clear();
            cache.states.insert(node_b.org_id().to_string(), true);
            cache.relay_url = Some(relay_url.clone());
            cache.refresh_in_flight = false;
        }
        let t0 = Instant::now();
        let (st, peers_stale) = handle_peers_list_async(&live_handle_a).await;
        assert_eq!(st, 200);
        assert_eq!(peers_stale["peers"][0]["online"], true);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "stale-while-revalidate must not block GET /api/v1/peers"
        );
        // Wait briefly for the failed background refresh to complete, then verify
        // the cached state is still retained within PEER_PRESENCE_STALE_TTL.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (st, peers_retained) = handle_peers_list_async(&live_handle_a).await;
        assert_eq!(st, 200);
        assert_eq!(peers_retained["peers"][0]["online"], true);

        let _ = r_tx_a.send(true);
        let _ = t_ra.await;
        let _ = tx_a.send(true);
        let _ = tx_b.send(true);
        let _ = task_a.await;
        let _ = task_b.await;
        oracle_task.abort();
        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn put_agents_hot_reloads_execution_modes_preserves_legacy_omission_and_audits() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "a2a-control-agent-modes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state_dir = dir.join("state");
        let workdir = dir.join("work");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let fake_agy = bin_dir.join("agy");
        fs::write(
            &fake_agy,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"agy 1.2.3\"; exit 0; fi\nprintf 'ARGV=%s\\n' \"$*\"\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&fake_agy).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_agy, perms).unwrap();

        // Save legacy agent-surface.json without `agent_execution_modes`.
        fs::write(
            a2a_runtime::agent_surface_config_path(&state_dir),
            serde_json::to_vec_pretty(&json!({
                "version": AGENT_SURFACE_VERSION,
                "selected_agents": ["agy"],
                "default_agent": "agy",
                "allowed_workdir": workdir,
            }))
            .unwrap(),
        )
        .unwrap();

        std::env::set_var("A2A_KEY_PASSPHRASE", "test-passphrase-for-control");
        let _ = a2a_runtime::init(
            &state_dir,
            "org-modes",
            "owner",
            "harness-modes",
            "2026-12-30T12:00:00Z",
        )
        .unwrap();
        let node_server = Arc::new(
            NodeServer::load_with_revocation(
                &state_dir,
                "http://127.0.0.1:9",
                a2a_runtime::OracleClientConfig {
                    allow_insecure_loopback: true,
                    ..a2a_runtime::OracleClientConfig::default()
                },
            )
            .unwrap(),
        );
        let audit_signer = LocalAuditSigner::load(&state_dir).unwrap();
        let handle = Arc::new(ControlRuntimeHandle {
            state_dir: state_dir.clone(),
            node_server: Some(Arc::clone(&node_server)),
            session_client: None,
            audit_signer: Some(audit_signer),
            plane_state: Mutex::new(ControlPlaneState::default()),
            oracle_status: Mutex::new(OracleStatusSnapshot::default()),
            kill_switch_tx: None,
            mutation_lock: Mutex::new(()),
            surface_worker_override: None,
            surface_max_output_bytes: 262_144,
            surface_timeout_ms: 15_000,
            agent_scrubbed_env_vars: Vec::new(),
            agent_timeout_ms: DEFAULT_AGENT_TIMEOUT_MS,
            agent_max_output_bytes: DEFAULT_AGENT_MAX_OUTPUT_BYTES,
            audit_notify: Arc::new(Notify::new()),
            approval_gate: None,
            async_jobs: Arc::new(AsyncJobManager::default()),
            knock_notify: Arc::new(Notify::new()),
            drop_storage: Mutex::new(None),
            control_api_port: std::sync::atomic::AtomicU16::new(0),
            allow_insecure_loopback: true,
            pairing_sessions: Mutex::new(HashMap::new()),
            responder_previews: Mutex::new(HashMap::new()),
            peer_presence_cache: Mutex::new(PeerPresenceCache::default()),
        });

        let make_req = |method: &str, path: &str, body: Vec<u8>| ParsedControlRequest {
            method: method.into(),
            path: path.into(),
            query: None,
            host: Some("127.0.0.1:41234".into()),
            origin: None,
            sec_fetch_site: None,
            auth_header: None,
            content_type: (!body.is_empty()).then(|| "application/json".into()),
            body,
        };

        // Temporarily point A2A_AGENT_SEARCH_PATH to our mock bin_dir so ProbeContext::from_env finds `agy`.
        let prev_search = std::env::var_os("A2A_AGENT_SEARCH_PATH");
        std::env::set_var("A2A_AGENT_SEARCH_PATH", &bin_dir);

        // 1. GET /api/v1/agents returns default execution_mode = "safe".
        let (st, list_before) =
            route_control_request(&handle, &make_req("GET", "/api/v1/agents", Vec::new()));
        assert_eq!(st, 200);
        let agy_before = list_before["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "agy")
            .unwrap();
        assert_eq!(agy_before["execution_mode"], "safe");

        // 2. PUT /api/v1/agents switches `agy` to `auto_tools`, hot-reloads runtime, persists, and audits.
        let put_body = serde_json::to_vec(&json!({
            "agent_execution_modes": { "agy": "auto_tools" }
        }))
        .unwrap();
        let (st, put_resp) =
            route_control_request(&handle, &make_req("PUT", "/api/v1/agents", put_body));
        assert_eq!(st, 200, "PUT /api/v1/agents failed: {put_resp}");
        assert_eq!(put_resp["live_reloaded"], true);
        assert_eq!(put_resp["agent_execution_modes"]["agy"], "auto_tools");

        // Disk config persisted atomically.
        let saved = load_agent_surface_config(&state_dir).unwrap().unwrap();
        assert_eq!(
            saved.execution_mode_for("agy"),
            AgentExecutionMode::AutoTools
        );

        // GET /api/v1/agents now reports execution_mode = "auto_tools".
        let (st, list_after) = handle_agents_list(&handle);
        assert_eq!(st, 200);
        let agy_after = list_after["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "agy")
            .unwrap();
        assert_eq!(agy_after["execution_mode"], "auto_tools");

        // 3. Legacy request body omitting `agent_execution_modes` MUST preserve existing modes.
        let legacy_body = serde_json::to_vec(&json!({
            "selected_agents": ["agy"],
            "default_agent": "agy",
            "allowed_workdir": workdir,
        }))
        .unwrap();
        let (st, legacy_resp) =
            route_control_request(&handle, &make_req("PUT", "/api/v1/agents", legacy_body));
        assert_eq!(st, 200, "legacy PUT failed: {legacy_resp}");
        assert_eq!(legacy_resp["agent_execution_modes"]["agy"], "auto_tools");

        // 4. Reject unknown agent ID in agent_execution_modes with 400.
        let bad_body = serde_json::to_vec(&json!({
            "agent_execution_modes": { "nonexistent-cli": "auto_tools" }
        }))
        .unwrap();
        let (st, _) = route_control_request(&handle, &make_req("PUT", "/api/v1/agents", bad_body));
        assert_eq!(st, 400);

        // 5. Switch back to `safe` removes override cleanly.
        let safe_body = serde_json::to_vec(&json!({
            "agent_execution_modes": { "agy": "safe" }
        }))
        .unwrap();
        let (st, safe_resp) =
            route_control_request(&handle, &make_req("PUT", "/api/v1/agents", safe_body));
        assert_eq!(st, 200);
        assert_eq!(safe_resp["live_reloaded"], true);
        let saved_safe = load_agent_surface_config(&state_dir).unwrap().unwrap();
        assert_eq!(
            saved_safe.execution_mode_for("agy"),
            AgentExecutionMode::Safe
        );

        // Audit chain includes control.agents_updated events (3 successful PUTs) and remains verified.
        let (st, audit_resp) = handle_audit_get(&handle, Some("verify=true&limit=20&order=desc"));
        assert_eq!(st, 200);
        assert_eq!(audit_resp["verified"], true);
        let agent_update_events: Vec<&Value> = audit_resp["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["event"]["event_name"] == "control.agents_updated")
            .collect();
        assert_eq!(agent_update_events.len(), 3);
        let payload_hashes: BTreeSet<&str> = agent_update_events
            .iter()
            .filter_map(|row| row["event"]["event_payload_hash"].as_str())
            .collect();
        assert!(
            payload_hashes.len() >= 2,
            "expected distinct payload hashes for auto_tools vs safe updates"
        );

        if let Some(prev) = prev_search {
            std::env::set_var("A2A_AGENT_SEARCH_PATH", prev);
        } else {
            std::env::remove_var("A2A_AGENT_SEARCH_PATH");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
