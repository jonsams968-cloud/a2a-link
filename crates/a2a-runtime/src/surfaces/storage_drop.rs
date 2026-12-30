//! Local Isolated Storage Drop Surface (`storage_drop.rs`, Node C).
//!
//! Provides a clean [`DropStorageBackend`] trait (future-ready for S3 / WebDAV)
//! and the zero-external-dependency [`LocalDropStorage`] backed by a dedicated
//! owner-specified local drop directory:
//! - Strict canonicalization against path traversal and symlink escapes.
//! - Total space quota + single-slot byte limit + background TTL auto-purge.
//! - `drop.create` binds `owner_org_id = caller_org_id` and issues a 256-bit
//!   one-time `upload_token` (stored only as its SHA-256 hash, compared in
//!   constant time).
//! - Blind one-time streaming upload HTTP endpoint (`PUT /drop/<claim_id>`):
//!   atomically consumes `upload_token` BEFORE reading body bytes (so any
//!   second upload attempt is guaranteed rejected), enforces `max_bytes` hard
//!   cutoff, and computes streaming `sha256_cipher`. Node C NEVER receives
//!   `K_data` and cannot decrypt or inspect stored ciphertext.
//! - `drop.stat` / `drop.claim` / `drop.delete` strictly enforce
//!   `caller_org_id == slot.owner_org_id`.

use crate::support::{
    constant_time_eq, hex_encode, restrict_dir, write_atomic_file_restricted, L0Error, L0Result,
};
use crate::surfaces::agents::validate_controlled_workdir;
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use rand08::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use zeroize::Zeroizing;

pub const STORAGE_DROP_CONFIG_FILE: &str = "storage-drop.json";
pub const STORAGE_DROP_VERSION: &str = "a2a-storage-drop/v1";
pub const SEALED_DROP_SPEC_VERSION: &str = "a2a-sealed-drop/v0.1";
pub const DEFAULT_DROP_TOTAL_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_DROP_SLOT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const DEFAULT_DROP_TTL_SECS: u64 = 1_800;
pub const MAX_DROP_TTL_SECS: u64 = 86_400;
pub const MAX_DROP_CLAIM_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const MAX_UPLOAD_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDropConfig {
    pub version: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<PathBuf>,
    #[serde(default = "default_total_bytes")]
    pub max_total_bytes: u64,
    #[serde(default = "default_slot_bytes")]
    pub max_slot_bytes: u64,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub public_discoverable: bool,
}

fn default_total_bytes() -> u64 {
    DEFAULT_DROP_TOTAL_BYTES
}

fn default_slot_bytes() -> u64 {
    DEFAULT_DROP_SLOT_BYTES
}

fn default_ttl_secs() -> u64 {
    DEFAULT_DROP_TTL_SECS
}

fn default_listen_addr() -> String {
    "127.0.0.1:0".into()
}

impl Default for StorageDropConfig {
    fn default() -> Self {
        Self {
            version: STORAGE_DROP_VERSION.into(),
            enabled: false,
            root_dir: None,
            max_total_bytes: DEFAULT_DROP_TOTAL_BYTES,
            max_slot_bytes: DEFAULT_DROP_SLOT_BYTES,
            default_ttl_secs: DEFAULT_DROP_TTL_SECS,
            listen_addr: default_listen_addr(),
            public_discoverable: false,
        }
    }
}

pub fn storage_drop_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STORAGE_DROP_CONFIG_FILE)
}

pub fn validate_storage_drop_config(
    cfg: &StorageDropConfig,
    state_dir: Option<&Path>,
) -> L0Result<()> {
    if cfg.version != STORAGE_DROP_VERSION {
        return Err(L0Error::State(format!(
            "unsupported storage-drop.json version `{}`",
            cfg.version
        )));
    }
    if cfg.max_slot_bytes == 0
        || cfg.max_total_bytes == 0
        || cfg.max_slot_bytes > cfg.max_total_bytes
    {
        return Err(L0Error::State(
            "storage_drop max_slot_bytes must be > 0 and <= max_total_bytes".into(),
        ));
    }
    if cfg.default_ttl_secs == 0 || cfg.default_ttl_secs > MAX_DROP_TTL_SECS {
        return Err(L0Error::State(format!(
            "storage_drop default_ttl_secs must be between 1 and {MAX_DROP_TTL_SECS}"
        )));
    }
    cfg.listen_addr
        .parse::<SocketAddr>()
        .map_err(|e| L0Error::State(format!("invalid storage_drop listen_addr: {e}")))?;
    if let Some(ref root) = cfg.root_dir {
        validate_controlled_workdir(root, state_dir).map_err(|e| L0Error::State(e.to_string()))?;
    } else if cfg.enabled {
        return Err(L0Error::State(
            "storage_drop requires an explicit local root_dir when enabled".into(),
        ));
    }
    Ok(())
}

pub fn load_storage_drop_config(state_dir: &Path) -> L0Result<StorageDropConfig> {
    let path = storage_drop_config_path(state_dir);
    if !path.exists() {
        return Ok(StorageDropConfig::default());
    }
    let bytes = fs::read(&path)?;
    let cfg: StorageDropConfig = serde_json::from_slice(&bytes)?;
    Ok(cfg)
}

pub fn save_storage_drop_config(
    state_dir: &Path,
    mut cfg: StorageDropConfig,
) -> L0Result<StorageDropConfig> {
    cfg.version = STORAGE_DROP_VERSION.into();
    if let Some(ref root) = cfg.root_dir {
        let canonical = validate_controlled_workdir(root, Some(state_dir))
            .map_err(|e| L0Error::State(e.to_string()))?;
        cfg.root_dir = Some(canonical);
    }
    validate_storage_drop_config(&cfg, Some(state_dir))?;
    fs::create_dir_all(state_dir)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    write_atomic_file_restricted(&storage_drop_config_path(state_dir), &bytes)?;
    Ok(cfg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropSlotStatus {
    AwaitingUpload,
    SealedReady,
    Claimed,
    Expired,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSlotPublicView {
    pub spec_version: String,
    pub claim_id: String,
    pub owner_org_id: String,
    pub upload_endpoint: String,
    pub max_bytes: u64,
    pub cipher_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_cipher: Option<String>,
    pub status: DropSlotStatus,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropCreateResult {
    pub spec_version: String,
    pub claim_id: String,
    pub owner_org_id: String,
    pub upload_endpoint: String,
    pub upload_token: String,
    pub max_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropClaimResult {
    pub claim_id: String,
    pub owner_org_id: String,
    pub sha256_cipher: String,
    pub cipher_bytes: u64,
    pub offset: u64,
    pub chunk_bytes: usize,
    pub eof: bool,
    pub ciphertext_b64: String,
    pub deleted: bool,
}

/// Extensible backend trait for Sealed Drop storage (local directory built-in;
/// S3/WebDAV can be added later without changing control-plane contracts).
#[async_trait]
pub trait DropStorageBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    async fn create_slot(
        &self,
        owner_org_id: &str,
        max_bytes: u64,
        ttl_secs: u64,
        now: &str,
    ) -> Result<DropCreateResult, ErrorCode>;

    async fn stat_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        now: &str,
    ) -> Result<DropSlotPublicView, ErrorCode>;

    async fn claim_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        offset: u64,
        max_chunk_bytes: Option<usize>,
        delete_after_claim: bool,
        now: &str,
    ) -> Result<DropClaimResult, ErrorCode>;

    async fn delete_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        now: &str,
    ) -> Result<bool, ErrorCode>;

    async fn purge_expired(&self, now: &str) -> usize;
}

struct SlotRecord {
    claim_id: String,
    owner_org_id: String,
    upload_token_hash: [u8; 32],
    upload_consumed: bool,
    max_bytes: u64,
    cipher_bytes: u64,
    sha256_cipher: Option<String>,
    status: DropSlotStatus,
    created_at: String,
    expires_at: String,
    expires_dt: OffsetDateTime,
    file_path: PathBuf,
}

/// Zero-dependency local isolated drop directory storage with one-time HTTP
/// blind upload listener and automatic TTL expiration cleanup.
pub struct LocalDropStorage {
    root_dir: PathBuf,
    max_total_bytes: u64,
    max_slot_bytes: u64,
    default_ttl_secs: u64,
    upload_base_url: Mutex<String>,
    slots: Mutex<BTreeMap<String, SlotRecord>>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl LocalDropStorage {
    pub fn new(
        root_dir: PathBuf,
        state_dir: Option<&Path>,
        max_total_bytes: u64,
        max_slot_bytes: u64,
        default_ttl_secs: u64,
    ) -> L0Result<Self> {
        let canonical_root = validate_controlled_workdir(&root_dir, state_dir)
            .map_err(|e| L0Error::State(e.to_string()))?;
        restrict_dir(&canonical_root)?;
        if max_slot_bytes == 0 || max_total_bytes == 0 || max_slot_bytes > max_total_bytes {
            return Err(L0Error::State("invalid drop storage byte quotas".into()));
        }
        if default_ttl_secs == 0 || default_ttl_secs > MAX_DROP_TTL_SECS {
            return Err(L0Error::State(
                "invalid drop storage default_ttl_secs".into(),
            ));
        }
        Ok(Self {
            root_dir: canonical_root,
            max_total_bytes,
            max_slot_bytes,
            default_ttl_secs,
            upload_base_url: Mutex::new("http://127.0.0.1:0".into()),
            slots: Mutex::new(BTreeMap::new()),
            shutdown_tx: Mutex::new(None),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn upload_base_url(&self) -> String {
        self.upload_base_url
            .lock()
            .expect("upload base url lock")
            .clone()
    }

    /// Start the one-time blind upload HTTP listener and background TTL janitor.
    pub async fn start_upload_server(
        self: &Arc<Self>,
        listen_addr: &str,
    ) -> std::io::Result<SocketAddr> {
        let listener = TcpListener::bind(listen_addr).await?;
        let bound = listener.local_addr()?;
        *self.upload_base_url.lock().expect("upload base url lock") = format!("http://{bound}");

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        *self.shutdown_tx.lock().expect("drop shutdown lock") = Some(shutdown_tx);

        // Background upload accept loop
        let storage_accept = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = async {
                        loop {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                            if shutdown_rx.changed().await.is_err() {
                                return;
                            }
                        }
                    } => return,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let storage = Arc::clone(&storage_accept);
                tokio::spawn(async move {
                    let _ = handle_blind_upload_connection(stream, storage).await;
                });
            }
        });

        // Background TTL janitor task
        let storage_janitor = Arc::clone(self);
        let mut janitor_rx = self
            .shutdown_tx
            .lock()
            .expect("drop shutdown lock")
            .as_ref()
            .unwrap()
            .subscribe();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now = now_rfc3339();
                        let _ = storage_janitor.purge_expired(&now).await;
                    }
                    _ = janitor_rx.changed() => {
                        if *janitor_rx.borrow() {
                            return;
                        }
                    }
                }
            }
        });

        Ok(bound)
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self.shutdown_tx.lock().expect("drop shutdown lock").take() {
            let _ = tx.send(true);
        }
    }

    /// Return the exact sealed ciphertext path inside `root_dir` for a valid `claim_id`.
    pub fn slot_file_path(&self, claim_id: &str) -> Result<PathBuf, ErrorCode> {
        if !is_valid_claim_id(claim_id) {
            return Err(ErrorCode::PolicyDenied);
        }
        let path = self.root_dir.join(format!("{claim_id}.sealed"));
        if path.parent() != Some(self.root_dir.as_path()) {
            return Err(ErrorCode::PolicyDenied);
        }
        Ok(path)
    }

    /// Inspect current disk bytes used across active slots.
    pub fn used_bytes(&self) -> u64 {
        let guard = self.slots.lock().expect("drop slots lock");
        guard
            .values()
            .filter(|s| !matches!(s.status, DropSlotStatus::Deleted | DropSlotStatus::Expired))
            .map(|s| s.cipher_bytes)
            .sum()
    }

    /// Return a public snapshot of all non-deleted slots for local status inspection.
    pub fn list_slots(&self) -> Vec<DropSlotPublicView> {
        let base = self.upload_base_url();
        let guard = self.slots.lock().expect("drop slots lock");
        guard
            .values()
            .map(|s| DropSlotPublicView {
                spec_version: SEALED_DROP_SPEC_VERSION.into(),
                claim_id: s.claim_id.clone(),
                owner_org_id: s.owner_org_id.clone(),
                upload_endpoint: format!("{base}/drop/{}", s.claim_id),
                max_bytes: s.max_bytes,
                cipher_bytes: s.cipher_bytes,
                sha256_cipher: s.sha256_cipher.clone(),
                status: s.status,
                created_at: s.created_at.clone(),
                expires_at: s.expires_at.clone(),
            })
            .collect()
    }
}

impl Drop for LocalDropStorage {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn is_valid_claim_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

#[async_trait]
impl DropStorageBackend for LocalDropStorage {
    fn backend_name(&self) -> &'static str {
        "local_drop_storage"
    }

    async fn create_slot(
        &self,
        owner_org_id: &str,
        max_bytes: u64,
        ttl_secs: u64,
        now: &str,
    ) -> Result<DropCreateResult, ErrorCode> {
        if owner_org_id.trim().is_empty() {
            return Err(ErrorCode::PolicyDenied);
        }
        let effective_max = if max_bytes == 0 {
            self.max_slot_bytes
        } else if max_bytes > self.max_slot_bytes {
            return Err(ErrorCode::EnvPayloadTooLarge);
        } else {
            max_bytes
        };
        let effective_ttl = if ttl_secs == 0 {
            self.default_ttl_secs
        } else if ttl_secs > MAX_DROP_TTL_SECS {
            return Err(ErrorCode::PolicyDenied);
        } else {
            ttl_secs
        };
        let now_dt =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let expires_dt = now_dt + TimeDuration::seconds(effective_ttl as i64);
        let expires_at = expires_dt
            .format(&Rfc3339)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;

        let mut claim_rnd = [0u8; 12];
        OsRng.fill_bytes(&mut claim_rnd);
        let claim_id = format!("drop_{}", hex_encode(&claim_rnd));

        let mut token_rnd = [0u8; 32];
        OsRng.fill_bytes(&mut token_rnd);
        let upload_token = Zeroizing::new(hex_encode(&token_rnd));
        let upload_token_hash = hash_token(upload_token.as_str());

        let file_path = self.slot_file_path(&claim_id)?;
        let base_url = self.upload_base_url();
        let upload_endpoint = format!("{base_url}/drop/{claim_id}");

        let mut guard = self.slots.lock().expect("drop slots lock");
        // Check total quota (already stored + reserved max_bytes of pending slots).
        let committed_bytes: u64 = guard
            .values()
            .filter(|s| {
                s.expires_dt > now_dt
                    && !matches!(s.status, DropSlotStatus::Deleted | DropSlotStatus::Expired)
            })
            .map(|s| {
                if s.status == DropSlotStatus::AwaitingUpload {
                    s.max_bytes
                } else {
                    s.cipher_bytes
                }
            })
            .sum();
        if committed_bytes.saturating_add(effective_max) > self.max_total_bytes {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }

        guard.insert(
            claim_id.clone(),
            SlotRecord {
                claim_id: claim_id.clone(),
                owner_org_id: owner_org_id.to_string(),
                upload_token_hash,
                upload_consumed: false,
                max_bytes: effective_max,
                cipher_bytes: 0,
                sha256_cipher: None,
                status: DropSlotStatus::AwaitingUpload,
                created_at: now.to_string(),
                expires_at: expires_at.clone(),
                expires_dt,
                file_path,
            },
        );

        Ok(DropCreateResult {
            spec_version: SEALED_DROP_SPEC_VERSION.into(),
            claim_id,
            owner_org_id: owner_org_id.to_string(),
            upload_endpoint,
            upload_token: upload_token.as_str().to_string(),
            max_bytes: effective_max,
            created_at: now.to_string(),
            expires_at,
        })
    }

    async fn stat_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        now: &str,
    ) -> Result<DropSlotPublicView, ErrorCode> {
        if !is_valid_claim_id(claim_id) {
            return Err(ErrorCode::PolicyDenied);
        }
        let now_dt =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let base_url = self.upload_base_url();
        let mut guard = self.slots.lock().expect("drop slots lock");
        let slot = guard.get_mut(claim_id).ok_or(ErrorCode::PolicyDenied)?;
        // Strict owner_org_id enforcement.
        if slot.owner_org_id != caller_org_id {
            return Err(ErrorCode::PolicyDenied);
        }
        if now_dt >= slot.expires_dt && slot.status != DropSlotStatus::Deleted {
            let _ = fs::remove_file(&slot.file_path);
            slot.status = DropSlotStatus::Expired;
        }
        Ok(DropSlotPublicView {
            spec_version: SEALED_DROP_SPEC_VERSION.into(),
            claim_id: slot.claim_id.clone(),
            owner_org_id: slot.owner_org_id.clone(),
            upload_endpoint: format!("{base_url}/drop/{}", slot.claim_id),
            max_bytes: slot.max_bytes,
            cipher_bytes: slot.cipher_bytes,
            sha256_cipher: slot.sha256_cipher.clone(),
            status: slot.status,
            created_at: slot.created_at.clone(),
            expires_at: slot.expires_at.clone(),
        })
    }

    async fn claim_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        offset: u64,
        max_chunk_bytes: Option<usize>,
        delete_after_claim: bool,
        now: &str,
    ) -> Result<DropClaimResult, ErrorCode> {
        if !is_valid_claim_id(claim_id) {
            return Err(ErrorCode::PolicyDenied);
        }
        let now_dt =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let (file_path, sha256_cipher, cipher_bytes, owner_org_id) = {
            let mut guard = self.slots.lock().expect("drop slots lock");
            let slot = guard.get_mut(claim_id).ok_or(ErrorCode::PolicyDenied)?;
            // Strict owner_org_id enforcement: non-owners MUST be rejected.
            if slot.owner_org_id != caller_org_id {
                return Err(ErrorCode::PolicyDenied);
            }
            if now_dt >= slot.expires_dt {
                let _ = fs::remove_file(&slot.file_path);
                slot.status = DropSlotStatus::Expired;
                return Err(ErrorCode::EnvExpired);
            }
            if slot.status != DropSlotStatus::SealedReady {
                return Err(ErrorCode::PolicyDenied);
            }
            let sha = slot.sha256_cipher.clone().ok_or(ErrorCode::PolicyDenied)?;
            (
                slot.file_path.clone(),
                sha,
                slot.cipher_bytes,
                slot.owner_org_id.clone(),
            )
        };

        // Defense-in-depth: refuse symlinks before reading, and compare both
        // canonicalized paths so Windows verbatim `\\?\` prefixes match cleanly.
        let meta = fs::symlink_metadata(&file_path).map_err(|_| ErrorCode::PolicyDenied)?;
        if meta.file_type().is_symlink() {
            return Err(ErrorCode::PolicyDenied);
        }
        let canonical_root =
            fs::canonicalize(&self.root_dir).map_err(|_| ErrorCode::PolicyDenied)?;
        let canonical = fs::canonicalize(&file_path).map_err(|_| ErrorCode::PolicyDenied)?;
        if !canonical.starts_with(&canonical_root) {
            return Err(ErrorCode::PolicyDenied);
        }

        let read_limit = max_chunk_bytes
            .unwrap_or(MAX_DROP_CLAIM_CHUNK_BYTES)
            .clamp(1, MAX_DROP_CLAIM_CHUNK_BYTES);
        let mut file = File::open(&canonical).map_err(|_| ErrorCode::PolicyDenied)?;
        if offset > cipher_bytes {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ErrorCode::PolicyDenied)?;
        let mut buf = vec![0u8; read_limit.min((cipher_bytes - offset) as usize)];
        file.read_exact(&mut buf)
            .map_err(|_| ErrorCode::PolicyDenied)?;
        // Explicitly close the file handle before unlinking (required on Windows).
        drop(file);

        let eof = offset.saturating_add(buf.len() as u64) >= cipher_bytes;
        let mut deleted = false;
        if eof && delete_after_claim {
            let _ = fs::remove_file(&canonical);
            let mut guard = self.slots.lock().expect("drop slots lock");
            if let Some(slot) = guard.get_mut(claim_id) {
                slot.status = DropSlotStatus::Deleted;
            }
            deleted = true;
        }

        Ok(DropClaimResult {
            claim_id: claim_id.to_string(),
            owner_org_id,
            sha256_cipher,
            cipher_bytes,
            offset,
            chunk_bytes: buf.len(),
            eof,
            ciphertext_b64: BASE64_STD.encode(&buf),
            deleted,
        })
    }

    async fn delete_slot(
        &self,
        claim_id: &str,
        caller_org_id: &str,
        _now: &str,
    ) -> Result<bool, ErrorCode> {
        if !is_valid_claim_id(claim_id) {
            return Err(ErrorCode::PolicyDenied);
        }
        let mut guard = self.slots.lock().expect("drop slots lock");
        let slot = guard.get_mut(claim_id).ok_or(ErrorCode::PolicyDenied)?;
        if slot.owner_org_id != caller_org_id {
            return Err(ErrorCode::PolicyDenied);
        }
        let _ = fs::remove_file(&slot.file_path);
        slot.status = DropSlotStatus::Deleted;
        Ok(true)
    }

    async fn purge_expired(&self, now: &str) -> usize {
        let Ok(now_dt) = OffsetDateTime::parse(now, &Rfc3339) else {
            return 0;
        };
        let mut guard = self.slots.lock().expect("drop slots lock");
        let mut purged = 0;
        for slot in guard.values_mut() {
            if now_dt >= slot.expires_dt
                && !matches!(
                    slot.status,
                    DropSlotStatus::Deleted | DropSlotStatus::Expired
                )
            {
                let _ = fs::remove_file(&slot.file_path);
                slot.status = DropSlotStatus::Expired;
                slot.upload_consumed = true;
                purged += 1;
            }
        }
        purged
    }
}

async fn handle_blind_upload_connection(
    mut stream: TcpStream,
    storage: Arc<LocalDropStorage>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_UPLOAD_HEADER_BYTES {
            write_http_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &json!({"error":"headers_too_large"}),
            )
            .await?;
            return Ok(());
        }
        let n = match tokio::time::timeout(Duration::from_secs(30), stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            write_http_json(
                &mut stream,
                400,
                "Bad Request",
                &json!({"error":"invalid_headers"}),
            )
            .await?;
            return Ok(());
        }
    };
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if !matches!(method, "PUT" | "POST") {
        write_http_json(
            &mut stream,
            405,
            "Method Not Allowed",
            &json!({"error":"method_not_allowed"}),
        )
        .await?;
        return Ok(());
    }
    let Some(claim_id) = path
        .strip_prefix("/drop/")
        .filter(|id| is_valid_claim_id(id))
    else {
        write_http_json(
            &mut stream,
            404,
            "Not Found",
            &json!({"error":"invalid_claim_id"}),
        )
        .await?;
        return Ok(());
    };

    let mut content_length: Option<u64> = None;
    let mut presented_token: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let lower = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match lower.as_str() {
            "transfer-encoding" => {
                write_http_json(
                    &mut stream,
                    501,
                    "Not Implemented",
                    &json!({"error":"chunked_not_supported"}),
                )
                .await?;
                return Ok(());
            }
            "content-length" => {
                if content_length.is_some() {
                    write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"error":"duplicate_content_length"}),
                    )
                    .await?;
                    return Ok(());
                }
                match val.parse::<u64>() {
                    Ok(n) => content_length = Some(n),
                    Err(_) => {
                        write_http_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            &json!({"error":"invalid_content_length"}),
                        )
                        .await?;
                        return Ok(());
                    }
                }
            }
            "authorization" => {
                if let Some(tok) = val
                    .strip_prefix("Bearer ")
                    .or_else(|| val.strip_prefix("bearer "))
                {
                    presented_token = Some(tok.trim().to_string());
                }
            }
            "x-drop-token" => {
                presented_token = Some(val.to_string());
            }
            _ => {}
        }
    }

    let Some(token) = presented_token else {
        write_http_json(
            &mut stream,
            401,
            "Unauthorized",
            &json!({"error":"missing_upload_token"}),
        )
        .await?;
        return Ok(());
    };
    let Some(expected_len) = content_length else {
        write_http_json(
            &mut stream,
            411,
            "Length Required",
            &json!({"error":"content_length_required"}),
        )
        .await?;
        return Ok(());
    };

    // ATOMIC single-use token verification & consumption BEFORE streaming body.
    let presented_hash = hash_token(&token);
    let now_dt = OffsetDateTime::now_utc();
    let claim_check: Result<(PathBuf, u64), (u16, &'static str, &'static str)> = {
        let mut guard = storage.slots.lock().expect("drop slots lock");
        match guard.get_mut(claim_id) {
            None => Err((404, "Not Found", "slot_not_found")),
            Some(slot) if now_dt >= slot.expires_dt => {
                slot.status = DropSlotStatus::Expired;
                slot.upload_consumed = true;
                Err((410, "Gone", "slot_expired"))
            }
            Some(slot) if slot.upload_consumed || slot.status != DropSlotStatus::AwaitingUpload => {
                Err((409, "Conflict", "upload_token_already_consumed"))
            }
            Some(slot) if !constant_time_eq(&presented_hash, &slot.upload_token_hash) => {
                Err((403, "Forbidden", "invalid_upload_token"))
            }
            Some(slot) => {
                // Burn the one-time upload token immediately so a second write is impossible.
                slot.upload_consumed = true;
                if expected_len == 0 || expected_len > slot.max_bytes {
                    slot.status = DropSlotStatus::Deleted;
                    Err((413, "Payload Too Large", "exceeds_max_bytes"))
                } else {
                    Ok((slot.file_path.clone(), slot.max_bytes))
                }
            }
        }
    };
    let (file_path, max_bytes) = match claim_check {
        Ok(pair) => pair,
        Err((status, phrase, err)) => {
            write_http_json(&mut stream, status, phrase, &json!({"error": err})).await?;
            return Ok(());
        }
    };

    let release_failed_slot = |storage: &LocalDropStorage, claim_id: &str| {
        let mut guard = storage.slots.lock().expect("drop slots lock");
        if let Some(slot) = guard.get_mut(claim_id) {
            slot.status = DropSlotStatus::Deleted;
            slot.cipher_bytes = 0;
            slot.upload_consumed = true;
        }
    };

    // Stream ciphertext to disk while computing sha256_cipher.
    let mut file = match File::create(&file_path) {
        Ok(f) => f,
        Err(_) => {
            release_failed_slot(&storage, claim_id);
            write_http_json(
                &mut stream,
                500,
                "Internal Server Error",
                &json!({"error":"storage_create_failed"}),
            )
            .await?;
            return Ok(());
        }
    };
    let mut hasher = Sha256::new();
    let initial = &buf[header_end + 4..];
    let mut written: u64 = 0;

    if !initial.is_empty() {
        let take = (initial.len() as u64).min(expected_len) as usize;
        if written + take as u64 > max_bytes {
            drop(file);
            let _ = fs::remove_file(&file_path);
            release_failed_slot(&storage, claim_id);
            write_http_json(
                &mut stream,
                413,
                "Payload Too Large",
                &json!({"error":"exceeds_max_bytes"}),
            )
            .await?;
            return Ok(());
        }
        if let Err(err) = file.write_all(&initial[..take]) {
            drop(file);
            let _ = fs::remove_file(&file_path);
            release_failed_slot(&storage, claim_id);
            return Err(err);
        }
        hasher.update(&initial[..take]);
        written += take as u64;
    }

    let mut chunk = [0u8; 16 * 1024];
    while written < expected_len {
        let remaining = (expected_len - written) as usize;
        let to_read = remaining.min(chunk.len());
        let n =
            match tokio::time::timeout(Duration::from_secs(60), stream.read(&mut chunk[..to_read]))
                .await
            {
                Ok(Ok(n)) => n,
                _ => {
                    drop(file);
                    let _ = fs::remove_file(&file_path);
                    release_failed_slot(&storage, claim_id);
                    write_http_json(
                        &mut stream,
                        408,
                        "Request Timeout",
                        &json!({"error":"upload_timeout"}),
                    )
                    .await?;
                    return Ok(());
                }
            };
        if n == 0 {
            drop(file);
            let _ = fs::remove_file(&file_path);
            release_failed_slot(&storage, claim_id);
            write_http_json(
                &mut stream,
                400,
                "Bad Request",
                &json!({"error":"truncated_upload"}),
            )
            .await?;
            return Ok(());
        }
        if written + n as u64 > max_bytes {
            drop(file);
            let _ = fs::remove_file(&file_path);
            release_failed_slot(&storage, claim_id);
            write_http_json(
                &mut stream,
                413,
                "Payload Too Large",
                &json!({"error":"exceeds_max_bytes"}),
            )
            .await?;
            return Ok(());
        }
        if let Err(err) = file.write_all(&chunk[..n]) {
            drop(file);
            let _ = fs::remove_file(&file_path);
            release_failed_slot(&storage, claim_id);
            return Err(err);
        }
        hasher.update(&chunk[..n]);
        written += n as u64;
    }
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&file_path);
        release_failed_slot(&storage, claim_id);
        return Err(err);
    }

    let sha256_cipher = format!("sha256:{}", hex_encode(&hasher.finalize()));
    {
        let mut guard = storage.slots.lock().expect("drop slots lock");
        if let Some(slot) = guard.get_mut(claim_id) {
            slot.cipher_bytes = written;
            slot.sha256_cipher = Some(sha256_cipher.clone());
            slot.status = DropSlotStatus::SealedReady;
        }
    }

    write_http_json(
        &mut stream,
        200,
        "OK",
        &json!({
            "ok": true,
            "claim_id": claim_id,
            "cipher_bytes": written,
            "sha256_cipher": sha256_cipher,
        }),
    )
    .await
}

async fn write_http_json(
    stream: &mut TcpStream,
    status: u16,
    phrase: &str,
    body: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

/// Surface executor exposing `drop.create`, `drop.stat`, `drop.claim`, and
/// `drop.delete` over A2A-Link.
pub struct StorageDropExecutor {
    backend: Arc<dyn DropStorageBackend>,
}

impl StorageDropExecutor {
    pub fn new(backend: Arc<dyn DropStorageBackend>) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &Arc<dyn DropStorageBackend> {
        &self.backend
    }
}

#[async_trait]
impl SurfaceExecutor for StorageDropExecutor {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::StorageDrop
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        matches!(
            parameters.get("op").and_then(Value::as_str),
            Some("drop.create" | "drop.stat" | "drop.claim" | "drop.delete")
        )
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        let obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        let op = obj
            .get("op")
            .and_then(Value::as_str)
            .ok_or(ErrorCode::PolicyDenied)?;
        let caller_org = request
            .caller
            .as_ref()
            .map(|c| c.org_id)
            .ok_or(ErrorCode::PolicyDenied)?;
        let now = now_rfc3339();

        match op {
            "drop.create" => {
                let max_bytes = obj.get("max_bytes").and_then(Value::as_u64).unwrap_or(0);
                let ttl_secs = obj.get("ttl_secs").and_then(Value::as_u64).unwrap_or(0);
                let created = self
                    .backend
                    .create_slot(caller_org, max_bytes, ttl_secs, &now)
                    .await?;
                Ok(json!({
                    "operation": "drop.create",
                    "slot": created,
                }))
            }
            "drop.stat" => {
                let claim_id = obj
                    .get("claim_id")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::PolicyDenied)?;
                let view = self.backend.stat_slot(claim_id, caller_org, &now).await?;
                Ok(json!({
                    "operation": "drop.stat",
                    "slot": view,
                }))
            }
            "drop.claim" => {
                let claim_id = obj
                    .get("claim_id")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::PolicyDenied)?;
                let offset = obj.get("offset").and_then(Value::as_u64).unwrap_or(0);
                let max_chunk_bytes = obj
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let delete_after_claim = obj
                    .get("delete_after_claim")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let claimed = self
                    .backend
                    .claim_slot(
                        claim_id,
                        caller_org,
                        offset,
                        max_chunk_bytes,
                        delete_after_claim,
                        &now,
                    )
                    .await?;
                Ok(json!({
                    "operation": "drop.claim",
                    "claim": claimed,
                }))
            }
            "drop.delete" => {
                let claim_id = obj
                    .get("claim_id")
                    .and_then(Value::as_str)
                    .ok_or(ErrorCode::PolicyDenied)?;
                let deleted = self.backend.delete_slot(claim_id, caller_org, &now).await?;
                Ok(json!({
                    "operation": "drop.delete",
                    "claim_id": claim_id,
                    "deleted": deleted,
                }))
            }
            _ => Err(ErrorCode::PolicyDenied),
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}
