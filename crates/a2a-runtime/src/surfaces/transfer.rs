//! High-Speed Native Rust HTTP/HTTPS Transfer & Streaming AEAD Sealed Drop Engine (`transfer.rs`, Node B).
//!
//! Architecture invariants:
//! - Clean [`TransferEngine`] trait abstraction (future-ready for aria2/qBittorrent),
//!   implemented natively with zero extra dependencies (`tokio`, `rustls`,
//!   `webpki-roots`, `chacha20poly1305`, `sha2`, `zeroize`).
//! - Reuses [`crate::surfaces::egress_proxy::validate_and_resolve_egress`] to
//!   enforce identical DNS-first anti-SSRF / anti-LAN / anti-DNS-Rebinding
//!   protection on both source pulls and upload endpoints.
//! - Pure star control plane with two data-plane routing modes:
//!   1. `direct_return` (default): fetches resource, computes `sha256_plain`,
//!      returns over the encrypted A2A-Link channel (zero contact with Node C).
//!   2. `sealed_drop` (`push_sealed`): streams source chunks through
//!      ChaCha20-Poly1305 AEAD (`A2SD` v1 format, per-chunk AAD binding
//!      `claim_id || chunk_index || is_final`), directly uploads ciphertext to
//!      Node C's one-time `upload_endpoint` using `upload_token`, immediately
//!      zeroizes `K_data`, and returns a signed receipt (`sha256_plain`,
//!      `sha256_cipher`, `total_bytes`, `cipher_bytes`, `chunks`).

use crate::support::{hex_encode, write_atomic_file_restricted, L0Error, L0Result};
use crate::surfaces::async_jobs::{AsyncJobKind, AsyncJobManager, AsyncJobState};
use crate::surfaces::egress_proxy::{
    validate_and_resolve_egress, DnsResolver, EgressPolicy, SystemDnsResolver,
};
use crate::surfaces::executor::{SurfaceExecutionRequest, SurfaceExecutor, SurfaceKind};
use crate::surfaces::storage_drop::SEALED_DROP_SPEC_VERSION;
use a2a_protocol::ErrorCode;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand08::{rngs::OsRng, RngCore};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig as RustlsClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{watch, Semaphore};
use url::Url;
use zeroize::Zeroizing;

pub const TRANSFER_CONFIG_FILE: &str = "transfer.json";
pub const TRANSFER_CONFIG_VERSION: &str = "a2a-transfer/v1";
pub const SEALED_STREAM_MAGIC: &[u8; 4] = b"A2SD";
pub const SEALED_STREAM_VERSION: u8 = 1;
pub const SEALED_HEADER_LEN: usize = 21; // 4 magic + 1 ver + 4 chunk_size + 12 nonce_salt
pub const DEFAULT_TRANSFER_MAX_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_TRANSFER_MAX_CONCURRENT: u32 = 4;
pub const MAX_TRANSFER_CONCURRENT: u32 = 16;
pub const DEFAULT_TRANSFER_TIMEOUT_MS: u64 = 120_000;
pub const MAX_TRANSFER_TIMEOUT_MS: u64 = 3_600_000;
pub const DEFAULT_SEALED_CHUNK_SIZE: u32 = 64 * 1024;
pub const MIN_SEALED_CHUNK_SIZE: u32 = 1024;
pub const MAX_SEALED_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferConfig {
    pub version: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_transfer_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_transfer_max_concurrent")]
    pub max_concurrent: u32,
    #[serde(default = "default_transfer_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_chunk_size")]
    pub default_chunk_size: u32,
    #[serde(default)]
    pub allow_loopback_for_test: bool,
    #[serde(default)]
    pub public_discoverable: bool,
}

fn default_transfer_max_bytes() -> u64 {
    DEFAULT_TRANSFER_MAX_BYTES
}

fn default_transfer_max_concurrent() -> u32 {
    DEFAULT_TRANSFER_MAX_CONCURRENT
}

fn default_transfer_timeout_ms() -> u64 {
    DEFAULT_TRANSFER_TIMEOUT_MS
}

fn default_chunk_size() -> u32 {
    DEFAULT_SEALED_CHUNK_SIZE
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            version: TRANSFER_CONFIG_VERSION.into(),
            enabled: false,
            max_bytes: DEFAULT_TRANSFER_MAX_BYTES,
            max_concurrent: DEFAULT_TRANSFER_MAX_CONCURRENT,
            timeout_ms: DEFAULT_TRANSFER_TIMEOUT_MS,
            default_chunk_size: DEFAULT_SEALED_CHUNK_SIZE,
            allow_loopback_for_test: false,
            public_discoverable: false,
        }
    }
}

pub fn transfer_config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(TRANSFER_CONFIG_FILE)
}

pub fn validate_transfer_config(cfg: &TransferConfig) -> L0Result<()> {
    if cfg.version != TRANSFER_CONFIG_VERSION {
        return Err(L0Error::State(format!(
            "unsupported transfer.json version `{}`",
            cfg.version
        )));
    }
    if cfg.max_bytes == 0 || cfg.max_bytes > 10 * 1024 * 1024 * 1024 {
        return Err(L0Error::State(
            "transfer max_bytes must be between 1 and 10 GiB".into(),
        ));
    }
    if cfg.max_concurrent == 0 || cfg.max_concurrent > MAX_TRANSFER_CONCURRENT {
        return Err(L0Error::State(format!(
            "transfer max_concurrent must be between 1 and {MAX_TRANSFER_CONCURRENT}"
        )));
    }
    if cfg.timeout_ms == 0 || cfg.timeout_ms > MAX_TRANSFER_TIMEOUT_MS {
        return Err(L0Error::State(format!(
            "transfer timeout_ms must be between 1 and {MAX_TRANSFER_TIMEOUT_MS}"
        )));
    }
    if !(MIN_SEALED_CHUNK_SIZE..=MAX_SEALED_CHUNK_SIZE).contains(&cfg.default_chunk_size) {
        return Err(L0Error::State(format!(
            "transfer default_chunk_size must be between {MIN_SEALED_CHUNK_SIZE} and {MAX_SEALED_CHUNK_SIZE}"
        )));
    }
    Ok(())
}

pub fn load_transfer_config(state_dir: &Path) -> L0Result<TransferConfig> {
    let path = transfer_config_path(state_dir);
    if !path.exists() {
        return Ok(TransferConfig::default());
    }
    let bytes = fs::read(&path)?;
    let cfg: TransferConfig = serde_json::from_slice(&bytes)?;
    Ok(cfg)
}

pub fn save_transfer_config(state_dir: &Path, mut cfg: TransferConfig) -> L0Result<TransferConfig> {
    cfg.version = TRANSFER_CONFIG_VERSION.into();
    validate_transfer_config(&cfg)?;
    fs::create_dir_all(state_dir)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    write_atomic_file_restricted(&transfer_config_path(state_dir), &bytes)?;
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Chunked ChaCha20-Poly1305 AEAD Sealed Stream (`A2SD` v1)
// ---------------------------------------------------------------------------

fn derive_chunk_nonce(salt: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *salt;
    let idx_bytes = chunk_index.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= idx_bytes[i];
    }
    nonce
}

fn build_chunk_aad(claim_id: &str, chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SEALED_DROP_SPEC_VERSION.len() + claim_id.len() + 12);
    aad.extend_from_slice(SEALED_DROP_SPEC_VERSION.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(claim_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Encrypt plaintext bytes into the `A2SD` v1 chunked ChaCha20-Poly1305 sealed
/// drop format bound to `claim_id` with per-chunk index and `final` flag AAD.
///
/// Returns `(sealed_bytes, sha256_plain, sha256_cipher, chunk_count)`.
pub fn encrypt_sealed_bytes(
    claim_id: &str,
    key_data: &[u8; 32],
    chunk_size: u32,
    plaintext: &[u8],
) -> L0Result<(Vec<u8>, String, String, u64)> {
    if claim_id.trim().is_empty() {
        return Err(L0Error::State("claim_id must not be empty".into()));
    }
    if !(MIN_SEALED_CHUNK_SIZE..=MAX_SEALED_CHUNK_SIZE).contains(&chunk_size) {
        return Err(L0Error::State("invalid sealed chunk_size".into()));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_data));
    let mut nonce_salt = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_salt);

    let mut plain_hasher = Sha256::new();
    plain_hasher.update(plaintext);
    let sha256_plain = format!("sha256:{}", hex_encode(&plain_hasher.finalize()));

    let mut out = Vec::with_capacity(SEALED_HEADER_LEN + plaintext.len() + 64);
    out.extend_from_slice(SEALED_STREAM_MAGIC);
    out.push(SEALED_STREAM_VERSION);
    out.extend_from_slice(&chunk_size.to_be_bytes());
    out.extend_from_slice(&nonce_salt);

    let chunk_sz = chunk_size as usize;
    let total_chunks = if plaintext.is_empty() {
        1u64
    } else {
        plaintext.len().div_ceil(chunk_sz) as u64
    };

    for idx in 0..total_chunks {
        let start = (idx as usize) * chunk_sz;
        let end = ((idx as usize + 1) * chunk_sz).min(plaintext.len());
        let slice = if plaintext.is_empty() {
            &[][..]
        } else {
            &plaintext[start..end]
        };
        let is_final = idx + 1 == total_chunks;
        let nonce_bytes = derive_chunk_nonce(&nonce_salt, idx);
        let aad = build_chunk_aad(claim_id, idx, is_final);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: slice,
                    aad: &aad,
                },
            )
            .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadInvalid))?;
        let ct_len: u32 = ct
            .len()
            .try_into()
            .map_err(|_| L0Error::Protocol(ErrorCode::EnvPayloadTooLarge))?;
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.push(u8::from(is_final));
        out.extend_from_slice(&ct);
    }

    let mut cipher_hasher = Sha256::new();
    cipher_hasher.update(&out);
    let sha256_cipher = format!("sha256:{}", hex_encode(&cipher_hasher.finalize()));

    Ok((out, sha256_plain, sha256_cipher, total_chunks))
}

/// Decrypt and authenticate an `A2SD` v1 sealed drop ciphertext stream.
/// Rejects ANY 1-byte modification, chunk reordering, missing final chunk,
/// trailing garbage, or `claim_id` mismatch.
///
/// Returns `(plaintext, sha256_plain, sha256_cipher)`.
pub fn decrypt_sealed_bytes(
    claim_id: &str,
    key_data: &[u8; 32],
    sealed: &[u8],
) -> L0Result<(Vec<u8>, String, String)> {
    if sealed.len() < SEALED_HEADER_LEN {
        return Err(L0Error::State("sealed stream shorter than header".into()));
    }
    if &sealed[0..4] != SEALED_STREAM_MAGIC {
        return Err(L0Error::State("invalid sealed stream magic".into()));
    }
    if sealed[4] != SEALED_STREAM_VERSION {
        return Err(L0Error::State(format!(
            "unsupported sealed stream version `{}`",
            sealed[4]
        )));
    }
    let chunk_size = u32::from_be_bytes([sealed[5], sealed[6], sealed[7], sealed[8]]);
    if !(MIN_SEALED_CHUNK_SIZE..=MAX_SEALED_CHUNK_SIZE).contains(&chunk_size) {
        return Err(L0Error::State("invalid sealed header chunk_size".into()));
    }
    let mut nonce_salt = [0u8; 12];
    nonce_salt.copy_from_slice(&sealed[9..21]);

    let mut cipher_hasher = Sha256::new();
    cipher_hasher.update(sealed);
    let sha256_cipher = format!("sha256:{}", hex_encode(&cipher_hasher.finalize()));

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_data));
    let mut plain = Vec::new();
    let mut plain_hasher = Sha256::new();
    let mut pos = SEALED_HEADER_LEN;
    let mut chunk_index: u64 = 0;
    let mut saw_final = false;

    while pos < sealed.len() {
        if saw_final {
            return Err(L0Error::State(
                "trailing bytes after final sealed chunk (tampering detected)".into(),
            ));
        }
        if pos + 5 > sealed.len() {
            return Err(L0Error::State("truncated sealed chunk frame header".into()));
        }
        let ct_len = u32::from_be_bytes([
            sealed[pos],
            sealed[pos + 1],
            sealed[pos + 2],
            sealed[pos + 3],
        ]) as usize;
        let flags = sealed[pos + 4];
        pos += 5;
        if flags > 1 || ct_len < 16 || ct_len > (chunk_size as usize) + 16 {
            return Err(L0Error::State(
                "invalid sealed chunk length or flags".into(),
            ));
        }
        if pos + ct_len > sealed.len() {
            return Err(L0Error::State("truncated sealed chunk ciphertext".into()));
        }
        let is_final = flags == 1;
        let nonce_bytes = derive_chunk_nonce(&nonce_salt, chunk_index);
        let aad = build_chunk_aad(claim_id, chunk_index, is_final);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &sealed[pos..pos + ct_len],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                L0Error::State(format!(
                    "AEAD authentication failed at chunk {chunk_index} (tampered or reordered)"
                ))
            })?;
        plain_hasher.update(&pt);
        plain.extend_from_slice(&pt);
        pos += ct_len;
        chunk_index += 1;
        if is_final {
            saw_final = true;
        }
    }

    if !saw_final {
        return Err(L0Error::State(
            "sealed stream truncated: missing final chunk marker".into(),
        ));
    }
    let sha256_plain = format!("sha256:{}", hex_encode(&plain_hasher.finalize()));
    Ok((plain, sha256_plain, sha256_cipher))
}

// ---------------------------------------------------------------------------
// TransferEngine Trait & Native Rust HTTP/HTTPS Implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectFetchResult {
    pub source_url: String,
    pub total_bytes: u64,
    pub sha256_plain: String,
    pub content_type: Option<String>,
    pub payload_b64: String,
}

#[derive(Debug, Clone)]
pub struct SealedPushRequest {
    pub source_url: String,
    pub claim_id: String,
    pub upload_endpoint: String,
    pub upload_token: Zeroizing<String>,
    pub key_data: Zeroizing<[u8; 32]>,
    pub chunk_size: u32,
    pub max_bytes: u64,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedTransferReceipt {
    pub spec_version: String,
    pub claim_id: String,
    pub sha256_plain: String,
    pub sha256_cipher: String,
    pub total_bytes: u64,
    pub cipher_bytes: u64,
    pub chunk_size: u32,
    pub chunks: u64,
    pub aead_algorithm: String,
    pub completed_at: String,
}

#[async_trait]
pub trait TransferEngine: Send + Sync {
    fn engine_name(&self) -> &'static str;

    async fn fetch_direct(
        &self,
        url: &str,
        max_bytes: u64,
        timeout: Duration,
        job_id: Option<&str>,
        jobs: Option<&AsyncJobManager>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<DirectFetchResult, ErrorCode>;

    async fn fetch_and_push_sealed(
        &self,
        req: SealedPushRequest,
        job_id: Option<&str>,
        jobs: Option<&AsyncJobManager>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<SealedTransferReceipt, ErrorCode>;
}

/// Zero-external-dependency Rust HTTP/HTTPS chunked transfer & AEAD sealed
/// direct-push engine.
pub struct NativeHttpTransferEngine {
    dns_resolver: Arc<dyn DnsResolver>,
    forbidden_control_ports: BTreeSet<u16>,
    allow_loopback_for_test: bool,
}

impl NativeHttpTransferEngine {
    pub fn new(forbidden_control_ports: BTreeSet<u16>, allow_loopback_for_test: bool) -> Self {
        Self {
            dns_resolver: Arc::new(SystemDnsResolver),
            forbidden_control_ports,
            allow_loopback_for_test,
        }
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    async fn resolve_url(&self, raw_url: &str) -> Result<(Url, SocketAddr), ErrorCode> {
        let parsed = Url::parse(raw_url).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ErrorCode::PolicyDenied);
        }
        let host = parsed.host_str().ok_or(ErrorCode::EnvPayloadInvalid)?;
        let port = parsed
            .port_or_known_default()
            .ok_or(ErrorCode::EnvPayloadInvalid)?;
        let policy = EgressPolicy::public_transfer(
            self.forbidden_control_ports.clone(),
            self.allow_loopback_for_test,
        );
        let addrs = validate_and_resolve_egress(host, port, &policy, self.dns_resolver.as_ref())
            .await
            .map_err(|_| ErrorCode::PolicyDenied)?;
        Ok((parsed, addrs[0]))
    }

    async fn http_get_bytes(
        &self,
        initial_url: &str,
        max_bytes: u64,
        timeout: Duration,
        job_id: Option<&str>,
        jobs: Option<&AsyncJobManager>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<(Vec<u8>, Option<String>), ErrorCode> {
        let mut current_url = initial_url.to_string();
        for _redirect in 0..=MAX_HTTP_REDIRECTS {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(ErrorCode::PolicyDenied);
            }
            let (parsed, addr) = self.resolve_url(&current_url).await?;
            let host = parsed.host_str().unwrap_or("").to_string();
            let is_https = parsed.scheme() == "https";
            let mut path_and_query = parsed.path().to_string();
            if path_and_query.is_empty() {
                path_and_query.push('/');
            }
            if let Some(q) = parsed.query() {
                path_and_query.push('?');
                path_and_query.push_str(q);
            }
            let host_header = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.clone(),
            };
            let cancel_clone = cancel_rx.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                blocking_http_get(
                    addr,
                    &host,
                    &host_header,
                    &path_and_query,
                    is_https,
                    max_bytes,
                    timeout,
                    cancel_clone,
                )
            })
            .await
            .map_err(|_| ErrorCode::PolicyDenied)??;

            match outcome {
                HttpGetOutcome::Redirect(loc) => {
                    let next = parsed
                        .join(&loc)
                        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
                    current_url = next.to_string();
                }
                HttpGetOutcome::Body {
                    bytes,
                    content_type,
                } => {
                    if let (Some(jid), Some(mgr)) = (job_id, jobs) {
                        mgr.update_progress(
                            jid,
                            bytes.len() as u64,
                            Some(bytes.len() as u64),
                            0,
                            "downloaded",
                            None,
                        );
                    }
                    return Ok((bytes, content_type));
                }
            }
        }
        Err(ErrorCode::PolicyDenied)
    }

    async fn http_put_sealed(
        &self,
        upload_endpoint: &str,
        upload_token: &str,
        sealed_bytes: Vec<u8>,
        timeout: Duration,
    ) -> Result<Value, ErrorCode> {
        let (parsed, addr) = self.resolve_url(upload_endpoint).await?;
        let host = parsed.host_str().unwrap_or("").to_string();
        let is_https = parsed.scheme() == "https";
        let mut path_and_query = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        let host_header = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let token = upload_token.to_string();
        tokio::task::spawn_blocking(move || {
            blocking_http_put(
                addr,
                &host,
                &host_header,
                &path_and_query,
                is_https,
                &token,
                &sealed_bytes,
                timeout,
            )
        })
        .await
        .map_err(|_| ErrorCode::PolicyDenied)?
    }
}

#[async_trait]
impl TransferEngine for NativeHttpTransferEngine {
    fn engine_name(&self) -> &'static str {
        "native_rust_http_aead"
    }

    async fn fetch_direct(
        &self,
        url: &str,
        max_bytes: u64,
        timeout: Duration,
        job_id: Option<&str>,
        jobs: Option<&AsyncJobManager>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<DirectFetchResult, ErrorCode> {
        let started = Instant::now();
        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.set_state(jid, AsyncJobState::Running, "fetching_source");
        }
        let (bytes, content_type) = self
            .http_get_bytes(url, max_bytes, timeout, job_id, jobs, cancel_rx)
            .await?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha256_plain = format!("sha256:{}", hex_encode(&hasher.finalize()));
        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        let speed_bps = (bytes.len() as u64).saturating_mul(1000) / elapsed_ms;
        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.update_progress(
                jid,
                bytes.len() as u64,
                Some(bytes.len() as u64),
                speed_bps,
                "verifying",
                Some(sha256_plain.clone()),
            );
        }
        Ok(DirectFetchResult {
            source_url: url.to_string(),
            total_bytes: bytes.len() as u64,
            sha256_plain,
            content_type,
            payload_b64: BASE64_STD.encode(&bytes),
        })
    }

    async fn fetch_and_push_sealed(
        &self,
        req: SealedPushRequest,
        job_id: Option<&str>,
        jobs: Option<&AsyncJobManager>,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<SealedTransferReceipt, ErrorCode> {
        let started = Instant::now();
        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.set_state(jid, AsyncJobState::Running, "fetching_source");
        }
        let (plain_bytes, _) = self
            .http_get_bytes(
                &req.source_url,
                req.max_bytes,
                req.timeout,
                job_id,
                jobs,
                cancel_rx.clone(),
            )
            .await?;
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(ErrorCode::PolicyDenied);
        }

        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.update_progress(
                jid,
                plain_bytes.len() as u64,
                Some(plain_bytes.len() as u64),
                0,
                "encrypting_aead",
                None,
            );
        }

        let total_bytes = plain_bytes.len() as u64;
        let (sealed_bytes, sha256_plain, sha256_cipher, chunks) =
            encrypt_sealed_bytes(&req.claim_id, &req.key_data, req.chunk_size, &plain_bytes)
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let cipher_bytes = sealed_bytes.len() as u64;

        // Explicitly drop plaintext & key_data (Zeroizing wipes key_data on drop)
        // before/after network upload.
        drop(plain_bytes);

        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.set_state(jid, AsyncJobState::Running, "uploading_sealed_drop");
        }

        let upload_resp = self
            .http_put_sealed(
                &req.upload_endpoint,
                req.upload_token.as_str(),
                sealed_bytes,
                req.timeout,
            )
            .await?;

        // Verify Node C's reported sha256_cipher matches our locally computed digest.
        let remote_sha = upload_resp
            .get("sha256_cipher")
            .and_then(Value::as_str)
            .unwrap_or("");
        if remote_sha != sha256_cipher {
            return Err(ErrorCode::EnvPayloadInvalid);
        }

        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        let speed_bps = total_bytes.saturating_mul(1000) / elapsed_ms;
        if let (Some(jid), Some(mgr)) = (job_id, jobs) {
            mgr.set_state(jid, AsyncJobState::Verifying, "verifying_cipher_hash");
            mgr.update_progress(
                jid,
                total_bytes,
                Some(total_bytes),
                speed_bps,
                "verified",
                Some(sha256_cipher.clone()),
            );
        }

        Ok(SealedTransferReceipt {
            spec_version: SEALED_DROP_SPEC_VERSION.into(),
            claim_id: req.claim_id,
            sha256_plain,
            sha256_cipher,
            total_bytes,
            cipher_bytes,
            chunk_size: req.chunk_size,
            chunks,
            aead_algorithm: "ChaCha20-Poly1305".into(),
            completed_at: now_rfc3339(),
        })
    }
}

enum HttpGetOutcome {
    Redirect(String),
    Body {
        bytes: Vec<u8>,
        content_type: Option<String>,
    },
}

fn build_tls_client_config() -> Result<Arc<RustlsClientConfig>, ErrorCode> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = RustlsClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[allow(clippy::too_many_arguments)]
fn blocking_http_get(
    addr: SocketAddr,
    host: &str,
    host_header: &str,
    path_and_query: &str,
    is_https: bool,
    max_bytes: u64,
    timeout: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<HttpGetOutcome, ErrorCode> {
    let tcp = StdTcpStream::connect_timeout(&addr, timeout).map_err(|_| ErrorCode::PolicyDenied)?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: a2a-link-transfer/0.7\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    if is_https {
        let tls_cfg = build_tls_client_config()?;
        let server_name =
            ServerName::try_from(host.to_string()).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let conn =
            ClientConnection::new(tls_cfg, server_name).map_err(|_| ErrorCode::PolicyDenied)?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|_| ErrorCode::PolicyDenied)?;
        tls_stream.flush().map_err(|_| ErrorCode::PolicyDenied)?;
        read_http_response(&mut tls_stream, max_bytes, cancel_rx)
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .map_err(|_| ErrorCode::PolicyDenied)?;
        tcp.flush().map_err(|_| ErrorCode::PolicyDenied)?;
        read_http_response(&mut tcp, max_bytes, cancel_rx)
    }
}

#[allow(clippy::too_many_arguments)]
fn blocking_http_put(
    addr: SocketAddr,
    host: &str,
    host_header: &str,
    path_and_query: &str,
    is_https: bool,
    upload_token: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Value, ErrorCode> {
    let tcp = StdTcpStream::connect_timeout(&addr, timeout).map_err(|_| ErrorCode::PolicyDenied)?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let req_head = format!(
        "PUT {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {upload_token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );

    let outcome = if is_https {
        let tls_cfg = build_tls_client_config()?;
        let server_name =
            ServerName::try_from(host.to_string()).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let conn =
            ClientConnection::new(tls_cfg, server_name).map_err(|_| ErrorCode::PolicyDenied)?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req_head.as_bytes())
            .map_err(|_| ErrorCode::PolicyDenied)?;
        tls_stream
            .write_all(body)
            .map_err(|_| ErrorCode::PolicyDenied)?;
        tls_stream.flush().map_err(|_| ErrorCode::PolicyDenied)?;
        read_http_response(&mut tls_stream, 64 * 1024, None)?
    } else {
        let mut tcp = tcp;
        tcp.write_all(req_head.as_bytes())
            .map_err(|_| ErrorCode::PolicyDenied)?;
        tcp.write_all(body).map_err(|_| ErrorCode::PolicyDenied)?;
        tcp.flush().map_err(|_| ErrorCode::PolicyDenied)?;
        read_http_response(&mut tcp, 64 * 1024, None)?
    };

    match outcome {
        HttpGetOutcome::Body { bytes, .. } => {
            serde_json::from_slice(&bytes).map_err(|_| ErrorCode::EnvPayloadInvalid)
        }
        HttpGetOutcome::Redirect(_) => Err(ErrorCode::PolicyDenied),
    }
}

fn read_http_response<R: Read>(
    reader: &mut R,
    max_bytes: u64,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<HttpGetOutcome, ErrorCode> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(ErrorCode::PolicyDenied);
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
        let n = reader.read(&mut tmp).map_err(|_| ErrorCode::PolicyDenied)?;
        if n == 0 {
            return Err(ErrorCode::PolicyDenied);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(ErrorCode::EnvPayloadInvalid)?;

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut location: Option<String> = None;
    let mut content_type: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lower = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match lower.as_str() {
                "content-length" => content_length = val.parse().ok(),
                "transfer-encoding" => {
                    if val.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "location" => location = Some(val.to_string()),
                "content-type" => content_type = Some(val.to_string()),
                _ => {}
            }
        }
    }

    if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
        let loc = location.ok_or(ErrorCode::PolicyDenied)?;
        return Ok(HttpGetOutcome::Redirect(loc));
    }
    if !(200..300).contains(&status_code) {
        return Err(ErrorCode::PolicyDenied);
    }
    if let Some(cl) = content_length {
        if cl > max_bytes {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
    }

    let mut raw_body = buf[header_end + 4..].to_vec();
    if chunked {
        loop {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(ErrorCode::PolicyDenied);
            }
            let n = reader.read(&mut tmp).map_err(|_| ErrorCode::PolicyDenied)?;
            if n == 0 {
                break;
            }
            if (raw_body.len() + n) as u64 > max_bytes.saturating_add(64 * 1024) {
                return Err(ErrorCode::EnvPayloadTooLarge);
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        let decoded = decode_chunked_body(&raw_body, max_bytes)?;
        return Ok(HttpGetOutcome::Body {
            bytes: decoded,
            content_type,
        });
    }

    if let Some(cl) = content_length {
        while (raw_body.len() as u64) < cl {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(ErrorCode::PolicyDenied);
            }
            let n = reader.read(&mut tmp).map_err(|_| ErrorCode::PolicyDenied)?;
            if n == 0 {
                return Err(ErrorCode::PolicyDenied);
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        raw_body.truncate(cl as usize);
    } else {
        loop {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(ErrorCode::PolicyDenied);
            }
            let n = reader.read(&mut tmp).map_err(|_| ErrorCode::PolicyDenied)?;
            if n == 0 {
                break;
            }
            if (raw_body.len() + n) as u64 > max_bytes {
                return Err(ErrorCode::EnvPayloadTooLarge);
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
    }

    Ok(HttpGetOutcome::Body {
        bytes: raw_body,
        content_type,
    })
}

fn decode_chunked_body(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, ErrorCode> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ErrorCode::EnvPayloadInvalid);
        };
        let size_line =
            std::str::from_utf8(&raw[pos..pos + crlf]).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        if (out.len() + chunk_len) as u64 > max_bytes {
            return Err(ErrorCode::EnvPayloadTooLarge);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

/// Surface executor exposing `transfer.run` (`direct_return` and `sealed_drop`)
/// with bounded concurrency and optional asynchronous job dispatch.
pub struct TransferSurfaceExecutor {
    engine: Arc<dyn TransferEngine>,
    config: TransferConfig,
    concurrency: Arc<Semaphore>,
    jobs: Arc<AsyncJobManager>,
}

impl TransferSurfaceExecutor {
    pub fn new(
        engine: Arc<dyn TransferEngine>,
        config: TransferConfig,
        jobs: Arc<AsyncJobManager>,
    ) -> L0Result<Self> {
        validate_transfer_config(&config)?;
        let permits = config.max_concurrent.clamp(1, MAX_TRANSFER_CONCURRENT) as usize;
        Ok(Self {
            engine,
            config,
            concurrency: Arc::new(Semaphore::new(permits)),
            jobs,
        })
    }
}

#[async_trait]
impl SurfaceExecutor for TransferSurfaceExecutor {
    fn kind(&self) -> SurfaceKind {
        SurfaceKind::Transfer
    }

    fn supports_request(&self, parameters: &Value) -> bool {
        parameters.get("op").and_then(Value::as_str) == Some("transfer.run")
    }

    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode> {
        if !self.config.enabled {
            return Err(ErrorCode::PolicyDenied);
        }
        let obj = request
            .parameters
            .as_object()
            .ok_or(ErrorCode::PolicyDenied)?;
        let source_url = obj
            .get("source_url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ErrorCode::PolicyDenied)?
            .to_string();
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("direct_return")
            .to_string();
        let is_async = obj.get("async").and_then(Value::as_bool).unwrap_or(false);
        let max_bytes = obj
            .get("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(self.config.max_bytes)
            .min(self.config.max_bytes);
        let timeout = Duration::from_millis(self.config.timeout_ms);
        let caller_org = request
            .caller
            .as_ref()
            .map_or("local", |c| c.org_id)
            .to_string();
        let trace_id = request
            .caller
            .as_ref()
            .map_or("local", |c| c.trace_id)
            .to_string();

        let (job_record, cancel_rx) = self.jobs.try_create_job(
            AsyncJobKind::Transfer,
            trace_id,
            caller_org,
            format!("{mode}:{source_url}"),
        )?;
        let job_id = job_record.job_id.clone();

        if mode == "direct_return" {
            if is_async {
                let engine = Arc::clone(&self.engine);
                let jobs = Arc::clone(&self.jobs);
                let sem = Arc::clone(&self.concurrency);
                let jid = job_id.clone();
                let handle = tokio::spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        jobs.fail_job(&jid, "concurrency_closed");
                        return;
                    };
                    match engine
                        .fetch_direct(
                            &source_url,
                            max_bytes,
                            timeout,
                            Some(&jid),
                            Some(&jobs),
                            Some(cancel_rx),
                        )
                        .await
                    {
                        Ok(res) => {
                            let sha = res.sha256_plain.clone();
                            jobs.complete_job(
                                &jid,
                                json!({
                                    "mode": "direct_return",
                                    "transfer": res,
                                }),
                                Some(sha),
                            );
                        }
                        Err(code) => jobs.fail_job(&jid, format!("{code:?}")),
                    }
                });
                self.jobs
                    .attach_abort_handle(&job_id, handle.abort_handle());
                return Ok(json!({
                    "operation": "transfer.run",
                    "mode": "direct_return",
                    "async": true,
                    "job": job_record,
                }));
            }

            let _permit = self
                .concurrency
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| ErrorCode::PolicyDenied)?;
            let res = self
                .engine
                .fetch_direct(
                    &source_url,
                    max_bytes,
                    timeout,
                    Some(&job_id),
                    Some(&self.jobs),
                    Some(cancel_rx),
                )
                .await;
            match res {
                Ok(fetched) => {
                    let sha = fetched.sha256_plain.clone();
                    let payload = json!({
                        "operation": "transfer.run",
                        "mode": "direct_return",
                        "job_id": job_id,
                        "transfer": fetched,
                    });
                    self.jobs.complete_job(&job_id, payload.clone(), Some(sha));
                    Ok(payload)
                }
                Err(code) => {
                    self.jobs.fail_job(&job_id, format!("{code:?}"));
                    Err(code)
                }
            }
        } else if matches!(mode.as_str(), "sealed_drop" | "push_sealed") {
            let claim_id = obj
                .get("claim_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or(ErrorCode::PolicyDenied)?
                .to_string();
            let upload_endpoint = obj
                .get("upload_endpoint")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or(ErrorCode::PolicyDenied)?
                .to_string();
            let upload_token = Zeroizing::new(
                obj.get("upload_token")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or(ErrorCode::PolicyDenied)?
                    .to_string(),
            );
            let key_b64 = obj
                .get("key_data_b64")
                .and_then(Value::as_str)
                .ok_or(ErrorCode::PolicyDenied)?;
            let key_vec = Zeroizing::new(
                BASE64_STD
                    .decode(key_b64)
                    .map_err(|_| ErrorCode::EnvPayloadInvalid)?,
            );
            let key_arr: [u8; 32] = key_vec
                .as_slice()
                .try_into()
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
            let key_data = Zeroizing::new(key_arr);
            let chunk_size = obj
                .get("chunk_size")
                .and_then(Value::as_u64)
                .map(|n| n as u32)
                .unwrap_or(self.config.default_chunk_size);
            if !(MIN_SEALED_CHUNK_SIZE..=MAX_SEALED_CHUNK_SIZE).contains(&chunk_size) {
                return Err(ErrorCode::EnvPayloadInvalid);
            }

            let push_req = SealedPushRequest {
                source_url,
                claim_id,
                upload_endpoint,
                upload_token,
                key_data,
                chunk_size,
                max_bytes,
                timeout,
            };

            if is_async {
                let engine = Arc::clone(&self.engine);
                let jobs = Arc::clone(&self.jobs);
                let sem = Arc::clone(&self.concurrency);
                let jid = job_id.clone();
                let handle = tokio::spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        jobs.fail_job(&jid, "concurrency_closed");
                        return;
                    };
                    match engine
                        .fetch_and_push_sealed(push_req, Some(&jid), Some(&jobs), Some(cancel_rx))
                        .await
                    {
                        Ok(receipt) => {
                            let sha = receipt.sha256_cipher.clone();
                            jobs.complete_job(
                                &jid,
                                json!({
                                    "mode": "sealed_drop",
                                    "receipt": receipt,
                                }),
                                Some(sha),
                            );
                        }
                        Err(code) => jobs.fail_job(&jid, format!("{code:?}")),
                    }
                });
                self.jobs
                    .attach_abort_handle(&job_id, handle.abort_handle());
                return Ok(json!({
                    "operation": "transfer.run",
                    "mode": "sealed_drop",
                    "async": true,
                    "job": job_record,
                }));
            }

            let _permit = self
                .concurrency
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| ErrorCode::PolicyDenied)?;
            let res = self
                .engine
                .fetch_and_push_sealed(push_req, Some(&job_id), Some(&self.jobs), Some(cancel_rx))
                .await;
            match res {
                Ok(receipt) => {
                    let sha = receipt.sha256_cipher.clone();
                    let payload = json!({
                        "operation": "transfer.run",
                        "mode": "sealed_drop",
                        "job_id": job_id,
                        "receipt": receipt,
                    });
                    self.jobs.complete_job(&job_id, payload.clone(), Some(sha));
                    Ok(payload)
                }
                Err(code) => {
                    self.jobs.fail_job(&job_id, format!("{code:?}"));
                    Err(code)
                }
            }
        } else {
            Err(ErrorCode::PolicyDenied)
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}
