use crate::l0::{L0Error, L0Result};
use crate::recovery::OnlineRevocationOracle;
use a2a_protocol::{ErrorCode, RevocationProof, RevocationSubjectType};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::{Host, Url};

pub const DEFAULT_ORACLE_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_ORACLE_CACHE_TTL: Duration = Duration::from_secs(5);
pub const DEFAULT_ORACLE_CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const DEFAULT_ORACLE_CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct OracleClientConfig {
    pub allow_insecure_loopback: bool,
    pub timeout: Duration,
    pub cache_ttl: Duration,
    pub circuit_breaker_threshold: u32,
    pub circuit_breaker_cooldown: Duration,
}

impl Default for OracleClientConfig {
    fn default() -> Self {
        Self {
            allow_insecure_loopback: false,
            timeout: DEFAULT_ORACLE_TIMEOUT,
            cache_ttl: DEFAULT_ORACLE_CACHE_TTL,
            circuit_breaker_threshold: DEFAULT_ORACLE_CIRCUIT_BREAKER_THRESHOLD,
            circuit_breaker_cooldown: DEFAULT_ORACLE_CIRCUIT_BREAKER_COOLDOWN,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    issuer_org_id: String,
    subject_type: String,
    subject_id: String,
    challenge: String,
}

#[derive(Debug, Clone)]
struct CachedProof {
    proof: RevocationProof,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct OracleState {
    cache: BTreeMap<CacheKey, CachedProof>,
    pushed_epochs: BTreeMap<String, u64>,
    verified_epochs: BTreeMap<String, u64>,
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

impl OracleState {
    fn min_epoch(&self, issuer_org_id: &str) -> u64 {
        let pushed = self.pushed_epochs.get(issuer_org_id).copied().unwrap_or(0);
        let verified = self
            .verified_epochs
            .get(issuer_org_id)
            .copied()
            .unwrap_or(0);
        pushed.max(verified)
    }
}

struct Inner {
    endpoint: Url,
    network_id: String,
    config: OracleClientConfig,
    state: Mutex<OracleState>,
}

#[derive(Clone)]
pub struct HttpRevocationOracle {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for HttpRevocationOracle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRevocationOracle")
            .field("endpoint", &self.inner.endpoint.as_str())
            .field("network_id", &self.inner.network_id)
            .field(
                "allow_insecure_loopback",
                &self.inner.config.allow_insecure_loopback,
            )
            .finish_non_exhaustive()
    }
}

impl HttpRevocationOracle {
    pub fn new(
        endpoint: &str,
        network_id: impl Into<String>,
        allow_insecure_loopback: bool,
    ) -> L0Result<Self> {
        Self::with_config(
            endpoint,
            network_id,
            OracleClientConfig {
                allow_insecure_loopback,
                ..OracleClientConfig::default()
            },
        )
    }

    pub fn with_config(
        endpoint: &str,
        network_id: impl Into<String>,
        config: OracleClientConfig,
    ) -> L0Result<Self> {
        let url = validate_oracle_url(endpoint, config.allow_insecure_loopback)?;
        if config.timeout.is_zero()
            || config.circuit_breaker_threshold == 0
            || config.circuit_breaker_cooldown.is_zero()
        {
            return Err(L0Error::State(
                "revocation oracle timeout, circuit breaker threshold, and cooldown must be non-zero"
                    .into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                endpoint: url,
                network_id: network_id.into(),
                config,
                state: Mutex::new(OracleState::default()),
            }),
        })
    }

    pub fn endpoint(&self) -> &str {
        self.inner.endpoint.as_str()
    }

    /// Proactively invalidate cached proofs for an issuer after an out-of-band
    /// epoch push. A pushed epoch lower than the last observed epoch is
    /// rejected as a rollback.
    pub fn push_epoch(&self, issuer_org_id: &str, epoch: u64) -> Result<(), ErrorCode> {
        if epoch == 0 || issuer_org_id.is_empty() {
            return Err(ErrorCode::IdRevocationEpochConflict);
        }
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| ErrorCode::IdRevocationStateStale)?;
        if epoch < state.min_epoch(issuer_org_id) {
            return Err(ErrorCode::IdRevocationEpochConflict);
        }
        state.pushed_epochs.insert(issuer_org_id.into(), epoch);
        state
            .cache
            .retain(|key, _| key.issuer_org_id != issuer_org_id);
        Ok(())
    }

    pub fn invalidate_issuer(&self, issuer_org_id: &str) {
        if let Ok(mut state) = self.inner.state.lock() {
            state
                .cache
                .retain(|key, _| key.issuer_org_id != issuer_org_id);
        }
    }

    pub fn invalidate_subject(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
    ) {
        let type_key = subject_type_key(subject_type);
        if let Ok(mut state) = self.inner.state.lock() {
            state.cache.retain(|key, _| {
                key.issuer_org_id != issuer_org_id
                    || key.subject_id != subject_id
                    || key.subject_type != type_key
            });
        }
    }

    pub fn invalidate_all(&self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.cache.clear();
        }
    }
}

fn subject_type_key(subject_type: RevocationSubjectType) -> String {
    format!("{subject_type:?}")
}

fn validate_oracle_url(endpoint: &str, allow_insecure_loopback: bool) -> L0Result<Url> {
    let url = Url::parse(endpoint)
        .map_err(|error| L0Error::State(format!("invalid revocation oracle URL: {error}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(L0Error::State(
            "revocation oracle URL must not embed credentials".into(),
        ));
    }
    if url.fragment().is_some() {
        return Err(L0Error::State(
            "revocation oracle URL must not contain a fragment".into(),
        ));
    }
    if url.host().is_none() {
        return Err(L0Error::State(
            "revocation oracle URL requires a host".into(),
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_insecure_loopback && is_loopback_url(&url) => Ok(url),
        "http" => Err(L0Error::State(
            "revocation oracle must use https:// (plaintext http:// is allowed only for loopback IP literals with --allow-insecure-loopback)"
                .into(),
        )),
        other => Err(L0Error::State(format!(
            "unsupported revocation oracle URL scheme `{other}`; expected https://"
        ))),
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    }
}

#[derive(Serialize)]
struct OracleQuery<'a> {
    record_type: &'static str,
    network_id: &'a str,
    issuer_org_id: &'a str,
    subject_id: &'a str,
    subject_type: RevocationSubjectType,
    challenge: &'a str,
}

#[async_trait]
impl OnlineRevocationOracle for HttpRevocationOracle {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        if issuer_org_id.is_empty()
            || subject_id.is_empty()
            || challenge.is_empty()
            || challenge.trim().is_empty()
        {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let inner = Arc::clone(&self.inner);
        let issuer = issuer_org_id.to_string();
        let subject = subject_id.to_string();
        let challenge = challenge.to_string();
        let timeout = inner.config.timeout;
        let task = tokio::task::spawn_blocking(move || {
            inner.query_blocking(&issuer, &subject, subject_type, &challenge)
        });
        match tokio::time::timeout(timeout, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) | Err(_) => {
                self.inner.record_failure();
                Err(ErrorCode::IdRevocationStateStale)
            }
        }
    }

    fn record_verified_proof(&self, proof: &RevocationProof) {
        self.inner.record_verified_proof(proof);
    }

    fn record_verification_failure(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) {
        self.inner
            .record_verification_failure(issuer_org_id, subject_id, subject_type, challenge);
    }
}

impl Inner {
    fn query_blocking(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        let key = CacheKey {
            issuer_org_id: issuer_org_id.into(),
            subject_type: subject_type_key(subject_type),
            subject_id: subject_id.into(),
            challenge: challenge.into(),
        };
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| ErrorCode::IdRevocationStateStale)?;
            let now = Instant::now();
            if let Some(cached) = state.cache.get(&key) {
                if cached.expires_at > now {
                    return Ok(cached.proof.clone());
                }
                state.cache.remove(&key);
            }
            if let Some(open_until) = state.open_until {
                if now < open_until {
                    return Err(ErrorCode::IdRevocationStateStale);
                }
                state.open_until = None;
                state.consecutive_failures = 0;
            }
        }

        let query = OracleQuery {
            record_type: "RevocationQuery",
            network_id: &self.network_id,
            issuer_org_id,
            subject_id,
            subject_type,
            challenge,
        };
        let body = serde_json::to_vec(&query).map_err(|_| ErrorCode::IdRevocationStateStale)?;
        let response = post_json(&self.endpoint, &body, self.config.timeout);
        let proof = match response.and_then(|bytes| {
            parse_proof(&bytes).map_err(|_| "invalid oracle proof JSON".to_string())
        }) {
            Ok(proof) => proof,
            Err(_) => {
                self.record_failure();
                return Err(ErrorCode::IdRevocationStateStale);
            }
        };
        // Bind all proof fields to the exact request before touching any state.
        if proof.revocation_epoch == 0
            || proof.network_id != self.network_id
            || proof.issuer_org_id != issuer_org_id
            || proof.subject_id != subject_id
            || proof.subject_type != subject_type
            || proof.nonce != challenge
        {
            self.record_failure();
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| ErrorCode::IdRevocationStateStale)?;
        if proof.revocation_epoch < state.min_epoch(issuer_org_id) {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        Ok(proof)
    }

    fn record_verified_proof(&self, proof: &RevocationProof) {
        if proof.revocation_epoch == 0 || proof.network_id != self.network_id {
            return;
        }
        let now = Instant::now();
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if proof.revocation_epoch < state.min_epoch(&proof.issuer_org_id) {
            return;
        }
        state.consecutive_failures = 0;
        state.open_until = None;
        let current_verified = state
            .verified_epochs
            .get(&proof.issuer_org_id)
            .copied()
            .unwrap_or(0);
        if proof.revocation_epoch > current_verified {
            state
                .verified_epochs
                .insert(proof.issuer_org_id.clone(), proof.revocation_epoch);
            state
                .cache
                .retain(|key, _| key.issuer_org_id != proof.issuer_org_id);
        }
        let ttl = self.config.cache_ttl;
        if !ttl.is_zero() {
            if state.cache.len() >= 4096 {
                state.cache.retain(|_, cached| cached.expires_at > now);
                if state.cache.len() >= 4096 {
                    if let Some(first) = state.cache.keys().next().cloned() {
                        state.cache.remove(&first);
                    }
                }
            }
            let key = CacheKey {
                issuer_org_id: proof.issuer_org_id.clone(),
                subject_type: subject_type_key(proof.subject_type),
                subject_id: proof.subject_id.clone(),
                challenge: proof.nonce.clone(),
            };
            state.cache.insert(
                key,
                CachedProof {
                    proof: proof.clone(),
                    expires_at: now + ttl,
                },
            );
        }
    }

    fn record_verification_failure(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) {
        if let Ok(mut state) = self.state.lock() {
            let key = CacheKey {
                issuer_org_id: issuer_org_id.into(),
                subject_type: subject_type_key(subject_type),
                subject_id: subject_id.into(),
                challenge: challenge.into(),
            };
            state.cache.remove(&key);
        }
        self.record_failure();
    }

    fn record_failure(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            if state.consecutive_failures >= self.config.circuit_breaker_threshold {
                state.open_until = Some(Instant::now() + self.config.circuit_breaker_cooldown);
            }
        }
    }
}

fn parse_proof(bytes: &[u8]) -> Result<RevocationProof, ()> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| ())?;
    let proof_value = value.get("proof").cloned().unwrap_or(value);
    serde_json::from_value(proof_value).map_err(|_| ())
}

fn post_json(endpoint: &Url, body: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let https = endpoint.scheme() == "https";
    let default_port = if https { 443 } else { 80 };
    let port = endpoint.port().unwrap_or(default_port);
    let (addresses, host_for_header, server_name) = match endpoint.host() {
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = (domain, port)
                .to_socket_addrs()
                .map_err(|error| format!("oracle DNS resolution failed: {error}"))?
                .collect();
            let header = if endpoint.port().is_some() && port != default_port {
                format!("{domain}:{port}")
            } else {
                domain.to_string()
            };
            let sni = ServerName::try_from(domain.to_string())
                .map_err(|_| "invalid oracle TLS server name".to_string())?;
            (addrs, header, sni)
        }
        Some(Host::Ipv4(ip)) => {
            let header = if endpoint.port().is_some() && port != default_port {
                format!("{ip}:{port}")
            } else {
                ip.to_string()
            };
            (
                vec![SocketAddr::from((ip, port))],
                header,
                ServerName::IpAddress(IpAddr::V4(ip).into()),
            )
        }
        Some(Host::Ipv6(ip)) => {
            let header = if endpoint.port().is_some() && port != default_port {
                format!("[{ip}]:{port}")
            } else {
                format!("[{ip}]")
            };
            (
                vec![SocketAddr::from((ip, port))],
                header,
                ServerName::IpAddress(IpAddr::V6(ip).into()),
            )
        }
        None => return Err("oracle URL missing host".into()),
    };
    if addresses.is_empty() {
        return Err("oracle resolved to no addresses".into());
    }
    let mut last_error = String::from("oracle connection failed");
    for address in addresses {
        let Some(remaining) = remaining_until(deadline) else {
            return Err("oracle request timed out".into());
        };
        let stream = match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => stream,
            Err(error) => {
                last_error = format!("oracle connect failed: {error}");
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(remaining));
        let _ = stream.set_write_timeout(Some(remaining));
        let _ = stream.set_nodelay(true);
        let path = match endpoint.query() {
            Some(query) => format!("{}?{query}", endpoint.path()),
            None => endpoint.path().to_string(),
        };
        let path = if path.is_empty() { "/".into() } else { path };
        let request = format!(
            "POST {path} HTTP/1.0\r\nHost: {host_for_header}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let result = if https {
            write_read_tls(
                stream,
                server_name.clone(),
                request.as_bytes(),
                body,
                deadline,
            )
        } else {
            let mut stream = stream;
            write_read_plain(&mut stream, request.as_bytes(), body, deadline)
        };
        match result {
            Ok(response) => return parse_http_response(&response),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
}

trait DeadlineRead: Read {
    fn set_io_timeout(&mut self, timeout: Duration);
}

impl DeadlineRead for TcpStream {
    fn set_io_timeout(&mut self, timeout: Duration) {
        let _ = self.set_read_timeout(Some(timeout));
        let _ = self.set_write_timeout(Some(timeout));
    }
}

impl DeadlineRead for StreamOwned<ClientConnection, TcpStream> {
    fn set_io_timeout(&mut self, timeout: Duration) {
        let _ = self.get_mut().set_read_timeout(Some(timeout));
        let _ = self.get_mut().set_write_timeout(Some(timeout));
    }
}

fn write_read_plain(
    stream: &mut TcpStream,
    headers: &[u8],
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let remaining =
        remaining_until(deadline).ok_or_else(|| "oracle request timed out".to_string())?;
    stream.set_io_timeout(remaining);
    stream
        .write_all(headers)
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|error| format!("oracle request write failed: {error}"))?;
    read_limited(stream, deadline)
}

#[allow(deprecated)]
fn write_read_tls(
    stream: TcpStream,
    server_name: ServerName<'static>,
    headers: &[u8],
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let remaining =
        remaining_until(deadline).ok_or_else(|| "oracle request timed out".to_string())?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| format!("oracle TLS setup failed: {error}"))?;
    let mut tls = StreamOwned::new(connection, stream);
    tls.set_io_timeout(remaining);
    tls.write_all(headers)
        .and_then(|_| tls.write_all(body))
        .and_then(|_| tls.flush())
        .map_err(|error| format!("oracle TLS write failed: {error}"))?;
    read_limited(&mut tls, deadline)
}

fn read_limited<R: DeadlineRead>(reader: &mut R, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let Some(remaining) = remaining_until(deadline) else {
            return Err("oracle response read timed out".into());
        };
        reader.set_io_timeout(remaining);
        let read = reader
            .read(&mut buffer)
            .map_err(|error| format!("oracle response read failed: {error}"))?;
        if read == 0 {
            break;
        }
        if output.len() + read > MAX_RESPONSE_BYTES {
            return Err("oracle response exceeds maximum size".into());
        }
        output.extend_from_slice(&buffer[..read]);
    }
    Ok(output)
}

fn parse_http_response(response: &[u8]) -> Result<Vec<u8>, String> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "oracle HTTP response missing header terminator".to_string())?;
    let header_text = std::str::from_utf8(&response[..split])
        .map_err(|_| "oracle HTTP response headers are not UTF-8".to_string())?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "oracle HTTP response missing status line".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    let status = status_parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || status != "200" {
        return Err(format!(
            "oracle returned non-200 HTTP status: {status_line}"
        ));
    }
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse()
                        .map_err(|_| "oracle returned invalid Content-Length".to_string())?,
                );
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        }
    }
    let body = &response[split + 4..];
    if is_chunked {
        return decode_chunked_body(body);
    }
    match content_length {
        Some(expected) if body.len() < expected => {
            Err("oracle HTTP response body is truncated".into())
        }
        Some(expected) if body.len() > expected => Ok(body[..expected].to_vec()),
        None if body.is_empty() => Err("oracle HTTP response body is empty".into()),
        _ => Ok(body.to_vec()),
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut cursor = 0usize;
    let mut decoded = Vec::new();
    loop {
        let rest = &raw[cursor..];
        let line_end = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "oracle chunked response missing size terminator".to_string())?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| "oracle chunked size is not UTF-8".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "oracle chunked size is invalid hex".to_string())?;
        cursor += line_end + 2;
        if size == 0 {
            break;
        }
        if decoded.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err("oracle response exceeds maximum size".into());
        }
        if raw.len().saturating_sub(cursor) < size + 2 {
            return Err("oracle chunked response body is truncated".into());
        }
        decoded.extend_from_slice(&raw[cursor..cursor + size]);
        if &raw[cursor + size..cursor + size + 2] != b"\r\n" {
            return Err("oracle chunked response missing chunk terminator".into());
        }
        cursor += size + 2;
    }
    if decoded.is_empty() {
        return Err("oracle HTTP response body is empty".into());
    }
    Ok(decoded)
}
