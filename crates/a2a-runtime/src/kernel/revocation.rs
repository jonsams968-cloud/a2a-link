use crate::kernel::recovery::OnlineRevocationOracle;
use crate::support::{validate_identifier, L0Error, L0Result};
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
const MIN_SPLIT_TIMEOUT_FOR_RETRY: Duration = Duration::from_millis(80);
const MIN_RETRY_REMAINING_BUDGET: Duration = Duration::from_millis(25);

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

/// Routes online revocation queries to per-organization [`HttpRevocationOracle`]
/// instances, with an optional default fallback oracle for unmapped issuers.
///
/// Each configured URL is independently validated by [`HttpRevocationOracle`]
/// (enforcing `https://`, or loopback IP literals only when
/// `allow_insecure_loopback` is true). Unmapped organizations fail closed when
/// no default oracle is configured.
#[derive(Debug, Clone)]
pub struct RevocationOracleRouter {
    default: Option<HttpRevocationOracle>,
    routes: BTreeMap<String, HttpRevocationOracle>,
    inband_caller_proof_enabled: bool,
}

impl RevocationOracleRouter {
    pub fn single(oracle: HttpRevocationOracle) -> Self {
        Self {
            default: Some(oracle),
            routes: BTreeMap::new(),
            inband_caller_proof_enabled: false,
        }
    }

    pub fn from_parts(
        default: Option<HttpRevocationOracle>,
        routes: BTreeMap<String, HttpRevocationOracle>,
    ) -> L0Result<Self> {
        for org_id in routes.keys() {
            validate_identifier("org", org_id)?;
        }
        if default.is_none() && routes.is_empty() {
            return Err(L0Error::State(
                "online revocation oracle is required (pass --revocation-oracle <https-url> or <org>=<https-url>)".into(),
            ));
        }
        Ok(Self {
            default,
            routes,
            inband_caller_proof_enabled: false,
        })
    }

    /// Parse one or more `--revocation-oracle` specifications (either `<url>`
    /// for the default oracle, `<org>=<url>`, or comma-separated combinations)
    /// and construct independently validated [`HttpRevocationOracle`] clients.
    pub fn from_specs<'a, I>(
        specs: I,
        network_id: impl Into<String>,
        config: OracleClientConfig,
    ) -> L0Result<Self>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let network_id = network_id.into();
        let mut default: Option<HttpRevocationOracle> = None;
        let mut routes: BTreeMap<String, HttpRevocationOracle> = BTreeMap::new();
        let mut saw_any = false;
        for raw in specs {
            saw_any = true;
            let trimmed_raw = raw.trim();
            if trimmed_raw.is_empty() {
                return Err(L0Error::State(
                    "revocation oracle specification must not be empty".into(),
                ));
            }
            for item in trimmed_raw.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    return Err(L0Error::State(
                        "revocation oracle list must not contain empty entries".into(),
                    ));
                }
                if let Some((org, url)) = split_org_oracle_mapping(item) {
                    let org = org.trim();
                    let url = url.trim();
                    validate_identifier("org", org)?;
                    if url.is_empty() {
                        return Err(L0Error::State(format!(
                            "revocation oracle URL for org `{org}` must not be empty"
                        )));
                    }
                    if routes.contains_key(org) {
                        return Err(L0Error::State(format!(
                            "duplicate revocation oracle route for org `{org}`"
                        )));
                    }
                    let oracle =
                        HttpRevocationOracle::with_config(url, network_id.clone(), config)?;
                    routes.insert(org.to_string(), oracle);
                } else {
                    if default.is_some() {
                        return Err(L0Error::State(
                            "duplicate default revocation oracle URL; pass at most one unmapped URL or map each org with <org>=<url>".into(),
                        ));
                    }
                    let oracle =
                        HttpRevocationOracle::with_config(item, network_id.clone(), config)?;
                    default = Some(oracle);
                }
            }
        }
        if !saw_any {
            return Err(L0Error::State(
                "online revocation oracle is required (pass --revocation-oracle <https-url> or <org>=<https-url>)".into(),
            ));
        }
        Self::from_parts(default, routes)
    }

    /// Resolve the oracle client responsible for `issuer_org_id`, failing
    /// closed when neither an org-specific mapping nor a default URL matches.
    pub fn resolve(&self, issuer_org_id: &str) -> L0Result<&HttpRevocationOracle> {
        self.routes
            .get(issuer_org_id)
            .or(self.default.as_ref())
            .ok_or_else(|| {
                L0Error::State(format!(
                    "no revocation oracle configured for org `{issuer_org_id}` and no default oracle URL set"
                ))
            })
    }

    pub fn has_route_for(&self, issuer_org_id: &str) -> bool {
        self.routes.contains_key(issuer_org_id) || self.default.is_some()
    }

    pub fn set_inband_caller_proof_enabled(&mut self, enabled: bool) {
        self.inband_caller_proof_enabled = enabled;
    }

    pub fn is_inband_caller_proof_enabled(&self) -> bool {
        self.inband_caller_proof_enabled
    }

    pub fn default_endpoint(&self) -> Option<&str> {
        self.default.as_ref().map(HttpRevocationOracle::endpoint)
    }

    pub fn routed_endpoints(&self) -> BTreeMap<&str, &str> {
        self.routes
            .iter()
            .map(|(org, oracle)| (org.as_str(), oracle.endpoint()))
            .collect()
    }

    /// Insert an org-specific oracle route without weakening existing routes.
    /// Rejects duplicate org routes so CLI-configured mappings are never
    /// silently overwritten.
    pub fn insert_route(&mut self, org_id: &str, oracle: HttpRevocationOracle) -> L0Result<()> {
        validate_identifier("org", org_id)?;
        if self.routes.contains_key(org_id) {
            return Err(L0Error::State(format!(
                "duplicate revocation oracle route for org `{org_id}`"
            )));
        }
        self.routes.insert(org_id.to_string(), oracle);
        Ok(())
    }

    pub fn push_epoch(&self, issuer_org_id: &str, epoch: u64) -> Result<(), ErrorCode> {
        let oracle = self
            .resolve(issuer_org_id)
            .map_err(|_| ErrorCode::IdRevocationStateStale)?;
        oracle.push_epoch(issuer_org_id, epoch)
    }

    pub fn invalidate_issuer(&self, issuer_org_id: &str) {
        if let Ok(oracle) = self.resolve(issuer_org_id) {
            oracle.invalidate_issuer(issuer_org_id);
        }
    }

    pub fn invalidate_subject(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
    ) {
        if let Ok(oracle) = self.resolve(issuer_org_id) {
            oracle.invalidate_subject(issuer_org_id, subject_id, subject_type);
        }
    }

    pub fn invalidate_all(&self) {
        if let Some(oracle) = &self.default {
            oracle.invalidate_all();
        }
        for oracle in self.routes.values() {
            oracle.invalidate_all();
        }
    }
}

fn split_org_oracle_mapping(item: &str) -> Option<(&str, &str)> {
    let eq = item.find('=')?;
    let scheme = item.find("://");
    if scheme.is_some_and(|pos| eq > pos) {
        None
    } else {
        Some((&item[..eq], &item[eq + 1..]))
    }
}

#[async_trait]
impl OnlineRevocationOracle for RevocationOracleRouter {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        let oracle = self
            .resolve(issuer_org_id)
            .map_err(|_| ErrorCode::IdRevocationStateStale)?;
        oracle
            .query_revocation_proof(issuer_org_id, subject_id, subject_type, challenge)
            .await
    }

    fn record_verified_proof(&self, proof: &RevocationProof) {
        if let Ok(oracle) = self.resolve(&proof.issuer_org_id) {
            oracle.record_verified_proof(proof);
        }
    }

    fn record_verification_failure(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) {
        if let Ok(oracle) = self.resolve(issuer_org_id) {
            oracle.record_verification_failure(issuer_org_id, subject_id, subject_type, challenge);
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
        let response = post_json_with_bounded_retry(&self.endpoint, &body, self.config.timeout);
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

struct PostJsonError {
    message: String,
    retryable: bool,
}

impl PostJsonError {
    fn fatal(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }

    fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }
}

fn is_transient_io_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::Interrupted
    )
}

/// Issue an HTTP(S) POST to the revocation oracle with at most 1 bounded fast
/// retry on transient connection/read timeout, strictly within `timeout`.
/// Non-200 responses, TLS validation failures, and malformed payloads fail
/// closed immediately without retrying.
fn post_json_with_bounded_retry(
    endpoint: &Url,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let total_deadline = Instant::now() + timeout;
    if timeout < MIN_SPLIT_TIMEOUT_FOR_RETRY {
        return post_json_until(endpoint, body, total_deadline).map_err(|err| err.message);
    }
    let attempt1_deadline = Instant::now() + timeout.mul_f64(0.6);
    match post_json_until(endpoint, body, attempt1_deadline) {
        Ok(bytes) => Ok(bytes),
        Err(first_err) if first_err.retryable => {
            let Some(remaining) = remaining_until(total_deadline) else {
                return Err(first_err.message);
            };
            if remaining < MIN_RETRY_REMAINING_BUDGET {
                return Err(first_err.message);
            }
            post_json_until(endpoint, body, total_deadline).map_err(|err| err.message)
        }
        Err(first_err) => Err(first_err.message),
    }
}

fn post_json_until(
    endpoint: &Url,
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, PostJsonError> {
    let https = endpoint.scheme() == "https";
    let default_port = if https { 443 } else { 80 };
    let port = endpoint.port().unwrap_or(default_port);
    let (addresses, host_for_header, server_name) = match endpoint.host() {
        Some(Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = (domain, port)
                .to_socket_addrs()
                .map_err(|error| {
                    PostJsonError::fatal(format!("oracle DNS resolution failed: {error}"))
                })?
                .collect();
            let header = if endpoint.port().is_some() && port != default_port {
                format!("{domain}:{port}")
            } else {
                domain.to_string()
            };
            let sni = ServerName::try_from(domain.to_string())
                .map_err(|_| PostJsonError::fatal("invalid oracle TLS server name"))?;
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
        None => return Err(PostJsonError::fatal("oracle URL missing host")),
    };
    if addresses.is_empty() {
        return Err(PostJsonError::fatal("oracle resolved to no addresses"));
    }
    let mut last_error = PostJsonError::transient("oracle connection failed");
    for address in addresses {
        let Some(remaining) = remaining_until(deadline) else {
            return Err(PostJsonError::transient("oracle request timed out"));
        };
        let stream = match TcpStream::connect_timeout(&address, remaining) {
            Ok(stream) => stream,
            Err(error) => {
                last_error = PostJsonError {
                    message: format!("oracle connect failed: {error}"),
                    retryable: is_transient_io_error(&error),
                };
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
            Ok(response) if response.is_empty() => {
                last_error =
                    PostJsonError::transient("oracle closed connection before sending response");
            }
            Ok(response) => return parse_http_response(&response).map_err(PostJsonError::fatal),
            Err(error) => {
                if !error.retryable {
                    return Err(error);
                }
                last_error = error;
            }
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
) -> Result<Vec<u8>, PostJsonError> {
    let remaining = remaining_until(deadline)
        .ok_or_else(|| PostJsonError::transient("oracle request timed out"))?;
    stream.set_io_timeout(remaining);
    let mut payload = Vec::with_capacity(headers.len() + body.len());
    payload.extend_from_slice(headers);
    payload.extend_from_slice(body);
    stream
        .write_all(&payload)
        .and_then(|_| stream.flush())
        .map_err(|error| PostJsonError {
            message: format!("oracle request write failed: {error}"),
            retryable: is_transient_io_error(&error),
        })?;
    read_limited(stream, deadline)
}

#[allow(deprecated)]
fn write_read_tls(
    stream: TcpStream,
    server_name: ServerName<'static>,
    headers: &[u8],
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, PostJsonError> {
    let remaining = remaining_until(deadline)
        .ok_or_else(|| PostJsonError::transient("oracle request timed out"))?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| PostJsonError::fatal(format!("oracle TLS setup failed: {error}")))?;
    let mut tls = StreamOwned::new(connection, stream);
    tls.set_io_timeout(remaining);
    let mut payload = Vec::with_capacity(headers.len() + body.len());
    payload.extend_from_slice(headers);
    payload.extend_from_slice(body);
    tls.write_all(&payload)
        .and_then(|_| tls.flush())
        .map_err(|error| PostJsonError {
            message: format!("oracle TLS write failed: {error}"),
            // TLS alert / cert / handshake errors must fail closed immediately;
            // only genuine socket timeouts / resets are transient.
            retryable: is_transient_io_error(&error) && error.get_ref().is_none(),
        })?;
    read_limited(&mut tls, deadline)
}

fn read_limited<R: DeadlineRead>(
    reader: &mut R,
    deadline: Instant,
) -> Result<Vec<u8>, PostJsonError> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let Some(remaining) = remaining_until(deadline) else {
            return Err(PostJsonError::transient("oracle response read timed out"));
        };
        reader.set_io_timeout(remaining);
        let read = reader.read(&mut buffer).map_err(|error| PostJsonError {
            message: format!("oracle response read failed: {error}"),
            retryable: is_transient_io_error(&error)
                && !matches!(error.kind(), std::io::ErrorKind::InvalidData),
        })?;
        if read == 0 {
            break;
        }
        if output.len() + read > MAX_RESPONSE_BYTES {
            return Err(PostJsonError::fatal("oracle response exceeds maximum size"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revocation_oracle_router_parses_routes_and_fails_closed() {
        let strict = OracleClientConfig::default();
        let loopback = OracleClientConfig {
            allow_insecure_loopback: true,
            ..OracleClientConfig::default()
        };

        // 1. Single default URL (including query string containing `=`).
        let single = RevocationOracleRouter::from_specs(
            ["https://oracle.example.com/revocation/query?v=1"],
            "a2a-net",
            strict,
        )
        .unwrap();
        assert_eq!(
            single.default_endpoint(),
            Some("https://oracle.example.com/revocation/query?v=1")
        );
        assert_eq!(
            single.resolve("org-any").unwrap().endpoint(),
            "https://oracle.example.com/revocation/query?v=1"
        );

        // 2. Repeated + comma-separated per-org mappings plus optional default.
        let routed = RevocationOracleRouter::from_specs(
            [
                "org-a=http://127.0.0.1:8081/revocation/query,org-b=https://oracle-b.example.com/revocation/query",
                "https://default.example.com/revocation/query",
            ],
            "a2a-net",
            loopback,
        )
        .unwrap();
        assert_eq!(
            routed.resolve("org-a").unwrap().endpoint(),
            "http://127.0.0.1:8081/revocation/query"
        );
        assert_eq!(
            routed.resolve("org-b").unwrap().endpoint(),
            "https://oracle-b.example.com/revocation/query"
        );
        assert_eq!(
            routed.resolve("org-other").unwrap().endpoint(),
            "https://default.example.com/revocation/query"
        );

        // 3. No matching org and no default -> fail closed with explicit error.
        let no_default = RevocationOracleRouter::from_specs(
            [
                "org-a=https://a.example.com/query",
                "org-b=https://b.example.com/query",
            ],
            "a2a-net",
            strict,
        )
        .unwrap();
        let err = no_default.resolve("org-missing").unwrap_err();
        assert!(
            err.to_string()
                .contains("no revocation oracle configured for org `org-missing`"),
            "unexpected error: {err}"
        );
        assert_eq!(
            no_default
                .query_revocation_proof(
                    "org-missing",
                    "org-missing",
                    RevocationSubjectType::Organization,
                    "c1",
                )
                .await
                .unwrap_err(),
            ErrorCode::IdRevocationStateStale
        );

        // 4. Reject invalid/duplicate org_ids, empty URLs, duplicate defaults, and insecure URLs.
        for bad in [
            vec![""],
            vec!["org-a=https://a.example.com/q,"],
            vec!["=https://a.example.com/q"],
            vec!["org a=https://a.example.com/q"],
            vec!["..=https://a.example.com/q"],
            vec!["org-a="],
            vec![
                "org-a=https://a.example.com/q",
                "org-a=https://b.example.com/q",
            ],
            vec!["https://a.example.com/q", "https://b.example.com/q"],
            vec!["org-a=http://example.com/q"],
        ] {
            assert!(
                RevocationOracleRouter::from_specs(bad.iter().copied(), "a2a-net", loopback)
                    .is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(RevocationOracleRouter::from_specs(
            ["org-a=http://127.0.0.1:8081/query"],
            "a2a-net",
            strict,
        )
        .is_err());
    }
}
