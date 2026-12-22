//! Reference HTTP revocation oracle for local demos, integration tests and
//! cross-host trials. It signs real Ed25519 `RevocationProof` records with the
//! issuer organization key and keeps revocation state in memory.
//!
//! This server intentionally mirrors the client's fail-closed verification
//! rules: proofs bind `network_id`, `issuer_org_id`, `subject_id`,
//! `subject_type` and the caller's `challenge` nonce, and `revocation_epoch`
//! only moves forward.

use crate::l0::{
    empty_signature, hex_decode, load_config, load_stored_keys, sign_excluding, DEFAULT_NETWORK_ID,
};
use crate::L0Result;
use a2a_protocol::{RevocationProof, RevocationSubjectType, SubjectStatus};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct OracleIssuer {
    org_id: String,
    key_id: String,
    network_id: Option<String>,
    signing_key: SigningKey,
}

impl OracleIssuer {
    pub fn from_seed(org_id: impl Into<String>, key_id: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            org_id: org_id.into(),
            key_id: key_id.into(),
            network_id: None,
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_state_dir(dir: &Path) -> L0Result<Self> {
        let config = load_config(dir)?;
        let keys = load_stored_keys(dir)?;
        Ok(Self {
            org_id: config.org_id,
            key_id: config.org_key_id,
            network_id: Some(config.network_id),
            signing_key: keys.org_key(),
        })
    }

    pub fn from_key_material(
        org_id: impl Into<String>,
        key_id: impl Into<String>,
        encoded: &str,
    ) -> L0Result<Self> {
        let trimmed = encoded.trim();
        let material = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            trimmed.to_string()
        } else {
            std::fs::read_to_string(trimmed).map_err(|error| {
                crate::L0Error::State(format!("failed to read issuer key `{trimmed}`: {error}"))
            })?
        };
        let cleaned = material.trim().trim_start_matches("0x");
        let bytes = hex_decode(cleaned)?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| {
            crate::L0Error::State("issuer signing key must be exactly 32 bytes of hex".into())
        })?;
        Ok(Self::from_seed(org_id, key_id, seed))
    }

    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

pub struct ReferenceOracleConfig {
    pub listen: String,
    /// Explicit network id; when omitted it is derived from state-dir issuers
    /// (or defaults to `a2a-l0-local` for seed-only test issuers).
    pub network_id: Option<String>,
    pub issuers: Vec<OracleIssuer>,
    pub proof_ttl_seconds: u64,
    pub admin_token: Option<String>,
}

#[derive(Clone)]
pub struct ReferenceOracle {
    inner: Arc<OracleInner>,
}

struct OracleInner {
    network_id: String,
    proof_ttl_seconds: u64,
    admin_token: Option<String>,
    issuers: BTreeMap<String, OracleIssuer>,
    state: Mutex<OracleState>,
}

#[derive(Default)]
struct OracleState {
    epochs: BTreeMap<String, u64>,
    subjects: BTreeMap<String, BTreeMap<String, BTreeMap<String, SubjectStatus>>>,
}

impl OracleState {
    fn epoch(&self, issuer: &str) -> u64 {
        self.epochs.get(issuer).copied().unwrap_or(1)
    }

    fn status(
        &self,
        issuer: &str,
        subject_type: RevocationSubjectType,
        subject_id: &str,
    ) -> SubjectStatus {
        self.subjects
            .get(issuer)
            .and_then(|types| types.get(subject_type_key(subject_type)))
            .and_then(|subjects| subjects.get(subject_id))
            .copied()
            .unwrap_or(SubjectStatus::Active)
    }
}

impl ReferenceOracle {
    pub fn new(config: ReferenceOracleConfig) -> L0Result<Self> {
        if config.issuers.is_empty() {
            return Err(crate::L0Error::State(
                "reference oracle requires at least one issuer (--issuer org=state-dir or --issuer-key org=hex-or-file)"
                    .into(),
            ));
        }
        if config.proof_ttl_seconds == 0 || config.proof_ttl_seconds > 86_400 {
            return Err(crate::L0Error::State(
                "reference oracle proof TTL must be between 1 and 86400 seconds".into(),
            ));
        }
        if let Some(token) = &config.admin_token {
            if token.is_empty() {
                return Err(crate::L0Error::State(
                    "reference oracle admin token must not be empty".into(),
                ));
            }
        }
        let mut derived_network: Option<String> = None;
        for issuer in &config.issuers {
            if let Some(network_id) = &issuer.network_id {
                if network_id.trim().is_empty() {
                    return Err(crate::L0Error::State(
                        "issuer state directory has an empty network_id".into(),
                    ));
                }
                if let Some(existing) = &derived_network {
                    if existing != network_id {
                        return Err(crate::L0Error::State(
                            "oracle issuers belong to different networks".into(),
                        ));
                    }
                } else {
                    derived_network = Some(network_id.clone());
                }
            }
        }
        let network_id = match config.network_id {
            Some(explicit) => {
                if explicit.trim().is_empty() {
                    return Err(crate::L0Error::State(
                        "reference oracle network_id must not be empty".into(),
                    ));
                }
                if let Some(derived) = &derived_network {
                    if derived != &explicit {
                        return Err(crate::L0Error::State(format!(
                            "explicit network_id `{explicit}` does not match issuer state network `{derived}`"
                        )));
                    }
                }
                explicit
            }
            None => derived_network.unwrap_or_else(|| DEFAULT_NETWORK_ID.to_string()),
        };
        let mut issuers = BTreeMap::new();
        for issuer in config.issuers {
            if issuer.org_id.trim().is_empty() || issuer.key_id.trim().is_empty() {
                return Err(crate::L0Error::State(
                    "reference oracle issuer org_id and key_id must not be empty".into(),
                ));
            }
            if issuers.insert(issuer.org_id.clone(), issuer).is_some() {
                return Err(crate::L0Error::State(
                    "reference oracle received duplicate issuer organization".into(),
                ));
            }
        }
        Ok(Self {
            inner: Arc::new(OracleInner {
                network_id,
                proof_ttl_seconds: config.proof_ttl_seconds,
                admin_token: config.admin_token,
                issuers,
                state: Mutex::new(OracleState::default()),
            }),
        })
    }

    pub fn network_id(&self) -> &str {
        &self.inner.network_id
    }

    pub fn issuer_orgs(&self) -> impl Iterator<Item = &str> {
        self.inner.issuers.keys().map(String::as_str)
    }

    pub async fn bind(self, listen: &str) -> L0Result<BoundReferenceOracle> {
        let listener = TcpListener::bind(listen).await.map_err(|error| {
            crate::L0Error::State(format!("failed to bind oracle on {listen}: {error}"))
        })?;
        let addr = listener.local_addr().map_err(|error| {
            crate::L0Error::State(format!("failed to read oracle address: {error}"))
        })?;
        Ok(BoundReferenceOracle {
            listener,
            addr,
            oracle: self,
        })
    }
}

pub struct BoundReferenceOracle {
    listener: TcpListener,
    addr: SocketAddr,
    oracle: ReferenceOracle,
}

impl BoundReferenceOracle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn query_url(&self) -> String {
        format!("http://{}/revocation/query", self.addr)
    }

    pub async fn run(self) -> L0Result<()> {
        loop {
            let (stream, _) =
                self.listener.accept().await.map_err(|error| {
                    crate::L0Error::State(format!("oracle accept failed: {error}"))
                })?;
            let oracle = self.oracle.clone();
            tokio::spawn(async move {
                let _ = handle_connection(stream, oracle).await;
            });
        }
    }
}

async fn handle_connection(mut stream: TcpStream, oracle: ReferenceOracle) -> std::io::Result<()> {
    let request = match tokio::time::timeout(CONNECTION_TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(request)) => request,
        Ok(Err(response)) => {
            write_response(&mut stream, response.0, &response.1).await?;
            return Ok(());
        }
        Err(_) => {
            write_response(&mut stream, 408, &error_body("request timeout")).await?;
            return Ok(());
        }
    };
    let (status, body) = route(&oracle, &request);
    write_response(&mut stream, status, &body).await
}

struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, Value)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err((431, error_body("request headers too large")));
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| (400, error_body("failed to read request")))?;
        if read == 0 {
            return Err((400, error_body("incomplete request")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let header_text = String::from_utf8(buffer[..header_end].to_vec())
        .map_err(|_| (400, error_body("request headers must be UTF-8")))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, error_body("missing request line")))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, error_body("missing method")))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, error_body("missing request target")))?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| (400, error_body("malformed header")))?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    let content_length = headers
        .get("content-length")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| (400, error_body("invalid Content-Length")))
        })
        .transpose()?
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err((413, error_body("request body too large")));
    }
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| (400, error_body("failed to read request body")))?;
        if read == 0 {
            return Err((400, error_body("incomplete request body")));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = buffer[body_start..body_start + content_length].to_vec();
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn route(oracle: &ReferenceOracle, request: &HttpRequest) -> (u16, Value) {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/healthz") => (200, json!({"status": "ok", "service": "a2a-node-oracle"})),
        ("POST", "/revocation/query") => query_proof(oracle, &request.body),
        ("POST", "/revocation/admin/revoke") => {
            if let Err(response) = authorize_admin(oracle, request) {
                return response;
            }
            admin_revoke(oracle, &request.body)
        }
        ("POST", "/revocation/admin/epoch") => {
            if let Err(response) = authorize_admin(oracle, request) {
                return response;
            }
            admin_epoch(oracle, &request.body)
        }
        ("GET", "/revocation/admin/state") => {
            if let Err(response) = authorize_admin(oracle, request) {
                return response;
            }
            admin_state(oracle)
        }
        ("GET", "/revocation/query")
        | ("GET", "/revocation/admin/revoke")
        | ("GET", "/revocation/admin/epoch")
        | ("POST", "/healthz")
        | ("POST", "/revocation/admin/state") => (405, error_body("method not allowed")),
        _ => (404, error_body("not found")),
    }
}

fn authorize_admin(oracle: &ReferenceOracle, request: &HttpRequest) -> Result<(), (u16, Value)> {
    let Some(expected) = oracle.inner.admin_token.as_deref() else {
        return Ok(());
    };
    let bearer = request
        .headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "));
    let header = request.headers.get("x-admin-token").map(String::as_str);
    if bearer.is_some_and(|value| constant_time_eq(value, expected))
        || header.is_some_and(|value| constant_time_eq(value, expected))
    {
        Ok(())
    } else {
        Err((401, error_body("admin authorization required")))
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryBody {
    record_type: String,
    network_id: String,
    issuer_org_id: String,
    subject_id: String,
    subject_type: RevocationSubjectType,
    challenge: String,
}

fn query_proof(oracle: &ReferenceOracle, body: &[u8]) -> (u16, Value) {
    let query: QueryBody = match serde_json::from_slice(body) {
        Ok(query) => query,
        Err(_) => return (400, error_body("invalid RevocationQuery JSON")),
    };
    if query.record_type != "RevocationQuery" {
        return (400, error_body("record_type must be RevocationQuery"));
    }
    if query.network_id != oracle.inner.network_id {
        return (400, error_body("network_id does not match this oracle"));
    }
    if query.subject_id.is_empty()
        || query.subject_id.len() > 256
        || query.challenge.is_empty()
        || query.challenge.trim().is_empty()
        || query.challenge.len() > 512
    {
        return (400, error_body("invalid subject_id or challenge"));
    }
    let Some(issuer) = oracle.inner.issuers.get(&query.issuer_org_id) else {
        return (404, error_body("unknown issuer organization"));
    };
    let now_dt = OffsetDateTime::now_utc();
    // Backdate `as_of` slightly so request latency cannot make a proof appear
    // not-yet-valid to a verifier that sampled its clock before the query.
    let now = match (now_dt - time::Duration::seconds(5)).format(&Rfc3339) {
        Ok(now) => now,
        Err(_) => return (500, error_body("failed to read clock")),
    };
    let expires_at = match (now_dt
        + time::Duration::seconds(i64::try_from(oracle.inner.proof_ttl_seconds).unwrap_or(60)))
    .format(&Rfc3339)
    {
        Ok(value) => value,
        Err(_) => return (500, error_body("failed to compute proof expiry")),
    };
    let (status, epoch) = {
        let Ok(state) = oracle.inner.state.lock() else {
            return (500, error_body("oracle state unavailable"));
        };
        (
            state.status(&query.issuer_org_id, query.subject_type, &query.subject_id),
            state.epoch(&query.issuer_org_id),
        )
    };
    let mut proof = RevocationProof {
        record_type: "RevocationProof".into(),
        proof_id: format!(
            "proof-{:016x}{:016x}",
            rand08::random::<u64>(),
            rand08::random::<u64>()
        ),
        network_id: oracle.inner.network_id.clone(),
        issuer_org_id: query.issuer_org_id,
        subject_type: query.subject_type,
        subject_id: query.subject_id,
        status,
        revocation_epoch: epoch,
        as_of: now,
        expires_at,
        nonce: query.challenge,
        signature: empty_signature(&issuer.key_id),
    };
    match sign_excluding(&proof, &["signature"], &issuer.signing_key, &issuer.key_id) {
        Ok(signature) => proof.signature = signature,
        Err(_) => return (500, error_body("failed to sign proof")),
    }
    (
        200,
        serde_json::to_value(proof).unwrap_or_else(|_| error_body("proof encoding failed")),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    issuer_org_id: String,
    subject_type: RevocationSubjectType,
    subject_id: String,
    status: Option<SubjectStatus>,
    revoked: Option<bool>,
}

fn admin_revoke(oracle: &ReferenceOracle, body: &[u8]) -> (u16, Value) {
    let request: RevokeBody = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => return (400, error_body("invalid revoke request JSON")),
    };
    if request.subject_id.is_empty() || request.subject_id.len() > 256 {
        return (400, error_body("invalid subject_id"));
    }
    if request.status.is_some() == request.revoked.is_some() {
        return (
            400,
            error_body("provide exactly one of `status` or `revoked`"),
        );
    }
    let status = match (request.status, request.revoked) {
        (Some(status), None) => status,
        (None, Some(true)) => SubjectStatus::Revoked,
        (None, Some(false)) => SubjectStatus::Active,
        _ => unreachable!(),
    };
    if !oracle.inner.issuers.contains_key(&request.issuer_org_id) {
        return (404, error_body("unknown issuer organization"));
    }
    let Ok(mut state) = oracle.inner.state.lock() else {
        return (500, error_body("oracle state unavailable"));
    };
    let current = state.status(
        &request.issuer_org_id,
        request.subject_type,
        &request.subject_id,
    );
    if current != status {
        state
            .subjects
            .entry(request.issuer_org_id.clone())
            .or_default()
            .entry(subject_type_key(request.subject_type).to_string())
            .or_default()
            .insert(request.subject_id.clone(), status);
    }
    let epoch = state.epoch(&request.issuer_org_id);
    (
        200,
        json!({
            "issuer_org_id": request.issuer_org_id,
            "subject_type": request.subject_type,
            "subject_id": request.subject_id,
            "status": status,
            "revocation_epoch": epoch,
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochBody {
    issuer_org_id: String,
    epoch: Option<u64>,
    advance: Option<u64>,
}

fn admin_epoch(oracle: &ReferenceOracle, body: &[u8]) -> (u16, Value) {
    let request: EpochBody = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(_) => return (400, error_body("invalid epoch request JSON")),
    };
    if request.epoch.is_some() && request.advance.is_some() {
        return (
            400,
            error_body("provide at most one of `epoch` or `advance`"),
        );
    }
    if !oracle.inner.issuers.contains_key(&request.issuer_org_id) {
        return (404, error_body("unknown issuer organization"));
    }
    let Ok(mut state) = oracle.inner.state.lock() else {
        return (500, error_body("oracle state unavailable"));
    };
    let current = state.epoch(&request.issuer_org_id);
    let next = if let Some(epoch) = request.epoch {
        if epoch <= current {
            return (
                409,
                error_body("epoch must advance beyond the current value"),
            );
        }
        epoch
    } else {
        let advance = request.advance.unwrap_or(1);
        if advance == 0 {
            return (400, error_body("advance must be positive"));
        }
        match current.checked_add(advance) {
            Some(next) => next,
            None => return (409, error_body("epoch overflow")),
        }
    };
    state.epochs.insert(request.issuer_org_id.clone(), next);
    (
        200,
        json!({"issuer_org_id": request.issuer_org_id, "revocation_epoch": next}),
    )
}

fn admin_state(oracle: &ReferenceOracle) -> (u16, Value) {
    let Ok(state) = oracle.inner.state.lock() else {
        return (500, error_body("oracle state unavailable"));
    };
    let issuers: Vec<Value> = oracle
        .inner
        .issuers
        .keys()
        .map(|org| {
            let subjects: Vec<Value> = state
                .subjects
                .get(org)
                .into_iter()
                .flat_map(|types| types.iter())
                .flat_map(|(subject_type, subjects)| {
                    subjects.iter().map(move |(subject_id, status)| {
                        json!({
                            "subject_type": subject_type,
                            "subject_id": subject_id,
                            "status": status,
                        })
                    })
                })
                .collect();
            json!({
                "issuer_org_id": org,
                "revocation_epoch": state.epoch(org),
                "subjects": subjects,
            })
        })
        .collect();
    (
        200,
        json!({"network_id": oracle.inner.network_id, "issuers": issuers}),
    )
}

fn subject_type_key(subject_type: RevocationSubjectType) -> &'static str {
    match subject_type {
        RevocationSubjectType::Principal => "principal",
        RevocationSubjectType::Harness => "harness",
        RevocationSubjectType::Instance => "instance",
        RevocationSubjectType::Key => "key",
        RevocationSubjectType::Capability => "capability",
        RevocationSubjectType::Task => "task",
        RevocationSubjectType::Organization => "organization",
    }
}

fn error_body(message: &str) -> Value {
    json!({"error": message})
}

async fn write_response(stream: &mut TcpStream, status: u16, body: &Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l0::hex_encode;
    use crate::recovery::OnlineRevocationOracle;
    use crate::HttpRevocationOracle;
    use a2a_identity_policy::{verify_revocation_proof, Keyring};

    #[tokio::test]
    async fn explicit_seed_issuer_signs_verifiable_bound_proofs() {
        let seed = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let issuer =
            OracleIssuer::from_key_material("org-x", "org-x-root", &hex_encode(&seed)).unwrap();
        let oracle = ReferenceOracle::new(ReferenceOracleConfig {
            listen: "127.0.0.1:0".into(),
            network_id: None,
            issuers: vec![issuer],
            proof_ttl_seconds: 60,
            admin_token: None,
        })
        .unwrap();
        let bound = oracle.bind("127.0.0.1:0").await.unwrap();
        let url = bound.query_url();
        let task = tokio::spawn(bound.run());
        let client = HttpRevocationOracle::new(&url, "a2a-l0-local", true).unwrap();
        let proof = client
            .query_revocation_proof(
                "org-x",
                "principal-1",
                RevocationSubjectType::Principal,
                "challenge-1",
            )
            .await
            .unwrap();
        assert_eq!(proof.issuer_org_id, "org-x");
        assert_eq!(proof.subject_id, "principal-1");
        assert_eq!(proof.subject_type, RevocationSubjectType::Principal);
        assert_eq!(proof.nonce, "challenge-1");
        assert_eq!(proof.status, SubjectStatus::Active);
        assert_eq!(proof.revocation_epoch, 1);
        assert_eq!(proof.signature.key_id, "org-x-root");
        let mut keyring = Keyring::default();
        keyring.insert_org_key("org-x", "org-x-root", signing_key.verifying_key());
        let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap();
        verify_revocation_proof(
            &proof,
            "a2a-l0-local",
            &now,
            "challenge-1",
            "principal-1",
            RevocationSubjectType::Principal,
            &keyring,
        )
        .unwrap();
        task.abort();
    }
}
