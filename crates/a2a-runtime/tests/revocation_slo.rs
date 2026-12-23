use a2a_crypto::sign_jcs;
use a2a_identity_policy::{signature_value, Keyring, RevocationChallenge};
use a2a_protocol::{
    Action, CapabilityGrant, DecimalString, EndpointRef, ErrorCode, ExecutionFence, IdentityChain,
    NormalizedConstraints, RateLimit, RevocationEpoch, RevocationEpochPair, RevocationProof,
    RevocationSubjectType, RiskClass, SideEffect, Signature, SubjectStatus,
};
use a2a_runtime::{
    HttpRevocationOracle, OnlineRevocationOracle, OracleClientConfig, PrecommitRevocationGuard,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const NETWORK: &str = "network-1";
const NOW: &str = "2026-12-11T10:00:00Z";
const ISSUED: &str = "2026-12-11T09:55:00Z";
const EXPIRES: &str = "2026-12-11T10:05:00Z";
const CHALLENGE: &str = "slo-challenge-0001";
const RTT: Duration = Duration::from_micros(200);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct TupleKey {
    org_id: &'static str,
    subject_type: RevocationSubjectType,
    subject_id: &'static str,
    epoch: u64,
}

impl TupleKey {
    fn new(
        org_id: &'static str,
        subject_type: RevocationSubjectType,
        subject_id: &'static str,
        epoch: u64,
    ) -> Self {
        Self {
            org_id,
            subject_type,
            subject_id,
            epoch,
        }
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign_excluding<T: Serialize>(record: &T, key: &SigningKey, key_id: &str) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    value.as_object_mut().unwrap().remove("signature");
    signature_value(key_id, sign_jcs(key, &value).unwrap())
}

struct TupleOracle {
    org_a: SigningKey,
    org_b: SigningKey,
    entries: Mutex<Vec<(TupleKey, SubjectStatus)>>,
    queries: AtomicUsize,
}

impl TupleOracle {
    fn new() -> Self {
        Self {
            org_a: key(1),
            org_b: key(2),
            entries: Mutex::new(Vec::new()),
            queries: AtomicUsize::new(0),
        }
    }

    fn set(&self, key: TupleKey, status: SubjectStatus) {
        self.entries
            .lock()
            .unwrap()
            .retain(|(existing, _)| *existing != key);
        self.entries.lock().unwrap().push((key, status));
    }
}

#[async_trait]
impl OnlineRevocationOracle for TupleOracle {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        if challenge.is_empty() {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        self.queries.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(RTT).await;
        let signing_key = if issuer_org_id == "org-a" {
            &self.org_a
        } else {
            &self.org_b
        };
        let status = self
            .entries
            .lock()
            .unwrap()
            .iter()
            .find(|(tuple, _)| {
                tuple.org_id == issuer_org_id
                    && tuple.subject_type == subject_type
                    && tuple.subject_id == subject_id
            })
            .map(|(_, status)| *status)
            .unwrap_or(SubjectStatus::Active);
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-{issuer_org_id}-{subject_type:?}-{subject_id}"),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status,
            revocation_epoch: 1,
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce: challenge.into(),
            signature: Signature {
                key_id: format!("{issuer_org_id}-root"),
                algorithm: "Ed25519".into(),
                value: String::new(),
            },
        };
        proof.signature = sign_excluding(&proof, signing_key, &format!("{issuer_org_id}-root"));
        Ok(proof)
    }
}

fn keyring() -> Keyring {
    let mut keyring = Keyring::default();
    keyring.insert_org_key("org-a", "org-a-root", key(1).verifying_key());
    keyring.insert_org_key("org-b", "org-b-root", key(2).verifying_key());
    keyring
}

fn grant() -> CapabilityGrant {
    let endpoint = EndpointRef {
        org_id: "org-b".into(),
        harness_id: "harness-b".into(),
        instance_id: "instance-b".into(),
    };
    CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: "a2a-protocol/v0.2.1".into(),
        capability_id: "cap-slp".into(),
        network_id: NETWORK.into(),
        constitution_hash: "sha256:constitution".into(),
        issuer: endpoint.clone(),
        audience: endpoint,
        subject: IdentityChain {
            org_id: "org-a".into(),
            principal_id: "human-a".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-a".into(),
            key_epoch: 1,
        },
        resource: "a2a://org-b/resource".into(),
        operation: Action::Commit,
        risk_class: RiskClass::C,
        side_effect: SideEffect::Compensatable,
        constraints: NormalizedConstraints {
            max_cost: DecimalString::new("1").unwrap(),
            currency: None,
            max_effect_count: 1,
            rate_limit: RateLimit {
                count: 1,
                window_seconds: 1,
            },
            data_scope: "resource".into(),
            regions: vec![],
            max_delegation_depth: 0,
        },
        task_id: "task-slo".into(),
        trace_budget_hash: "sha256:budget".into(),
        operation_digest: "sha256:digest".into(),
        approval_refs: vec![],
        dual_control_group_id: Some("dual".into()),
        revocation_epochs: RevocationEpochPair {
            caller_org: RevocationEpoch {
                org_id: "org-a".into(),
                epoch: 1,
            },
            resource_org: RevocationEpoch {
                org_id: "org-b".into(),
                epoch: 1,
            },
        },
        revocation_proofs: vec![],
        execution_fence: Some(ExecutionFence {
            resource_org_id: "org-b".into(),
            resource: "a2a://org-b/resource".into(),
            fencing_token: 1,
            fence_mode: a2a_protocol::FenceMode::NativeConditionalWrite,
        }),
        single_use: true,
        nonce: "nonce-slo".into(),
        not_before: ISSUED.into(),
        expires_at: EXPIRES.into(),
        parent_capability_id: None,
        issuer_signature: Signature {
            key_id: "org-b-root".into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    }
}

#[tokio::test]
async fn revocation_cache_isolates_full_four_tuple_and_challenge() {
    let oracle = TupleOracle::new();
    let principal = TupleKey::new("org-a", RevocationSubjectType::Principal, "human-a", 1);
    let org = TupleKey::new("org-b", RevocationSubjectType::Organization, "org-b", 1);
    let capability = TupleKey::new("org-b", RevocationSubjectType::Capability, "cap-slp", 1);
    oracle.set(principal, SubjectStatus::Active);
    oracle.set(org, SubjectStatus::Active);
    oracle.set(capability, SubjectStatus::Active);

    let keyring = keyring();
    let first_challenge = RevocationChallenge::new(CHALLENGE).unwrap();
    let second_challenge = RevocationChallenge::new("slo-challenge-0002").unwrap();
    let third_challenge = RevocationChallenge::new("slo-challenge-0003").unwrap();
    let mut guard = PrecommitRevocationGuard::default();
    guard
        .authorize(&grant(), &oracle, &first_challenge, NOW, &keyring)
        .await
        .unwrap();
    assert_eq!(oracle.queries.load(Ordering::Relaxed), 3);

    // Same subject_id under a different org/subject_type/epoch must not collide.
    oracle.set(
        TupleKey::new("org-a", RevocationSubjectType::Principal, "human-a", 2),
        SubjectStatus::Revoked,
    );
    oracle.set(
        TupleKey::new("org-b", RevocationSubjectType::Principal, "human-a", 1),
        SubjectStatus::Revoked,
    );
    oracle.set(
        TupleKey::new("org-a", RevocationSubjectType::Capability, "human-a", 1),
        SubjectStatus::Revoked,
    );
    guard
        .authorize(&grant(), &oracle, &second_challenge, NOW, &keyring)
        .await
        .unwrap();

    // Empty challenge cannot be constructed and therefore never queries.
    let before = oracle.queries.load(Ordering::Relaxed);
    assert_eq!(
        RevocationChallenge::new("").unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(oracle.queries.load(Ordering::Relaxed), before);

    // Revoking the capability itself must fail and must not consume the challenge.
    oracle.set(capability, SubjectStatus::Revoked);
    assert_eq!(
        guard
            .authorize(&grant(), &oracle, &third_challenge, NOW, &keyring)
            .await
            .unwrap_err(),
        ErrorCode::CapRevoked
    );
    oracle.set(capability, SubjectStatus::Active);
    guard
        .authorize(&grant(), &oracle, &third_challenge, NOW, &keyring)
        .await
        .unwrap();
}

struct FailingOracle {
    org_a: SigningKey,
    org_b: SigningKey,
    mode: FailureMode,
}

#[derive(Clone, Copy, Debug)]
enum FailureMode {
    Unreachable,
    Expired,
    BadSignature,
    WrongSubject,
    MissingSubject,
    OneSideOnly,
}

#[async_trait]
impl OnlineRevocationOracle for FailingOracle {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        if matches!(self.mode, FailureMode::Unreachable) {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        if matches!(self.mode, FailureMode::MissingSubject)
            && subject_type != RevocationSubjectType::Organization
        {
            return Err(ErrorCode::IdUnknownPrincipal);
        }
        let signing_key = if issuer_org_id == "org-a" {
            &self.org_a
        } else {
            &self.org_b
        };
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: "proof-fail".into(),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: if matches!(self.mode, FailureMode::WrongSubject) {
                "someone-else".into()
            } else {
                subject_id.into()
            },
            status: if matches!(self.mode, FailureMode::OneSideOnly) && issuer_org_id == "org-a" {
                SubjectStatus::Revoked
            } else {
                SubjectStatus::Active
            },
            revocation_epoch: 1,
            as_of: ISSUED.into(),
            expires_at: if matches!(self.mode, FailureMode::Expired) {
                ISSUED.into()
            } else {
                EXPIRES.into()
            },
            nonce: challenge.into(),
            signature: Signature {
                key_id: format!("{issuer_org_id}-root"),
                algorithm: "Ed25519".into(),
                value: String::new(),
            },
        };
        let mut sig = sign_excluding(&proof, signing_key, &format!("{issuer_org_id}-root"));
        if matches!(self.mode, FailureMode::BadSignature) {
            sig.value = "AAAA".into();
        }
        proof.signature = sig;
        Ok(proof)
    }
}

#[tokio::test]
async fn revocation_fail_closed_modes_never_authorize_or_consume_challenge() {
    let keyring = keyring();
    let cases = [
        FailureMode::Unreachable,
        FailureMode::Expired,
        FailureMode::BadSignature,
        FailureMode::WrongSubject,
        FailureMode::MissingSubject,
        FailureMode::OneSideOnly,
    ];
    let mut challenge_counter = 0u32;
    for mode in cases {
        let oracle = FailingOracle {
            org_a: key(1),
            org_b: key(2),
            mode,
        };
        let mut guard = PrecommitRevocationGuard::default();
        challenge_counter += 1;
        let challenge =
            RevocationChallenge::new(format!("fail-closed-{challenge_counter}")).unwrap();
        let error = guard
            .authorize(&grant(), &oracle, &challenge, NOW, &keyring)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                ErrorCode::IdRevocationStateStale
                    | ErrorCode::CapRevoked
                    | ErrorCode::IdSubjectRevoked
                    | ErrorCode::CapInvalidSignature
                    | ErrorCode::EnvInvalidSignature
                    | ErrorCode::IdUnknownPrincipal
                    | ErrorCode::CapSubjectMismatch
            ),
            "unexpected fail-closed error for {mode:?}: {error:?}"
        );
    }
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    let rank = (percent * sorted.len()).div_ceil(100);
    sorted[rank.saturating_sub(1)]
}

#[tokio::test]
async fn online_revocation_slo_baseline_is_machine_readable() {
    let oracle = TupleOracle::new();
    let keyring = keyring();
    let iterations = 200usize;
    let threshold_ms = 500.0f64;
    let mut samples = Vec::with_capacity(iterations);
    for index in 0..iterations {
        let mut guard = PrecommitRevocationGuard::default();
        let challenge = RevocationChallenge::new(format!("slo-bench-{index}")).unwrap();
        let started = Instant::now();
        guard
            .authorize(&grant(), &oracle, &challenge, NOW, &keyring)
            .await
            .unwrap();
        samples.push(started.elapsed());
    }
    samples.sort();
    let p50 = percentile(&samples, 50);
    let p95 = percentile(&samples, 95);
    let p99 = percentile(&samples, 99);
    let baseline = serde_json::json!({
        "test": "online_revocation_slo_baseline",
        "iterations": iterations,
        "queries_per_iteration": 3,
        "simulated_rtt_us": RTT.as_micros(),
        "p50_ms": p50.as_secs_f64() * 1000.0,
        "p95_ms": p95.as_secs_f64() * 1000.0,
        "p99_ms": p99.as_secs_f64() * 1000.0,
        "threshold_p99_ms": threshold_ms,
    });
    println!("SLO_BASELINE {}", baseline);
    assert!(
        p99.as_secs_f64() * 1000.0 <= threshold_ms,
        "p99 {} ms exceeded threshold {} ms",
        p99.as_secs_f64() * 1000.0,
        threshold_ms
    );
}

#[derive(Deserialize)]
struct HttpQuery {
    network_id: String,
    issuer_org_id: String,
    subject_id: String,
    subject_type: RevocationSubjectType,
    challenge: String,
}

struct HttpTestOracle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    count: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
    delay_ms: Arc<AtomicU64>,
    fail: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    bad_challenge: Arc<AtomicBool>,
    bad_subject: Arc<AtomicBool>,
    bad_signature: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl HttpTestOracle {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let count = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let fail = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(1));
        let bad_challenge = Arc::new(AtomicBool::new(false));
        let bad_subject = Arc::new(AtomicBool::new(false));
        let bad_signature = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_count = Arc::clone(&count);
        let thread_active = Arc::clone(&active);
        let thread_max_active = Arc::clone(&max_active);
        let thread_delay = Arc::clone(&delay_ms);
        let thread_fail = Arc::clone(&fail);
        let thread_epoch = Arc::clone(&epoch);
        let thread_bad_challenge = Arc::clone(&bad_challenge);
        let thread_bad_subject = Arc::clone(&bad_subject);
        let thread_bad_signature = Arc::clone(&bad_signature);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let count = Arc::clone(&thread_count);
                        let active = Arc::clone(&thread_active);
                        let max_active = Arc::clone(&thread_max_active);
                        let delay_ms = Arc::clone(&thread_delay);
                        let fail = Arc::clone(&thread_fail);
                        let epoch = Arc::clone(&thread_epoch);
                        let bad_challenge = Arc::clone(&thread_bad_challenge);
                        let bad_subject = Arc::clone(&thread_bad_subject);
                        let bad_signature = Arc::clone(&thread_bad_signature);
                        std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = handle_http_query(
                                &mut stream,
                                &count,
                                &active,
                                &max_active,
                                &delay_ms,
                                &fail,
                                &epoch,
                                &bad_challenge,
                                &bad_subject,
                                &bad_signature,
                            );
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            count,
            max_active,
            delay_ms,
            fail,
            epoch,
            bad_challenge,
            bad_subject,
            bad_signature,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/revocation/query", self.addr)
    }

    fn config(
        &self,
        timeout_ms: u64,
        ttl_ms: u64,
        threshold: u32,
        cooldown_ms: u64,
    ) -> OracleClientConfig {
        OracleClientConfig {
            allow_insecure_loopback: true,
            timeout: Duration::from_millis(timeout_ms),
            cache_ttl: Duration::from_millis(ttl_ms),
            circuit_breaker_threshold: threshold,
            circuit_breaker_cooldown: Duration::from_millis(cooldown_ms),
        }
    }
}

impl Drop for HttpTestOracle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http_query(
    stream: &mut TcpStream,
    count: &AtomicUsize,
    active: &AtomicUsize,
    max_active: &AtomicUsize,
    delay_ms: &AtomicU64,
    fail: &AtomicBool,
    epoch: &AtomicU64,
    bad_challenge: &AtomicBool,
    bad_subject: &AtomicBool,
    bad_signature: &AtomicBool,
) -> std::io::Result<()> {
    count.fetch_add(1, Ordering::SeqCst);
    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
    max_active.fetch_max(current, Ordering::SeqCst);
    let result = (|| -> std::io::Result<()> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 2048];
        let header_end = loop {
            if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break index;
            }
            if buffer.len() > 64 * 1024 {
                return Ok(());
            }
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let headers = String::from_utf8_lossy(&buffer[..header_end]).to_ascii_lowercase();
        let content_length = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buffer[header_end + 4..].to_vec();
        while body.len() < content_length {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                return Ok(());
            }
            body.extend_from_slice(&chunk[..read]);
        }
        let query: HttpQuery = serde_json::from_slice(&body[..content_length]).unwrap();
        let delay = delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        if fail.load(Ordering::SeqCst) {
            return write_http(stream, "503 Service Unavailable", b"oracle unavailable");
        }
        let signing_key = if bad_signature.load(Ordering::SeqCst) {
            key(9)
        } else if query.issuer_org_id == "org-a" {
            key(1)
        } else {
            key(2)
        };
        let key_id = format!("{}-root", query.issuer_org_id);
        let subject_id = if bad_subject.load(Ordering::SeqCst) {
            format!("{}-wrong", query.subject_id)
        } else {
            query.subject_id.clone()
        };
        let nonce = if bad_challenge.load(Ordering::SeqCst) {
            format!("{}-wrong", query.challenge)
        } else {
            query.challenge.clone()
        };
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!(
                "proof-{}-{:?}-{}",
                query.issuer_org_id, query.subject_type, query.subject_id
            ),
            network_id: query.network_id,
            issuer_org_id: query.issuer_org_id.clone(),
            subject_type: query.subject_type,
            subject_id,
            status: SubjectStatus::Active,
            revocation_epoch: epoch.load(Ordering::SeqCst),
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce,
            signature: Signature {
                key_id: key_id.clone(),
                algorithm: "Ed25519".into(),
                value: String::new(),
            },
        };
        proof.signature = sign_excluding(&proof, &signing_key, &key_id);
        let payload = serde_json::to_vec(&proof).unwrap();
        write_http(stream, "200 OK", &payload)
    })();
    active.fetch_sub(1, Ordering::SeqCst);
    result
}

fn write_http(stream: &mut TcpStream, status: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

#[tokio::test]
async fn http_oracle_queries_concurrently_and_honors_ttl_cache() {
    let server = HttpTestOracle::new();
    server.delay_ms.store(150, Ordering::SeqCst);
    let oracle =
        HttpRevocationOracle::with_config(&server.url(), NETWORK, server.config(2_000, 80, 3, 100))
            .unwrap();
    let challenge = RevocationChallenge::new("http-concurrent-0001").unwrap();
    let mut guard = PrecommitRevocationGuard::default();
    guard
        .authorize(&grant(), &oracle, &challenge, NOW, &keyring())
        .await
        .unwrap();
    assert_eq!(server.count.load(Ordering::SeqCst), 3);
    assert!(
        server.max_active.load(Ordering::SeqCst) >= 2,
        "oracle queries must run concurrently, max active={}",
        server.max_active.load(Ordering::SeqCst)
    );

    let proof = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            challenge.as_str(),
        )
        .await
        .unwrap();
    assert_eq!(proof.revocation_epoch, 1);
    assert_eq!(
        server.count.load(Ordering::SeqCst),
        3,
        "same challenge must hit TTL cache"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            challenge.as_str(),
        )
        .await
        .unwrap();
    assert_eq!(
        server.count.load(Ordering::SeqCst),
        4,
        "expired cache entry must re-query the oracle"
    );
}

#[tokio::test]
async fn http_oracle_circuit_breaker_and_timeout_fail_closed() {
    let server = HttpTestOracle::new();
    server.fail.store(true, Ordering::SeqCst);
    let oracle = HttpRevocationOracle::with_config(
        &server.url(),
        NETWORK,
        server.config(500, 1_000, 2, 120),
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            oracle
                .query_revocation_proof(
                    "org-b",
                    "org-b",
                    RevocationSubjectType::Organization,
                    "breaker-challenge",
                )
                .await
                .unwrap_err(),
            ErrorCode::IdRevocationStateStale
        );
    }
    assert_eq!(server.count.load(Ordering::SeqCst), 2);

    server.fail.store(false, Ordering::SeqCst);
    assert_eq!(
        oracle
            .query_revocation_proof(
                "org-b",
                "org-b",
                RevocationSubjectType::Organization,
                "breaker-challenge",
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(
        server.count.load(Ordering::SeqCst),
        2,
        "open circuit must not issue HTTP requests"
    );
    tokio::time::sleep(Duration::from_millis(160)).await;
    oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "breaker-challenge",
        )
        .await
        .unwrap();
    assert_eq!(server.count.load(Ordering::SeqCst), 3);

    server.delay_ms.store(300, Ordering::SeqCst);
    let slow =
        HttpRevocationOracle::with_config(&server.url(), NETWORK, server.config(40, 1_000, 5, 100))
            .unwrap();
    let started = Instant::now();
    assert_eq!(
        slow.query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "timeout-challenge",
        )
        .await
        .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn http_oracle_epoch_push_invalidates_cache_and_rejects_rollback() {
    let server = HttpTestOracle::new();
    let oracle = HttpRevocationOracle::with_config(
        &server.url(),
        NETWORK,
        server.config(1_000, 10_000, 3, 100),
    )
    .unwrap();
    let first = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "epoch-challenge",
        )
        .await
        .unwrap();
    assert_eq!(first.revocation_epoch, 1);
    assert_eq!(server.count.load(Ordering::SeqCst), 1);

    oracle.push_epoch("org-b", 2).unwrap();
    assert_eq!(
        oracle.push_epoch("org-b", 1).unwrap_err(),
        ErrorCode::IdRevocationEpochConflict
    );
    assert_eq!(
        oracle
            .query_revocation_proof(
                "org-b",
                "org-b",
                RevocationSubjectType::Organization,
                "epoch-challenge",
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale,
        "a proof older than the pushed epoch must be rejected even if signed"
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 2);

    server.epoch.store(2, Ordering::SeqCst);
    let second = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "epoch-challenge",
        )
        .await
        .unwrap();
    assert_eq!(second.revocation_epoch, 2);
    assert_eq!(server.count.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn http_oracle_bad_binding_signature_challenge_and_subject_fail_closed() {
    let server = HttpTestOracle::new();
    let oracle = HttpRevocationOracle::with_config(
        &server.url(),
        NETWORK,
        server.config(1_000, 1_000, 10, 100),
    )
    .unwrap();

    server.bad_challenge.store(true, Ordering::SeqCst);
    let challenge = RevocationChallenge::new("http-bad-challenge").unwrap();
    assert_eq!(
        PrecommitRevocationGuard::default()
            .authorize(&grant(), &oracle, &challenge, NOW, &keyring())
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );

    server.bad_challenge.store(false, Ordering::SeqCst);
    server.bad_subject.store(true, Ordering::SeqCst);
    let challenge = RevocationChallenge::new("http-bad-subject").unwrap();
    assert_eq!(
        PrecommitRevocationGuard::default()
            .authorize(&grant(), &oracle, &challenge, NOW, &keyring())
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );

    server.bad_subject.store(false, Ordering::SeqCst);
    server.bad_signature.store(true, Ordering::SeqCst);
    let challenge = RevocationChallenge::new("http-bad-signature").unwrap();
    let error = PrecommitRevocationGuard::default()
        .authorize(&grant(), &oracle, &challenge, NOW, &keyring())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ErrorCode::CapInvalidSignature
                | ErrorCode::EnvInvalidSignature
                | ErrorCode::IdRevocationStateStale
        ),
        "unexpected bad signature error: {error:?}"
    );
    assert_eq!(server.count.load(Ordering::SeqCst), 9);
}

#[tokio::test]
async fn forged_max_epoch_and_cross_org_spoof_do_not_poison_oracle_epochs() {
    #[derive(Clone, Copy)]
    enum Mode {
        CrossOrgSpoofMaxEpoch,
        BadSigMaxEpoch,
        ValidEpochOne,
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mode = Arc::new(Mutex::new(Mode::CrossOrgSpoofMaxEpoch));
    let stop_flag = Arc::clone(&stop);
    let mode_ref = Arc::clone(&mode);

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let raw = &buf[..n];
                    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let query: HttpQuery = serde_json::from_slice(&raw[split + 4..]).unwrap();
                    let current_mode = *mode_ref.lock().unwrap();
                    let mut proof = match current_mode {
                        Mode::CrossOrgSpoofMaxEpoch => {
                            let forged_issuer = if query.issuer_org_id == "org-a" {
                                "org-b"
                            } else {
                                "org-a"
                            };
                            RevocationProof {
                                record_type: "RevocationProof".into(),
                                proof_id: "spoof-max".into(),
                                network_id: query.network_id,
                                issuer_org_id: forged_issuer.into(),
                                subject_type: query.subject_type,
                                subject_id: query.subject_id,
                                status: SubjectStatus::Active,
                                revocation_epoch: u64::MAX,
                                as_of: ISSUED.into(),
                                expires_at: EXPIRES.into(),
                                nonce: query.challenge,
                                signature: Signature {
                                    key_id: format!("{forged_issuer}-root"),
                                    algorithm: "Ed25519".into(),
                                    value: "AAAA".into(),
                                },
                            }
                        }
                        Mode::BadSigMaxEpoch => RevocationProof {
                            record_type: "RevocationProof".into(),
                            proof_id: "bad-sig-max".into(),
                            network_id: query.network_id,
                            issuer_org_id: query.issuer_org_id.clone(),
                            subject_type: query.subject_type,
                            subject_id: query.subject_id,
                            status: SubjectStatus::Active,
                            revocation_epoch: u64::MAX,
                            as_of: ISSUED.into(),
                            expires_at: EXPIRES.into(),
                            nonce: query.challenge,
                            signature: Signature {
                                key_id: format!("{}-root", query.issuer_org_id),
                                algorithm: "Ed25519".into(),
                                value: "AAAA".into(),
                            },
                        },
                        Mode::ValidEpochOne => {
                            let signing_key = if query.issuer_org_id == "org-a" {
                                key(1)
                            } else {
                                key(2)
                            };
                            let key_id = format!("{}-root", query.issuer_org_id);
                            let mut p = RevocationProof {
                                record_type: "RevocationProof".into(),
                                proof_id: "valid-epoch-1".into(),
                                network_id: query.network_id,
                                issuer_org_id: query.issuer_org_id.clone(),
                                subject_type: query.subject_type,
                                subject_id: query.subject_id,
                                status: SubjectStatus::Active,
                                revocation_epoch: 1,
                                as_of: ISSUED.into(),
                                expires_at: EXPIRES.into(),
                                nonce: query.challenge,
                                signature: Signature {
                                    key_id: key_id.clone(),
                                    algorithm: "Ed25519".into(),
                                    value: String::new(),
                                },
                            };
                            p.signature = sign_excluding(&p, &signing_key, &key_id);
                            p
                        }
                    };
                    let body = serde_json::to_vec(&proof).unwrap();
                    let _ = write_http(&mut stream, "200 OK", &body);
                    let _ = &mut proof;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let oracle = HttpRevocationOracle::with_config(
        &format!("http://{addr}/revocation"),
        NETWORK,
        OracleClientConfig {
            allow_insecure_loopback: true,
            timeout: Duration::from_secs(1),
            cache_ttl: Duration::from_secs(5),
            circuit_breaker_threshold: 20,
            circuit_breaker_cooldown: Duration::from_millis(50),
        },
    )
    .unwrap();

    // 1. Cross-org spoof with epoch = u64::MAX must fail closed without poisoning org-b/org-a epochs.
    assert!(PrecommitRevocationGuard::default()
        .authorize(
            &grant(),
            &oracle,
            &RevocationChallenge::new("spoof-challenge-1").unwrap(),
            NOW,
            &keyring(),
        )
        .await
        .is_err());

    // 2. Same-org forged bad signature with epoch = u64::MAX must also fail closed without advancing epochs.
    *mode.lock().unwrap() = Mode::BadSigMaxEpoch;
    assert!(PrecommitRevocationGuard::default()
        .authorize(
            &grant(),
            &oracle,
            &RevocationChallenge::new("spoof-challenge-2").unwrap(),
            NOW,
            &keyring(),
        )
        .await
        .is_err());

    // 3. Immediately returning valid signed proofs at epoch = 1 must still succeed.
    *mode.lock().unwrap() = Mode::ValidEpochOne;
    PrecommitRevocationGuard::default()
        .authorize(
            &grant(),
            &oracle,
            &RevocationChallenge::new("valid-after-spoof").unwrap(),
            NOW,
            &keyring(),
        )
        .await
        .expect("forged u64::MAX must not poison epoch=1 acceptance");

    stop.store(true, Ordering::SeqCst);
    let _ = thread.join();
}

#[tokio::test]
async fn consecutive_timeouts_open_circuit_breaker() {
    let server = HttpTestOracle::new();
    server.delay_ms.store(200, Ordering::SeqCst);
    let oracle =
        HttpRevocationOracle::with_config(&server.url(), NETWORK, server.config(40, 1_000, 2, 200))
            .unwrap();

    for i in 0..2 {
        assert_eq!(
            oracle
                .query_revocation_proof(
                    "org-b",
                    "org-b",
                    RevocationSubjectType::Organization,
                    &format!("timeout-breaker-{i}"),
                )
                .await
                .unwrap_err(),
            ErrorCode::IdRevocationStateStale
        );
    }
    let count_after_two_timeouts = server.count.load(Ordering::SeqCst);
    assert_eq!(count_after_two_timeouts, 2);

    // Circuit breaker must now be OPEN: fail fast without touching HTTP server.
    let started = Instant::now();
    assert_eq!(
        oracle
            .query_revocation_proof(
                "org-b",
                "org-b",
                RevocationSubjectType::Organization,
                "timeout-breaker-blocked",
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(
        server.count.load(Ordering::SeqCst),
        count_after_two_timeouts,
        "circuit breaker must open after consecutive timeouts"
    );
    assert!(started.elapsed() < Duration::from_millis(25));
}

#[tokio::test]
async fn http_oracle_supports_ipv6_loopback_and_chunked_response() {
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        return;
    };
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_host = Arc::new(Mutex::new(String::new()));
    let captured_host_ref = Arc::clone(&captured_host);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let raw = &buf[..n];
                    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let header_text = String::from_utf8_lossy(&raw[..split]);
                    for line in header_text.split("\r\n") {
                        if let Some((name, val)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("host") {
                                *captured_host_ref.lock().unwrap() = val.trim().to_string();
                            }
                        }
                    }
                    let query: HttpQuery = serde_json::from_slice(&raw[split + 4..]).unwrap();
                    let signing_key = key(2);
                    let key_id = format!("{}-root", query.issuer_org_id);
                    let mut proof = RevocationProof {
                        record_type: "RevocationProof".into(),
                        proof_id: "ipv6-chunked".into(),
                        network_id: query.network_id,
                        issuer_org_id: query.issuer_org_id,
                        subject_type: query.subject_type,
                        subject_id: query.subject_id,
                        status: SubjectStatus::Active,
                        revocation_epoch: 1,
                        as_of: ISSUED.into(),
                        expires_at: EXPIRES.into(),
                        nonce: query.challenge,
                        signature: Signature {
                            key_id: key_id.clone(),
                            algorithm: "Ed25519".into(),
                            value: String::new(),
                        },
                    };
                    proof.signature = sign_excluding(&proof, &signing_key, &key_id);
                    let json_bytes = serde_json::to_vec(&proof).unwrap();
                    let split_at = json_bytes.len() / 2;
                    let part1 = &json_bytes[..split_at];
                    let part2 = &json_bytes[split_at..];
                    let mut resp = Vec::new();
                    write!(
                        resp,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                        part1.len()
                    )
                    .unwrap();
                    resp.extend_from_slice(part1);
                    write!(resp, "\r\n{:x}\r\n", part2.len()).unwrap();
                    resp.extend_from_slice(part2);
                    resp.extend_from_slice(b"\r\n0\r\n\r\n");
                    let _ = stream.write_all(&resp);
                    let _ = stream.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let oracle = HttpRevocationOracle::with_config(
        &format!("http://[::1]:{}/revocation", addr.port()),
        NETWORK,
        OracleClientConfig {
            allow_insecure_loopback: true,
            timeout: Duration::from_secs(1),
            cache_ttl: Duration::from_secs(5),
            circuit_breaker_threshold: 3,
            circuit_breaker_cooldown: Duration::from_millis(50),
        },
    )
    .unwrap();
    let proof = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "ipv6-chunked-challenge",
        )
        .await
        .expect("IPv6 loopback + chunked response should decode cleanly");
    assert_eq!(proof.proof_id, "ipv6-chunked");
    assert_eq!(
        *captured_host.lock().unwrap(),
        format!("[::1]:{}", addr.port()),
        "IPv6 Host header must use single brackets"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = thread.join();
}

#[tokio::test]
async fn http_oracle_retries_once_on_transient_timeout_and_reset_within_budget() {
    #[derive(Clone, Copy)]
    enum Behavior {
        FirstCallStallsThenSucceeds,
        FirstCallResetsThenSucceeds,
        AlwaysStalls,
        Http500,
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_ref = Arc::clone(&attempts);
    let behavior = Arc::new(Mutex::new(Behavior::FirstCallStallsThenSucceeds));
    let behavior_ref = Arc::clone(&behavior);

    let thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let current = *behavior_ref.lock().unwrap();
                    let n_attempt = attempts_ref.fetch_add(1, Ordering::SeqCst) + 1;
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 8192];
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let raw = &buf[..n];
                        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                            return;
                        };
                        let query: HttpQuery = serde_json::from_slice(&raw[split + 4..]).unwrap();

                        match current {
                            Behavior::FirstCallStallsThenSucceeds if n_attempt == 1 => {
                                std::thread::sleep(Duration::from_millis(260));
                                return;
                            }
                            Behavior::FirstCallResetsThenSucceeds if n_attempt == 1 => {
                                drop(stream);
                                return;
                            }
                            Behavior::AlwaysStalls => {
                                std::thread::sleep(Duration::from_millis(350));
                                return;
                            }
                            Behavior::Http500 => {
                                let _ = write_http(
                                    &mut stream,
                                    "500 Internal Server Error",
                                    br#"{"error":"boom"}"#,
                                );
                                return;
                            }
                            _ => {}
                        }

                        let signing_key = key(2);
                        let key_id = format!("{}-root", query.issuer_org_id);
                        let mut proof = RevocationProof {
                            record_type: "RevocationProof".into(),
                            proof_id: format!("retry-ok-{n_attempt}"),
                            network_id: query.network_id,
                            issuer_org_id: query.issuer_org_id,
                            subject_type: query.subject_type,
                            subject_id: query.subject_id,
                            status: SubjectStatus::Active,
                            revocation_epoch: 1,
                            as_of: ISSUED.into(),
                            expires_at: EXPIRES.into(),
                            nonce: query.challenge,
                            signature: Signature {
                                key_id: key_id.clone(),
                                algorithm: "Ed25519".into(),
                                value: String::new(),
                            },
                        };
                        proof.signature = sign_excluding(&proof, &signing_key, &key_id);
                        let body = serde_json::to_vec(&proof).unwrap();
                        let _ = write_http(&mut stream, "200 OK", &body);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let oracle = HttpRevocationOracle::with_config(
        &format!("http://{addr}/revocation/query"),
        NETWORK,
        OracleClientConfig {
            allow_insecure_loopback: true,
            timeout: Duration::from_millis(300),
            cache_ttl: Duration::from_secs(0),
            circuit_breaker_threshold: 5,
            circuit_breaker_cooldown: Duration::from_millis(100),
        },
    )
    .unwrap();

    // 1. Cold timeout on attempt 1 recovers via 1 bounded fast retry within total 300ms.
    let proof = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "cold-timeout-1",
        )
        .await
        .expect("transient timeout should recover on 1 bounded retry");
    assert_eq!(proof.proof_id, "retry-ok-2");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    // 2. Transient connection reset/EOF on attempt 1 also recovers on retry.
    attempts.store(0, Ordering::SeqCst);
    *behavior.lock().unwrap() = Behavior::FirstCallResetsThenSucceeds;
    let proof = oracle
        .query_revocation_proof(
            "org-b",
            "org-b",
            RevocationSubjectType::Organization,
            "reset-1",
        )
        .await
        .expect("transient reset should recover on 1 bounded retry");
    assert_eq!(proof.proof_id, "retry-ok-2");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    // 3. Persistent stall fails closed after at most 2 attempts within the total timeout budget.
    attempts.store(0, Ordering::SeqCst);
    *behavior.lock().unwrap() = Behavior::AlwaysStalls;
    let started = Instant::now();
    assert_eq!(
        oracle
            .query_revocation_proof(
                "org-b",
                "org-b",
                RevocationSubjectType::Organization,
                "persistent-stall",
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(
        started.elapsed() <= Duration::from_millis(450),
        "bounded retry exceeded total timeout budget: {:?}",
        started.elapsed()
    );

    // 4. Non-200 HTTP errors never retry (fail closed on attempt 1).
    attempts.store(0, Ordering::SeqCst);
    *behavior.lock().unwrap() = Behavior::Http500;
    assert_eq!(
        oracle
            .query_revocation_proof(
                "org-b",
                "org-b",
                RevocationSubjectType::Organization,
                "http-500",
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::SeqCst);
    let _ = thread.join();
}
