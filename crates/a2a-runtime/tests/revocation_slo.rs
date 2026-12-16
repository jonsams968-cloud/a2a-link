use a2a_crypto::sign_jcs;
use a2a_identity_policy::{signature_value, Keyring};
use a2a_protocol::{
    Action, CapabilityGrant, DecimalString, EndpointRef, ErrorCode, ExecutionFence, IdentityChain,
    NormalizedConstraints, RateLimit, RevocationEpoch, RevocationEpochPair, RevocationProof,
    RevocationSubjectType, RiskClass, SideEffect, Signature, SubjectStatus,
};
use a2a_runtime::{OnlineRevocationOracle, PrecommitRevocationGuard};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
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
    let mut guard = PrecommitRevocationGuard::default();
    guard
        .authorize(&grant(), &oracle, CHALLENGE, NOW, &keyring)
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
        .authorize(&grant(), &oracle, "slo-challenge-0002", NOW, &keyring)
        .await
        .unwrap();

    // Empty challenge fails closed without querying.
    let before = oracle.queries.load(Ordering::Relaxed);
    assert_eq!(
        guard
            .authorize(&grant(), &oracle, "", NOW, &keyring)
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
    assert_eq!(oracle.queries.load(Ordering::Relaxed), before);

    // Revoking the capability itself must fail and must not consume the challenge.
    oracle.set(capability, SubjectStatus::Revoked);
    assert_eq!(
        guard
            .authorize(&grant(), &oracle, "slo-challenge-0003", NOW, &keyring)
            .await
            .unwrap_err(),
        ErrorCode::CapRevoked
    );
    oracle.set(capability, SubjectStatus::Active);
    guard
        .authorize(&grant(), &oracle, "slo-challenge-0003", NOW, &keyring)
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
        let challenge = format!("fail-closed-{challenge_counter}");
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
        let challenge = format!("slo-bench-{index}");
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
