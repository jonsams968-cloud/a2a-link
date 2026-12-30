use a2a_crypto::{hpke_generate_keypair, operation_digest, sha256_jcs, sign_jcs, HpkeKeyPair};
use a2a_identity_policy::{
    public_key_bytes, signature_value, verify_record, Keyring, RevocationChallenge,
};
use a2a_protocol::{
    Action, CapabilityGrant, DecimalString, DecisionRequest, EncryptedPayload, EndpointRef,
    Envelope, ErrorCode, HarnessRecord, Hop, HpkeEncryption, IdentityChain, InstanceLease,
    NormalizedConstraints, OidcSubject, OperationDigestInput, OwnerAttestation, OwnerSignerType,
    PrincipalRecord, ProofAttestation, ProofGrade, ProofProvenance, RateLimit, RevocationEpoch,
    RevocationEpochPair, RevocationProof, RevocationSubjectType, RiskClass, SideEffect, Signature,
    SubjectStatus, TaskState, TraceBudget, DIGEST_DOMAIN, PROOF_SPEC_VERSION, SPEC_VERSION,
};
use a2a_runtime::{
    envelope_hash, CallbackRule, DelegationParent, LightweightExecution, LightweightGateway,
    LightweightOutcome, OnlineRevocationOracle, OwnershipContext, PrecommitRevocationGuard,
    SignedResourcePolicy,
};
use a2a_transport::seal_and_sign_envelope;
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

const NOW: &str = "2026-12-11T10:00:00Z";
const ISSUED: &str = "2026-12-11T09:55:00Z";
const EXPIRES: &str = "2026-12-11T10:05:00Z";
const DEADLINE: &str = "2026-12-11T10:04:00Z";
const NETWORK: &str = "019b8a10-0000-7000-8000-000000000001";
const CONSTITUTION: &str = "sha256:constitution";
const TASK: &str = "019b8a10-0000-7000-8000-000000000101";
const TRACE: &str = "019b8a10-0000-7000-8000-000000000201";
const RESOURCE: &str = "a2a://org-b.example/ledger/entry-1";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn empty_signature(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

fn sign_excluding<T: Serialize>(
    record: &T,
    excluded: &[&str],
    key: &SigningKey,
    id: &str,
) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    for field in excluded {
        value.as_object_mut().unwrap().remove(*field);
    }
    signature_value(id, sign_jcs(key, &value).unwrap())
}

struct FixtureOracle<'a> {
    org_keys: &'a BTreeMap<String, SigningKey>,
}

#[async_trait]
impl OnlineRevocationOracle for FixtureOracle<'_> {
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
        let key = self
            .org_keys
            .get(issuer_org_id)
            .ok_or(ErrorCode::IdRevocationStateStale)?;
        let key_id = format!("{issuer_org_id}-root");
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-{issuer_org_id}-{subject_type:?}-{subject_id}"),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: SubjectStatus::Active,
            revocation_epoch: 1,
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce: challenge.into(),
            signature: empty_signature(&key_id),
        };
        proof.signature = sign_excluding(&proof, &["signature"], key, &key_id);
        Ok(proof)
    }
}

struct Node {
    grant: CapabilityGrant,
    digest_input: OperationDigestInput,
    envelope: Envelope,
    wire: Vec<u8>,
    request: DecisionRequest,
}

struct Fixture {
    org_keys: BTreeMap<String, SigningKey>,
    encryption_keys: BTreeMap<String, HpkeKeyPair>,
    sender_key: SigningKey,
    human_key: SigningKey,
    keyring: Keyring,
    principal: PrincipalRecord,
    harness: HarnessRecord,
    lease: InstanceLease,
}

impl Fixture {
    fn new() -> Self {
        let org_keys: BTreeMap<String, SigningKey> = BTreeMap::from([
            ("org-a".into(), key(1)),
            ("org-b".into(), key(2)),
            ("org-c".into(), key(3)),
        ]);
        let encryption_keys: BTreeMap<String, HpkeKeyPair> = BTreeMap::from([
            ("org-a".into(), hpke_generate_keypair()),
            ("org-b".into(), hpke_generate_keypair()),
            ("org-c".into(), hpke_generate_keypair()),
        ]);
        let sender_key = key(20);
        let human_key = key(10);
        let mut keyring = Keyring::default();
        for (org, signing_key) in &org_keys {
            keyring.insert_org_key(org, &format!("{org}-root"), signing_key.verifying_key());
        }
        keyring.insert_human_key("human-a", "org-a", human_key.verifying_key());
        let mut principal = PrincipalRecord {
            record_type: "PrincipalRecord".into(),
            principal_id: "human-a".into(),
            principal_type: "human".into(),
            org_id: "org-a".into(),
            authn: OidcSubject {
                issuer: "https://oidc.org-a.example".into(),
                subject: "subject-human-a".into(),
            },
            status: SubjectStatus::Active,
            valid_from: ISSUED.into(),
            org_attestation: empty_signature("org-a-root"),
        };
        principal.org_attestation = sign_excluding(
            &principal,
            &["org_attestation"],
            &org_keys["org-a"],
            "org-a-root",
        );
        let mut harness = HarnessRecord {
            record_type: "HarnessRecord".into(),
            harness_id: "harness-a".into(),
            owner_principal_id: "human-a".into(),
            org_id: "org-a".into(),
            signing_keys: vec![public_key_bytes(
                "sender-key",
                sender_key.verifying_key().to_bytes(),
            )],
            encryption_keys: vec![],
            key_epoch: 1,
            valid_from: ISSUED.into(),
            owner_attestation: OwnerAttestation {
                signer_type: OwnerSignerType::Human,
                signer_id: "human-a".into(),
                oidc_issuer: None,
                oidc_subject: None,
                statement_hash: String::new(),
                signature: empty_signature("human-a"),
            },
            record_signature: None,
        };
        let mut harness_value = serde_json::to_value(&harness).unwrap();
        for field in ["owner_attestation", "record_signature"] {
            harness_value.as_object_mut().unwrap().remove(field);
        }
        harness.owner_attestation.statement_hash = sha256_jcs(&harness_value).unwrap();
        harness.owner_attestation.signature = sign_excluding(
            &harness.owner_attestation,
            &["signature"],
            &human_key,
            "human-a",
        );
        let mut lease = InstanceLease {
            record_type: "InstanceLease".into(),
            instance_id: "instance-a".into(),
            harness_id: "harness-a".into(),
            device_public_key_hash: "sha256:device-a".into(),
            instance_public_key: public_key_bytes(
                "instance-key",
                sender_key.verifying_key().to_bytes(),
            ),
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            lease_epoch: 1,
            harness_signature: empty_signature("sender-key"),
        };
        lease.harness_signature =
            sign_excluding(&lease, &["harness_signature"], &sender_key, "sender-key");
        Self {
            org_keys,
            encryption_keys,
            sender_key,
            human_key,
            keyring,
            principal,
            harness,
            lease,
        }
    }

    fn sender(&self) -> IdentityChain {
        IdentityChain {
            org_id: "org-a".into(),
            principal_id: "human-a".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-a".into(),
            key_epoch: 1,
        }
    }

    fn endpoint(org: &str) -> EndpointRef {
        EndpointRef {
            org_id: org.into(),
            harness_id: format!("harness-{org}"),
            instance_id: format!("instance-{org}"),
        }
    }

    fn constraints(depth: u8, cost: &str, rate: u32) -> NormalizedConstraints {
        NormalizedConstraints {
            max_cost: DecimalString::new(cost).unwrap(),
            currency: None,
            max_effect_count: 1,
            rate_limit: RateLimit {
                count: rate,
                window_seconds: 60,
            },
            data_scope: "ledger:entries".into(),
            regions: vec!["us-east".into()],
            max_delegation_depth: depth,
        }
    }

    fn trace_budget(&self) -> TraceBudget {
        let mut budget = TraceBudget {
            budget_hash: "sha256:budget".into(),
            max_cost: DecimalString::new("100").unwrap(),
            currency: None,
            max_effect_count: 1,
            max_affected_upper_bound: 1,
            impact_scope: "ledger:entries".into(),
            root_signature: empty_signature("human-a"),
        };
        budget.root_signature =
            sign_excluding(&budget, &["root_signature"], &self.human_key, "human-a");
        budget
    }

    fn node(
        &self,
        org: &str,
        message_suffix: &str,
        depth: u8,
        cost: &str,
        rate: u32,
        parent: Option<(&Envelope, &str, &CapabilityGrant)>,
    ) -> Node {
        let message_id = format!("019b8a10-0000-7000-8000-{message_suffix:0>12}");
        let recipient = Self::endpoint(org);
        let mut digest_input = OperationDigestInput {
            digest_domain: DIGEST_DOMAIN.into(),
            normalization_version: "postgres-ledger/v1.0.0".into(),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            trace_id: TRACE.into(),
            task_id: TASK.into(),
            caller: self.sender(),
            resource_org_id: org.into(),
            executor: recipient.clone(),
            resource: RESOURCE.into(),
            operation: Action::Read,
            parameters: json!({"entry_id": "entry-1"}),
            risk_class: RiskClass::A,
            side_effect: SideEffect::None,
            normalized_constraints: Self::constraints(depth, cost, rate),
            compensation_plan: None,
        };
        digest_input.normalized_constraints = Self::constraints(depth, cost, rate);
        let digest = operation_digest(&digest_input).unwrap();
        let mut grant = CapabilityGrant {
            record_type: "CapabilityGrant".into(),
            spec_version: SPEC_VERSION.into(),
            capability_id: format!("cap-{message_suffix}"),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            issuer: recipient.clone(),
            audience: recipient.clone(),
            subject: self.sender(),
            resource: RESOURCE.into(),
            operation: Action::Read,
            risk_class: RiskClass::A,
            side_effect: SideEffect::None,
            constraints: Self::constraints(depth, cost, rate),
            task_id: TASK.into(),
            trace_budget_hash: "sha256:budget".into(),
            operation_digest: digest,
            approval_refs: vec![],
            dual_control_group_id: None,
            revocation_epochs: RevocationEpochPair {
                caller_org: RevocationEpoch {
                    org_id: "org-a".into(),
                    epoch: 1,
                },
                resource_org: RevocationEpoch {
                    org_id: org.into(),
                    epoch: 1,
                },
            },
            revocation_proofs: vec![],
            execution_fence: None,
            single_use: false,
            nonce: format!("grant-{message_suffix}"),
            not_before: ISSUED.into(),
            expires_at: EXPIRES.into(),
            parent_capability_id: parent.map(|(_, _, grant)| grant.capability_id.clone()),
            issuer_signature: empty_signature(&format!("{org}-root")),
        };
        grant.issuer_signature = sign_excluding(
            &grant,
            &["issuer_signature"],
            &self.org_keys[org],
            &format!("{org}-root"),
        );
        let request = DecisionRequest {
            record_type: "DecisionRequest".into(),
            network_id: NETWORK.into(),
            task_id: TASK.into(),
            trace_id: TRACE.into(),
            requester: self.sender(),
            resource_org_id: org.into(),
            resource: RESOURCE.into(),
            operation: Action::Read,
            parameters: digest_input.parameters.clone(),
            trace_budget: self.trace_budget(),
            impact_checkpoint: None,
            parent_capability_id: grant.parent_capability_id.clone(),
        };
        let mut envelope = Envelope {
            spec_version: SPEC_VERSION.into(),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            message_id,
            message_type: "task.offer".into(),
            trace_id: TRACE.into(),
            causation_id: parent.map(|(envelope, _, _)| envelope.message_id.clone()),
            parent_envelope_hash: parent.map(|(_, hash, _)| hash.to_string()),
            sender: self.sender(),
            recipient,
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            deadline: DEADLINE.into(),
            nonce: format!("nonce-{message_suffix}"),
            idempotency_key: format!("idem-{message_suffix}"),
            hop: Hop {
                remaining: if parent.is_some() { 3 } else { 4 },
                path_hash: vec![],
            },
            capability_id: Some(grant.capability_id.clone()),
            payload: EncryptedPayload {
                media_type: String::new(),
                encryption: HpkeEncryption {
                    algorithm: String::new(),
                    suite: String::new(),
                    recipient_key_id: format!("{org}-encryption"),
                    encapsulated_key: String::new(),
                    aad_hash: String::new(),
                },
                ciphertext: String::new(),
                plaintext_hash: String::new(),
            },
            critical_extensions: vec![],
            signature: empty_signature("sender-key"),
        };
        envelope = seal_and_sign_envelope(
            envelope,
            &serde_json::to_vec(&request).unwrap(),
            &self.encryption_keys[org].public_key,
            &self.sender_key,
            "sender-key",
        )
        .unwrap();
        let wire = a2a_transport::encode_envelope(&envelope).unwrap();
        Node {
            grant,
            digest_input,
            envelope,
            wire,
            request,
        }
    }

    fn resign(&self, node: &mut Node) {
        node.envelope = seal_and_sign_envelope(
            node.envelope.clone(),
            &serde_json::to_vec(&node.request).unwrap(),
            &self.encryption_keys[&node.envelope.recipient.org_id].public_key,
            &self.sender_key,
            "sender-key",
        )
        .unwrap();
        node.wire = a2a_transport::encode_envelope(&node.envelope).unwrap();
    }

    fn execute(
        &self,
        gateway: &mut LightweightGateway,
        node: &Node,
        parent: Option<DelegationParent<'_>>,
        callback: bool,
    ) -> Result<LightweightOutcome, ErrorCode> {
        self.execute_with_sender(gateway, node, parent, callback, &self.sender_key)
    }

    fn execute_with_sender(
        &self,
        gateway: &mut LightweightGateway,
        node: &Node,
        parent: Option<DelegationParent<'_>>,
        callback: bool,
        sender_key: &SigningKey,
    ) -> Result<LightweightOutcome, ErrorCode> {
        self.execute_with_proof(gateway, node, parent, callback, sender_key, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_with_proof(
        &self,
        gateway: &mut LightweightGateway,
        node: &Node,
        parent: Option<DelegationParent<'_>>,
        callback: bool,
        sender_key: &SigningKey,
        proof_provenance: Option<&ProofProvenance>,
    ) -> Result<LightweightOutcome, ErrorCode> {
        let org = &node.envelope.recipient.org_id;
        let actor = IdentityChain {
            org_id: org.clone(),
            principal_id: format!("human-{org}"),
            harness_id: format!("harness-{org}"),
            instance_id: format!("instance-{org}"),
            key_epoch: 1,
        };
        let mut resource_policy = SignedResourcePolicy {
            org_id: org.clone(),
            policy_hash: format!("sha256:{org}-lightweight-policy"),
            allowed_callbacks: if callback {
                vec![CallbackRule {
                    org_id: "org-a".into(),
                    harness_id: "harness-a".into(),
                    resource_operation: format!("{RESOURCE}:resource.read"),
                }]
            } else {
                vec![]
            },
            signature: empty_signature(&format!("{org}-root")),
        };
        resource_policy.signature = sign_excluding(
            &resource_policy,
            &["signature"],
            &self.org_keys[org],
            &format!("{org}-root"),
        );
        let challenge = RevocationChallenge::new("fixture-challenge-0001").unwrap();
        let oracle = FixtureOracle {
            org_keys: &self.org_keys,
        };
        let mut revocation = PrecommitRevocationGuard::default();
        let sender_verifying_key = sender_key.verifying_key();
        let resource_key_id = format!("{org}-root");
        let future = gateway.execute(
            LightweightExecution {
                wire: &node.wire,
                preverified: None,
                sender_verifying_key: &sender_verifying_key,
                recipient_private_key: &self.encryption_keys[org].private_key,
                keyring: &self.keyring,
                ownership: OwnershipContext {
                    principal: &self.principal,
                    harness: &self.harness,
                    lease: &self.lease,
                },
                resource_signing_key: &self.org_keys[org],
                resource_key_id: &resource_key_id,
                actor,
                grant: &node.grant,
                digest_input: &node.digest_input,
                parent,
                resource_policy: &resource_policy,
                now: NOW,
                proof_provenance,
            },
            &oracle,
            &mut revocation,
            &challenge,
            |parameters| Ok(json!({"entry": parameters["entry_id"], "value": "10.5"})),
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }
}

#[test]
fn p01_two_org_read_returns_signed_receipt_and_core_audit() {
    let fixture = Fixture::new();
    let root = fixture.node("org-b", "1", 2, "100", 5, None);
    let mut gateway = LightweightGateway::new("org-b");
    let outcome = fixture.execute(&mut gateway, &root, None, false).unwrap();
    assert_eq!(outcome.receipt.task_state, TaskState::Succeeded);
    assert!(outcome.receipt.effect.is_none());
    assert_eq!(outcome.result["value"], "10.5");
    assert_eq!(
        outcome
            .audit_events
            .iter()
            .map(|event| event.event_name.as_str())
            .collect::<Vec<_>>(),
        vec!["cap.grant_issued", "policy.decision_recorded"]
    );
    verify_record(
        &outcome.receipt,
        &outcome.receipt.signature,
        &["signature", "counter_signature"],
        &fixture.org_keys["org-b"].verifying_key(),
    )
    .unwrap();
    for event in &outcome.audit_events {
        verify_record(
            event,
            &event.signature,
            &["signature"],
            &fixture.org_keys["org-b"].verifying_key(),
        )
        .unwrap();
    }
}

#[test]
fn p04_bounded_delegation_succeeds_and_v11b_rejects_budget_escalation() {
    let fixture = Fixture::new();
    let root = fixture.node("org-b", "2", 2, "100", 5, None);
    let root_hash = envelope_hash(&root.envelope).unwrap();
    let child = fixture.node(
        "org-c",
        "3",
        1,
        "50",
        4,
        Some((&root.envelope, &root_hash, &root.grant)),
    );
    let mut gateway_c = LightweightGateway::new("org-c");
    let outcome = fixture
        .execute(
            &mut gateway_c,
            &child,
            Some(DelegationParent {
                envelope: &root.envelope,
                envelope_hash: &root_hash,
                grant: &root.grant,
            }),
            false,
        )
        .unwrap();
    assert_eq!(outcome.receipt.task_state, TaskState::Succeeded);

    let escalated = fixture.node(
        "org-c",
        "4",
        1,
        "150",
        4,
        Some((&root.envelope, &root_hash, &root.grant)),
    );
    assert_eq!(
        fixture.execute(
            &mut LightweightGateway::new("org-c"),
            &escalated,
            Some(DelegationParent {
                envelope: &root.envelope,
                envelope_hash: &root_hash,
                grant: &root.grant,
            }),
            false,
        ),
        Err(ErrorCode::CapAttenuationViolation)
    );
}

#[test]
fn v08b_loop_is_rejected_and_p05_explicit_callback_is_allowed() {
    let fixture = Fixture::new();
    let first = fixture.node("org-b", "5", 2, "100", 5, None);
    let second = fixture.node("org-b", "6", 2, "100", 5, None);
    let mut gateway = LightweightGateway::new("org-b");
    fixture.execute(&mut gateway, &first, None, false).unwrap();
    assert_eq!(
        fixture.execute(&mut gateway, &second, None, false),
        Err(ErrorCode::EnvLoopDetected)
    );

    let outcome = fixture.execute(&mut gateway, &second, None, true).unwrap();
    assert_eq!(outcome.receipt.task_state, TaskState::Succeeded);
}

#[test]
fn v11a_forged_or_missing_parent_is_rejected() {
    let fixture = Fixture::new();
    let root = fixture.node("org-b", "7", 2, "100", 5, None);
    let root_hash = envelope_hash(&root.envelope).unwrap();
    let child = fixture.node(
        "org-c",
        "8",
        1,
        "50",
        4,
        Some((&root.envelope, &root_hash, &root.grant)),
    );
    assert_eq!(
        fixture.execute(&mut LightweightGateway::new("org-c"), &child, None, false),
        Err(ErrorCode::EnvCausationChainInvalid)
    );
    assert_eq!(
        fixture.execute(
            &mut LightweightGateway::new("org-c"),
            &child,
            Some(DelegationParent {
                envelope: &root.envelope,
                envelope_hash: "sha256:forged-parent",
                grant: &root.grant,
            }),
            false,
        ),
        Err(ErrorCode::EnvCausationChainInvalid)
    );
}

#[test]
fn v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent() {
    let fixture = Fixture::new();
    let mut no_hops = fixture.node("org-b", "9", 2, "100", 5, None);
    no_hops.envelope.hop.remaining = 0;
    fixture.resign(&mut no_hops);
    assert_eq!(
        fixture.execute(&mut LightweightGateway::new("org-b"), &no_hops, None, false),
        Err(ErrorCode::EnvHopLimitExceeded)
    );

    let mut expired = fixture.node("org-b", "10", 2, "100", 5, None);
    expired.envelope.deadline = NOW.into();
    fixture.resign(&mut expired);
    assert_eq!(
        fixture.execute(&mut LightweightGateway::new("org-b"), &expired, None, false),
        Err(ErrorCode::EnvDeadlineExceeded)
    );

    let first = fixture.node("org-b", "11", 2, "100", 1, None);
    let second = fixture.node("org-b", "12", 2, "100", 1, None);
    let mut gateway = LightweightGateway::new("org-b");
    fixture.execute(&mut gateway, &first, None, false).unwrap();
    assert_eq!(
        fixture.execute(&mut gateway, &second, None, true),
        Err(ErrorCode::EnvRateLimited)
    );
}

#[test]
fn w5_rejects_request_digest_separation_and_forged_instance_verifying_key() {
    let fixture = Fixture::new();
    let mut substituted = fixture.node("org-b", "13", 2, "100", 5, None);
    substituted.digest_input.parameters = json!({"entry_id": "attacker-controlled"});
    assert_eq!(
        fixture.execute(
            &mut LightweightGateway::new("org-b"),
            &substituted,
            None,
            false,
        ),
        Err(ErrorCode::CapOperationDigestMismatch)
    );

    let forged_key = key(99);
    let mut forged = fixture.node("org-b", "14", 2, "100", 5, None);
    forged.envelope = seal_and_sign_envelope(
        forged.envelope.clone(),
        &serde_json::to_vec(&forged.request).unwrap(),
        &fixture.encryption_keys["org-b"].public_key,
        &forged_key,
        "sender-key",
    )
    .unwrap();
    forged.wire = a2a_transport::encode_envelope(&forged.envelope).unwrap();
    assert_eq!(
        fixture.execute_with_sender(
            &mut LightweightGateway::new("org-b"),
            &forged,
            None,
            false,
            &forged_key,
        ),
        Err(ErrorCode::IdOwnershipChainInvalid)
    );
}

#[test]
fn w5_rejects_dangerous_or_side_effecting_lightweight_downgrade() {
    let fixture = Fixture::new();
    let mut dangerous = fixture.node("org-b", "15", 2, "100", 5, None);
    dangerous.grant.risk_class = RiskClass::B;
    dangerous.grant.issuer_signature = sign_excluding(
        &dangerous.grant,
        &["issuer_signature"],
        &fixture.org_keys["org-b"],
        "org-b-root",
    );
    assert_eq!(
        fixture.execute(
            &mut LightweightGateway::new("org-b"),
            &dangerous,
            None,
            false,
        ),
        Err(ErrorCode::PolicyRiskEscalationDenied)
    );

    let mut side_effecting = fixture.node("org-b", "16", 2, "100", 5, None);
    side_effecting.grant.side_effect = SideEffect::Reversible;
    side_effecting.grant.issuer_signature = sign_excluding(
        &side_effecting.grant,
        &["issuer_signature"],
        &fixture.org_keys["org-b"],
        "org-b-root",
    );
    assert_eq!(
        fixture.execute(
            &mut LightweightGateway::new("org-b"),
            &side_effecting,
            None,
            false,
        ),
        Err(ErrorCode::PolicyRiskEscalationDenied)
    );
}

#[test]
fn w5_local_policy_and_rate_limit_reject_before_revocation_oracle() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingOracle<'a> {
        inner: FixtureOracle<'a>,
        queries: AtomicUsize,
    }

    #[async_trait]
    impl OnlineRevocationOracle for CountingOracle<'_> {
        async fn query_revocation_proof(
            &self,
            issuer_org_id: &str,
            subject_id: &str,
            subject_type: RevocationSubjectType,
            challenge: &str,
        ) -> Result<RevocationProof, ErrorCode> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.inner
                .query_revocation_proof(issuer_org_id, subject_id, subject_type, challenge)
                .await
        }
    }

    let fixture = Fixture::new();
    let counting = CountingOracle {
        inner: FixtureOracle {
            org_keys: &fixture.org_keys,
        },
        queries: AtomicUsize::new(0),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Invalid grant signature must reject before querying the remote oracle.
    let mut bad_sig = fixture.node("org-b", "local-first-1", 2, "100", 1, None);
    bad_sig.grant.issuer_signature.value = "AAAA".into();
    let sender_key = fixture.sender_key.verifying_key();
    let mut policy = SignedResourcePolicy {
        org_id: "org-b".into(),
        policy_hash: "sha256:org-b-lightweight-policy".into(),
        allowed_callbacks: vec![CallbackRule {
            org_id: "org-a".into(),
            harness_id: "harness-a".into(),
            resource_operation: format!("{RESOURCE}:resource.read"),
        }],
        signature: empty_signature("org-b-root"),
    };
    policy.signature = sign_excluding(
        &policy,
        &["signature"],
        &fixture.org_keys["org-b"],
        "org-b-root",
    );
    let actor = IdentityChain {
        org_id: "org-b".into(),
        principal_id: "human-org-b".into(),
        harness_id: "harness-org-b".into(),
        instance_id: "instance-org-b".into(),
        key_epoch: 1,
    };
    let mut gw = LightweightGateway::new("org-b");
    let mut guard = PrecommitRevocationGuard::default();
    let err = rt
        .block_on(gw.execute(
            LightweightExecution {
                wire: &bad_sig.wire,
                preverified: None,
                sender_verifying_key: &sender_key,
                recipient_private_key: &fixture.encryption_keys["org-b"].private_key,
                keyring: &fixture.keyring,
                ownership: OwnershipContext {
                    principal: &fixture.principal,
                    harness: &fixture.harness,
                    lease: &fixture.lease,
                },
                resource_signing_key: &fixture.org_keys["org-b"],
                resource_key_id: "org-b-root",
                actor: actor.clone(),
                grant: &bad_sig.grant,
                digest_input: &bad_sig.digest_input,
                parent: None,
                resource_policy: &policy,
                now: NOW,
                proof_provenance: None,
            },
            &counting,
            &mut guard,
            &RevocationChallenge::new("local-first-ch1").unwrap(),
            |_| Ok(json!({})),
        ))
        .unwrap_err();
    assert_eq!(err, ErrorCode::CapInvalidSignature);
    assert_eq!(
        counting.queries.load(Ordering::SeqCst),
        0,
        "invalid grant must be rejected before querying revocation oracle"
    );

    // 2. Rate-limited second request must also fail locally without hitting oracle.
    let first = fixture.node("org-b", "local-first-2", 2, "100", 1, None);
    let second = fixture.node("org-b", "local-first-3", 2, "100", 1, None);
    fixture.execute(&mut gw, &first, None, false).unwrap();
    let sender_key2 = fixture.sender_key.verifying_key();
    let err2 = rt
        .block_on(gw.execute(
            LightweightExecution {
                wire: &second.wire,
                preverified: None,
                sender_verifying_key: &sender_key2,
                recipient_private_key: &fixture.encryption_keys["org-b"].private_key,
                keyring: &fixture.keyring,
                ownership: OwnershipContext {
                    principal: &fixture.principal,
                    harness: &fixture.harness,
                    lease: &fixture.lease,
                },
                resource_signing_key: &fixture.org_keys["org-b"],
                resource_key_id: "org-b-root",
                actor,
                grant: &second.grant,
                digest_input: &second.digest_input,
                parent: None,
                resource_policy: &policy,
                now: NOW,
                proof_provenance: None,
            },
            &counting,
            &mut guard,
            &RevocationChallenge::new("local-first-ch2").unwrap(),
            |_| Ok(json!({})),
        ))
        .unwrap_err();
    assert_eq!(err2, ErrorCode::EnvRateLimited);
    assert_eq!(
        counting.queries.load(Ordering::SeqCst),
        0,
        "rate limit must fail before querying revocation oracle"
    );
}

fn attested_provenance(
    subject_key: &SigningKey,
    scope: &str,
    statement_hash: &str,
    signer: &SigningKey,
    key_id: &str,
    verified_by: &str,
) -> ProofProvenance {
    let mut attestation = ProofAttestation {
        record_type: "ProofAttestation".into(),
        spec_version: PROOF_SPEC_VERSION.into(),
        attestation_id: "att-high-1".into(),
        network_id: NETWORK.into(),
        subject_org_id: "org-a".into(),
        scope: scope.into(),
        statement_hash: statement_hash.into(),
        verified_by: verified_by.into(),
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        signature: empty_signature(key_id),
    };
    attestation.signature = sign_excluding(&attestation, &["signature"], signer, key_id);
    let mut provenance = ProofProvenance {
        grade: ProofGrade::Attested,
        network_id: NETWORK.into(),
        subject_org_id: "org-a".into(),
        scope: scope.into(),
        statement_hash: statement_hash.into(),
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        attestation_ref: Some(attestation.attestation_id.clone()),
        attestation: Some(attestation),
        statement_signature: empty_signature("org-a-root"),
    };
    provenance.statement_signature = sign_excluding(
        &provenance,
        &["statement_signature", "attestation"],
        subject_key,
        "org-a-root",
    );
    provenance
}

#[test]
fn lightweight_high_sensitivity_scope_checks_proof_against_caller_subject() {
    let mut fixture = Fixture::new();
    let auditor = key(41);
    fixture
        .keyring
        .insert_attestation_key("org-auditor", "auditor-root", auditor.verifying_key());
    let mut node = fixture.node("org-b", "91", 0, "100", 5, None);
    node.grant.constraints.data_scope = "high_sensitivity:read".into();
    node.digest_input.normalized_constraints.data_scope = "high_sensitivity:read".into();
    let digest = operation_digest(&node.digest_input).unwrap();
    node.grant.operation_digest = digest.clone();
    node.grant.issuer_signature = sign_excluding(
        &node.grant,
        &["issuer_signature"],
        &fixture.org_keys["org-b"],
        "org-b-root",
    );
    let attested = attested_provenance(
        &fixture.org_keys["org-a"],
        "high_sensitivity:read",
        &digest,
        &auditor,
        "auditor-root",
        "org-auditor",
    );
    let mut gateway = LightweightGateway::new("org-b");
    let outcome = fixture
        .execute_with_proof(
            &mut gateway,
            &node,
            None,
            false,
            &fixture.sender_key,
            Some(&attested),
        )
        .unwrap();
    assert_eq!(outcome.receipt.task_state, TaskState::Succeeded);

    let mut gateway = LightweightGateway::new("org-b");
    assert_eq!(
        fixture.execute_with_proof(&mut gateway, &node, None, false, &fixture.sender_key, None),
        Err(ErrorCode::PolicyDenied)
    );
}

static LIGHTWEIGHT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn peer_agent_surface_and_descriptor_signature_binding_reject_tamper_and_transplant() {
    let _env_guard = LIGHTWEIGHT_ENV_LOCK.lock().unwrap();
    use a2a_identity_policy::sign_surface_descriptor;
    use a2a_runtime::{
        export_peer, find_with_peers, import_peer, init, load_stored_keys, new_surface_descriptor,
        save_agent_surface_config, AgentSurfaceConfig, L0CardFormat, AGENT_SURFACE_VERSION,
    };
    use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "a2a-runtime-surface-sig-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let dir_a = base.join("org-a");
    let dir_b = base.join("org-b");
    let dir_c = base.join("org-c");
    std::env::set_var("A2A_KEY_PASSPHRASE", "runtime-surface-test-pass");
    let now_dt = OffsetDateTime::now_utc();
    let now = now_dt.format(&Rfc3339).unwrap();

    init(&dir_a, "org-a", "alice", "harness-a", &now).unwrap();
    init(&dir_b, "org-b", "bob", "harness-b", &now).unwrap();
    init(&dir_c, "org-c", "carol", "harness-c", &now).unwrap();

    save_agent_surface_config(
        &dir_b,
        &AgentSurfaceConfig {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: vec!["codex".into()],
            default_agent: Some("codex".into()),
            allowed_workdir: None,
            custom_agents: vec![],
            agent_execution_modes: Default::default(),
        },
    )
    .unwrap();
    save_agent_surface_config(
        &dir_c,
        &AgentSurfaceConfig {
            version: AGENT_SURFACE_VERSION.into(),
            selected_agents: vec!["claude".into()],
            default_agent: Some("claude".into()),
            allowed_workdir: None,
            custom_agents: vec![],
            agent_execution_modes: Default::default(),
        },
    )
    .unwrap();

    let peer_b = export_peer(&dir_b, &now).unwrap();
    let peer_c = export_peer(&dir_c, &now).unwrap();

    // 1. Tampering `selected_agents` without re-signing fails `import_peer`.
    let mut tampered = peer_b.clone();
    tampered
        .agent_surface
        .as_mut()
        .unwrap()
        .selected_agents
        .push("gemini".into());
    assert!(import_peer(&dir_a, &tampered).is_err());

    // 2. Duplicate agent IDs fail validation even if resigned? Checked by validate_peer_agent_surface.
    let mut dup_agents = peer_b.clone();
    dup_agents
        .agent_surface
        .as_mut()
        .unwrap()
        .selected_agents
        .push("codex".into());
    assert!(import_peer(&dir_a, &dup_agents).is_err());

    // 3. Transplanting `org-c`'s signed `agent_surface` into `org-b`'s PeerBundle fails.
    let mut transplanted = peer_b.clone();
    transplanted.agent_surface = peer_c.agent_surface.clone();
    assert!(import_peer(&dir_a, &transplanted).is_err());

    // 4. Re-labeling `org_id` on `org-c`'s signed `agent_surface` fails signature check.
    let mut relabeled = peer_b.clone();
    let mut forged = peer_c.agent_surface.unwrap();
    forged.org_id = "org-b".into();
    forged.signature.key_id = peer_b.org_key_id.clone();
    relabeled.agent_surface = Some(forged);
    assert!(import_peer(&dir_a, &relabeled).is_err());

    // 5. `surface_descriptor` with mismatched `signature.key_id` is rejected.
    let keys_b = load_stored_keys(&dir_b).unwrap();
    let mut desc = new_surface_descriptor(
        &peer_b.network_id,
        &peer_b.org_id,
        &peer_b.cards[0].resource,
        4096,
        500,
        &(now_dt - Duration::seconds(60)).format(&Rfc3339).unwrap(),
        &(now_dt + Duration::seconds(3600)).format(&Rfc3339).unwrap(),
        Signature {
            key_id: peer_b.org_key_id.clone(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    );
    sign_surface_descriptor(&mut desc, &keys_b.org_key(), &peer_b.org_key_id).unwrap();
    desc.signature.key_id = "wrong-key-id".into();
    let mut bad_desc_peer = peer_b.clone();
    bad_desc_peer.surface_descriptor = Some(desc);
    assert!(import_peer(&dir_a, &bad_desc_peer).is_err());

    // 6. Expired `agent_surface` is rejected by `find_with_peers`.
    let expired_now = (now_dt - Duration::hours(48)).format(&Rfc3339).unwrap();
    let expired_peer_b = export_peer(&dir_b, &expired_now).unwrap();
    import_peer(&dir_a, &expired_peer_b).unwrap();
    assert!(find_with_peers(&dir_a, L0CardFormat::A2aAgentCard, true).is_err());

    // 7. Valid current `peer_b` succeeds and projects `x-a2a-link.agents`.
    import_peer(&dir_a, &peer_b).unwrap();
    let rendered = find_with_peers(&dir_a, L0CardFormat::A2aAgentCard, true).unwrap();
    let cards: Vec<serde_json::Value> = serde_json::from_str(&rendered).unwrap();
    let b_card = cards
        .iter()
        .find(|c| c["x-a2a-link"]["provider"]["org_id"] == "org-b")
        .unwrap();
    assert_eq!(
        b_card["x-a2a-link"]["agents"]["selectedAgents"],
        json!(["codex"])
    );
    assert_eq!(b_card["x-a2a-link"]["agents"]["discoveryOnly"], true);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn peer_compute_surface_signature_binding_rejects_tamper_transplant_and_expiry() {
    let _env_guard = LIGHTWEIGHT_ENV_LOCK.lock().unwrap();
    use a2a_runtime::{
        export_peer, find_with_peers, import_peer, init, list_peers, save_compute_surface_config,
        ComputeApprovalPolicy, ComputeDevice, ComputeJobSpec, ComputeParamSpec, ComputeParamType,
        ComputeSurfaceConfig, L0CardFormat, COMPUTE_SURFACE_VERSION,
    };
    use std::collections::BTreeMap;
    use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "a2a-runtime-compute-sig-{}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let dir_a = base.join("org-a");
    let dir_b = base.join("org-b");
    let dir_c = base.join("org-c");
    let work_b = base.join("work-b");
    let work_c = base.join("work-c");
    std::fs::create_dir_all(&work_b).unwrap();
    std::fs::create_dir_all(&work_c).unwrap();
    std::env::set_var("A2A_KEY_PASSPHRASE", "runtime-compute-test-pass");
    let now_dt = OffsetDateTime::now_utc();
    let now = now_dt.format(&Rfc3339).unwrap();

    init(&dir_a, "org-a", "alice", "harness-a", &now).unwrap();
    init(&dir_b, "org-b", "bob", "harness-b", &now).unwrap();
    init(&dir_c, "org-c", "carol", "harness-c", &now).unwrap();

    let exe_b = std::env::current_exe().unwrap();
    save_compute_surface_config(
        &dir_b,
        &ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "gpu-infer".into(),
                executable: exe_b.clone(),
                args_template: vec!["--steps".into(), "{steps}".into()],
                params: vec![ComputeParamSpec {
                    name: "steps".into(),
                    schema: ComputeParamType::Integer {
                        min: Some(1),
                        max: Some(64),
                    },
                    required: true,
                    default: None,
                    description: Some("Inference steps".into()),
                }],
                workdir: work_b,
                device: ComputeDevice::Gpu,
                device_label: Some("cuda:0".into()),
                approval_policy: ComputeApprovalPolicy::RequireApproval,
                timeout_ms: 5_000,
                max_output_bytes: 65_536,
                description: Some("GPU inference".into()),
                env: BTreeMap::new(),
            }],
        },
    )
    .unwrap();
    save_compute_surface_config(
        &dir_c,
        &ComputeSurfaceConfig {
            version: COMPUTE_SURFACE_VERSION.into(),
            jobs: vec![ComputeJobSpec {
                id: "cpu-bench".into(),
                executable: exe_b,
                args_template: vec![],
                params: vec![],
                workdir: work_c,
                device: ComputeDevice::Cpu,
                device_label: None,
                approval_policy: ComputeApprovalPolicy::ReadOnlyControlled,
                timeout_ms: 2_000,
                max_output_bytes: 4_096,
                description: None,
                env: BTreeMap::new(),
            }],
        },
    )
    .unwrap();

    let peer_b = export_peer(&dir_b, &now).unwrap();
    let peer_c = export_peer(&dir_c, &now).unwrap();
    assert!(peer_b.compute_surface.is_some());

    // 1. Tampering `jobs` without re-signing fails `import_peer`.
    let mut tampered = peer_b.clone();
    tampered.compute_surface.as_mut().unwrap().jobs[0].approval_policy =
        ComputeApprovalPolicy::ReadOnlyControlled;
    assert!(import_peer(&dir_a, &tampered).is_err());

    // 2. Duplicate job IDs fail validation.
    let mut dup = peer_b.clone();
    let first_job = dup.compute_surface.as_ref().unwrap().jobs[0].clone();
    dup.compute_surface.as_mut().unwrap().jobs.push(first_job);
    assert!(import_peer(&dir_a, &dup).is_err());

    // 3. Transplanting `org-c`'s signed `compute_surface` into `org-b` fails.
    let mut transplanted = peer_b.clone();
    transplanted.compute_surface = peer_c.compute_surface.clone();
    assert!(import_peer(&dir_a, &transplanted).is_err());

    // 4. Re-labeling `org_id` + `key_id` on `org-c`'s `compute_surface` fails signature check.
    let mut relabeled = peer_b.clone();
    let mut forged = peer_c.compute_surface.unwrap();
    forged.org_id = "org-b".into();
    forged.signature.key_id = peer_b.org_key_id.clone();
    relabeled.compute_surface = Some(forged);
    assert!(import_peer(&dir_a, &relabeled).is_err());

    // 5. Expired `compute_surface` is rejected by `find_with_peers`.
    let expired_now = (now_dt - Duration::hours(48)).format(&Rfc3339).unwrap();
    let expired_peer_b = export_peer(&dir_b, &expired_now).unwrap();
    import_peer(&dir_a, &expired_peer_b).unwrap();
    assert!(find_with_peers(&dir_a, L0CardFormat::A2aAgentCard, true).is_err());

    // 6. Valid `peer_b` succeeds and projects `x-a2a-link.compute` (`discoveryOnly: true`).
    import_peer(&dir_a, &peer_b).unwrap();
    let peers = list_peers(&dir_a).unwrap();
    assert_eq!(
        peers[0].compute_surface.as_ref().unwrap().jobs[0].id,
        "gpu-infer"
    );

    let rendered = find_with_peers(&dir_a, L0CardFormat::A2aAgentCard, true).unwrap();
    let cards: Vec<serde_json::Value> = serde_json::from_str(&rendered).unwrap();
    let b_card = cards
        .iter()
        .find(|c| c["x-a2a-link"]["provider"]["org_id"] == "org-b")
        .unwrap();
    assert_eq!(b_card["x-a2a-link"]["compute"]["discoveryOnly"], true);
    assert_eq!(
        b_card["x-a2a-link"]["compute"]["jobs"][0]["id"],
        "gpu-infer"
    );
    assert_eq!(
        b_card["x-a2a-link"]["compute"]["jobs"][0]["approvalPolicy"],
        "require_approval"
    );

    // 7. Reject malformed peer compute_surface bounds (unsupported param_type,
    //    duplicate param names, control-char description, oversized params).
    let mut bad_param_type = peer_b.clone();
    bad_param_type.compute_surface.as_mut().unwrap().jobs[0].parameters[0].param_type =
        "shell_cmd".into();
    assert!(import_peer(&dir_a, &bad_param_type)
        .unwrap_err()
        .to_string()
        .contains("unsupported param_type"));

    let mut dup_param = peer_b.clone();
    let p0 = dup_param.compute_surface.as_ref().unwrap().jobs[0].parameters[0].clone();
    dup_param.compute_surface.as_mut().unwrap().jobs[0]
        .parameters
        .push(p0);
    assert!(import_peer(&dir_a, &dup_param)
        .unwrap_err()
        .to_string()
        .contains("duplicate parameter"));

    let mut bad_desc = peer_b.clone();
    bad_desc.compute_surface.as_mut().unwrap().jobs[0].description =
        Some("bad\ndescription".into());
    assert!(import_peer(&dir_a, &bad_desc)
        .unwrap_err()
        .to_string()
        .contains("invalid description"));

    let mut bad_label = peer_b;
    bad_label.compute_surface.as_mut().unwrap().jobs[0].device_label = Some("cuda\x000".into());
    assert!(import_peer(&dir_a, &bad_label)
        .unwrap_err()
        .to_string()
        .contains("invalid device_label"));

    let _ = std::fs::remove_dir_all(&base);
}
