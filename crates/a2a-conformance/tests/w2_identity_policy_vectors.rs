use a2a_crypto::{operation_digest, sha256_jcs, sign_jcs};
use a2a_identity_policy::{
    accept_revocation, detect_loop, evaluate_policy, public_key_bytes, register_permanent_id,
    signature_value, validate_card_declaration, validate_causal_child, validate_delegation,
    validate_envelope_domain, validate_key_rotation, verify_capability_card,
    verify_capability_card_signature, verify_grant, verify_ownership_chain,
    verify_revocation_proof, Keyring, PolicyEvaluation, RevocationChallenge,
};
use a2a_protocol::{
    Action, ApprovalDecision, ApprovalRecord, Approver, ApproverRole, AuthnContext, CapabilityCard,
    CapabilityGrant, CapabilityLease, CheckpointLease, CheckpointState, CompensationKind,
    CompensationPlan, DecimalString, DecisionKind, DecisionRequest, EncryptedPayload, EndpointRef,
    Envelope, ErrorCode, ExecutionFence, FenceMode, HarnessRecord, Hop, HpkeEncryption,
    IdentityChain, ImpactCheckpoint, InstanceLease, KeyRotation, KeyStatus, NormalizedConstraints,
    OidcProvider, OidcSubject, OperationDigestInput, OrganizationRoot, OwnerAttestation,
    OwnerSignerType, PrincipalRecord, RateLimit, RevocationEpoch, RevocationEpochPair,
    RevocationMode, RevocationProof, RevocationRecord, RevocationScope, RevocationSubjectType,
    RiskClass, RotationReason, SideEffect, Signature, StaticGenesis, SubjectStatus, TraceBudget,
    Usage, DIGEST_DOMAIN, SPEC_VERSION,
};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const NET_ID: &str = "019b8a10-0000-7000-8000-000000000001";
const CONST_HASH: &str = "sha256:constitution-v021";
const NOW: &str = "2026-12-11T05:00:00Z";
const ISSUED: &str = "2026-12-11T04:55:00Z";
const EXPIRES: &str = "2026-12-11T05:05:00Z";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign_excluding<T: Serialize>(
    record: &T,
    excluded: &[&str],
    signing_key: &SigningKey,
    key_id: &str,
) -> Signature {
    let mut val = serde_json::to_value(record).unwrap();
    let obj = val.as_object_mut().unwrap();
    for field in excluded {
        obj.remove(*field);
    }
    let sig = sign_jcs(signing_key, &val).unwrap();
    signature_value(key_id, sig)
}

fn hash_excluding<T: Serialize>(record: &T, excluded: &[&str]) -> String {
    let mut val = serde_json::to_value(record).unwrap();
    let obj = val.as_object_mut().unwrap();
    for field in excluded {
        obj.remove(*field);
    }
    sha256_jcs(&val).unwrap()
}

fn empty_sig(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

struct TestFixture {
    org_a_key: SigningKey,
    org_b_key: SigningKey,
    org_b_key2: SigningKey,
    human_a_key: SigningKey,
    human_b_key: SigningKey,
    harness_a_key: SigningKey,
    keyring: Keyring,
}

impl TestFixture {
    fn new() -> Self {
        let org_a_key = key(1);
        let org_b_key = key(2);
        let org_b_key2 = key(3);
        let human_a_key = key(10);
        let human_b_key = key(11);
        let harness_a_key = key(20);

        let genesis = StaticGenesis {
            record_type: "StaticGenesis".into(),
            network_id: NET_ID.into(),
            constitution_hash: CONST_HASH.into(),
            created_at: ISSUED.into(),
            governance_mode: "static_federation_m1".into(),
            organizations: vec![
                OrganizationRoot {
                    org_id: "org-a".into(),
                    root_keys: vec![public_key_bytes(
                        "org-a-root-1",
                        org_a_key.verifying_key().to_bytes(),
                    )],
                    security_officer_principal_ids: vec!["human-a".into()],
                    oidc: OidcProvider {
                        issuer: "https://oidc.org-a.example".into(),
                        jwks_uri: "https://oidc.org-a.example/jwks.json".into(),
                        audience: "a2a-link".into(),
                    },
                },
                OrganizationRoot {
                    org_id: "org-b".into(),
                    root_keys: vec![
                        public_key_bytes("org-b-root-1", org_b_key.verifying_key().to_bytes()),
                        public_key_bytes("org-b-root-2", org_b_key2.verifying_key().to_bytes()),
                    ],
                    security_officer_principal_ids: vec!["human-b".into()],
                    oidc: OidcProvider {
                        issuer: "https://oidc.org-b.example".into(),
                        jwks_uri: "https://oidc.org-b.example/jwks.json".into(),
                        audience: "a2a-link".into(),
                    },
                },
            ],
            bootstrap_fingerprints: vec!["sha256:fp-a".into(), "sha256:fp-b".into()],
            genesis_signatures: vec![],
        };
        let mut keyring = Keyring::from_genesis(&genesis).unwrap();
        keyring.insert_human_key("human-a", "org-a", human_a_key.verifying_key());
        keyring.insert_human_key("human-b", "org-b", human_b_key.verifying_key());

        Self {
            org_a_key,
            org_b_key,
            org_b_key2,
            human_a_key,
            human_b_key,
            harness_a_key,
            keyring,
        }
    }

    fn principal_a(&self) -> PrincipalRecord {
        let mut record = PrincipalRecord {
            record_type: "PrincipalRecord".into(),
            principal_id: "human-a".into(),
            principal_type: "human".into(),
            org_id: "org-a".into(),
            authn: OidcSubject {
                issuer: "https://oidc.org-a.example".into(),
                subject: "sub-human-a".into(),
            },
            status: SubjectStatus::Active,
            valid_from: ISSUED.into(),
            org_attestation: empty_sig("org-a-root-1"),
        };
        record.org_attestation = sign_excluding(
            &record,
            &["org_attestation"],
            &self.org_a_key,
            "org-a-root-1",
        );
        record
    }

    fn harness_a(&self, signer_type: OwnerSignerType) -> HarnessRecord {
        let mut record = HarnessRecord {
            record_type: "HarnessRecord".into(),
            harness_id: "harness-a-1".into(),
            owner_principal_id: "human-a".into(),
            org_id: "org-a".into(),
            signing_keys: vec![public_key_bytes(
                "harn-a-sig-1",
                self.harness_a_key.verifying_key().to_bytes(),
            )],
            encryption_keys: vec![],
            key_epoch: 1,
            valid_from: ISSUED.into(),
            owner_attestation: OwnerAttestation {
                signer_type,
                signer_id: match signer_type {
                    OwnerSignerType::Human => "human-a".into(),
                    OwnerSignerType::OrganizationIdentityBroker => "org-a-root-1".into(),
                },
                oidc_issuer: Some("https://oidc.org-a.example".into()),
                oidc_subject: Some("sub-human-a".into()),
                statement_hash: String::new(),
                signature: empty_sig("placeholder"),
            },
            record_signature: None,
        };
        record.owner_attestation.statement_hash =
            hash_excluding(&record, &["owner_attestation", "record_signature"]);
        let (sk, kid) = match signer_type {
            OwnerSignerType::Human => (&self.human_a_key, "human-a"),
            OwnerSignerType::OrganizationIdentityBroker => (&self.org_a_key, "org-a-root-1"),
        };
        record.owner_attestation.signature =
            sign_excluding(&record.owner_attestation, &["signature"], sk, kid);
        record
    }

    fn lease_a(&self) -> InstanceLease {
        let inst_key = key(30);
        let mut lease = InstanceLease {
            record_type: "InstanceLease".into(),
            instance_id: "inst-a-1".into(),
            harness_id: "harness-a-1".into(),
            device_public_key_hash: "sha256:dev-a".into(),
            instance_public_key: public_key_bytes(
                "inst-a-key-1",
                inst_key.verifying_key().to_bytes(),
            ),
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            lease_epoch: 1,
            harness_signature: empty_sig("harn-a-sig-1"),
        };
        lease.harness_signature = sign_excluding(
            &lease,
            &["harness_signature"],
            &self.harness_a_key,
            "harn-a-sig-1",
        );
        lease
    }

    fn caller_chain(&self) -> IdentityChain {
        IdentityChain {
            org_id: "org-a".into(),
            principal_id: "human-a".into(),
            harness_id: "harness-a-1".into(),
            instance_id: "inst-a-1".into(),
            key_epoch: 1,
        }
    }

    fn audience_b(&self) -> EndpointRef {
        EndpointRef {
            org_id: "org-b".into(),
            harness_id: "harness-b-1".into(),
            instance_id: "inst-b-1".into(),
        }
    }

    fn constraints(&self, max_cost: &str, depth: u8) -> NormalizedConstraints {
        NormalizedConstraints {
            max_cost: DecimalString::new(max_cost).unwrap(),
            currency: None,
            max_effect_count: 2,
            rate_limit: RateLimit {
                count: 5,
                window_seconds: 60,
            },
            data_scope: "ledger:entries".into(),
            regions: vec!["us-east".into()],
            max_delegation_depth: depth,
        }
    }

    fn trace_budget(&self, max_cost: &str, max_effects: u32, max_affected: u32) -> TraceBudget {
        let mut budget = TraceBudget {
            budget_hash: "sha256:budget-1".into(),
            max_cost: DecimalString::new(max_cost).unwrap(),
            currency: None,
            max_effect_count: max_effects,
            max_affected_upper_bound: max_affected,
            impact_scope: "org-b:ledger".into(),
            root_signature: empty_sig("human-a"),
        };
        budget.root_signature =
            sign_excluding(&budget, &["root_signature"], &self.human_a_key, "human-a");
        budget
    }

    fn digest_input(
        &self,
        risk_class: RiskClass,
        side_effect: SideEffect,
        action: Action,
    ) -> OperationDigestInput {
        let compensation_plan = if risk_class == RiskClass::A {
            None
        } else {
            Some(CompensationPlan {
                plan_id: "plan-1".into(),
                prepare_action: Some(Action::Prepare),
                commit_action: Action::Commit,
                compensate_action: Some(Action::Compensate),
                compensation_kind: CompensationKind::Automatic,
                compensation_deadline: Some("2026-12-11T06:00:00Z".into()),
                irreversibility_notice: Some("Requires explicit dual approval".into()),
            })
        };
        OperationDigestInput {
            digest_domain: DIGEST_DOMAIN.into(),
            normalization_version: "postgres-ledger/v1.0.0".into(),
            network_id: NET_ID.into(),
            constitution_hash: CONST_HASH.into(),
            trace_id: "trace-1".into(),
            task_id: "task-1".into(),
            caller: self.caller_chain(),
            resource_org_id: "org-b".into(),
            executor: self.audience_b(),
            resource: "a2a://org-b.example/ledger/entry-1".into(),
            operation: action,
            parameters: json!({"entry_id": "entry-1", "amount": "10.5"}),
            risk_class,
            side_effect,
            normalized_constraints: self.constraints("50", 1),
            compensation_plan,
        }
    }

    fn revocation_proof(
        &self,
        issuer_org_id: &str,
        signing_key: &SigningKey,
        key_id: &str,
        epoch: u64,
        status: SubjectStatus,
    ) -> RevocationProof {
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-{issuer_org_id}-{epoch}"),
            network_id: NET_ID.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type: if issuer_org_id == "org-a" {
                RevocationSubjectType::Principal
            } else {
                RevocationSubjectType::Organization
            },
            subject_id: if issuer_org_id == "org-a" {
                "human-a".into()
            } else {
                issuer_org_id.into()
            },
            status,
            revocation_epoch: epoch,
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce: "nonce-1234567890".into(),
            signature: empty_sig(key_id),
        };
        proof.signature = sign_excluding(&proof, &["signature"], signing_key, key_id);
        proof
    }

    fn approval(
        &self,
        spec: (&str, &str, &str, ApproverRole),
        policy_hash: &str,
        digest: &str,
        signing_key: &SigningKey,
    ) -> ApprovalRecord {
        let (approval_id, principal_id, org_id, role) = spec;
        let mut record = ApprovalRecord {
            record_type: "ApprovalRecord".into(),
            approval_id: approval_id.into(),
            network_id: NET_ID.into(),
            task_id: "task-1".into(),
            approver: Approver {
                principal_id: principal_id.into(),
                org_id: org_id.into(),
                role,
                authn_context: AuthnContext {
                    issuer: format!("https://oidc.{org_id}.example"),
                    subject: format!("sub-{principal_id}"),
                    amr: vec!["pwd".into(), "mfa".into()],
                    assertion_hash: "sha256:oidc-assertion".into(),
                },
            },
            decision: ApprovalDecision::Approve,
            operation_digest: digest.into(),
            policy_hash: policy_hash.into(),
            trace_budget_hash: "sha256:budget-1".into(),
            risk_class: RiskClass::C,
            dual_control_group_id: "dcg-1".into(),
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
            constraints: self.constraints("50", 1),
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            single_use_nonce: format!("nonce-{approval_id}"),
            human_signature: empty_sig(principal_id),
        };
        record.human_signature =
            sign_excluding(&record, &["human_signature"], signing_key, principal_id);
        record
    }

    fn checkpoint(
        &self,
        before_cost: &str,
        delta_cost: &str,
        delta_effects: u32,
    ) -> ImpactCheckpoint {
        let mut cp = ImpactCheckpoint {
            record_type: "ImpactCheckpoint".into(),
            checkpoint_id: "cp-1".into(),
            network_id: NET_ID.into(),
            resource_org_id: "org-b".into(),
            trace_id: "trace-1".into(),
            sequence: 1,
            usage_before: Usage {
                cost: DecimalString::new(before_cost).unwrap(),
                effect_count: 0,
                affected_upper_bound: 0,
            },
            requested_delta: Usage {
                cost: DecimalString::new(delta_cost).unwrap(),
                effect_count: delta_effects,
                affected_upper_bound: 1,
            },
            state: CheckpointState::Reserved,
            lease: CheckpointLease {
                reserved_at: ISSUED.into(),
                expires_at: EXPIRES.into(),
            },
            checkpoint_signature: empty_sig("org-b-root-1"),
        };
        cp.checkpoint_signature = sign_excluding(
            &cp,
            &["checkpoint_signature"],
            &self.org_b_key,
            "org-b-root-1",
        );
        cp
    }

    fn dangerous_bundle(
        &self,
    ) -> (
        DecisionRequest,
        OperationDigestInput,
        CapabilityGrant,
        Vec<ApprovalRecord>,
    ) {
        let digest_input =
            self.digest_input(RiskClass::C, SideEffect::Irreversible, Action::Commit);
        let digest = operation_digest(&digest_input).unwrap();
        let proof_a = self.revocation_proof(
            "org-a",
            &self.org_a_key,
            "org-a-root-1",
            1,
            SubjectStatus::Active,
        );
        let proof_b = self.revocation_proof(
            "org-b",
            &self.org_b_key,
            "org-b-root-1",
            1,
            SubjectStatus::Active,
        );
        let mut grant = CapabilityGrant {
            record_type: "CapabilityGrant".into(),
            spec_version: SPEC_VERSION.into(),
            capability_id: "cap-1".into(),
            network_id: NET_ID.into(),
            constitution_hash: CONST_HASH.into(),
            issuer: self.audience_b(),
            audience: self.audience_b(),
            subject: self.caller_chain(),
            resource: digest_input.resource.clone(),
            operation: Action::Commit,
            risk_class: RiskClass::C,
            side_effect: SideEffect::Irreversible,
            constraints: self.constraints("50", 1),
            task_id: "task-1".into(),
            trace_budget_hash: "sha256:budget-1".into(),
            operation_digest: digest.clone(),
            approval_refs: vec!["appr-a".into(), "appr-b".into()],
            dual_control_group_id: Some("dcg-1".into()),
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
            revocation_proofs: vec![proof_a, proof_b],
            execution_fence: Some(ExecutionFence {
                resource_org_id: "org-b".into(),
                resource: digest_input.resource.clone(),
                fencing_token: 42,
                fence_mode: FenceMode::NativeConditionalWrite,
            }),
            single_use: true,
            nonce: "grant-nonce-1".into(),
            not_before: ISSUED.into(),
            expires_at: EXPIRES.into(),
            parent_capability_id: None,
            issuer_signature: empty_sig("org-b-root-1"),
        };
        grant.issuer_signature = sign_excluding(
            &grant,
            &["issuer_signature"],
            &self.org_b_key,
            "org-b-root-1",
        );

        // Distinct org-local policy hashes for Org A and Org B (V-25 requirement).
        let appr_a = self.approval(
            ("appr-a", "human-a", "org-a", ApproverRole::ResponsibleOwner),
            "sha256:org-a-policy-v1",
            &digest,
            &self.human_a_key,
        );
        let appr_b = self.approval(
            ("appr-b", "human-b", "org-b", ApproverRole::ResourceOwner),
            "sha256:org-b-policy-v7",
            &digest,
            &self.human_b_key,
        );
        let request = DecisionRequest {
            record_type: "DecisionRequest".into(),
            network_id: NET_ID.into(),
            task_id: "task-1".into(),
            trace_id: "trace-1".into(),
            requester: self.caller_chain(),
            resource_org_id: "org-b".into(),
            resource: digest_input.resource.clone(),
            operation: Action::Commit,
            parameters: digest_input.parameters.clone(),
            trace_budget: self.trace_budget("50", 2, 2),
            impact_checkpoint: Some(self.checkpoint("0", "10.5", 1)),
            parent_capability_id: None,
        };
        (request, digest_input, grant, vec![appr_a, appr_b])
    }
}

#[test]
fn v01_ownership_chain_accepts_valid_and_rejects_forgery_and_cross_org_keys() {
    let f = TestFixture::new();
    let principal = f.principal_a();
    let harness_human = f.harness_a(OwnerSignerType::Human);
    let harness_broker = f.harness_a(OwnerSignerType::OrganizationIdentityBroker);
    let lease = f.lease_a();

    assert!(verify_ownership_chain(&principal, &harness_human, &lease, &f.keyring, NOW).is_ok());
    assert!(verify_ownership_chain(&principal, &harness_broker, &lease, &f.keyring, NOW).is_ok());

    // Forged human attribution: human-b tries to attest ownership for human-a's harness.
    let mut forged = harness_human.clone();
    forged.owner_attestation.signer_id = "human-b".into();
    forged.owner_attestation.signature = sign_excluding(
        &forged.owner_attestation,
        &["signature"],
        &f.human_b_key,
        "human-b",
    );
    assert_eq!(
        verify_ownership_chain(&principal, &forged, &lease, &f.keyring, NOW),
        Err(ErrorCode::IdOwnershipChainInvalid)
    );

    // Cross-org impersonation: Org B root key signs PrincipalRecord claiming Org A.
    let mut cross_org_principal = principal.clone();
    cross_org_principal.org_attestation = sign_excluding(
        &cross_org_principal,
        &["org_attestation"],
        &f.org_b_key,
        "org-b-root-1",
    );
    assert_eq!(
        verify_ownership_chain(
            &cross_org_principal,
            &harness_human,
            &lease,
            &f.keyring,
            NOW
        ),
        Err(ErrorCode::IdCrossOrgAuthorityDenied)
    );

    // Non-human principal rejected in M1.
    let mut bot_principal = principal.clone();
    bot_principal.principal_type = "agent".into();
    assert_eq!(
        verify_ownership_chain(&bot_principal, &harness_human, &lease, &f.keyring, NOW),
        Err(ErrorCode::IdPrincipalNotHuman)
    );

    // Expired lease rejected.
    assert_eq!(
        verify_ownership_chain(
            &principal,
            &harness_human,
            &lease,
            &f.keyring,
            "2026-12-11T06:00:00Z"
        ),
        Err(ErrorCode::IdInstanceLeaseExpired)
    );
}

#[test]
fn w2_review_rejects_missing_broker_oidc_binding() {
    let f = TestFixture::new();
    let principal = f.principal_a();
    let lease = f.lease_a();
    let mut harness = f.harness_a(OwnerSignerType::OrganizationIdentityBroker);
    harness.owner_attestation.oidc_issuer = None;
    harness.owner_attestation.signature = sign_excluding(
        &harness.owner_attestation,
        &["signature"],
        &f.org_a_key,
        "org-a-root-1",
    );
    assert_eq!(
        verify_ownership_chain(&principal, &harness, &lease, &f.keyring, NOW),
        Err(ErrorCode::IdOwnershipChainInvalid)
    );
}

#[test]
fn w2_review_binds_revocation_proof_to_challenge_and_subject() {
    let f = TestFixture::new();
    let proof = f.revocation_proof(
        "org-a",
        &f.org_a_key,
        "org-a-root-1",
        1,
        SubjectStatus::Active,
    );
    assert!(verify_revocation_proof(
        &proof,
        NET_ID,
        NOW,
        "nonce-1234567890",
        "human-a",
        RevocationSubjectType::Principal,
        &f.keyring,
    )
    .is_ok());
    assert_eq!(
        verify_revocation_proof(
            &proof,
            NET_ID,
            NOW,
            "different-challenge",
            "human-a",
            RevocationSubjectType::Principal,
            &f.keyring,
        ),
        Err(ErrorCode::IdRevocationStateStale)
    );
    assert_eq!(
        verify_revocation_proof(
            &proof,
            NET_ID,
            NOW,
            "nonce-1234567890",
            "human-b",
            RevocationSubjectType::Principal,
            &f.keyring,
        ),
        Err(ErrorCode::IdRevocationStateStale)
    );
}

#[test]
fn w2_review_rejects_same_org_approvers_forging_cross_org_approval() {
    let mut f = TestFixture::new();
    f.keyring
        .insert_human_key("human-b", "org-a", f.human_b_key.verifying_key());
    let (request, digest_input, grant, mut approvals) = f.dangerous_bundle();
    approvals[1].human_signature = sign_excluding(
        &approvals[1],
        &["human_signature"],
        &f.human_b_key,
        "human-b",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::IdCrossOrgAuthorityDenied)
    );
}

#[test]
fn v02_key_rotation_routine_and_recovery_quorum() {
    let f = TestFixture::new();
    let previous = f.harness_a(OwnerSignerType::Human);
    let new_key = key(21);

    let mut routine = KeyRotation {
        record_type: "KeyRotation".into(),
        harness_id: previous.harness_id.clone(),
        old_key_id: "harn-a-sig-1".into(),
        new_key: public_key_bytes("harn-a-sig-2", new_key.verifying_key().to_bytes()),
        new_epoch: 2,
        valid_from: NOW.into(),
        reason: RotationReason::Routine,
        old_key_signature: None,
        new_key_signature: empty_sig("harn-a-sig-2"),
        recovery_attestations: vec![],
    };
    let excl = &[
        "old_key_signature",
        "new_key_signature",
        "recovery_attestations",
    ];
    routine.old_key_signature = Some(sign_excluding(
        &routine,
        excl,
        &f.harness_a_key,
        "harn-a-sig-1",
    ));
    routine.new_key_signature = sign_excluding(&routine, excl, &new_key, "harn-a-sig-2");
    assert!(validate_key_rotation(&previous, &routine, &f.keyring).is_ok());

    // V-02a: skipped epoch rejected.
    let mut bad_epoch = routine.clone();
    bad_epoch.new_epoch = 3;
    assert_eq!(
        validate_key_rotation(&previous, &bad_epoch, &f.keyring),
        Err(ErrorCode::IdRotationInvalid)
    );

    // V-02b: revoked old key rejected.
    let mut revoked_prev = previous.clone();
    revoked_prev.signing_keys[0].status = KeyStatus::Revoked;
    assert_eq!(
        validate_key_rotation(&revoked_prev, &routine, &f.keyring),
        Err(ErrorCode::IdKeyRevoked)
    );

    // Recovery requires >=2 distinct authorized keys in the owning org.
    let mut prev_b = previous.clone();
    prev_b.org_id = "org-b".into();
    let mut recovery = routine;
    recovery.reason = RotationReason::Recovery;
    recovery.old_key_signature = None;
    recovery.new_key_signature = sign_excluding(&recovery, excl, &new_key, "harn-a-sig-2");
    recovery.recovery_attestations = vec![sign_excluding(
        &recovery,
        excl,
        &f.org_b_key,
        "org-b-root-1",
    )];
    assert_eq!(
        validate_key_rotation(&prev_b, &recovery, &f.keyring),
        Err(ErrorCode::IdRecoveryQuorumMissing)
    );
    recovery.recovery_attestations.push(sign_excluding(
        &recovery,
        excl,
        &f.org_b_key2,
        "org-b-root-2",
    ));
    assert!(validate_key_rotation(&prev_b, &recovery, &f.keyring).is_ok());
}

#[test]
fn v03a_permanent_id_cannot_be_reused() {
    let mut seen = BTreeMap::new();
    assert!(register_permanent_id(&mut seen, "harness-a-1").is_ok());
    assert_eq!(
        register_permanent_id(&mut seen, "harness-a-1"),
        Err(ErrorCode::IdReuseForbidden)
    );
}

#[test]
fn v13_revocation_requires_signature_evidence_and_monotonic_epoch() {
    let f = TestFixture::new();
    let mut record = RevocationRecord {
        record_type: "RevocationRecord".into(),
        revocation_id: "rev-1".into(),
        network_id: NET_ID.into(),
        issuer_org_id: "org-a".into(),
        subject_type: RevocationSubjectType::Harness,
        subject_id: "harness-a-1".into(),
        scope: RevocationScope::Federation,
        mode: RevocationMode::Suspend,
        reason_code: "policy_violation".into(),
        evidence_hashes: vec!["sha256:ev-1".into()],
        effective_at: ISSUED.into(),
        expires_at: Some(EXPIRES.into()),
        revocation_epoch: 2,
        appeal_id: None,
        signatures: vec![],
    };
    let mut current_epoch = 1;

    // V-13a: unsigned revocation must fail with ENV_INVALID_SIGNATURE.
    assert_eq!(
        accept_revocation(&record, &mut current_epoch, &f.keyring),
        Err(ErrorCode::EnvInvalidSignature)
    );

    // Cross-org signature rejected.
    record.signatures = vec![sign_excluding(
        &record,
        &["signatures"],
        &f.org_b_key,
        "org-b-root-1",
    )];
    assert_eq!(
        accept_revocation(&record, &mut current_epoch, &f.keyring),
        Err(ErrorCode::IdCrossOrgAuthorityDenied)
    );

    // Valid signature advances monotonic epoch.
    record.signatures = vec![sign_excluding(
        &record,
        &["signatures"],
        &f.org_a_key,
        "org-a-root-1",
    )];
    assert!(accept_revocation(&record, &mut current_epoch, &f.keyring).is_ok());
    assert_eq!(current_epoch, 2);

    // V-13b: replay/rollback epoch rejected.
    assert_eq!(
        accept_revocation(&record, &mut current_epoch, &f.keyring),
        Err(ErrorCode::IdRevocationEpochConflict)
    );
}

#[test]
fn v16_capability_card_verification_and_declarations() {
    let f = TestFixture::new();
    let mut card = CapabilityCard {
        record_type: "CapabilityCard".into(),
        card_id: "card-1".into(),
        network_id: NET_ID.into(),
        provider: f.audience_b(),
        resource: "a2a://org-b.example/ledger/entry-1".into(),
        actions: vec![Action::Prepare, Action::Commit, Action::Compensate],
        input_schema_hash: "sha256:in".into(),
        output_schema_hash: "sha256:out".into(),
        risk_class: RiskClass::C,
        side_effect: SideEffect::Irreversible,
        supports_prepare: true,
        supports_compensation: true,
        requires_human_approval: true,
        fence_mode: FenceMode::NativeConditionalWrite,
        supports_authoritative_query: true,
        endpoint: "https://gw.org-b.example/a2a".into(),
        lease: CapabilityLease {
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            lease_epoch: 1,
        },
        provider_key_id: "org-b-root-1".into(),
        card_signature: empty_sig("org-b-root-1"),
    };
    card.card_signature = sign_excluding(&card, &["card_signature"], &f.org_b_key, "org-b-root-1");

    assert!(verify_capability_card(&card, NET_ID, NOW).is_ok());
    assert!(verify_capability_card_signature(&card, &f.keyring).is_ok());
    assert!(validate_card_declaration(&card).is_ok());

    // V-16b: expired lease rejected.
    assert_eq!(
        verify_capability_card(&card, NET_ID, "2026-12-11T06:00:00Z"),
        Err(ErrorCode::CapCardLeaseExpired)
    );

    // V-16a: tampered card rejected.
    let mut tampered = card.clone();
    tampered.resource = "a2a://org-b.example/ledger/other".into();
    assert_eq!(
        verify_capability_card_signature(&tampered, &f.keyring),
        Err(ErrorCode::CapCardInvalidSignature)
    );

    // V-16a2: provider/endpoint/signer inconsistency is rejected.
    let mut wrong_provider = card.clone();
    wrong_provider.provider_key_id = "org-b-other".into();
    assert_eq!(
        verify_capability_card(&wrong_provider, NET_ID, NOW),
        Err(ErrorCode::CapCardProviderMismatch)
    );

    // V-16c: dangerous card without fencing or prepare consistency rejected.
    let mut bad_decl = card;
    bad_decl.fence_mode = FenceMode::None;
    assert_eq!(
        validate_card_declaration(&bad_decl),
        Err(ErrorCode::CapCardDeclarationMismatch)
    );
}

#[test]
fn v07_v11b_capability_delegation_is_strictly_monotone() {
    let f = TestFixture::new();
    let (_, _, mut parent, _) = f.dangerous_bundle();
    parent.constraints = f.constraints("50", 2);
    parent.issuer_signature =
        sign_excluding(&parent, &["issuer_signature"], &f.org_b_key, "org-b-root-1");
    assert!(verify_grant(&parent, NET_ID, CONST_HASH, NOW, &f.keyring).is_ok());

    let mut child = parent.clone();
    child.capability_id = "cap-2".into();
    child.parent_capability_id = Some(parent.capability_id.clone());
    child.constraints = f.constraints("25", 1);
    assert!(validate_delegation(&parent, &child).is_ok());

    // Budget escalation rejected.
    let mut escalated_cost = child.clone();
    escalated_cost.constraints = f.constraints("60", 1);
    assert_eq!(
        validate_delegation(&parent, &escalated_cost),
        Err(ErrorCode::CapAttenuationViolation)
    );

    // Depth exhaustion rejected.
    let mut leaf = child;
    leaf.constraints.max_delegation_depth = 0;
    let mut grand_child = leaf.clone();
    grand_child.parent_capability_id = Some(leaf.capability_id.clone());
    assert_eq!(
        validate_delegation(&leaf, &grand_child),
        Err(ErrorCode::CapDelegationDepthExceeded)
    );
}

#[test]
fn p01_a_class_lightweight_path_and_pollution_rejection() {
    let f = TestFixture::new();
    let digest_input = f.digest_input(RiskClass::A, SideEffect::None, Action::Read);
    let digest = operation_digest(&digest_input).unwrap();
    let mut grant = CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: SPEC_VERSION.into(),
        capability_id: "cap-a-1".into(),
        network_id: NET_ID.into(),
        constitution_hash: CONST_HASH.into(),
        issuer: f.audience_b(),
        audience: f.audience_b(),
        subject: f.caller_chain(),
        resource: digest_input.resource.clone(),
        operation: Action::Read,
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        constraints: f.constraints("50", 1),
        task_id: "task-1".into(),
        trace_budget_hash: "sha256:budget-1".into(),
        operation_digest: digest,
        approval_refs: vec![],
        dual_control_group_id: None,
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
        execution_fence: None,
        single_use: false,
        nonce: "grant-a-nonce".into(),
        not_before: ISSUED.into(),
        expires_at: EXPIRES.into(),
        parent_capability_id: None,
        issuer_signature: empty_sig("org-b-root-1"),
    };
    grant.issuer_signature =
        sign_excluding(&grant, &["issuer_signature"], &f.org_b_key, "org-b-root-1");
    let request = DecisionRequest {
        record_type: "DecisionRequest".into(),
        network_id: NET_ID.into(),
        task_id: "task-1".into(),
        trace_id: "trace-1".into(),
        requester: f.caller_chain(),
        resource_org_id: "org-b".into(),
        resource: digest_input.resource.clone(),
        operation: Action::Read,
        parameters: digest_input.parameters.clone(),
        trace_budget: f.trace_budget("50", 2, 2),
        impact_checkpoint: None,
        parent_capability_id: None,
    };

    let decision = evaluate_policy(
        PolicyEvaluation {
            request: &request,
            digest_input: &digest_input,
            grant: &grant,
            approvals: &[],
            expected_revocation_challenge: Some(
                &RevocationChallenge::new("nonce-1234567890").unwrap(),
            ),
            resource_policy_hash: "sha256:org-b-policy-v7".into(),
            decided_at: NOW.into(),
        },
        NOW,
        &f.keyring,
        &f.org_b_key,
        "org-b-root-1",
    )
    .unwrap();
    assert_eq!(decision.decision, DecisionKind::Allow);
    assert_eq!(decision.risk_class, RiskClass::A);

    // A-class path must not carry dangerous-path checkpoints/fences.
    let mut polluted = request;
    polluted.impact_checkpoint = Some(f.checkpoint("0", "1", 1));
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &polluted,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &[],
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::PolicyRiskEscalationDenied)
    );
}

#[test]
fn v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates() {
    let f = TestFixture::new();
    let (request, digest_input, grant, approvals) = f.dangerous_bundle();

    // V-25 positive: Org A and Org B hold distinct org-local policy hashes, same operation_digest.
    assert_ne!(approvals[0].policy_hash, approvals[1].policy_hash);
    let decision = evaluate_policy(
        PolicyEvaluation {
            request: &request,
            digest_input: &digest_input,
            grant: &grant,
            approvals: &approvals,
            expected_revocation_challenge: Some(
                &RevocationChallenge::new("nonce-1234567890").unwrap(),
            ),
            resource_policy_hash: "sha256:org-b-policy-v7".into(),
            decided_at: NOW.into(),
        },
        NOW,
        &f.keyring,
        &f.org_b_key,
        "org-b-root-1",
    )
    .unwrap();
    assert_eq!(decision.decision, DecisionKind::Allow);
    assert_eq!(decision.aggregate_risk_class, RiskClass::C);

    // V-25N: single approver rejected.
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &approvals[..1],
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::ApprovalDualControlRequired)
    );

    // V-04a: post-approval parameter tampering breaks digest binding.
    let mut tampered_input = digest_input.clone();
    tampered_input.parameters = json!({"entry_id": "entry-1", "amount": "9999"});
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &tampered_input,
                grant: &grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::CapOperationDigestMismatch)
    );

    // V-04b: TOCTOU revocation epoch drift between approval and grant.
    let mut toctou_approvals = approvals.clone();
    toctou_approvals[0].revocation_epochs.caller_org.epoch = 0;
    toctou_approvals[0].human_signature = sign_excluding(
        &toctou_approvals[0],
        &["human_signature"],
        &f.human_a_key,
        "human-a",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &toctou_approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::ApprovalToctouDetected)
    );

    // V-04c: expired approval is rejected.
    let mut expired_approvals = approvals.clone();
    expired_approvals[0].expires_at = ISSUED.into();
    expired_approvals[0].human_signature = sign_excluding(
        &expired_approvals[0],
        &["human_signature"],
        &f.human_a_key,
        "human-a",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &expired_approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::ApprovalExpired)
    );

    // MFA missing rejected with ApprovalMfaRequired.
    let mut no_mfa = approvals.clone();
    no_mfa[0].approver.authn_context.amr = vec!["pwd".into()];
    no_mfa[0].human_signature =
        sign_excluding(&no_mfa[0], &["human_signature"], &f.human_a_key, "human-a");
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &no_mfa,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::ApprovalMfaRequired)
    );

    // V-12c: online revocation proof reports newer epoch -> CapRevocationEpochStale.
    let mut stale_epoch_grant = grant.clone();
    stale_epoch_grant.revocation_proofs[0] = f.revocation_proof(
        "org-a",
        &f.org_a_key,
        "org-a-root-1",
        2,
        SubjectStatus::Active,
    );
    stale_epoch_grant.issuer_signature = sign_excluding(
        &stale_epoch_grant,
        &["issuer_signature"],
        &f.org_b_key,
        "org-b-root-1",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &stale_epoch_grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::CapRevocationEpochStale)
    );

    // V-12a: online revocation proof reports revoked subject -> IdSubjectRevoked.
    let mut revoked_grant = grant.clone();
    revoked_grant.revocation_proofs[0] = f.revocation_proof(
        "org-a",
        &f.org_a_key,
        "org-a-root-1",
        1,
        SubjectStatus::Revoked,
    );
    revoked_grant.issuer_signature = sign_excluding(
        &revoked_grant,
        &["issuer_signature"],
        &f.org_b_key,
        "org-b-root-1",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &revoked_grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::IdSubjectRevoked)
    );

    // V-12b: missing online revocation proof fails closed with IdRevocationStateStale.
    let mut missing_proof = grant.clone();
    missing_proof.revocation_proofs.pop();
    missing_proof.issuer_signature = sign_excluding(
        &missing_proof,
        &["issuer_signature"],
        &f.org_b_key,
        "org-b-root-1",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &missing_proof,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::IdRevocationStateStale)
    );

    // V-06b: trace budget overflow rejected.
    let mut over_budget_req = request.clone();
    over_budget_req.impact_checkpoint = Some(f.checkpoint("45", "10", 1));
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &over_budget_req,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::PolicyTraceBudgetExceeded)
    );

    // V-06c: non-reserved/stale checkpoint is rejected.
    let mut stale_checkpoint_req = request.clone();
    if let Some(checkpoint) = stale_checkpoint_req.impact_checkpoint.as_mut() {
        checkpoint.state = CheckpointState::Released;
    }
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &stale_checkpoint_req,
                digest_input: &digest_input,
                grant: &grant,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::PolicyTraceCheckpointStale)
    );

    // V-08a: dangerous grant missing execution_fence rejected.
    let mut unfenced = grant;
    unfenced.execution_fence = None;
    unfenced.issuer_signature = sign_excluding(
        &unfenced,
        &["issuer_signature"],
        &f.org_b_key,
        "org-b-root-1",
    );
    assert_eq!(
        evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: &digest_input,
                grant: &unfenced,
                approvals: &approvals,
                expected_revocation_challenge: Some(
                    &RevocationChallenge::new("nonce-1234567890").unwrap()
                ),
                resource_policy_hash: "sha256:org-b-policy-v7".into(),
                decided_at: NOW.into(),
            },
            NOW,
            &f.keyring,
            &f.org_b_key,
            "org-b-root-1",
        ),
        Err(ErrorCode::CapActionDenied)
    );
}

#[test]
fn v08b_v11a_v14a_envelope_domain_causality_and_loop_checks() {
    let f = TestFixture::new();
    let parent = Envelope {
        spec_version: SPEC_VERSION.into(),
        network_id: NET_ID.into(),
        constitution_hash: CONST_HASH.into(),
        message_id: "msg-1".into(),
        message_type: "task.offer".into(),
        trace_id: "trace-1".into(),
        causation_id: None,
        parent_envelope_hash: None,
        sender: f.caller_chain(),
        recipient: f.audience_b(),
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        deadline: EXPIRES.into(),
        nonce: "nonce-1".into(),
        idempotency_key: "idem-1".into(),
        hop: Hop {
            remaining: 4,
            path_hash: vec![],
        },
        capability_id: Some("cap-1".into()),
        payload: EncryptedPayload {
            media_type: "application/json".into(),
            encryption: HpkeEncryption {
                algorithm: "HPKE".into(),
                suite: "X25519-HKDF-SHA256-ChaCha20Poly1305".into(),
                recipient_key_id: "enc-b-1".into(),
                encapsulated_key: "enc".into(),
                aad_hash: "sha256:aad".into(),
            },
            ciphertext: "ct".into(),
            plaintext_hash: "sha256:pt".into(),
        },
        critical_extensions: vec![],
        signature: empty_sig("harn-a-sig-1"),
    };

    assert!(validate_envelope_domain(&parent, NET_ID, CONST_HASH).is_ok());
    assert_eq!(
        validate_envelope_domain(&parent, "fork-net", CONST_HASH),
        Err(ErrorCode::EnvNetworkMismatch)
    );

    let mut child = parent.clone();
    child.message_id = "msg-2".into();
    child.causation_id = Some("msg-1".into());
    child.parent_envelope_hash = Some("sha256:parent-1".into());
    assert!(validate_causal_child(&parent, &child, "sha256:parent-1").is_ok());

    let mut forged_child = child;
    forged_child.trace_id = "trace-forged".into();
    assert_eq!(
        validate_causal_child(&parent, &forged_child, "sha256:parent-1"),
        Err(ErrorCode::EnvCausationChainInvalid)
    );

    let mut visited = BTreeSet::new();
    let edge = (
        "org-a".to_string(),
        "harness-a-1".to_string(),
        "a2a://org-b.example/ledger/entry-1:read".to_string(),
    );
    visited.insert(edge.clone());
    assert_eq!(
        detect_loop(&visited, &edge, false),
        Err(ErrorCode::EnvLoopDetected)
    );
    // P-05: policy-explicitly-allowed A->B->A callback passes.
    assert!(detect_loop(&visited, &edge, true).is_ok());

    // Verify standalone online revocation proof helper rejects expired proof.
    let mut expired_proof = f.revocation_proof(
        "org-a",
        &f.org_a_key,
        "org-a-root-1",
        1,
        SubjectStatus::Active,
    );
    expired_proof.expires_at = ISSUED.into();
    assert_eq!(
        verify_revocation_proof(
            &expired_proof,
            NET_ID,
            NOW,
            "nonce-1234567890",
            "human-a",
            RevocationSubjectType::Principal,
            &f.keyring,
        ),
        Err(ErrorCode::IdRevocationStateStale)
    );
}
