use a2a_adapter::{
    AdapterCapabilities, AdapterError, CommitRequest, CompensateRequest, DangerousAdapter,
    EffectQuery, PrepareRequest,
};
use a2a_adapter_postgres::LinearMemoryLedgerAdapter;
use a2a_crypto::{operation_digest, sha256_jcs, sign_jcs};
use a2a_identity_policy::{signature_value, verify_record, Keyring, RevocationChallenge};
use a2a_protocol::{
    Action, ApprovalDecision, ApprovalRecord, Approver, ApproverRole, AuthnContext,
    BoundedPreAuthorization, CapabilityGrant, CheckpointLease, CheckpointState, CompensationKind,
    CompensationPlan, DecimalString, DecisionRequest, DispatchState, EffectSnapshot, EffectState,
    EndpointRef, ErrorCode, ExecutionFence, FenceMode, IdentityChain, ImpactCheckpoint,
    NormalizedConstraints, OperationDigestInput, PreAuthorizedTask, RateLimit, ReconciliationState,
    RevocationEpoch, RevocationEpochPair, RevocationProof, RevocationSubjectType, RiskClass,
    SideEffect, Signature, SubjectStatus, TaskReceipt, TaskState, TraceBudget, Usage,
    DIGEST_DOMAIN, M2_SPEC_VERSION, SPEC_VERSION,
};
use a2a_runtime::{
    CompensationExecution, DangerousExecution, DangerousRuntime, OnlineRevocationOracle,
    PreAuthorizedExecution, PrecommitRevocationGuard, ReconciliationOutcome,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::json;

const NETWORK: &str = "019b8a10-0000-7000-8000-000000000001";
const CONSTITUTION: &str = "sha256:constitution";
const NOW: &str = "2026-12-11T10:00:00Z";
const ISSUED: &str = "2026-12-11T09:55:00Z";
const EXPIRES: &str = "2026-12-11T10:05:00Z";
const CHALLENGE: &str = "nonce-1234567890";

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
    key_id: &str,
) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    for field in excluded {
        value.as_object_mut().unwrap().remove(*field);
    }
    signature_value(key_id, sign_jcs(key, &value).unwrap())
}

struct Bundle {
    request: DecisionRequest,
    digest: OperationDigestInput,
    grant: CapabilityGrant,
    approvals: Vec<ApprovalRecord>,
    effect_id: String,
    effect_key: String,
}

struct Fixture {
    org_a: SigningKey,
    org_b: SigningKey,
    human_a: SigningKey,
    human_b: SigningKey,
    keyring: Keyring,
    challenge: RevocationChallenge,
}

impl Fixture {
    fn new() -> Self {
        let org_a = key(1);
        let org_b = key(2);
        let human_a = key(10);
        let human_b = key(11);
        let mut keyring = Keyring::default();
        keyring.insert_org_key("org-a", "org-a-root", org_a.verifying_key());
        keyring.insert_org_key("org-b", "org-b-root", org_b.verifying_key());
        keyring.insert_human_key("human-a", "org-a", human_a.verifying_key());
        keyring.insert_human_key("human-b", "org-b", human_b.verifying_key());
        Self {
            org_a,
            org_b,
            human_a,
            human_b,
            keyring,
            challenge: RevocationChallenge::new(CHALLENGE).unwrap(),
        }
    }

    fn caller(&self) -> IdentityChain {
        IdentityChain {
            org_id: "org-a".into(),
            principal_id: "human-a".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-a".into(),
            key_epoch: 1,
        }
    }

    fn endpoint() -> EndpointRef {
        EndpointRef {
            org_id: "org-b".into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-b".into(),
        }
    }

    fn constraints(&self, max_cost: &str) -> NormalizedConstraints {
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
            max_delegation_depth: 1,
        }
    }

    fn bundle(&self, task_id: &str, amount: &str) -> Bundle {
        let resource = "a2a://org-b.example/ledger/entry-1";
        let trace_id = format!("trace-{task_id}");
        let digest = OperationDigestInput {
            digest_domain: DIGEST_DOMAIN.into(),
            normalization_version: "postgres-ledger/v1.0.0".into(),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            trace_id: trace_id.clone(),
            task_id: task_id.into(),
            caller: self.caller(),
            resource_org_id: "org-b".into(),
            executor: Self::endpoint(),
            resource: resource.into(),
            operation: Action::Commit,
            parameters: json!({"entry_id": "entry-1", "amount": amount}),
            risk_class: RiskClass::C,
            side_effect: SideEffect::Compensatable,
            normalized_constraints: self.constraints("50"),
            compensation_plan: Some(CompensationPlan {
                plan_id: "plan-1".into(),
                prepare_action: Some(Action::Prepare),
                commit_action: Action::Commit,
                compensate_action: Some(Action::Compensate),
                compensation_kind: CompensationKind::Automatic,
                compensation_deadline: Some("2026-12-11T11:00:00Z".into()),
                irreversibility_notice: Some("dual approval required".into()),
            }),
        };
        let digest_hash = operation_digest(&digest).unwrap();
        let epochs = RevocationEpochPair {
            caller_org: RevocationEpoch {
                org_id: "org-a".into(),
                epoch: 1,
            },
            resource_org: RevocationEpoch {
                org_id: "org-b".into(),
                epoch: 1,
            },
        };
        let proof = |org: &str, signing_key: &SigningKey| {
            let mut proof = RevocationProof {
                record_type: "RevocationProof".into(),
                proof_id: format!("proof-{org}-{task_id}"),
                network_id: NETWORK.into(),
                issuer_org_id: org.into(),
                subject_type: if org == "org-a" {
                    RevocationSubjectType::Principal
                } else {
                    RevocationSubjectType::Organization
                },
                subject_id: if org == "org-a" { "human-a" } else { org }.into(),
                status: SubjectStatus::Active,
                revocation_epoch: 1,
                as_of: ISSUED.into(),
                expires_at: EXPIRES.into(),
                nonce: CHALLENGE.into(),
                signature: empty_signature(&format!("{org}-root")),
            };
            proof.signature =
                sign_excluding(&proof, &["signature"], signing_key, &format!("{org}-root"));
            proof
        };
        let mut grant = CapabilityGrant {
            record_type: "CapabilityGrant".into(),
            spec_version: SPEC_VERSION.into(),
            capability_id: format!("cap-{task_id}"),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            issuer: Self::endpoint(),
            audience: Self::endpoint(),
            subject: self.caller(),
            resource: resource.into(),
            operation: Action::Commit,
            risk_class: RiskClass::C,
            side_effect: SideEffect::Compensatable,
            constraints: self.constraints("50"),
            task_id: task_id.into(),
            trace_budget_hash: "sha256:budget".into(),
            operation_digest: digest_hash.clone(),
            approval_refs: vec![
                format!("approval-a-{task_id}"),
                format!("approval-b-{task_id}"),
            ],
            dual_control_group_id: Some("dual-control".into()),
            revocation_epochs: epochs.clone(),
            revocation_proofs: vec![proof("org-a", &self.org_a), proof("org-b", &self.org_b)],
            execution_fence: Some(ExecutionFence {
                resource_org_id: "org-b".into(),
                resource: resource.into(),
                fencing_token: 1,
                fence_mode: FenceMode::NativeConditionalWrite,
            }),
            single_use: true,
            nonce: format!("grant-nonce-{task_id}"),
            not_before: ISSUED.into(),
            expires_at: EXPIRES.into(),
            parent_capability_id: None,
            issuer_signature: empty_signature("org-b-root"),
        };
        grant.issuer_signature =
            sign_excluding(&grant, &["issuer_signature"], &self.org_b, "org-b-root");
        let approval = |id: &str,
                        human: &str,
                        org: &str,
                        role: ApproverRole,
                        policy_hash: &str,
                        signing_key: &SigningKey| {
            let mut approval = ApprovalRecord {
                record_type: "ApprovalRecord".into(),
                approval_id: id.into(),
                network_id: NETWORK.into(),
                task_id: task_id.into(),
                approver: Approver {
                    principal_id: human.into(),
                    org_id: org.into(),
                    role,
                    authn_context: AuthnContext {
                        issuer: format!("https://oidc.{org}.example"),
                        subject: format!("subject-{human}"),
                        amr: vec!["pwd".into(), "mfa".into()],
                        assertion_hash: "sha256:assertion".into(),
                    },
                },
                decision: ApprovalDecision::Approve,
                operation_digest: digest_hash.clone(),
                policy_hash: policy_hash.into(),
                trace_budget_hash: "sha256:budget".into(),
                risk_class: RiskClass::C,
                dual_control_group_id: "dual-control".into(),
                revocation_epochs: epochs.clone(),
                constraints: self.constraints("50"),
                issued_at: ISSUED.into(),
                expires_at: EXPIRES.into(),
                single_use_nonce: format!("nonce-{id}"),
                human_signature: empty_signature(human),
            };
            approval.human_signature =
                sign_excluding(&approval, &["human_signature"], signing_key, human);
            approval
        };
        let approvals = vec![
            approval(
                &format!("approval-a-{task_id}"),
                "human-a",
                "org-a",
                ApproverRole::ResponsibleOwner,
                "sha256:org-a-policy",
                &self.human_a,
            ),
            approval(
                &format!("approval-b-{task_id}"),
                "human-b",
                "org-b",
                ApproverRole::ResourceOwner,
                "sha256:org-b-policy",
                &self.human_b,
            ),
        ];
        let mut budget = TraceBudget {
            budget_hash: "sha256:budget".into(),
            max_cost: DecimalString::new("50").unwrap(),
            currency: None,
            max_effect_count: 2,
            max_affected_upper_bound: 2,
            impact_scope: "org-b:ledger".into(),
            root_signature: empty_signature("human-a"),
        };
        budget.root_signature =
            sign_excluding(&budget, &["root_signature"], &self.human_a, "human-a");
        let mut checkpoint = ImpactCheckpoint {
            record_type: "ImpactCheckpoint".into(),
            checkpoint_id: format!("checkpoint-{task_id}"),
            network_id: NETWORK.into(),
            resource_org_id: "org-b".into(),
            trace_id: trace_id.clone(),
            sequence: 1,
            usage_before: Usage {
                cost: DecimalString::new("0").unwrap(),
                effect_count: 0,
                affected_upper_bound: 0,
            },
            requested_delta: Usage {
                cost: DecimalString::new(amount).unwrap(),
                effect_count: 1,
                affected_upper_bound: 1,
            },
            state: CheckpointState::Reserved,
            lease: CheckpointLease {
                reserved_at: ISSUED.into(),
                expires_at: EXPIRES.into(),
            },
            checkpoint_signature: empty_signature("org-b-root"),
        };
        checkpoint.checkpoint_signature = sign_excluding(
            &checkpoint,
            &["checkpoint_signature"],
            &self.org_b,
            "org-b-root",
        );
        let request = DecisionRequest {
            record_type: "DecisionRequest".into(),
            network_id: NETWORK.into(),
            task_id: task_id.into(),
            trace_id,
            requester: self.caller(),
            resource_org_id: "org-b".into(),
            resource: resource.into(),
            operation: Action::Commit,
            parameters: digest.parameters.clone(),
            trace_budget: budget,
            impact_checkpoint: Some(checkpoint),
            parent_capability_id: None,
        };
        Bundle {
            request,
            digest,
            grant,
            approvals,
            effect_id: format!("effect-{task_id}"),
            effect_key: format!("idem-{task_id}"),
        }
    }

    fn actor(&self) -> IdentityChain {
        IdentityChain {
            org_id: "org-b".into(),
            principal_id: "human-b".into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-b".into(),
            key_epoch: 1,
        }
    }

    fn execution<'a>(&'a self, bundle: &'a Bundle) -> DangerousExecution<'a> {
        DangerousExecution {
            request: &bundle.request,
            digest_input: &bundle.digest,
            grant: &bundle.grant,
            approvals: &bundle.approvals,
            keyring: &self.keyring,
            resource_signing_key: &self.org_b,
            resource_key_id: "org-b-root",
            actor: self.actor(),
            expected_revocation_challenge: &self.challenge,
            resource_policy_hash: "sha256:org-b-policy",
            effect_id: &bundle.effect_id,
            effect_idempotency_key: &bundle.effect_key,
            fencing_token: 1,
            now: NOW,
        }
    }

    fn compensation<'a>(
        &'a self,
        bundle: &'a Bundle,
        effect_id: &'a str,
        key: &'a str,
        payload: serde_json::Value,
    ) -> CompensationExecution<'a> {
        CompensationExecution {
            network_id: NETWORK,
            resource_org_id: "org-b",
            task_id: &bundle.request.task_id,
            effect_id,
            effect_idempotency_key: key,
            compensation_of_effect_id: &bundle.effect_id,
            fencing_token: 1,
            payload,
            actor: self.actor(),
            resource_signing_key: &self.org_b,
            resource_key_id: "org-b-root",
            now: NOW,
        }
    }
}

struct FixtureOracle<'a>(&'a Fixture);

#[async_trait]
impl OnlineRevocationOracle for FixtureOracle<'_> {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        let signing_key = if issuer_org_id == "org-a" {
            &self.0.org_a
        } else {
            &self.0.org_b
        };
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("online-{issuer_org_id}-{subject_id}"),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: SubjectStatus::Active,
            revocation_epoch: 1,
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce: challenge.into(),
            signature: empty_signature(&format!("{issuer_org_id}-root")),
        };
        proof.signature = sign_excluding(
            &proof,
            &["signature"],
            signing_key,
            &format!("{issuer_org_id}-root"),
        );
        Ok(proof)
    }
}

async fn execute_bundle(
    runtime: &mut DangerousRuntime<LinearMemoryLedgerAdapter>,
    fixture: &Fixture,
    bundle: &Bundle,
) -> Result<TaskReceipt, ErrorCode> {
    let oracle = FixtureOracle(fixture);
    let mut guard = PrecommitRevocationGuard::default();
    runtime
        .execute_with_revocation(fixture.execution(bundle), &mut guard, &oracle)
        .await
}

#[tokio::test]
async fn v25_and_v04d_commit_dual_boundaries_replay_and_approval_consumption() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-a", "10.5");
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    let receipt = execute_bundle(&mut runtime, &fixture, &bundle)
        .await
        .unwrap();
    assert_eq!(receipt.task_state, TaskState::Succeeded);
    assert_eq!(
        receipt.effect.as_ref().unwrap().state,
        EffectState::Committed
    );
    verify_record(
        &receipt,
        &receipt.signature,
        &["signature", "counter_signature"],
        &fixture.org_b.verifying_key(),
    )
    .unwrap();
    let replay = execute_bundle(&mut runtime, &fixture, &bundle)
        .await
        .unwrap();
    assert_eq!(receipt, replay);
    assert!(matches!(
        runtime
            .adapter()
            .query_effect("org-b", &bundle.effect_key)
            .await
            .unwrap(),
        EffectQuery::Committed(_)
    ));

    let mut other = fixture.bundle("task-other", "1");
    other.approvals = bundle.approvals.clone();
    assert_eq!(
        execute_bundle(&mut runtime, &fixture, &other)
            .await
            .unwrap_err(),
        ErrorCode::ApprovalAlreadyConsumed
    );
}

#[tokio::test]
async fn v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow() {
    let fixture = Fixture::new();
    let mut single = fixture.bundle("task-single", "1");
    single.approvals.pop();
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    assert_eq!(
        execute_bundle(&mut runtime, &fixture, &single)
            .await
            .unwrap_err(),
        ErrorCode::ApprovalDualControlRequired
    );

    let mut tampered = fixture.bundle("task-tampered", "1");
    tampered.approvals[0].operation_digest = "sha256:forged-display".into();
    tampered.approvals[0].human_signature = sign_excluding(
        &tampered.approvals[0],
        &["human_signature"],
        &fixture.human_a,
        "human-a",
    );
    assert_eq!(
        execute_bundle(&mut runtime, &fixture, &tampered)
            .await
            .unwrap_err(),
        ErrorCode::ApprovalDigestMismatch
    );

    let over_budget = fixture.bundle("task-budget", "100");
    assert_eq!(
        execute_bundle(&mut runtime, &fixture, &over_budget)
            .await
            .unwrap_err(),
        ErrorCode::CapBudgetExceeded
    );
}

#[tokio::test]
async fn v09_compensation_is_independently_idempotent_and_failure_requires_manual_action() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-compensation", "10.5");
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    execute_bundle(&mut runtime, &fixture, &bundle)
        .await
        .unwrap();
    let compensation = fixture.compensation(
        &bundle,
        "compensation-1",
        "compensation-key-1",
        json!({"reason": "cancelled"}),
    );
    let receipt = runtime.compensate(compensation).await.unwrap();
    assert_eq!(receipt.task_state, TaskState::Compensated);
    assert_eq!(
        receipt.effect.as_ref().unwrap().compensation_of_effect_id,
        Some(bundle.effect_id.clone())
    );
    let replay = runtime
        .compensate(fixture.compensation(
            &bundle,
            "compensation-1",
            "compensation-key-1",
            json!({"reason": "cancelled"}),
        ))
        .await
        .unwrap();
    assert_eq!(receipt, replay);
    assert_eq!(
        runtime
            .compensate(fixture.compensation(
                &bundle,
                "compensation-1",
                "compensation-key-1",
                json!({"reason": "different-payload"}),
            ))
            .await
            .unwrap_err(),
        ErrorCode::RcptDuplicateEffect
    );

    runtime.adapter().set_fail_compensation(true);
    assert_eq!(
        runtime
            .compensate(fixture.compensation(
                &bundle,
                "compensation-2",
                "compensation-key-2",
                json!({"reason": "unrecoverable"}),
            ))
            .await
            .unwrap_err(),
        ErrorCode::RcptCompensationFailed
    );
    assert_eq!(
        runtime
            .last_receipt(&bundle.request.task_id)
            .unwrap()
            .task_state,
        TaskState::ManualRequired
    );
}

#[tokio::test]
async fn v23g_commit_unknown_cannot_be_compensated_and_online_revocation_fails_closed() {
    struct FailingOracle<'a> {
        fixture: &'a Fixture,
        unreachable: bool,
        capability_revoked: bool,
    }

    #[async_trait]
    impl OnlineRevocationOracle for FailingOracle<'_> {
        async fn query_revocation_proof(
            &self,
            issuer_org_id: &str,
            subject_id: &str,
            subject_type: RevocationSubjectType,
            challenge: &str,
        ) -> Result<RevocationProof, ErrorCode> {
            if self.unreachable {
                return Err(ErrorCode::IdRevocationStateStale);
            }
            let signing_key = if issuer_org_id == "org-a" {
                &self.fixture.org_a
            } else {
                &self.fixture.org_b
            };
            let revoked =
                self.capability_revoked && subject_type == RevocationSubjectType::Capability;
            let mut proof = RevocationProof {
                record_type: "RevocationProof".into(),
                proof_id: format!("online-{issuer_org_id}-{subject_id}"),
                network_id: NETWORK.into(),
                issuer_org_id: issuer_org_id.into(),
                subject_type,
                subject_id: subject_id.into(),
                status: if revoked {
                    SubjectStatus::Revoked
                } else {
                    SubjectStatus::Active
                },
                revocation_epoch: if revoked { 2 } else { 1 },
                as_of: ISSUED.into(),
                expires_at: EXPIRES.into(),
                nonce: challenge.into(),
                signature: empty_signature(&format!("{issuer_org_id}-root")),
            };
            proof.signature = sign_excluding(
                &proof,
                &["signature"],
                signing_key,
                &format!("{issuer_org_id}-root"),
            );
            Ok(proof)
        }
    }

    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-revocation-block", "10.5");
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());

    // V-12b: unreachable online revocation oracle fails closed with 0 side effects.
    let mut guard = PrecommitRevocationGuard::default();
    let unreachable = FailingOracle {
        fixture: &fixture,
        unreachable: true,
        capability_revoked: false,
    };
    assert_eq!(
        runtime
            .execute_with_revocation(fixture.execution(&bundle), &mut guard, &unreachable)
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );

    // V-12a: online revocation oracle reports capability revoked at new epoch -> CAP_REVOKED.
    let revoked_cap = FailingOracle {
        fixture: &fixture,
        unreachable: false,
        capability_revoked: true,
    };
    assert_eq!(
        runtime
            .execute_with_revocation(fixture.execution(&bundle), &mut guard, &revoked_cap)
            .await
            .unwrap_err(),
        ErrorCode::CapRevoked
    );

    // V-23g: commit timeout leaves effect in CommitUnknown -> compensate must fail with RCPT_INVALID_STATE_TRANSITION.
    struct TimeoutOnCommitAdapter(LinearMemoryLedgerAdapter);

    #[async_trait]
    impl a2a_adapter::DangerousAdapter for TimeoutOnCommitAdapter {
        fn capabilities(&self) -> a2a_adapter::AdapterCapabilities {
            self.0.capabilities()
        }

        async fn prepare(
            &self,
            request: &a2a_adapter::PrepareRequest,
        ) -> Result<a2a_protocol::EffectSnapshot, a2a_adapter::AdapterError> {
            let mut prepared = self.0.prepare(request).await?;
            prepared.dispatch_state = a2a_protocol::DispatchState::Dispatched;
            Ok(prepared)
        }

        async fn commit(
            &self,
            _request: &a2a_adapter::CommitRequest,
        ) -> Result<a2a_protocol::EffectSnapshot, a2a_adapter::AdapterError> {
            Err(a2a_adapter::AdapterError::new(
                ErrorCode::RcptEffectUnknown,
                "commit response timed out",
            ))
        }

        async fn query_effect(
            &self,
            resource_org_id: &str,
            effect_idempotency_key: &str,
        ) -> Result<a2a_adapter::EffectQuery, a2a_adapter::AdapterError> {
            self.0
                .query_effect(resource_org_id, effect_idempotency_key)
                .await
        }

        async fn compensate(
            &self,
            request: &a2a_adapter::CompensateRequest,
        ) -> Result<a2a_protocol::EffectSnapshot, a2a_adapter::AdapterError> {
            self.0.compensate(request).await
        }

        async fn advance_fence(
            &self,
            resource_org_id: &str,
        ) -> Result<u64, a2a_adapter::AdapterError> {
            self.0.advance_fence(resource_org_id).await
        }
    }

    let unknown_bundle = fixture.bundle("task-v23g", "10.5");
    let mut unknown_runtime =
        DangerousRuntime::new(TimeoutOnCommitAdapter(LinearMemoryLedgerAdapter::new()));
    let mut guard2 = PrecommitRevocationGuard::default();
    let ok_oracle = FixtureOracle(&fixture);
    let commit_err = unknown_runtime
        .execute_with_revocation(fixture.execution(&unknown_bundle), &mut guard2, &ok_oracle)
        .await
        .unwrap_err();
    assert_eq!(commit_err, ErrorCode::RcptEffectUnknown);
    assert_eq!(
        unknown_runtime
            .compensate(fixture.compensation(
                &unknown_bundle,
                "comp-v23g",
                "comp-key-v23g",
                json!({"reason": "premature"}),
            ))
            .await
            .unwrap_err(),
        ErrorCode::RcptInvalidStateTransition
    );
}

struct SharedTimeoutCommitAdapter {
    inner: std::sync::Arc<LinearMemoryLedgerAdapter>,
}

#[async_trait]
impl DangerousAdapter for SharedTimeoutCommitAdapter {
    fn capabilities(&self) -> AdapterCapabilities {
        self.inner.capabilities()
    }

    async fn prepare(&self, request: &PrepareRequest) -> Result<EffectSnapshot, AdapterError> {
        let mut prepared = self.inner.prepare(request).await?;
        prepared.dispatch_state = DispatchState::Dispatched;
        Ok(prepared)
    }

    async fn commit(&self, _request: &CommitRequest) -> Result<EffectSnapshot, AdapterError> {
        Err(AdapterError::new(
            ErrorCode::RcptEffectUnknown,
            "commit response timed out",
        ))
    }

    async fn query_effect(
        &self,
        resource_org_id: &str,
        effect_idempotency_key: &str,
    ) -> Result<EffectQuery, AdapterError> {
        self.inner
            .query_effect(resource_org_id, effect_idempotency_key)
            .await
    }

    async fn compensate(
        &self,
        request: &CompensateRequest,
    ) -> Result<EffectSnapshot, AdapterError> {
        self.inner.compensate(request).await
    }

    async fn advance_fence(&self, resource_org_id: &str) -> Result<u64, AdapterError> {
        self.inner.advance_fence(resource_org_id).await
    }
}

#[tokio::test]
async fn reconciliation_persistence_updates_state_without_rewriting_effect() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-recon", "10.5");
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    let receipt = execute_bundle(&mut runtime, &fixture, &bundle)
        .await
        .unwrap();
    assert_eq!(receipt.reconciliation_state, ReconciliationState::Pending);

    let confirmed = ReconciliationOutcome {
        state: ReconciliationState::Confirmed,
        audit_event: "rcpt.counter_signed".into(),
    };
    let updated = runtime
        .apply_reconciliation(&bundle.effect_key, &confirmed)
        .unwrap();
    // The signed receipt is immutable: reconciliation lives in a side map.
    assert_eq!(updated.reconciliation_state, ReconciliationState::Pending);
    assert_eq!(
        runtime.reconciliation_state(&bundle.effect_key),
        Some(ReconciliationState::Confirmed)
    );
    assert_eq!(
        updated.effect.as_ref().unwrap().state,
        EffectState::Committed
    );
    // The authoritative effect fact is untouched by reconciliation.
    assert_eq!(
        runtime.effect(&bundle.effect_key).unwrap().state,
        EffectState::Committed
    );
    let stored = runtime
        .last_receipt(&bundle.request.task_id)
        .expect("stored receipt");
    assert_eq!(stored.reconciliation_state, ReconciliationState::Pending);
    // Mutating the receipt in place would invalidate this Ed25519 signature.
    verify_record(
        stored,
        &stored.signature,
        &["signature", "counter_signature"],
        &fixture.org_b.verifying_key(),
    )
    .expect("receipt signature must survive reconciliation persistence");

    // Confirmed is terminal in the reconciliation state machine.
    let regression = ReconciliationOutcome {
        state: ReconciliationState::Pending,
        audit_event: "rcpt.counter_signature_pending".into(),
    };
    assert_eq!(
        runtime
            .apply_reconciliation(&bundle.effect_key, &regression)
            .unwrap_err(),
        ErrorCode::RcptInvalidStateTransition
    );
}

#[tokio::test]
async fn recover_pending_unknowns_sweeps_to_authoritative_terminal() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-sweep", "10.5");
    let inner = std::sync::Arc::new(LinearMemoryLedgerAdapter::new());
    let mut runtime = DangerousRuntime::new(SharedTimeoutCommitAdapter {
        inner: inner.clone(),
    });
    let oracle = FixtureOracle(&fixture);
    let mut guard = PrecommitRevocationGuard::default();
    let commit_err = runtime
        .execute_with_revocation(fixture.execution(&bundle), &mut guard, &oracle)
        .await
        .unwrap_err();
    assert_eq!(commit_err, ErrorCode::RcptEffectUnknown);
    assert_eq!(
        runtime.effect(&bundle.effect_key).unwrap().state,
        EffectState::CommitUnknown
    );

    // The authoritative source now reports the commit did land.
    inner
        .inject_effect_state(
            "org-b",
            &bundle.effect_key,
            EffectState::Committed,
            DispatchState::Dispatched,
        )
        .await;
    let outcomes = runtime
        .recover_pending_unknowns("org-b", NOW, "2026-12-11T11:00:00Z")
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].0, bundle.effect_key);
    assert_eq!(outcomes[0].1.effect.state, EffectState::Committed);
    assert_eq!(outcomes[0].1.code, None);
    assert_eq!(
        runtime.effect(&bundle.effect_key).unwrap().state,
        EffectState::Committed
    );
}

#[tokio::test]
async fn chaos_commit_interrupt_then_cold_start_recovery_converges() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle("task-cold", "10.5");
    let inner = std::sync::Arc::new(LinearMemoryLedgerAdapter::new());
    let mut interrupted = DangerousRuntime::new(SharedTimeoutCommitAdapter {
        inner: inner.clone(),
    });
    let oracle = FixtureOracle(&fixture);
    let mut guard = PrecommitRevocationGuard::default();
    assert_eq!(
        interrupted
            .execute_with_revocation(fixture.execution(&bundle), &mut guard, &oracle)
            .await
            .unwrap_err(),
        ErrorCode::RcptEffectUnknown
    );

    // Simulate the commit having landed on the resource side before the crash.
    inner
        .inject_effect_state(
            "org-b",
            &bundle.effect_key,
            EffectState::Committed,
            DispatchState::Dispatched,
        )
        .await;

    // A fresh process has no local effect record; recovery falls back to the
    // authoritative adapter query and converges to committed.
    let mut restarted = DangerousRuntime::new(SharedTimeoutCommitAdapter {
        inner: inner.clone(),
    });
    assert!(restarted.effect(&bundle.effect_key).is_none());
    let recovered = restarted
        .recover(
            &bundle.effect_id,
            &bundle.effect_key,
            "org-b",
            NOW,
            "2026-12-11T11:00:00Z",
        )
        .await
        .unwrap();
    assert_eq!(recovered.effect.state, EffectState::Committed);
    assert_eq!(recovered.code, None);
    assert_eq!(
        restarted.effect(&bundle.effect_key).unwrap().state,
        EffectState::Committed
    );

    // Without an authoritative answer the restarted process fails closed.
    let blank_inner = std::sync::Arc::new(LinearMemoryLedgerAdapter::new());
    let mut unknown = DangerousRuntime::new(SharedTimeoutCommitAdapter { inner: blank_inner });
    let manual = unknown
        .recover(
            &bundle.effect_id,
            "idem-absent",
            "org-b",
            NOW,
            "2026-12-11T11:00:00Z",
        )
        .await
        .unwrap();
    assert_eq!(manual.effect.state, EffectState::ManualRequired);
    assert_eq!(manual.code, Some(ErrorCode::RcptManualInterventionRequired));
}

fn preauth_bundle(fixture: &Fixture, task_id: &str, amount: &str) -> Bundle {
    let mut bundle = fixture.bundle(task_id, amount);
    bundle.grant.risk_class = RiskClass::B;
    bundle.grant.issuer_signature = sign_excluding(
        &bundle.grant,
        &["issuer_signature"],
        &fixture.org_b,
        "org-b-root",
    );
    bundle
}

fn shifted_bundle(
    fixture: &Fixture,
    source: &Bundle,
    task_id: &str,
    amount: &str,
    trace_id: &str,
    usage_before: &str,
    sequence: u64,
) -> Bundle {
    let mut bundle = fixture.bundle(task_id, amount);
    bundle.grant.risk_class = RiskClass::B;
    bundle.digest.trace_id = trace_id.into();
    bundle.request.trace_id = trace_id.into();
    let digest_hash = operation_digest(&bundle.digest).unwrap();
    bundle.grant.operation_digest = digest_hash;
    bundle.grant.issuer_signature = sign_excluding(
        &bundle.grant,
        &["issuer_signature"],
        &fixture.org_b,
        "org-b-root",
    );
    let checkpoint = bundle.request.impact_checkpoint.as_mut().unwrap();
    checkpoint.trace_id = trace_id.into();
    checkpoint.sequence = sequence;
    checkpoint.usage_before.cost = DecimalString::new(usage_before).unwrap();
    let mut checkpoint = checkpoint.clone();
    checkpoint.checkpoint_signature = sign_excluding(
        &checkpoint,
        &["checkpoint_signature"],
        &fixture.org_b,
        "org-b-root",
    );
    bundle.request.impact_checkpoint = Some(checkpoint);
    let _ = source;
    bundle
}

fn mandate_for(
    fixture: &Fixture,
    bundle: &Bundle,
    threshold: &str,
    expires_at: &str,
) -> BoundedPreAuthorization {
    let mut mandate = BoundedPreAuthorization {
        record_type: "BoundedPreAuthorization".into(),
        spec_version: M2_SPEC_VERSION.into(),
        preauth_id: format!("preauth-{}", bundle.request.trace_id),
        mandate_hash: String::new(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        issuer: EndpointRef {
            org_id: "org-a".into(),
            harness_id: "harness-a".into(),
            instance_id: "instance-a".into(),
        },
        resource_org_id: "org-b".into(),
        resource: bundle.request.resource.clone(),
        holder: fixture.caller(),
        allowed_actions: vec![Action::Commit],
        risk_ceiling: RiskClass::B,
        risk_b_opt_in: true,
        side_effect_ceiling: SideEffect::Compensatable,
        per_task_caps: fixture.constraints("50"),
        aggregate_caps: Usage {
            cost: DecimalString::new("100").unwrap(),
            effect_count: 10,
            affected_upper_bound: 10,
        },
        approval_threshold: Usage {
            cost: DecimalString::new(threshold).unwrap(),
            effect_count: 10,
            affected_upper_bound: 10,
        },
        max_uses: 3,
        not_before: ISSUED.into(),
        expires_at: expires_at.into(),
        issued_at: ISSUED.into(),
        approval_refs: vec![
            format!("approval-a-{}", bundle.request.task_id),
            format!("approval-b-{}", bundle.request.task_id),
        ],
        dual_control_group_id: Some("dual-control".into()),
        policy_hash: "sha256:org-b-policy".into(),
        revocation_epochs: bundle.grant.revocation_epochs.clone(),
        parent_capability_id: None,
        delegation_depth: 0,
        nonce: format!("mandate-nonce-{}", bundle.request.task_id),
        issuer_signature: empty_signature("org-a-root"),
        resource_org_signature: empty_signature("org-b-root"),
    };
    resign_mandate(fixture, &mut mandate);
    mandate
}

fn resign_mandate(fixture: &Fixture, mandate: &mut BoundedPreAuthorization) {
    mandate.mandate_hash.clear();
    mandate.issuer_signature = empty_signature("org-a-root");
    mandate.resource_org_signature = empty_signature("org-b-root");
    let mut value = serde_json::to_value(&*mandate).unwrap();
    for field in ["mandate_hash", "issuer_signature", "resource_org_signature"] {
        value.as_object_mut().unwrap().remove(field);
    }
    mandate.mandate_hash = sha256_jcs(&value).unwrap();
    mandate.issuer_signature = sign_excluding(
        mandate,
        &["issuer_signature", "resource_org_signature"],
        &fixture.org_a,
        "org-a-root",
    );
    mandate.resource_org_signature = sign_excluding(
        mandate,
        &["issuer_signature", "resource_org_signature"],
        &fixture.org_b,
        "org-b-root",
    );
}

fn task_for(
    bundle: &Bundle,
    mandate: &BoundedPreAuthorization,
    use_sequence: u64,
    usage_before: &str,
) -> PreAuthorizedTask {
    let checkpoint = bundle.request.impact_checkpoint.as_ref().unwrap();
    PreAuthorizedTask {
        record_type: "PreAuthorizedTask".into(),
        spec_version: M2_SPEC_VERSION.into(),
        preauth_id: mandate.preauth_id.clone(),
        mandate_hash: mandate.mandate_hash.clone(),
        operation_digest: bundle.grant.operation_digest.clone(),
        use_sequence,
        usage_before: Usage {
            cost: DecimalString::new(usage_before).unwrap(),
            effect_count: 0,
            affected_upper_bound: 0,
        },
        requested_delta: checkpoint.requested_delta.clone(),
        approval_threshold: mandate.approval_threshold.clone(),
    }
}

#[tokio::test]
async fn v06a_preauth_split_accumulates_into_require_approval() {
    let fixture = Fixture::new();
    let first = preauth_bundle(&fixture, "preauth-1", "10.50");
    let mandate = mandate_for(&fixture, &first, "15", EXPIRES);
    let task1 = task_for(&first, &mandate, 1, "0");
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    let oracle = FixtureOracle(&fixture);
    let mut guard = PrecommitRevocationGuard::default();
    let receipt = runtime
        .execute_preauthorized(
            PreAuthorizedExecution {
                execution: fixture.execution(&first),
                mandate: &mandate,
                task: &task1,
            },
            &mut guard,
            &oracle,
        )
        .await
        .unwrap();
    assert_eq!(receipt.task_state, TaskState::Succeeded);
    assert_eq!(runtime.preauth_audits().len(), 1);
    assert_eq!(
        runtime.preauth_audits()[0].audit_event,
        "policy.bounded_preauth_used"
    );

    let second = shifted_bundle(
        &fixture,
        &first,
        "preauth-2",
        "10.50",
        &first.request.trace_id,
        "10.50",
        2,
    );
    let task2 = task_for(&second, &mandate, 2, "10.50");
    let mut guard2 = PrecommitRevocationGuard::default();
    let error = runtime
        .execute_preauthorized(
            PreAuthorizedExecution {
                execution: fixture.execution(&second),
                mandate: &mandate,
                task: &task2,
            },
            &mut guard2,
            &oracle,
        )
        .await
        .unwrap_err();
    assert_eq!(error, ErrorCode::ApprovalRequired);
    let audits = runtime.preauth_audits();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[1].audit_event, "policy.aggregate_impact");
    assert!(audits[1]
        .reason_codes
        .iter()
        .any(|code| code == "aggregate_impact"));
    assert_eq!(
        audits[1].usage_after.cost,
        DecimalString::new("21.00").unwrap()
    );
}

struct MandateRevokingOracle<'a>(&'a Fixture, &'a str);

#[async_trait]
impl OnlineRevocationOracle for MandateRevokingOracle<'_> {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        let signing_key = if issuer_org_id == "org-a" {
            &self.0.org_a
        } else {
            &self.0.org_b
        };
        let revoked = subject_type == RevocationSubjectType::Capability && subject_id == self.1;
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("online-{issuer_org_id}-{subject_id}"),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: if revoked {
                SubjectStatus::Revoked
            } else {
                SubjectStatus::Active
            },
            revocation_epoch: if revoked { 2 } else { 1 },
            as_of: ISSUED.into(),
            expires_at: EXPIRES.into(),
            nonce: challenge.into(),
            signature: empty_signature(&format!("{issuer_org_id}-root")),
        };
        proof.signature = sign_excluding(
            &proof,
            &["signature"],
            signing_key,
            &format!("{issuer_org_id}-root"),
        );
        Ok(proof)
    }
}

#[tokio::test]
async fn preauth_fails_closed_for_revoked_mandate_and_stale_holder_epoch() {
    let fixture = Fixture::new();
    let bundle = preauth_bundle(&fixture, "preauth-revoke", "10.50");
    let mandate = mandate_for(&fixture, &bundle, "100", EXPIRES);
    let task = task_for(&bundle, &mandate, 1, "0");
    let oracle = MandateRevokingOracle(&fixture, &mandate.preauth_id);
    let mut runtime = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    let mut guard = PrecommitRevocationGuard::default();
    let error = runtime
        .execute_preauthorized(
            PreAuthorizedExecution {
                execution: fixture.execution(&bundle),
                mandate: &mandate,
                task: &task,
            },
            &mut guard,
            &oracle,
        )
        .await
        .unwrap_err();
    assert_eq!(error, ErrorCode::CapRevoked);
    assert!(runtime.preauth_audits().is_empty());

    let mut stale = mandate.clone();
    stale.holder.key_epoch = 2;
    resign_mandate(&fixture, &mut stale);
    let task = task_for(&bundle, &stale, 1, "0");
    let mut guard2 = PrecommitRevocationGuard::default();
    let error = runtime
        .execute_preauthorized(
            PreAuthorizedExecution {
                execution: fixture.execution(&bundle),
                mandate: &stale,
                task: &task,
            },
            &mut guard2,
            &FixtureOracle(&fixture),
        )
        .await
        .unwrap_err();
    assert_eq!(error, ErrorCode::IdKeyEpochStale);
    assert!(runtime.preauth_audits().is_empty());
}

#[tokio::test]
async fn preauth_queries_all_four_concurrently_and_preserves_challenge_on_mandate_failure() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct ConcurrentMandateOracle<'a> {
        fixture: &'a Fixture,
        mandate_id: &'a str,
        fail_mandate: AtomicBool,
        active: AtomicUsize,
        max_active: AtomicUsize,
    }

    #[async_trait]
    impl OnlineRevocationOracle for ConcurrentMandateOracle<'_> {
        async fn query_revocation_proof(
            &self,
            issuer_org_id: &str,
            subject_id: &str,
            subject_type: RevocationSubjectType,
            challenge: &str,
        ) -> Result<RevocationProof, ErrorCode> {
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(80)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);

            let status =
                if subject_id == self.mandate_id && self.fail_mandate.load(Ordering::SeqCst) {
                    SubjectStatus::Revoked
                } else {
                    SubjectStatus::Active
                };
            let signing_key = if issuer_org_id == "org-a" {
                &self.fixture.org_a
            } else {
                &self.fixture.org_b
            };
            let mut proof = RevocationProof {
                record_type: "RevocationProof".into(),
                proof_id: format!("proof-{issuer_org_id}-{subject_id}"),
                network_id: NETWORK.into(),
                issuer_org_id: issuer_org_id.into(),
                subject_type,
                subject_id: subject_id.into(),
                status,
                revocation_epoch: 1,
                as_of: ISSUED.into(),
                expires_at: EXPIRES.into(),
                nonce: challenge.into(),
                signature: empty_signature(&format!("{issuer_org_id}-root")),
            };
            proof.signature = sign_excluding(
                &proof,
                &["signature"],
                signing_key,
                &format!("{issuer_org_id}-root"),
            );
            Ok(proof)
        }
    }

    let fixture = Fixture::new();
    let bundle = preauth_bundle(&fixture, "preauth-concurrent-4", "10.50");
    let mandate = mandate_for(&fixture, &bundle, "100", EXPIRES);
    let oracle = ConcurrentMandateOracle {
        fixture: &fixture,
        mandate_id: &mandate.preauth_id,
        fail_mandate: AtomicBool::new(true),
        active: AtomicUsize::new(0),
        max_active: AtomicUsize::new(0),
    };
    let mut guard = PrecommitRevocationGuard::default();
    let challenge = RevocationChallenge::new("preauth-concurrent-4-challenge").unwrap();

    let started = Instant::now();
    let err = guard
        .authorize_preauthorized(
            &bundle.grant,
            &mandate,
            &oracle,
            &challenge,
            NOW,
            &fixture.keyring,
        )
        .await
        .unwrap_err();
    assert_eq!(err, ErrorCode::CapRevoked);
    assert!(
        oracle.max_active.load(Ordering::SeqCst) >= 4,
        "all 4 preauth queries must join concurrently, got max_active={}",
        oracle.max_active.load(Ordering::SeqCst)
    );
    assert!(
        started.elapsed() < Duration::from_millis(240),
        "single join_all of 80ms queries must not serialize sequentially"
    );

    // Because the 4th mandate query failed, the challenge must NOT be consumed yet.
    oracle.fail_mandate.store(false, Ordering::SeqCst);
    guard
        .authorize_preauthorized(
            &bundle.grant,
            &mandate,
            &oracle,
            &challenge,
            NOW,
            &fixture.keyring,
        )
        .await
        .expect("challenge must remain unconsumed after mandate failure");
    // Now that all 4 succeeded, replaying the same challenge must fail closed.
    assert_eq!(
        guard
            .authorize_preauthorized(
                &bundle.grant,
                &mandate,
                &oracle,
                &challenge,
                NOW,
                &fixture.keyring,
            )
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );
}
