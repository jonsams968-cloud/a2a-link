use a2a_adapter_postgres::LinearMemoryLedgerAdapter;
use a2a_crypto::{hpke_generate_keypair, operation_digest, sign_jcs};
use a2a_identity_policy::{
    evaluate_policy, public_key_bytes, signature_value, Keyring, PolicyEvaluation,
    RevocationChallenge,
};
use a2a_protocol::{
    Action, ApprovalDecision, ApprovalRecord, Approver, ApproverRole, AuthnContext,
    CapabilityGrant, CheckpointLease, CheckpointState, CompensationKind, CompensationPlan,
    DecimalString, DecisionRequest, EncryptedPayload, EndpointRef, Envelope, ErrorCode,
    ExecutionFence, FenceMode, Hop, HpkeEncryption, IdentityChain, ImpactCheckpoint,
    NormalizedConstraints, OidcProvider, OperationDigestInput, OrganizationRoot, RateLimit,
    RevocationEpoch, RevocationEpochPair, RevocationProof, RevocationSubjectType, RiskClass,
    SideEffect, Signature, StaticGenesis, SubjectStatus, TraceBudget, Usage, DIGEST_DOMAIN,
    SPEC_VERSION,
};
use a2a_runtime::{DangerousRuntime, OnlineRevocationOracle, PrecommitRevocationGuard};
use a2a_transport::{
    decode_envelope, encode_envelope, open_envelope, seal_and_sign_envelope, BlindRelay,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::json;

const NOW: &str = "2026-12-11T10:00:00Z";
const ISSUED: &str = "2026-12-11T09:55:00Z";
const EXPIRES: &str = "2026-12-11T10:05:00Z";
const NETWORK: &str = "019b8a10-0000-7000-8000-000000000001";
const CONSTITUTION: &str = "sha256:constitution";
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
    key_id: &str,
) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    for field in excluded {
        value.as_object_mut().unwrap().remove(*field);
    }
    signature_value(key_id, sign_jcs(key, &value).unwrap())
}

fn endpoint() -> EndpointRef {
    EndpointRef {
        org_id: "org-b".into(),
        harness_id: "harness-b".into(),
        instance_id: "instance-b".into(),
    }
}

fn caller() -> IdentityChain {
    IdentityChain {
        org_id: "org-a".into(),
        principal_id: "human-a".into(),
        harness_id: "harness-a".into(),
        instance_id: "instance-a".into(),
        key_epoch: 1,
    }
}

fn constraints() -> NormalizedConstraints {
    NormalizedConstraints {
        max_cost: DecimalString::new("50").unwrap(),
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

pub async fn run() -> Result<String, ErrorCode> {
    let challenge = RevocationChallenge::new("challenge-self-check")?;
    let org_a = key(1);
    let org_b = key(2);
    let human_a = key(10);
    let human_b = key(11);
    let genesis = StaticGenesis {
        record_type: "StaticGenesis".into(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        created_at: ISSUED.into(),
        governance_mode: "static_federation_m1".into(),
        organizations: vec![organization("org-a", &org_a), organization("org-b", &org_b)],
        bootstrap_fingerprints: vec!["sha256:org-a".into(), "sha256:org-b".into()],
        genesis_signatures: vec![],
    };
    let mut keyring = Keyring::from_genesis(&genesis)?;
    keyring.insert_human_key("human-a", "org-a", human_a.verifying_key());
    keyring.insert_human_key("human-b", "org-b", human_b.verifying_key());

    let recipient = hpke_generate_keypair();
    let envelope = seal_and_sign_envelope(
        Envelope {
            spec_version: SPEC_VERSION.into(),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            message_id: "message-self-check".into(),
            message_type: "task.offer".into(),
            trace_id: "trace-self-check".into(),
            causation_id: None,
            parent_envelope_hash: None,
            sender: caller(),
            recipient: endpoint(),
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            deadline: EXPIRES.into(),
            nonce: "nonce-self-check".into(),
            idempotency_key: "idem-self-check".into(),
            hop: Hop {
                remaining: 4,
                path_hash: vec![],
            },
            capability_id: Some("cap-a-self-check".into()),
            payload: EncryptedPayload {
                media_type: String::new(),
                encryption: HpkeEncryption {
                    algorithm: String::new(),
                    suite: String::new(),
                    recipient_key_id: "org-b-encryption".into(),
                    encapsulated_key: String::new(),
                    aad_hash: String::new(),
                },
                ciphertext: String::new(),
                plaintext_hash: String::new(),
            },
            critical_extensions: vec![],
            signature: empty_signature("instance-a"),
        },
        br#"{"entry_id":"entry-1"}"#,
        &recipient.public_key,
        &human_a,
        "instance-a",
    )?;
    let relayed = BlindRelay.route(&encode_envelope(&envelope)?)?;
    let verified = decode_envelope(&relayed.wire, &human_a.verifying_key(), NOW)?;
    let relayed_plaintext = open_envelope(&verified, &recipient.private_key)?;

    let (light_request, light_digest, light_grant) = lightweight_case(&org_b);
    let light_decision = evaluate_policy(
        PolicyEvaluation {
            request: &light_request,
            digest_input: &light_digest,
            grant: &light_grant,
            approvals: &[],
            expected_revocation_challenge: None,
            resource_policy_hash: "sha256:org-b-policy".into(),
            decided_at: NOW.into(),
        },
        NOW,
        &keyring,
        &org_b,
        "org-b-root",
    )?;
    let (request, digest, grant, approvals) = dangerous_case(&org_a, &org_b, &human_a, &human_b);
    let decision = evaluate_policy(
        PolicyEvaluation {
            request: &request,
            digest_input: &digest,
            grant: &grant,
            approvals: &approvals,
            expected_revocation_challenge: Some(&challenge),
            resource_policy_hash: "sha256:org-b-policy".into(),
            decided_at: NOW.into(),
        },
        NOW,
        &keyring,
        &org_b,
        "org-b-root",
    )?;
    let oracle = LocalRevocationOracle {
        org_a: org_a.clone(),
        org_b: org_b.clone(),
        unreachable: false,
        revoked_capability: None,
    };
    let mut revocation_guard = PrecommitRevocationGuard::default();
    let mut dangerous = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
    let receipt = dangerous
        .execute_with_revocation(
            a2a_runtime::DangerousExecution {
                request: &request,
                digest_input: &digest,
                grant: &grant,
                approvals: &approvals,
                keyring: &keyring,
                resource_signing_key: &org_b,
                resource_key_id: "org-b-root",
                actor: IdentityChain {
                    org_id: "org-b".into(),
                    principal_id: "human-b".into(),
                    harness_id: "harness-b".into(),
                    instance_id: "instance-b".into(),
                    key_epoch: 1,
                },
                expected_revocation_challenge: &challenge,
                resource_policy_hash: "sha256:org-b-policy",
                effect_id: "effect-self-check",
                effect_idempotency_key: "effect-idem-self-check",
                fencing_token: 1,
                now: NOW,
            },
            &mut revocation_guard,
            &oracle,
        )
        .await?;
    Ok(format!(
        "genesis_orgs={} relay={} relay_bytes={} a_class={:?} b_class={:?} online_revocation=verified receipt={}",
        genesis.organizations.len(),
        relayed.destination_org_id,
        relayed_plaintext.len(),
        light_decision.decision,
        receipt.task_state,
        decision.operation_digest
    ))
}

struct LocalRevocationOracle {
    org_a: SigningKey,
    org_b: SigningKey,
    unreachable: bool,
    revoked_capability: Option<String>,
}

#[async_trait]
impl OnlineRevocationOracle for LocalRevocationOracle {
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
            &self.org_a
        } else {
            &self.org_b
        };
        let is_revoked_cap = subject_type == RevocationSubjectType::Capability
            && self.revoked_capability.as_deref() == Some(subject_id);
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("online-{issuer_org_id}-{subject_id}"),
            network_id: NETWORK.into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: if is_revoked_cap {
                SubjectStatus::Revoked
            } else {
                SubjectStatus::Active
            },
            revocation_epoch: if is_revoked_cap { 2 } else { 1 },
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

fn organization(org: &str, key: &SigningKey) -> OrganizationRoot {
    OrganizationRoot {
        org_id: org.into(),
        root_keys: vec![public_key_bytes(
            &format!("{org}-root"),
            key.verifying_key().to_bytes(),
        )],
        security_officer_principal_ids: vec![format!("human-{org}")],
        oidc: OidcProvider {
            issuer: format!("https://oidc.{org}.example"),
            jwks_uri: format!("https://oidc.{org}.example/jwks.json"),
            audience: "a2a-link".into(),
        },
    }
}

fn lightweight_case(
    org_b: &SigningKey,
) -> (DecisionRequest, OperationDigestInput, CapabilityGrant) {
    let digest = OperationDigestInput {
        digest_domain: DIGEST_DOMAIN.into(),
        normalization_version: "postgres-ledger/v1.0.0".into(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        trace_id: "trace-light-self-check".into(),
        task_id: "task-light-self-check".into(),
        caller: caller(),
        resource_org_id: "org-b".into(),
        executor: endpoint(),
        resource: RESOURCE.into(),
        operation: Action::Read,
        parameters: json!({"entry_id": "entry-1"}),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        normalized_constraints: constraints(),
        compensation_plan: None,
    };
    let operation_digest = operation_digest(&digest).unwrap();
    let mut grant = CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: SPEC_VERSION.into(),
        capability_id: "cap-a-self-check".into(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        issuer: endpoint(),
        audience: endpoint(),
        subject: caller(),
        resource: RESOURCE.into(),
        operation: Action::Read,
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        constraints: constraints(),
        task_id: "task-light-self-check".into(),
        trace_budget_hash: "sha256:budget".into(),
        operation_digest,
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
        nonce: "grant-light-self-check".into(),
        not_before: ISSUED.into(),
        expires_at: EXPIRES.into(),
        parent_capability_id: None,
        issuer_signature: empty_signature("org-b-root"),
    };
    grant.issuer_signature = sign_excluding(&grant, &["issuer_signature"], org_b, "org-b-root");
    let human_a = key(10);
    let mut budget = TraceBudget {
        budget_hash: "sha256:budget".into(),
        max_cost: DecimalString::new("50").unwrap(),
        currency: None,
        max_effect_count: 2,
        max_affected_upper_bound: 2,
        impact_scope: "org-b:ledger".into(),
        root_signature: empty_signature("human-a"),
    };
    budget.root_signature = sign_excluding(&budget, &["root_signature"], &human_a, "human-a");
    (
        DecisionRequest {
            record_type: "DecisionRequest".into(),
            network_id: NETWORK.into(),
            task_id: "task-light-self-check".into(),
            trace_id: "trace-light-self-check".into(),
            requester: caller(),
            resource_org_id: "org-b".into(),
            resource: RESOURCE.into(),
            operation: Action::Read,
            parameters: digest.parameters.clone(),
            trace_budget: budget,
            impact_checkpoint: None,
            parent_capability_id: None,
        },
        digest,
        grant,
    )
}

fn dangerous_case(
    org_a: &SigningKey,
    org_b: &SigningKey,
    human_a: &SigningKey,
    human_b: &SigningKey,
) -> (
    DecisionRequest,
    OperationDigestInput,
    CapabilityGrant,
    Vec<ApprovalRecord>,
) {
    let digest = OperationDigestInput {
        digest_domain: DIGEST_DOMAIN.into(),
        normalization_version: "postgres-ledger/v1.0.0".into(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        trace_id: "trace-self-check".into(),
        task_id: "task-self-check".into(),
        caller: caller(),
        resource_org_id: "org-b".into(),
        executor: endpoint(),
        resource: RESOURCE.into(),
        operation: Action::Commit,
        parameters: json!({"entry_id": "entry-1", "amount": "10.5"}),
        risk_class: RiskClass::C,
        side_effect: SideEffect::Compensatable,
        normalized_constraints: constraints(),
        compensation_plan: Some(CompensationPlan {
            plan_id: "plan-self-check".into(),
            prepare_action: Some(Action::Prepare),
            commit_action: Action::Commit,
            compensate_action: Some(Action::Compensate),
            compensation_kind: CompensationKind::Automatic,
            compensation_deadline: Some("2026-12-11T11:00:00Z".into()),
            irreversibility_notice: Some("dual approval required".into()),
        }),
    };
    let operation_digest = operation_digest(&digest).unwrap();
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
    let proofs = vec![
        revocation_proof("org-a", org_a),
        revocation_proof("org-b", org_b),
    ];
    let mut grant = CapabilityGrant {
        record_type: "CapabilityGrant".into(),
        spec_version: SPEC_VERSION.into(),
        capability_id: "cap-dangerous-self-check".into(),
        network_id: NETWORK.into(),
        constitution_hash: CONSTITUTION.into(),
        issuer: endpoint(),
        audience: endpoint(),
        subject: caller(),
        resource: RESOURCE.into(),
        operation: Action::Commit,
        risk_class: RiskClass::C,
        side_effect: SideEffect::Compensatable,
        constraints: constraints(),
        task_id: "task-self-check".into(),
        trace_budget_hash: "sha256:budget".into(),
        operation_digest: operation_digest.clone(),
        approval_refs: vec!["approval-a".into(), "approval-b".into()],
        dual_control_group_id: Some("dual-self-check".into()),
        revocation_epochs: epochs.clone(),
        revocation_proofs: proofs,
        execution_fence: Some(ExecutionFence {
            resource_org_id: "org-b".into(),
            resource: RESOURCE.into(),
            fencing_token: 1,
            fence_mode: FenceMode::NativeConditionalWrite,
        }),
        single_use: true,
        nonce: "grant-self-check".into(),
        not_before: ISSUED.into(),
        expires_at: EXPIRES.into(),
        parent_capability_id: None,
        issuer_signature: empty_signature("org-b-root"),
    };
    grant.issuer_signature = sign_excluding(&grant, &["issuer_signature"], org_b, "org-b-root");
    let approvals = vec![
        approval(
            "approval-a",
            "human-a",
            "org-a",
            ApproverRole::ResponsibleOwner,
            &operation_digest,
            &epochs,
            human_a,
        ),
        approval(
            "approval-b",
            "human-b",
            "org-b",
            ApproverRole::ResourceOwner,
            &operation_digest,
            &epochs,
            human_b,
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
    budget.root_signature = sign_excluding(&budget, &["root_signature"], human_a, "human-a");
    let mut checkpoint = ImpactCheckpoint {
        record_type: "ImpactCheckpoint".into(),
        checkpoint_id: "checkpoint-self-check".into(),
        network_id: NETWORK.into(),
        resource_org_id: "org-b".into(),
        trace_id: "trace-self-check".into(),
        sequence: 1,
        usage_before: Usage {
            cost: DecimalString::new("0").unwrap(),
            effect_count: 0,
            affected_upper_bound: 0,
        },
        requested_delta: Usage {
            cost: DecimalString::new("10.5").unwrap(),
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
    checkpoint.checkpoint_signature =
        sign_excluding(&checkpoint, &["checkpoint_signature"], org_b, "org-b-root");
    (
        DecisionRequest {
            record_type: "DecisionRequest".into(),
            network_id: NETWORK.into(),
            task_id: "task-self-check".into(),
            trace_id: "trace-self-check".into(),
            requester: caller(),
            resource_org_id: "org-b".into(),
            resource: RESOURCE.into(),
            operation: Action::Commit,
            parameters: digest.parameters.clone(),
            trace_budget: budget,
            impact_checkpoint: Some(checkpoint),
            parent_capability_id: None,
        },
        digest,
        grant,
        approvals,
    )
}

fn revocation_proof(org: &str, key: &SigningKey) -> RevocationProof {
    let mut proof = RevocationProof {
        record_type: "RevocationProof".into(),
        proof_id: format!("proof-{org}-self-check"),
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
        nonce: "challenge-self-check".into(),
        signature: empty_signature(&format!("{org}-root")),
    };
    proof.signature = sign_excluding(&proof, &["signature"], key, &format!("{org}-root"));
    proof
}

#[allow(clippy::too_many_arguments)]
fn approval(
    id: &str,
    human: &str,
    org: &str,
    role: ApproverRole,
    digest: &str,
    epochs: &RevocationEpochPair,
    key: &SigningKey,
) -> ApprovalRecord {
    let mut approval = ApprovalRecord {
        record_type: "ApprovalRecord".into(),
        approval_id: id.into(),
        network_id: NETWORK.into(),
        task_id: "task-self-check".into(),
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
        operation_digest: digest.into(),
        policy_hash: format!("sha256:{org}-policy"),
        trace_budget_hash: "sha256:budget".into(),
        risk_class: RiskClass::C,
        dual_control_group_id: "dual-self-check".into(),
        revocation_epochs: epochs.clone(),
        constraints: constraints(),
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        single_use_nonce: format!("nonce-{id}"),
        human_signature: empty_signature(human),
    };
    approval.human_signature = sign_excluding(&approval, &["human_signature"], key, human);
    approval
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selfcheck_exercises_online_revocation_and_fails_closed() {
        let challenge = RevocationChallenge::new("challenge-self-check").unwrap();
        let summary = run().await.unwrap();
        assert!(summary.contains("online_revocation=verified"));
        assert!(summary.contains("b_class=Succeeded"));

        let org_a = key(1);
        let org_b = key(2);
        let human_a = key(10);
        let human_b = key(11);
        let genesis = StaticGenesis {
            record_type: "StaticGenesis".into(),
            network_id: NETWORK.into(),
            constitution_hash: CONSTITUTION.into(),
            created_at: ISSUED.into(),
            governance_mode: "static_federation_m1".into(),
            organizations: vec![organization("org-a", &org_a), organization("org-b", &org_b)],
            bootstrap_fingerprints: vec!["sha256:org-a".into(), "sha256:org-b".into()],
            genesis_signatures: vec![],
        };
        let mut keyring = Keyring::from_genesis(&genesis).unwrap();
        keyring.insert_human_key("human-a", "org-a", human_a.verifying_key());
        keyring.insert_human_key("human-b", "org-b", human_b.verifying_key());
        let (request, digest, grant, approvals) =
            dangerous_case(&org_a, &org_b, &human_a, &human_b);

        let mut dangerous = DangerousRuntime::new(LinearMemoryLedgerAdapter::new());
        let mut guard = PrecommitRevocationGuard::default();
        let unreachable_oracle = LocalRevocationOracle {
            org_a: org_a.clone(),
            org_b: org_b.clone(),
            unreachable: true,
            revoked_capability: None,
        };
        let exec = || a2a_runtime::DangerousExecution {
            request: &request,
            digest_input: &digest,
            grant: &grant,
            approvals: &approvals,
            keyring: &keyring,
            resource_signing_key: &org_b,
            resource_key_id: "org-b-root",
            actor: IdentityChain {
                org_id: "org-b".into(),
                principal_id: "human-b".into(),
                harness_id: "harness-b".into(),
                instance_id: "instance-b".into(),
                key_epoch: 1,
            },
            expected_revocation_challenge: &challenge,
            resource_policy_hash: "sha256:org-b-policy",
            effect_id: "effect-self-check-neg",
            effect_idempotency_key: "effect-idem-self-check-neg",
            fencing_token: 1,
            now: NOW,
        };
        assert_eq!(
            dangerous
                .execute_with_revocation(exec(), &mut guard, &unreachable_oracle)
                .await
                .unwrap_err(),
            ErrorCode::IdRevocationStateStale
        );

        let revoked_oracle = LocalRevocationOracle {
            org_a: org_a.clone(),
            org_b: org_b.clone(),
            unreachable: false,
            revoked_capability: Some(grant.capability_id.clone()),
        };
        assert_eq!(
            dangerous
                .execute_with_revocation(exec(), &mut guard, &revoked_oracle)
                .await
                .unwrap_err(),
            ErrorCode::CapRevoked
        );
    }
}
