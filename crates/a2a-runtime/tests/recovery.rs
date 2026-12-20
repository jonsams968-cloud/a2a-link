use a2a_adapter::{CommitRequest, DangerousAdapter, PrepareRequest};
use a2a_adapter_postgres::LinearMemoryLedgerAdapter;
use a2a_crypto::sign_jcs;
use a2a_identity_policy::{signature_value, Keyring, RevocationChallenge};
use a2a_protocol::{
    CapabilityGrant, CounterSignature, DecimalString, DispatchState, EffectSnapshot, EffectState,
    EndpointRef, ErrorCode, ExecutionFence, IdentityChain, NormalizedConstraints, RateLimit,
    ReconciliationState, RevocationEpoch, RevocationEpochPair, RevocationProof,
    RevocationSubjectType, RiskClass, SideEffect, Signature, SubjectStatus, TaskReceipt, TaskState,
};
use a2a_runtime::{
    commit_failure_outcome, counter_sign_receipt, reconcile_receipt, recover_commit_unknown,
    recover_missing_effect, OnlineRevocationOracle, PrecommitRevocationGuard,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::Serialize;

const NOW: &str = "2026-12-11T10:00:00Z";
const LATER: &str = "2026-12-11T10:01:00Z";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn effect(state: EffectState, dispatch: DispatchState) -> EffectSnapshot {
    EffectSnapshot {
        effect_id: "effect-1".into(),
        effect_idempotency_key: "idem-1".into(),
        state,
        dispatch_state: dispatch,
        fencing_token: Some(1),
        external_reference: None,
        attempt: 1,
        compensation_of_effect_id: None,
        committed_at: None,
    }
}

fn prepare() -> PrepareRequest {
    PrepareRequest {
        resource_org_id: "org-b".into(),
        task_id: "task-1".into(),
        effect_id: "effect-1".into(),
        effect_idempotency_key: "idem-1".into(),
        capability_id: "cap-1".into(),
        approval_ids: vec!["approval-1".into()],
        fencing_token: 1,
        payload: vec![1],
        occurred_at: NOW.into(),
    }
}

fn commit() -> CommitRequest {
    CommitRequest {
        resource_org_id: "org-b".into(),
        effect_id: "effect-1".into(),
        effect_idempotency_key: "idem-1".into(),
        fencing_token: 1,
        occurred_at: NOW.into(),
    }
}

#[tokio::test]
async fn v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition() {
    let not_dispatched = commit_failure_outcome(
        &effect(EffectState::CommitIntent, DispatchState::NotDispatched),
        ErrorCode::RcptFencingTokenStale,
    );
    assert_eq!(not_dispatched.effect.state, EffectState::NotCommitted);
    let dispatched = commit_failure_outcome(
        &effect(EffectState::CommitIntent, DispatchState::Dispatched),
        ErrorCode::RcptEffectUnknown,
    );
    assert_eq!(dispatched.effect.state, EffectState::CommitUnknown);

    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    adapter.commit(&commit()).await.unwrap();
    let current = effect(EffectState::CommitUnknown, DispatchState::Unknown);
    let recovered = recover_commit_unknown(&adapter, &current, "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(recovered.effect.state, EffectState::Committed);
    assert_eq!(recovered.code, None);

    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    adapter
        .inject_effect_state(
            "org-b",
            "idem-1",
            EffectState::NotCommitted,
            DispatchState::NotDispatched,
        )
        .await;
    let recovered = recover_commit_unknown(&adapter, &current, "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(recovered.effect.state, EffectState::NotCommitted);

    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    let transient = recover_commit_unknown(&adapter, &current, "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(transient.effect.state, EffectState::CommitUnknown);
    assert_eq!(transient.code, Some(ErrorCode::RcptEffectUnknown));
    let expired = recover_commit_unknown(&adapter, &current, "org-b", LATER, LATER)
        .await
        .unwrap();
    assert_eq!(expired.effect.state, EffectState::ManualRequired);
    assert_eq!(
        recover_commit_unknown(
            &adapter,
            &effect(EffectState::CommitIntent, DispatchState::NotDispatched),
            "org-b",
            NOW,
            LATER,
        )
        .await
        .unwrap_err(),
        ErrorCode::RcptInvalidStateTransition
    );
}

#[tokio::test]
async fn cold_start_recovery_falls_back_to_authoritative_query() {
    // Local effect record is gone after a restart; a Committed authoritative
    // answer is adopted verbatim.
    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    adapter.commit(&commit()).await.unwrap();
    let recovered = recover_missing_effect(&adapter, "effect-1", "idem-1", "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(recovered.effect.state, EffectState::Committed);
    assert_eq!(recovered.code, None);
    assert_eq!(recovered.audit_event, "eff.recovered_committed");

    // A NotCommitted terminal answer is adopted with zero inferred side effects.
    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    adapter
        .inject_effect_state(
            "org-b",
            "idem-1",
            EffectState::NotCommitted,
            DispatchState::NotDispatched,
        )
        .await;
    let recovered = recover_missing_effect(&adapter, "effect-1", "idem-1", "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(recovered.effect.state, EffectState::NotCommitted);
    assert_eq!(recovered.code, None);

    // Inconclusive authoritative answer, expired deadline and no-authoritative
    // adapter all fail closed to ManualRequired instead of guessing.
    let adapter = LinearMemoryLedgerAdapter::new();
    adapter.prepare(&prepare()).await.unwrap();
    let inconclusive = recover_missing_effect(&adapter, "effect-1", "idem-1", "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(inconclusive.effect.state, EffectState::ManualRequired);
    assert_eq!(
        inconclusive.code,
        Some(ErrorCode::RcptManualInterventionRequired)
    );

    let expired = recover_missing_effect(&adapter, "effect-1", "idem-1", "org-b", LATER, LATER)
        .await
        .unwrap();
    assert_eq!(expired.effect.state, EffectState::ManualRequired);

    struct NoQueryAdapter(LinearMemoryLedgerAdapter);

    #[async_trait]
    impl DangerousAdapter for NoQueryAdapter {
        fn capabilities(&self) -> a2a_adapter::AdapterCapabilities {
            let mut capabilities = self.0.capabilities();
            capabilities.supports_authoritative_query = false;
            capabilities
        }

        async fn prepare(
            &self,
            request: &PrepareRequest,
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.0.prepare(request).await
        }

        async fn commit(
            &self,
            request: &CommitRequest,
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.0.commit(request).await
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
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.0.compensate(request).await
        }

        async fn advance_fence(
            &self,
            resource_org_id: &str,
        ) -> Result<u64, a2a_adapter::AdapterError> {
            self.0.advance_fence(resource_org_id).await
        }
    }

    let no_query = NoQueryAdapter(LinearMemoryLedgerAdapter::new());
    let manual = recover_missing_effect(&no_query, "effect-1", "idem-1", "org-b", NOW, LATER)
        .await
        .unwrap();
    assert_eq!(manual.effect.state, EffectState::ManualRequired);
    assert_eq!(manual.code, Some(ErrorCode::RcptManualInterventionRequired));
}

#[tokio::test]
async fn cold_start_recovery_rejects_mismatched_authoritative_proof() {
    struct ForgedProofAdapter {
        inner: LinearMemoryLedgerAdapter,
        proof: EffectSnapshot,
    }

    #[async_trait]
    impl DangerousAdapter for ForgedProofAdapter {
        fn capabilities(&self) -> a2a_adapter::AdapterCapabilities {
            self.inner.capabilities()
        }

        async fn prepare(
            &self,
            request: &PrepareRequest,
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.inner.prepare(request).await
        }

        async fn commit(
            &self,
            request: &CommitRequest,
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.inner.commit(request).await
        }

        async fn query_effect(
            &self,
            _resource_org_id: &str,
            _effect_idempotency_key: &str,
        ) -> Result<a2a_adapter::EffectQuery, a2a_adapter::AdapterError> {
            Ok(a2a_adapter::EffectQuery::Committed(self.proof.clone()))
        }

        async fn compensate(
            &self,
            request: &a2a_adapter::CompensateRequest,
        ) -> Result<EffectSnapshot, a2a_adapter::AdapterError> {
            self.inner.compensate(request).await
        }

        async fn advance_fence(
            &self,
            resource_org_id: &str,
        ) -> Result<u64, a2a_adapter::AdapterError> {
            self.inner.advance_fence(resource_org_id).await
        }
    }

    let base = effect(EffectState::Committed, DispatchState::Dispatched);

    let mut wrong_effect_id = base.clone();
    wrong_effect_id.effect_id = "effect-other".into();

    let mut wrong_idempotency_key = base.clone();
    wrong_idempotency_key.effect_idempotency_key = "idem-other".into();

    let mut wrong_state = base.clone();
    wrong_state.state = EffectState::NotCommitted;

    for proof in [wrong_effect_id, wrong_idempotency_key, wrong_state] {
        let adapter = ForgedProofAdapter {
            inner: LinearMemoryLedgerAdapter::new(),
            proof,
        };
        let outcome = recover_missing_effect(&adapter, "effect-1", "idem-1", "org-b", NOW, LATER)
            .await
            .unwrap();
        assert_eq!(outcome.effect.state, EffectState::ManualRequired);
        assert_eq!(
            outcome.code,
            Some(ErrorCode::RcptManualInterventionRequired)
        );
        assert_eq!(outcome.audit_event, "eff.manual_required");
    }
}

struct Oracle {
    org_a: SigningKey,
    org_b: SigningKey,
    fail: bool,
    revoked: bool,
    capability_revoked: bool,
    expired: bool,
    newer_epoch: bool,
}

impl Oracle {
    fn new() -> Self {
        Self {
            org_a: key(1),
            org_b: key(2),
            fail: false,
            revoked: false,
            capability_revoked: false,
            expired: false,
            newer_epoch: false,
        }
    }
}

#[async_trait]
impl OnlineRevocationOracle for Oracle {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode> {
        if self.fail {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let signing_key = if issuer_org_id == "org-a" {
            &self.org_a
        } else {
            &self.org_b
        };
        let mut proof = RevocationProof {
            record_type: "RevocationProof".into(),
            proof_id: format!("proof-{issuer_org_id}"),
            network_id: "network-1".into(),
            issuer_org_id: issuer_org_id.into(),
            subject_type,
            subject_id: subject_id.into(),
            status: if self.revoked
                || (self.capability_revoked && subject_type == RevocationSubjectType::Capability)
            {
                SubjectStatus::Revoked
            } else {
                SubjectStatus::Active
            },
            revocation_epoch: if self.newer_epoch { 2 } else { 1 },
            as_of: "2026-12-11T09:59:00Z".into(),
            expires_at: if self.expired {
                "2026-12-11T09:59:00Z".into()
            } else {
                LATER.into()
            },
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

fn sign_excluding<T: Serialize>(record: &T, key: &SigningKey, key_id: &str) -> Signature {
    let mut value = serde_json::to_value(record).unwrap();
    value.as_object_mut().unwrap().remove("signature");
    signature_value(key_id, sign_jcs(key, &value).unwrap())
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
        capability_id: "cap-1".into(),
        network_id: "network-1".into(),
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
        operation: a2a_protocol::Action::Commit,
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
        task_id: "task-1".into(),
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
        nonce: "nonce".into(),
        not_before: "2026-12-11T09:00:00Z".into(),
        expires_at: LATER.into(),
        parent_capability_id: None,
        issuer_signature: Signature {
            key_id: "org-b-root".into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    }
}

#[tokio::test]
async fn v12_online_revocation_is_bound_fresh_and_fail_closed() {
    let challenge = RevocationChallenge::new("challenge-1").unwrap();
    let oracle = Oracle::new();
    let mut keyring = Keyring::default();
    keyring.insert_org_key("org-a", "org-a-root", oracle.org_a.verifying_key());
    keyring.insert_org_key("org-b", "org-b-root", oracle.org_b.verifying_key());
    let mut guard = PrecommitRevocationGuard::default();
    guard
        .authorize(&grant(), &oracle, &challenge, NOW, &keyring)
        .await
        .unwrap();
    assert_eq!(
        guard
            .authorize(&grant(), &oracle, &challenge, NOW, &keyring)
            .await
            .unwrap_err(),
        ErrorCode::IdRevocationStateStale
    );

    for (mode, expected) in [
        ("revoked", ErrorCode::IdSubjectRevoked),
        ("capability_revoked", ErrorCode::CapRevoked),
        ("expired", ErrorCode::IdRevocationStateStale),
        ("failed", ErrorCode::IdRevocationStateStale),
        ("newer", ErrorCode::CapRevocationEpochStale),
    ] {
        let mut oracle = Oracle::new();
        match mode {
            "revoked" => oracle.revoked = true,
            "capability_revoked" => oracle.capability_revoked = true,
            "expired" => oracle.expired = true,
            "failed" => oracle.fail = true,
            _ => oracle.newer_epoch = true,
        }
        let mut guard = PrecommitRevocationGuard::default();
        assert_eq!(
            guard
                .authorize(&grant(), &oracle, &challenge, NOW, &keyring)
                .await
                .unwrap_err(),
            expected
        );
    }
}

fn signed_receipt(signing_key: &SigningKey) -> TaskReceipt {
    let actor = IdentityChain {
        org_id: "org-b".into(),
        principal_id: "human-b".into(),
        harness_id: "harness-b".into(),
        instance_id: "instance-b".into(),
        key_epoch: 1,
    };
    let mut receipt = TaskReceipt {
        record_type: "TaskReceipt".into(),
        receipt_id: "receipt-1".into(),
        network_id: "network-1".into(),
        task_id: "task-1".into(),
        sequence: 1,
        previous_receipt_hash: None,
        task_state: TaskState::Succeeded,
        actor,
        occurred_at: NOW.into(),
        result_hash: Some("sha256:result".into()),
        error: None,
        effect: Some(effect(EffectState::Committed, DispatchState::Dispatched)),
        reconciliation_state: ReconciliationState::Pending,
        evidence_hashes: vec![],
        counter_signature: None,
        signature: Signature {
            key_id: "org-b-root".into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    let mut value = serde_json::to_value(&receipt).unwrap();
    value.as_object_mut().unwrap().remove("signature");
    value.as_object_mut().unwrap().remove("counter_signature");
    receipt.signature = signature_value("org-b-root", sign_jcs(signing_key, &value).unwrap());
    receipt
}

#[test]
fn v17_reconciliation_preserves_committed_fact_and_disputes_tampering() {
    let signing_key = key(2);
    let verifying_key = signing_key.verifying_key();
    let counterparty_key = key(1);
    let counterparty_verifying_key = counterparty_key.verifying_key();
    let counterparty = IdentityChain {
        org_id: "org-a".into(),
        principal_id: "human-a".into(),
        harness_id: "harness-a".into(),
        instance_id: "instance-a".into(),
        key_epoch: 1,
    };
    let receipt = signed_receipt(&signing_key);
    let pending =
        reconcile_receipt(&receipt, None, &verifying_key, &counterparty_verifying_key).unwrap();
    assert_eq!(pending.state, ReconciliationState::Pending);
    assert_eq!(pending.audit_event, "rcpt.counter_signature_pending");

    let mut countersigned = receipt.clone();
    countersigned.counter_signature = Some(
        counter_sign_receipt(
            &countersigned,
            counterparty.clone(),
            &counterparty_key,
            "org-a-root",
        )
        .unwrap(),
    );
    assert_eq!(
        reconcile_receipt(
            &countersigned,
            None,
            &verifying_key,
            &counterparty_verifying_key
        )
        .unwrap()
        .state,
        ReconciliationState::Confirmed
    );
    assert_eq!(
        counter_sign_receipt(&receipt, receipt.actor.clone(), &signing_key, "org-b-root")
            .unwrap_err(),
        ErrorCode::RcptInvalidSignature
    );
    // Manually crafted counter-signature using actor's own verifying key must also dispute.
    let mut forged_same_key = receipt.clone();
    forged_same_key.counter_signature = Some(
        counter_sign_receipt(&receipt, counterparty.clone(), &signing_key, "org-b-root").unwrap(),
    );
    let same_key_err =
        reconcile_receipt(&forged_same_key, None, &verifying_key, &verifying_key).unwrap_err();
    assert_eq!(same_key_err.code, ErrorCode::RcptInvalidSignature);
    assert_eq!(same_key_err.outcome.state, ReconciliationState::Disputed);

    let mut tampered_receipt = receipt.clone();
    tampered_receipt.result_hash = Some("sha256:tampered".into());
    let error = reconcile_receipt(
        &tampered_receipt,
        None,
        &verifying_key,
        &counterparty_verifying_key,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::RcptInvalidSignature);
    assert_eq!(error.outcome.state, ReconciliationState::Disputed);
    assert_eq!(
        tampered_receipt.effect.unwrap().state,
        EffectState::Committed
    );

    let mut bad_counter: CounterSignature = counter_sign_receipt(
        &receipt,
        counterparty.clone(),
        &counterparty_key,
        "org-a-root",
    )
    .unwrap();
    bad_counter.receipt_hash = "sha256:forged".into();
    let mut bad_counter_receipt = receipt.clone();
    bad_counter_receipt.counter_signature = Some(bad_counter);
    assert_eq!(
        reconcile_receipt(
            &bad_counter_receipt,
            None,
            &verifying_key,
            &counterparty_verifying_key
        )
        .unwrap_err()
        .code,
        ErrorCode::RcptChainHashMismatch
    );
    assert_eq!(
        reconcile_receipt(
            &receipt,
            Some("sha256:wrong-parent"),
            &verifying_key,
            &counterparty_verifying_key
        )
        .unwrap_err()
        .code,
        ErrorCode::RcptChainHashMismatch
    );
}
