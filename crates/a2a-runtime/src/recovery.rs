use a2a_adapter::{effect_after_commit_failure, DangerousAdapter, EffectQuery};
use a2a_crypto::{sha256_jcs, sign_jcs};
use a2a_identity_policy::{
    signature_value, verify_record, verify_revocation_proof, Keyring, RevocationChallenge,
};
use a2a_protocol::{
    BoundedPreAuthorization, CapabilityGrant, CounterSignature, DispatchState, EffectSnapshot,
    EffectState, ErrorCode, ReconciliationState, RevocationProof, RevocationSubjectType,
    SubjectStatus, TaskReceipt,
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::future::join_all;
use std::collections::BTreeSet;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[async_trait]
pub trait OnlineRevocationOracle: Send + Sync {
    async fn query_revocation_proof(
        &self,
        issuer_org_id: &str,
        subject_id: &str,
        subject_type: RevocationSubjectType,
        challenge: &str,
    ) -> Result<RevocationProof, ErrorCode>;
}

pub const DEFAULT_REVOCATION_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct PrecommitRevocationGuard {
    consumed_challenges: BTreeSet<String>,
    query_timeout: Duration,
}

impl Default for PrecommitRevocationGuard {
    fn default() -> Self {
        Self {
            consumed_challenges: BTreeSet::new(),
            query_timeout: DEFAULT_REVOCATION_QUERY_TIMEOUT,
        }
    }
}

impl PrecommitRevocationGuard {
    pub fn with_query_timeout(mut self, timeout: Duration) -> Self {
        self.query_timeout = timeout;
        self
    }

    pub async fn authorize<O: OnlineRevocationOracle>(
        &mut self,
        grant: &CapabilityGrant,
        oracle: &O,
        expected_challenge: &RevocationChallenge,
        now: &str,
        keyring: &Keyring,
    ) -> Result<(), ErrorCode> {
        let challenge = expected_challenge.as_str();
        if challenge.is_empty() || self.consumed_challenges.contains(challenge) {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let expectations = [
            (
                grant.revocation_epochs.caller_org.org_id.as_str(),
                grant.subject.principal_id.as_str(),
                RevocationSubjectType::Principal,
                grant.revocation_epochs.caller_org.epoch,
                ErrorCode::IdSubjectRevoked,
            ),
            (
                grant.revocation_epochs.resource_org.org_id.as_str(),
                grant.revocation_epochs.resource_org.org_id.as_str(),
                RevocationSubjectType::Organization,
                grant.revocation_epochs.resource_org.epoch,
                ErrorCode::IdSubjectRevoked,
            ),
            (
                grant.revocation_epochs.resource_org.org_id.as_str(),
                grant.capability_id.as_str(),
                RevocationSubjectType::Capability,
                grant.revocation_epochs.resource_org.epoch,
                ErrorCode::CapRevoked,
            ),
        ];
        let query_timeout = self.query_timeout;
        let queries = expectations
            .iter()
            .map(|(org, subject, subject_type, _, _)| async move {
                tokio::time::timeout(
                    query_timeout,
                    oracle.query_revocation_proof(org, subject, *subject_type, challenge),
                )
                .await
                .map_err(|_| ErrorCode::IdRevocationStateStale)?
            });
        let results = join_all(queries).await;
        for ((org, subject, subject_type, epoch, revoked_code), result) in
            expectations.iter().zip(results)
        {
            let proof = result?;
            verify_revocation_proof(
                &proof,
                &grant.network_id,
                now,
                challenge,
                subject,
                *subject_type,
                keyring,
            )?;
            if proof.issuer_org_id != *org
                || proof.revocation_epoch != *epoch
                || proof.status != SubjectStatus::Active
            {
                return Err(if proof.status == SubjectStatus::Active {
                    ErrorCode::CapRevocationEpochStale
                } else {
                    *revoked_code
                });
            }
        }
        self.consumed_challenges.insert(challenge.into());
        Ok(())
    }

    /// Pre-commit revocation gate for a bounded pre-authorization task.
    ///
    /// It first runs the exact same dual-org + capability queries as
    /// [`Self::authorize`], then resolves the mandate itself as a capability
    /// subject scoped to the resource org. A revoked or epoch-stale mandate
    /// fails closed before any policy allowance can be produced.
    pub async fn authorize_preauthorized<O: OnlineRevocationOracle>(
        &mut self,
        grant: &CapabilityGrant,
        mandate: &BoundedPreAuthorization,
        oracle: &O,
        expected_challenge: &RevocationChallenge,
        now: &str,
        keyring: &Keyring,
    ) -> Result<(), ErrorCode> {
        self.authorize(grant, oracle, expected_challenge, now, keyring)
            .await?;
        if mandate.network_id != grant.network_id
            || mandate.revocation_epochs != grant.revocation_epochs
        {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        let mandate_challenge = expected_challenge.derive_child("preauth")?;
        let proof = tokio::time::timeout(
            self.query_timeout,
            oracle.query_revocation_proof(
                &mandate.resource_org_id,
                &mandate.preauth_id,
                RevocationSubjectType::Capability,
                mandate_challenge.as_str(),
            ),
        )
        .await
        .map_err(|_| ErrorCode::IdRevocationStateStale)??;
        verify_revocation_proof(
            &proof,
            &mandate.network_id,
            now,
            mandate_challenge.as_str(),
            &mandate.preauth_id,
            RevocationSubjectType::Capability,
            keyring,
        )?;
        if proof.issuer_org_id != mandate.resource_org_id
            || proof.revocation_epoch != mandate.revocation_epochs.resource_org.epoch
            || proof.status != SubjectStatus::Active
        {
            return Err(if proof.status == SubjectStatus::Active {
                ErrorCode::CapRevocationEpochStale
            } else {
                ErrorCode::CapRevoked
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub effect: EffectSnapshot,
    pub code: Option<ErrorCode>,
    pub audit_event: String,
}

pub fn commit_failure_outcome(effect: &EffectSnapshot, error: ErrorCode) -> RecoveryOutcome {
    let effect = effect_after_commit_failure(effect, error);
    let audit_event = match effect.state {
        EffectState::NotCommitted => "eff.not_committed",
        EffectState::CommitUnknown => "eff.commit_unknown",
        _ => "env.message_rejected",
    };
    RecoveryOutcome {
        effect,
        code: Some(error),
        audit_event: audit_event.into(),
    }
}

pub async fn recover_commit_unknown<A: DangerousAdapter>(
    adapter: &A,
    current: &EffectSnapshot,
    resource_org_id: &str,
    now: &str,
    recovery_deadline: &str,
) -> Result<RecoveryOutcome, ErrorCode> {
    if current.state != EffectState::CommitUnknown {
        return Err(ErrorCode::RcptInvalidStateTransition);
    }
    let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let deadline = OffsetDateTime::parse(recovery_deadline, &Rfc3339)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if now >= deadline || !adapter.supports_authoritative_query() {
        return Ok(manual_outcome(current));
    }
    match adapter
        .query_effect(resource_org_id, &current.effect_idempotency_key)
        .await
    {
        Ok(EffectQuery::Committed(proof)) => {
            if proof.effect_id != current.effect_id
                || proof.effect_idempotency_key != current.effect_idempotency_key
                || proof.fencing_token != current.fencing_token
            {
                return Ok(manual_outcome(current));
            }
            Ok(RecoveryOutcome {
                effect: proof,
                code: None,
                audit_event: "eff.recovered_committed".into(),
            })
        }
        Ok(EffectQuery::NotCommitted) => {
            let mut effect = current.clone();
            effect.state = EffectState::NotCommitted;
            effect.dispatch_state = DispatchState::NotDispatched;
            Ok(RecoveryOutcome {
                effect,
                code: None,
                audit_event: "eff.recovered_not_committed".into(),
            })
        }
        Ok(EffectQuery::Unknown) => Ok(RecoveryOutcome {
            effect: current.clone(),
            code: Some(ErrorCode::RcptEffectUnknown),
            audit_event: "eff.query_retry".into(),
        }),
        Err(_) => Ok(RecoveryOutcome {
            effect: current.clone(),
            code: Some(ErrorCode::RcptEffectUnknown),
            audit_event: "eff.query_retry".into(),
        }),
    }
}

fn manual_outcome(current: &EffectSnapshot) -> RecoveryOutcome {
    let mut effect = current.clone();
    effect.state = EffectState::ManualRequired;
    RecoveryOutcome {
        effect,
        code: Some(ErrorCode::RcptManualInterventionRequired),
        audit_event: "eff.manual_required".into(),
    }
}

/// Cold-start recovery fallback.
///
/// When the process restarts and the local `effect` record is gone but the
/// `effect_id` / idempotency key are known, the authoritative adapter query is
/// the only trustworthy source of truth. We never guess a terminal state:
/// a conclusive `Committed` / `NotCommitted` answer is adopted, while an
/// inconclusive answer, an unreachable adapter, an unsupported authoritative
/// query, or an expired recovery deadline all fail closed to
/// `ManualRequired`.
pub async fn recover_missing_effect<A: DangerousAdapter>(
    adapter: &A,
    effect_id: &str,
    effect_idempotency_key: &str,
    resource_org_id: &str,
    now: &str,
    recovery_deadline: &str,
) -> Result<RecoveryOutcome, ErrorCode> {
    let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let deadline = OffsetDateTime::parse(recovery_deadline, &Rfc3339)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let synthesize = |state: EffectState, dispatch: DispatchState| EffectSnapshot {
        effect_id: effect_id.into(),
        effect_idempotency_key: effect_idempotency_key.into(),
        state,
        dispatch_state: dispatch,
        fencing_token: None,
        external_reference: None,
        attempt: 1,
        compensation_of_effect_id: None,
        committed_at: None,
    };
    if now >= deadline || !adapter.supports_authoritative_query() {
        return Ok(RecoveryOutcome {
            effect: synthesize(EffectState::ManualRequired, DispatchState::Unknown),
            code: Some(ErrorCode::RcptManualInterventionRequired),
            audit_event: "eff.manual_required".into(),
        });
    }
    match adapter
        .query_effect(resource_org_id, effect_idempotency_key)
        .await
    {
        Ok(EffectQuery::Committed(proof)) => {
            // The authoritative proof must belong to the effect we asked about
            // and must actually be terminal-committed. A mismatched or
            // non-terminal proof is untrustworthy, so fail closed instead of
            // adopting it (mirrors `recover_commit_unknown`).
            if proof.effect_id != effect_id
                || proof.effect_idempotency_key != effect_idempotency_key
                || proof.state != EffectState::Committed
            {
                return Ok(RecoveryOutcome {
                    effect: synthesize(EffectState::ManualRequired, DispatchState::Unknown),
                    code: Some(ErrorCode::RcptManualInterventionRequired),
                    audit_event: "eff.manual_required".into(),
                });
            }
            Ok(RecoveryOutcome {
                effect: proof,
                code: None,
                audit_event: "eff.recovered_committed".into(),
            })
        }
        Ok(EffectQuery::NotCommitted) => Ok(RecoveryOutcome {
            effect: synthesize(EffectState::NotCommitted, DispatchState::NotDispatched),
            code: None,
            audit_event: "eff.recovered_not_committed".into(),
        }),
        Ok(EffectQuery::Unknown) | Err(_) => Ok(RecoveryOutcome {
            effect: synthesize(EffectState::ManualRequired, DispatchState::Unknown),
            code: Some(ErrorCode::RcptManualInterventionRequired),
            audit_event: "eff.manual_required".into(),
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationOutcome {
    pub state: ReconciliationState,
    pub audit_event: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationError {
    pub code: ErrorCode,
    pub outcome: ReconciliationOutcome,
}

fn disputed(code: ErrorCode) -> ReconciliationError {
    ReconciliationError {
        code,
        outcome: ReconciliationOutcome {
            state: ReconciliationState::Disputed,
            audit_event: "rcpt.reconciliation_disputed".into(),
        },
    }
}

pub fn unsigned_receipt_hash(receipt: &TaskReceipt) -> Result<String, ErrorCode> {
    let mut value = serde_json::to_value(receipt).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let object = value.as_object_mut().ok_or(ErrorCode::EnvPayloadInvalid)?;
    object.remove("signature");
    object.remove("counter_signature");
    sha256_jcs(&value).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

pub fn counter_sign_receipt(
    receipt: &TaskReceipt,
    counterparty: a2a_protocol::IdentityChain,
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<CounterSignature, ErrorCode> {
    if counterparty == receipt.actor {
        return Err(ErrorCode::RcptInvalidSignature);
    }
    let mut counter = CounterSignature {
        receipt_hash: unsigned_receipt_hash(receipt)?,
        signer: counterparty,
        signature: a2a_protocol::Signature {
            key_id: key_id.into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    let mut value = serde_json::to_value(&counter).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .ok_or(ErrorCode::EnvPayloadInvalid)?;
    let signature = sign_jcs(signing_key, &value).map_err(|_| ErrorCode::RcptInvalidSignature)?;
    counter.signature = signature_value(key_id, signature);
    Ok(counter)
}

pub fn reconcile_receipt(
    receipt: &TaskReceipt,
    expected_previous_receipt_hash: Option<&str>,
    actor_verifying_key: &VerifyingKey,
    counterparty_verifying_key: &VerifyingKey,
) -> Result<ReconciliationOutcome, ReconciliationError> {
    if receipt.previous_receipt_hash.as_deref() != expected_previous_receipt_hash {
        return Err(disputed(ErrorCode::RcptChainHashMismatch));
    }
    verify_record(
        receipt,
        &receipt.signature,
        &["signature", "counter_signature"],
        actor_verifying_key,
    )
    .map_err(|_| disputed(ErrorCode::RcptInvalidSignature))?;
    let Some(counter) = &receipt.counter_signature else {
        return Ok(ReconciliationOutcome {
            state: ReconciliationState::Pending,
            audit_event: "rcpt.counter_signature_pending".into(),
        });
    };
    if counter.signer == receipt.actor || actor_verifying_key == counterparty_verifying_key {
        return Err(disputed(ErrorCode::RcptInvalidSignature));
    }
    if counter.receipt_hash
        != unsigned_receipt_hash(receipt).map_err(|_| disputed(ErrorCode::RcptChainHashMismatch))?
    {
        return Err(disputed(ErrorCode::RcptChainHashMismatch));
    }
    verify_record(
        counter,
        &counter.signature,
        &["signature"],
        counterparty_verifying_key,
    )
    .map_err(|_| disputed(ErrorCode::RcptInvalidSignature))?;
    Ok(ReconciliationOutcome {
        state: ReconciliationState::Confirmed,
        audit_event: "rcpt.counter_signed".into(),
    })
}
