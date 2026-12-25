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
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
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

    /// Record that a queried revocation proof passed cryptographic verification.
    fn record_verified_proof(&self, _proof: &RevocationProof) {}

    /// Record that a queried revocation proof failed cryptographic verification.
    fn record_verification_failure(
        &self,
        _issuer_org_id: &str,
        _subject_id: &str,
        _subject_type: RevocationSubjectType,
        _challenge: &str,
    ) {
    }
}

pub const DEFAULT_REVOCATION_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONSUMED_CHALLENGES: usize = 10_000;

#[derive(Debug)]
pub struct PrecommitRevocationGuard {
    consumed_challenges: BTreeSet<String>,
    consumed_order: VecDeque<String>,
    inflight_challenges: BTreeSet<String>,
    query_timeout: Duration,
}

impl Default for PrecommitRevocationGuard {
    fn default() -> Self {
        Self {
            consumed_challenges: BTreeSet::new(),
            consumed_order: VecDeque::new(),
            inflight_challenges: BTreeSet::new(),
            query_timeout: DEFAULT_REVOCATION_QUERY_TIMEOUT,
        }
    }
}

pub(crate) struct RevocationChallengeReservation<'a> {
    guard: &'a Mutex<PrecommitRevocationGuard>,
    challenge: String,
    active: bool,
}

impl<'a> RevocationChallengeReservation<'a> {
    pub(crate) fn complete(mut self, commit: bool) {
        self.active = false;
        if let Ok(mut guard) = self.guard.lock() {
            guard.complete_challenge(&self.challenge, commit);
        }
    }
}

impl Drop for RevocationChallengeReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut guard) = self.guard.lock() {
                guard.complete_challenge(&self.challenge, false);
            }
        }
    }
}

impl PrecommitRevocationGuard {
    pub fn with_query_timeout(mut self, timeout: Duration) -> Self {
        self.query_timeout = timeout;
        self
    }

    pub fn consumed_len(&self) -> usize {
        self.consumed_challenges.len()
    }

    fn insert_consumed_challenge(&mut self, challenge: String) {
        if self.consumed_challenges.insert(challenge.clone()) {
            self.consumed_order.push_back(challenge);
            while self.consumed_order.len() > MAX_CONSUMED_CHALLENGES {
                if let Some(oldest) = self.consumed_order.pop_front() {
                    self.consumed_challenges.remove(&oldest);
                }
            }
        }
    }

    pub(crate) fn reserve_challenge(&mut self, challenge: &str) -> Result<Duration, ErrorCode> {
        if challenge.is_empty()
            || challenge.trim().is_empty()
            || self.consumed_challenges.contains(challenge)
            || self.inflight_challenges.contains(challenge)
        {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        self.inflight_challenges.insert(challenge.to_string());
        Ok(self.query_timeout)
    }

    pub(crate) fn complete_challenge(&mut self, challenge: &str, commit: bool) {
        self.inflight_challenges.remove(challenge);
        if commit {
            self.insert_consumed_challenge(challenge.to_string());
        }
    }

    pub async fn authorize<O: OnlineRevocationOracle>(
        &mut self,
        grant: &CapabilityGrant,
        oracle: &O,
        expected_challenge: &RevocationChallenge,
        now: &str,
        keyring: &Keyring,
    ) -> Result<(), ErrorCode> {
        self.authorize_inner(grant, None, oracle, expected_challenge, now, keyring)
            .await
    }

    /// Pre-commit revocation gate for a bounded pre-authorization task.
    ///
    /// Runs the dual-org + capability + mandate queries concurrently in a
    /// single `join_all` batch and only consumes `expected_challenge` once all
    /// four proofs verify cleanly.
    pub async fn authorize_preauthorized<O: OnlineRevocationOracle>(
        &mut self,
        grant: &CapabilityGrant,
        mandate: &BoundedPreAuthorization,
        oracle: &O,
        expected_challenge: &RevocationChallenge,
        now: &str,
        keyring: &Keyring,
    ) -> Result<(), ErrorCode> {
        self.authorize_inner(
            grant,
            Some(mandate),
            oracle,
            expected_challenge,
            now,
            keyring,
        )
        .await
    }

    async fn authorize_inner<O: OnlineRevocationOracle>(
        &mut self,
        grant: &CapabilityGrant,
        mandate: Option<&BoundedPreAuthorization>,
        oracle: &O,
        expected_challenge: &RevocationChallenge,
        now: &str,
        keyring: &Keyring,
    ) -> Result<(), ErrorCode> {
        let challenge = expected_challenge.as_str();
        let query_timeout = self.reserve_challenge(challenge)?;
        let result = run_revocation_checks(
            grant,
            mandate,
            oracle,
            expected_challenge,
            query_timeout,
            now,
            keyring,
        )
        .await;
        self.complete_challenge(challenge, result.is_ok());
        result
    }
}

pub(crate) async fn authorize_concurrent<O: OnlineRevocationOracle>(
    guard: &Mutex<PrecommitRevocationGuard>,
    grant: &CapabilityGrant,
    oracle: &O,
    expected_challenge: &RevocationChallenge,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    let challenge = expected_challenge.as_str();
    let query_timeout = guard
        .lock()
        .map_err(|_| ErrorCode::IdRevocationStateStale)?
        .reserve_challenge(challenge)?;
    let reservation = RevocationChallengeReservation {
        guard,
        challenge: challenge.to_string(),
        active: true,
    };
    let result = run_revocation_checks(
        grant,
        None,
        oracle,
        expected_challenge,
        query_timeout,
        now,
        keyring,
    )
    .await;
    reservation.complete(result.is_ok());
    result
}

async fn run_revocation_checks<O: OnlineRevocationOracle>(
    grant: &CapabilityGrant,
    mandate: Option<&BoundedPreAuthorization>,
    oracle: &O,
    expected_challenge: &RevocationChallenge,
    query_timeout: Duration,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if let Some(mandate) = mandate {
        if mandate.network_id != grant.network_id
            || mandate.revocation_epochs != grant.revocation_epochs
        {
            return Err(ErrorCode::IdRevocationStateStale);
        }
    }
    let challenge = expected_challenge.as_str();
    let mut expectations = vec![
        (
            grant.revocation_epochs.caller_org.org_id.as_str(),
            grant.subject.principal_id.as_str(),
            RevocationSubjectType::Principal,
            grant.revocation_epochs.caller_org.epoch,
            ErrorCode::IdSubjectRevoked,
            challenge.to_string(),
        ),
        (
            grant.revocation_epochs.resource_org.org_id.as_str(),
            grant.revocation_epochs.resource_org.org_id.as_str(),
            RevocationSubjectType::Organization,
            grant.revocation_epochs.resource_org.epoch,
            ErrorCode::IdSubjectRevoked,
            challenge.to_string(),
        ),
        (
            grant.revocation_epochs.resource_org.org_id.as_str(),
            grant.capability_id.as_str(),
            RevocationSubjectType::Capability,
            grant.revocation_epochs.resource_org.epoch,
            ErrorCode::CapRevoked,
            challenge.to_string(),
        ),
    ];
    if let Some(mandate) = mandate {
        let mandate_challenge = expected_challenge.derive_child("preauth")?;
        expectations.push((
            mandate.resource_org_id.as_str(),
            mandate.preauth_id.as_str(),
            RevocationSubjectType::Capability,
            mandate.revocation_epochs.resource_org.epoch,
            ErrorCode::CapRevoked,
            mandate_challenge.as_str().to_string(),
        ));
    }

    let queries = expectations.iter().map(
        |(org, subject, subject_type, _, _, sub_challenge)| async move {
            tokio::time::timeout(
                query_timeout,
                oracle.query_revocation_proof(org, subject, *subject_type, sub_challenge),
            )
            .await
            .map_err(|_| ErrorCode::IdRevocationStateStale)?
        },
    );
    let results = join_all(queries).await;

    let mut verified_proofs = Vec::new();
    let mut failed_verifications: Vec<(&str, &str, RevocationSubjectType, &str)> = Vec::new();
    let mut first_error: Option<ErrorCode> = None;

    for ((org, subject, subject_type, epoch, revoked_code, sub_challenge), result) in
        expectations.iter().zip(results)
    {
        let proof = match result {
            Ok(proof) => proof,
            Err(error) => {
                first_error.get_or_insert(error);
                continue;
            }
        };
        if let Err(error) = verify_revocation_proof(
            &proof,
            &grant.network_id,
            now,
            sub_challenge,
            subject,
            *subject_type,
            keyring,
        ) {
            failed_verifications.push((*org, *subject, *subject_type, sub_challenge.as_str()));
            first_error.get_or_insert(error);
            continue;
        }
        if proof.issuer_org_id != *org {
            failed_verifications.push((*org, *subject, *subject_type, sub_challenge.as_str()));
            first_error.get_or_insert(ErrorCode::IdRevocationStateStale);
            continue;
        }
        verified_proofs.push(proof.clone());
        if proof.revocation_epoch != *epoch || proof.status != SubjectStatus::Active {
            let error = if proof.status == SubjectStatus::Active {
                ErrorCode::CapRevocationEpochStale
            } else {
                *revoked_code
            };
            first_error.get_or_insert(error);
        }
    }

    // Record valid proofs first, then record any failures so a valid sibling in
    // the same batch does not clear the oracle circuit-breaker failure count.
    for proof in &verified_proofs {
        oracle.record_verified_proof(proof);
    }
    for (org, subject, subject_type, sub_challenge) in failed_verifications {
        oracle.record_verification_failure(org, subject, subject_type, sub_challenge);
    }

    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumed_challenges_fifo_bounds_memory_and_evicts_oldest() {
        let mut guard = PrecommitRevocationGuard::default();
        for index in 0..(MAX_CONSUMED_CHALLENGES + 5) {
            let challenge = format!("challenge-{index}");
            guard.reserve_challenge(&challenge).unwrap();
            guard.complete_challenge(&challenge, true);
        }
        assert_eq!(guard.consumed_len(), MAX_CONSUMED_CHALLENGES);
        // Oldest 5 challenges were evicted; newest 10_000 remain blocked against replay.
        assert!(guard.reserve_challenge("challenge-0").is_ok());
        assert_eq!(
            guard.reserve_challenge("challenge-5"),
            Err(ErrorCode::IdRevocationStateStale)
        );
        assert_eq!(
            guard.reserve_challenge(&format!("challenge-{}", MAX_CONSUMED_CHALLENGES + 4)),
            Err(ErrorCode::IdRevocationStateStale)
        );
    }
}
