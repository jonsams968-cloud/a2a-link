use crate::kernel::recovery::{
    commit_failure_outcome, recover_commit_unknown, recover_missing_effect, OnlineRevocationOracle,
    PrecommitRevocationGuard, ReconciliationOutcome, RecoveryOutcome,
};
use a2a_adapter::{
    ensure_automatic_commit_supported, CommitRequest, CompensateRequest, DangerousAdapter,
    PrepareRequest,
};
use a2a_crypto::{sha256_jcs, sign_jcs};
use a2a_identity_policy::{
    evaluate_policy, evaluate_policy_with_preauth, signature_value, Keyring, PolicyEvaluation,
    PreAuthorizationContext, RevocationChallenge,
};
use a2a_protocol::{
    ApprovalRecord, BoundedPreAuthorization, CapabilityGrant, DecimalString, DecisionKind,
    DecisionRequest, EffectSnapshot, EffectState, ErrorCode, IdentityChain, OperationDigestInput,
    PreAuthorizationAudit, PreAuthorizedTask, ReconciliationState, TaskReceipt, TaskState, Usage,
};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub struct DangerousExecution<'a> {
    pub request: &'a DecisionRequest,
    pub digest_input: &'a OperationDigestInput,
    pub grant: &'a CapabilityGrant,
    pub approvals: &'a [ApprovalRecord],
    pub keyring: &'a Keyring,
    pub resource_signing_key: &'a SigningKey,
    pub resource_key_id: &'a str,
    pub actor: IdentityChain,
    pub expected_revocation_challenge: &'a RevocationChallenge,
    pub resource_policy_hash: &'a str,
    pub effect_id: &'a str,
    pub effect_idempotency_key: &'a str,
    pub fencing_token: u64,
    pub now: &'a str,
}

pub struct CompensationExecution<'a> {
    pub network_id: &'a str,
    pub resource_org_id: &'a str,
    pub task_id: &'a str,
    pub effect_id: &'a str,
    pub effect_idempotency_key: &'a str,
    pub compensation_of_effect_id: &'a str,
    pub fencing_token: u64,
    pub payload: Value,
    pub actor: IdentityChain,
    pub resource_signing_key: &'a SigningKey,
    pub resource_key_id: &'a str,
    pub now: &'a str,
}

#[derive(Clone, Copy)]
struct ReceiptContext<'a> {
    network_id: &'a str,
    actor: &'a IdentityChain,
    signing_key: &'a SigningKey,
    key_id: &'a str,
    now: &'a str,
}

#[derive(Debug, Clone)]
struct CachedReceipt {
    request_hash: String,
    receipt: TaskReceipt,
}

pub struct PreAuthorizedExecution<'a> {
    pub execution: DangerousExecution<'a>,
    pub mandate: &'a BoundedPreAuthorization,
    pub task: &'a PreAuthorizedTask,
}

#[derive(Debug, Clone)]
struct PreAuthTraceState {
    sequence: u64,
    usage_after: Usage,
}

pub struct DangerousRuntime<A> {
    adapter: A,
    receipts: BTreeMap<String, CachedReceipt>,
    compensation_receipts: BTreeMap<String, CachedReceipt>,
    consumed_approvals: BTreeMap<String, String>,
    last_receipt_by_task: BTreeMap<String, TaskReceipt>,
    effects: BTreeMap<String, EffectSnapshot>,
    reconciliation_states: BTreeMap<String, ReconciliationState>,
    preauth_audits: Vec<PreAuthorizationAudit>,
    preauth_traces: BTreeMap<String, PreAuthTraceState>,
}

impl<A: DangerousAdapter> DangerousRuntime<A> {
    pub fn new(adapter: A) -> Self {
        Self {
            adapter,
            receipts: BTreeMap::new(),
            compensation_receipts: BTreeMap::new(),
            consumed_approvals: BTreeMap::new(),
            last_receipt_by_task: BTreeMap::new(),
            effects: BTreeMap::new(),
            reconciliation_states: BTreeMap::new(),
            preauth_audits: Vec::new(),
            preauth_traces: BTreeMap::new(),
        }
    }

    pub fn preauth_audits(&self) -> &[PreAuthorizationAudit] {
        &self.preauth_audits
    }

    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    pub fn last_receipt(&self, task_id: &str) -> Option<&TaskReceipt> {
        self.last_receipt_by_task.get(task_id)
    }

    pub fn effect(&self, effect_idempotency_key: &str) -> Option<&EffectSnapshot> {
        self.effects.get(effect_idempotency_key)
    }

    /// Read-only reconciliation verdict for an effect.
    ///
    /// Falls back to the receipt's original `Pending` annotation when no
    /// reconciliation has been applied yet.
    pub fn reconciliation_state(
        &self,
        effect_idempotency_key: &str,
    ) -> Option<ReconciliationState> {
        self.reconciliation_states
            .get(effect_idempotency_key)
            .copied()
            .or_else(|| {
                self.receipts
                    .get(effect_idempotency_key)
                    .map(|cached| cached.receipt.reconciliation_state)
            })
    }

    /// Execute a dangerous operation, mandatorily preceded by the online
    /// pre-commit revocation query.
    ///
    /// Note on the idempotent replay fast path: if a receipt already exists for
    /// this `effect_idempotency_key`, the effect is an established fact and we
    /// return the cached receipt without re-running the online revocation
    /// query. A fresh execution (no prior receipt) always goes through
    /// [`PrecommitRevocationGuard::authorize`] + [`OnlineRevocationOracle`].
    pub async fn execute_with_revocation<O: OnlineRevocationOracle>(
        &mut self,
        execution: DangerousExecution<'_>,
        revocation: &mut PrecommitRevocationGuard,
        oracle: &O,
    ) -> Result<TaskReceipt, ErrorCode> {
        self.execute_gated(execution, None, revocation, oracle)
            .await
    }

    /// Execute a bounded pre-authorized task.
    ///
    /// This never bypasses the online revocation gate: it shares
    /// [`Self::execute_gated`] with [`Self::execute_with_revocation`], adds
    /// the mandate revocation query, and then runs `validate_bounded_preauth`
    /// inside policy evaluation. Risk-B opt-in additionally requires a native
    /// conditional-write fence and authoritative query support from the
    /// configured adapter.
    pub async fn execute_preauthorized<O: OnlineRevocationOracle>(
        &mut self,
        execution: PreAuthorizedExecution<'_>,
        revocation: &mut PrecommitRevocationGuard,
        oracle: &O,
    ) -> Result<TaskReceipt, ErrorCode> {
        let context = PreAuthorizationContext {
            mandate: execution.mandate,
            task: execution.task,
        };
        if context.mandate.risk_ceiling == a2a_protocol::RiskClass::B
            || context.mandate.risk_b_opt_in
        {
            let capabilities = self.adapter.capabilities();
            if capabilities.fence_mode != a2a_adapter::FenceMode::NativeConditionalWrite
                || !capabilities.supports_authoritative_query
            {
                return Err(ErrorCode::PolicyRiskEscalationDenied);
            }
        }
        self.execute_gated(execution.execution, Some(context), revocation, oracle)
            .await
    }

    async fn execute_gated<O: OnlineRevocationOracle>(
        &mut self,
        execution: DangerousExecution<'_>,
        preauth: Option<PreAuthorizationContext<'_>>,
        revocation: &mut PrecommitRevocationGuard,
        oracle: &O,
    ) -> Result<TaskReceipt, ErrorCode> {
        if self.receipts.contains_key(execution.effect_idempotency_key) {
            return self.execute_authorized(execution, preauth).await;
        }
        match preauth {
            Some(context) => {
                revocation
                    .authorize_preauthorized(
                        execution.grant,
                        context.mandate,
                        oracle,
                        execution.expected_revocation_challenge,
                        execution.now,
                        execution.keyring,
                    )
                    .await?;
            }
            None => {
                revocation
                    .authorize(
                        execution.grant,
                        oracle,
                        execution.expected_revocation_challenge,
                        execution.now,
                        execution.keyring,
                    )
                    .await?;
            }
        }
        self.execute_authorized(execution, preauth).await
    }

    /// Recover a single effect by idempotency key.
    ///
    /// If the local effect record is still present it is resolved through
    /// [`recover_commit_unknown`]. On a cold start (local record missing but the
    /// `effect_id` known) we fall back to the authoritative
    /// `adapter.query_effect` via [`recover_missing_effect`] and never infer a
    /// terminal state locally.
    pub async fn recover(
        &mut self,
        effect_id: &str,
        effect_idempotency_key: &str,
        resource_org_id: &str,
        now: &str,
        recovery_deadline: &str,
    ) -> Result<RecoveryOutcome, ErrorCode> {
        let outcome = match self.effects.get(effect_idempotency_key).cloned() {
            Some(current) => {
                recover_commit_unknown(
                    &self.adapter,
                    &current,
                    resource_org_id,
                    now,
                    recovery_deadline,
                )
                .await?
            }
            None => {
                recover_missing_effect(
                    &self.adapter,
                    effect_id,
                    effect_idempotency_key,
                    resource_org_id,
                    now,
                    recovery_deadline,
                )
                .await?
            }
        };
        self.effects
            .insert(effect_idempotency_key.into(), outcome.effect.clone());
        Ok(outcome)
    }

    /// Sweep every locally tracked `commit_unknown` effect through the
    /// authoritative recovery path, updating local state in place.
    ///
    /// Returns the per-key outcomes in deterministic order. Callers keep the
    /// `RcptEffectUnknown` retry and `ManualRequired` fail-closed outcomes
    /// recorded so the effect is not silently resurrected.
    pub async fn recover_pending_unknowns(
        &mut self,
        resource_org_id: &str,
        now: &str,
        recovery_deadline: &str,
    ) -> Result<Vec<(String, RecoveryOutcome)>, ErrorCode> {
        let pending: Vec<String> = self
            .effects
            .iter()
            .filter(|(_, effect)| effect.state == EffectState::CommitUnknown)
            .map(|(key, _)| key.clone())
            .collect();
        let mut outcomes = Vec::with_capacity(pending.len());
        for key in pending {
            let current = self
                .effects
                .get(&key)
                .cloned()
                .ok_or(ErrorCode::RcptEffectUnknown)?;
            let outcome = recover_commit_unknown(
                &self.adapter,
                &current,
                resource_org_id,
                now,
                recovery_deadline,
            )
            .await?;
            self.effects.insert(key.clone(), outcome.effect.clone());
            outcomes.push((key, outcome));
        }
        Ok(outcomes)
    }

    /// Persist a reconciliation verdict alongside the stored receipt.
    ///
    /// The signed `TaskReceipt` is **never** mutated: its Ed25519 signature
    /// covers `reconciliation_state`, so rewriting the receipt in place would
    /// invalidate it. The verdict is kept in a separate map (queryable through
    /// [`Self::reconciliation_state`]) and the committed effect fact is left
    /// untouched, so reconciliation can neither roll back the effect nor break
    /// receipt verification. Transition validity follows the protocol
    /// reconciliation state machine.
    pub fn apply_reconciliation(
        &mut self,
        effect_idempotency_key: &str,
        outcome: &ReconciliationOutcome,
    ) -> Result<TaskReceipt, ErrorCode> {
        let receipt = self
            .receipts
            .get(effect_idempotency_key)
            .map(|cached| cached.receipt.clone())
            .ok_or(ErrorCode::RcptEffectUnknown)?;
        let current = self
            .reconciliation_states
            .get(effect_idempotency_key)
            .copied()
            .unwrap_or(receipt.reconciliation_state);
        if current != outcome.state && !current.can_transition(outcome.state) {
            return Err(ErrorCode::RcptInvalidStateTransition);
        }
        self.reconciliation_states
            .insert(effect_idempotency_key.into(), outcome.state);
        Ok(receipt)
    }

    async fn execute_authorized(
        &mut self,
        execution: DangerousExecution<'_>,
        preauth: Option<PreAuthorizationContext<'_>>,
    ) -> Result<TaskReceipt, ErrorCode> {
        let request_hash = dangerous_request_hash(&execution)?;
        if let Some(cached) = self.receipts.get(execution.effect_idempotency_key) {
            if cached.request_hash == request_hash {
                return Ok(cached.receipt.clone());
            }
            return Err(ErrorCode::RcptDuplicateEffect);
        }
        for approval in execution.approvals {
            if self
                .consumed_approvals
                .get(&approval.approval_id)
                .is_some_and(|task_id| task_id != &execution.request.task_id)
            {
                return Err(ErrorCode::ApprovalAlreadyConsumed);
            }
        }
        ensure_automatic_commit_supported(self.adapter.capabilities())
            .map_err(|error| error.code)?;
        validate_execution_amount(&execution)?;
        let evaluation = PolicyEvaluation {
            request: execution.request,
            digest_input: execution.digest_input,
            grant: execution.grant,
            approvals: execution.approvals,
            expected_revocation_challenge: Some(execution.expected_revocation_challenge),
            resource_policy_hash: execution.resource_policy_hash.into(),
            decided_at: execution.now.into(),
        };
        let audit = match preauth {
            Some(context) => {
                let outcome = evaluate_policy_with_preauth(
                    evaluation,
                    context,
                    execution.now,
                    execution.keyring,
                    execution.resource_signing_key,
                    execution.resource_key_id,
                )?;
                if outcome.decision.decision != DecisionKind::Allow {
                    self.preauth_audits.push(outcome.audit);
                    return Err(ErrorCode::ApprovalRequired);
                }
                Some(outcome.audit)
            }
            None => {
                evaluate_policy(
                    evaluation,
                    execution.now,
                    execution.keyring,
                    execution.resource_signing_key,
                    execution.resource_key_id,
                )?;
                None
            }
        };
        if let (Some(context), Some(_)) = (preauth, audit.as_ref()) {
            let Some(previous) = self.preauth_traces.get(&execution.request.trace_id) else {
                let zero_cost = DecimalString::new("0").map_err(|_| ErrorCode::PolicyDenied)?;
                if context.task.use_sequence != 1
                    || context.task.usage_before.cost != zero_cost
                    || context.task.usage_before.effect_count != 0
                    || context.task.usage_before.affected_upper_bound != 0
                {
                    return Err(ErrorCode::PolicyTraceCheckpointStale);
                }
                return self
                    .prepare_and_commit(execution, request_hash, Some(context), audit)
                    .await;
            };
            let expected_sequence = previous
                .sequence
                .checked_add(1)
                .ok_or(ErrorCode::PolicyTraceCheckpointStale)?;
            if context.task.use_sequence != expected_sequence
                || context.task.usage_before != previous.usage_after
            {
                return Err(ErrorCode::PolicyTraceCheckpointStale);
            }
        }
        self.prepare_and_commit(execution, request_hash, preauth, audit)
            .await
    }

    async fn prepare_and_commit(
        &mut self,
        execution: DangerousExecution<'_>,
        request_hash: String,
        preauth: Option<PreAuthorizationContext<'_>>,
        audit: Option<PreAuthorizationAudit>,
    ) -> Result<TaskReceipt, ErrorCode> {
        let payload = serde_json::to_vec(&execution.request.parameters)
            .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let prepare = PrepareRequest {
            resource_org_id: execution.request.resource_org_id.clone(),
            task_id: execution.request.task_id.clone(),
            effect_id: execution.effect_id.into(),
            effect_idempotency_key: execution.effect_idempotency_key.into(),
            capability_id: execution.grant.capability_id.clone(),
            approval_ids: execution
                .approvals
                .iter()
                .map(|approval| approval.approval_id.clone())
                .collect(),
            fencing_token: execution.fencing_token,
            payload,
            occurred_at: execution.now.into(),
        };
        let prepared = self
            .adapter
            .prepare(&prepare)
            .await
            .map_err(|error| error.code)?;
        self.effects
            .insert(execution.effect_idempotency_key.into(), prepared);
        for approval in execution.approvals {
            self.consumed_approvals.insert(
                approval.approval_id.clone(),
                execution.request.task_id.clone(),
            );
        }
        let committed = match self
            .adapter
            .commit(&CommitRequest {
                resource_org_id: execution.request.resource_org_id.clone(),
                effect_id: execution.effect_id.into(),
                effect_idempotency_key: execution.effect_idempotency_key.into(),
                fencing_token: execution.fencing_token,
                occurred_at: execution.now.into(),
            })
            .await
        {
            Ok(committed) => committed,
            Err(error) => {
                let current = self
                    .effects
                    .get(execution.effect_idempotency_key)
                    .cloned()
                    .ok_or(ErrorCode::RcptEffectUnknown)?;
                let outcome = commit_failure_outcome(&current, error.code);
                self.effects
                    .insert(execution.effect_idempotency_key.into(), outcome.effect);
                return Err(error.code);
            }
        };
        self.effects
            .insert(execution.effect_idempotency_key.into(), committed.clone());
        if let (Some(context), Some(audit)) = (preauth, audit) {
            self.preauth_traces.insert(
                execution.request.trace_id.clone(),
                PreAuthTraceState {
                    sequence: context.task.use_sequence,
                    usage_after: audit.usage_after.clone(),
                },
            );
            self.preauth_audits.push(audit);
        }
        let receipt = sign_effect_receipt(
            &execution.request.task_id,
            TaskState::Succeeded,
            committed,
            ReceiptContext {
                network_id: &execution.request.network_id,
                actor: &execution.actor,
                signing_key: execution.resource_signing_key,
                key_id: execution.resource_key_id,
                now: execution.now,
            },
        )?;
        self.last_receipt_by_task
            .insert(execution.request.task_id.clone(), receipt.clone());
        self.receipts.insert(
            execution.effect_idempotency_key.into(),
            CachedReceipt {
                request_hash,
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }

    pub async fn compensate(
        &mut self,
        execution: CompensationExecution<'_>,
    ) -> Result<TaskReceipt, ErrorCode> {
        if self.effects.values().any(|effect| {
            effect.effect_id == execution.compensation_of_effect_id
                && effect.state == EffectState::CommitUnknown
        }) {
            return Err(ErrorCode::RcptInvalidStateTransition);
        }
        let request_hash = sha256_jcs(&serde_json::json!({
            "task_id": execution.task_id,
            "effect_id": execution.effect_id,
            "original": execution.compensation_of_effect_id,
            "payload": execution.payload,
        }))
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        if let Some(cached) = self
            .compensation_receipts
            .get(execution.effect_idempotency_key)
        {
            if cached.request_hash == request_hash {
                return Ok(cached.receipt.clone());
            }
            return Err(ErrorCode::RcptDuplicateEffect);
        }
        let request = CompensateRequest {
            resource_org_id: execution.resource_org_id.into(),
            task_id: execution.task_id.into(),
            effect_id: execution.effect_id.into(),
            effect_idempotency_key: execution.effect_idempotency_key.into(),
            compensation_of_effect_id: execution.compensation_of_effect_id.into(),
            fencing_token: execution.fencing_token,
            payload: serde_json::to_vec(&execution.payload)
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?,
            occurred_at: execution.now.into(),
        };
        match self.adapter.compensate(&request).await {
            Ok(snapshot) => {
                let receipt = sign_effect_receipt(
                    execution.task_id,
                    TaskState::Compensated,
                    snapshot,
                    ReceiptContext {
                        network_id: execution.network_id,
                        actor: &execution.actor,
                        signing_key: execution.resource_signing_key,
                        key_id: execution.resource_key_id,
                        now: execution.now,
                    },
                )?;
                self.last_receipt_by_task
                    .insert(execution.task_id.into(), receipt.clone());
                self.compensation_receipts.insert(
                    execution.effect_idempotency_key.into(),
                    CachedReceipt {
                        request_hash,
                        receipt: receipt.clone(),
                    },
                );
                Ok(receipt)
            }
            Err(error) => {
                let snapshot = EffectSnapshot {
                    effect_id: execution.effect_id.into(),
                    effect_idempotency_key: execution.effect_idempotency_key.into(),
                    state: EffectState::ManualRequired,
                    dispatch_state: a2a_protocol::DispatchState::Unknown,
                    fencing_token: Some(execution.fencing_token),
                    external_reference: None,
                    attempt: 1,
                    compensation_of_effect_id: Some(execution.compensation_of_effect_id.into()),
                    committed_at: None,
                };
                let receipt = sign_effect_receipt(
                    execution.task_id,
                    TaskState::ManualRequired,
                    snapshot,
                    ReceiptContext {
                        network_id: execution.network_id,
                        actor: &execution.actor,
                        signing_key: execution.resource_signing_key,
                        key_id: execution.resource_key_id,
                        now: execution.now,
                    },
                )?;
                self.last_receipt_by_task
                    .insert(execution.task_id.into(), receipt);
                Err(error.code)
            }
        }
    }
}

fn dangerous_request_hash(execution: &DangerousExecution<'_>) -> Result<String, ErrorCode> {
    sha256_jcs(&serde_json::json!({
        "task_id": execution.request.task_id,
        "effect_id": execution.effect_id,
        "parameters": execution.request.parameters,
        "grant": execution.grant.capability_id,
        "approvals": execution.approvals.iter().map(|approval| &approval.approval_id).collect::<Vec<_>>(),
    }))
    .map_err(|_| ErrorCode::EnvPayloadInvalid)
}

fn validate_execution_amount(execution: &DangerousExecution<'_>) -> Result<(), ErrorCode> {
    let Some(amount) = execution
        .request
        .parameters
        .get("amount")
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    let amount = DecimalString::new(amount).map_err(|_| ErrorCode::PolicyDigestInputInvalid)?;
    if amount.cmp_value(&execution.grant.constraints.max_cost) == Ordering::Greater {
        return Err(ErrorCode::CapBudgetExceeded);
    }
    Ok(())
}

fn sign_effect_receipt(
    task_id: &str,
    state: TaskState,
    effect: EffectSnapshot,
    context: ReceiptContext<'_>,
) -> Result<TaskReceipt, ErrorCode> {
    let result_hash = sha256_jcs(&effect).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let mut receipt = TaskReceipt {
        record_type: "TaskReceipt".into(),
        receipt_id: format!("receipt-{}", effect.effect_id),
        network_id: context.network_id.into(),
        task_id: task_id.into(),
        sequence: 1,
        previous_receipt_hash: None,
        task_state: state,
        actor: context.actor.clone(),
        occurred_at: context.now.into(),
        result_hash: Some(result_hash),
        error: None,
        effect: Some(effect),
        reconciliation_state: ReconciliationState::Pending,
        evidence_hashes: vec![],
        counter_signature: None,
        signature: empty_signature(context.key_id),
    };
    let mut value = serde_json::to_value(&receipt).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .ok_or(ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .and_then(|object| object.remove("counter_signature"))
        .ok_or(ErrorCode::EnvPayloadInvalid)?;
    let signature =
        sign_jcs(context.signing_key, &value).map_err(|_| ErrorCode::RcptInvalidSignature)?;
    receipt.signature = signature_value(context.key_id, signature);
    Ok(receipt)
}

fn empty_signature(key_id: &str) -> a2a_protocol::Signature {
    a2a_protocol::Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}
