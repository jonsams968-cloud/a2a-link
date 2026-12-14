use a2a_adapter::{
    AdapterCapabilities, AdapterError, CommitRequest, CompensateRequest, DangerousAdapter,
    EffectQuery, FenceMode, PrepareRequest,
};
use a2a_protocol::{DispatchState, EffectSnapshot, EffectState, ErrorCode, SideEffect};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct StoredEffect {
    snapshot: EffectSnapshot,
    task_id: String,
    payload: Vec<u8>,
}

#[derive(Debug, Default)]
struct State {
    effects: BTreeMap<(String, String), StoredEffect>,
    consumed_approvals: BTreeMap<String, String>,
    consumed_grants: BTreeMap<String, String>,
    fences: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
pub struct LinearMemoryLedgerAdapter {
    state: Mutex<State>,
    fail_compensation: AtomicBool,
}

impl LinearMemoryLedgerAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fail_compensation(&self, fail: bool) {
        self.fail_compensation.store(fail, Ordering::SeqCst);
    }

    pub async fn inject_effect_state(
        &self,
        resource_org_id: &str,
        effect_idempotency_key: &str,
        effect_state: EffectState,
        dispatch_state: DispatchState,
    ) {
        let mut state = self.state.lock().await;
        let key = (
            resource_org_id.to_string(),
            effect_idempotency_key.to_string(),
        );
        if let Some(effect) = state.effects.get_mut(&key) {
            effect.snapshot.state = effect_state;
            effect.snapshot.dispatch_state = dispatch_state;
        }
    }
}

#[async_trait]
impl DangerousAdapter for LinearMemoryLedgerAdapter {
    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            fence_mode: FenceMode::NativeConditionalWrite,
            supports_authoritative_query: true,
            supports_prepare: true,
            supports_compensation: true,
            side_effect: SideEffect::Compensatable,
        }
    }

    async fn prepare(&self, request: &PrepareRequest) -> Result<EffectSnapshot, AdapterError> {
        let mut state = self.state.lock().await;
        let key = (
            request.resource_org_id.clone(),
            request.effect_idempotency_key.clone(),
        );
        if let Some(existing) = state.effects.get(&key) {
            if existing.task_id == request.task_id
                && existing.snapshot.effect_id == request.effect_id
                && existing.payload == request.payload
            {
                return Ok(existing.snapshot.clone());
            }
            return Err(duplicate_effect());
        }
        require_fence(
            &state,
            request.resource_org_id.as_str(),
            request.fencing_token,
        )?;
        for approval_id in &request.approval_ids {
            if state
                .consumed_approvals
                .get(approval_id)
                .is_some_and(|task_id| task_id != &request.task_id)
            {
                return Err(AdapterError::new(
                    ErrorCode::ApprovalAlreadyConsumed,
                    "approval was consumed by a different task",
                ));
            }
        }
        if state
            .consumed_grants
            .get(&request.capability_id)
            .is_some_and(|task_id| task_id != &request.task_id)
        {
            return Err(AdapterError::new(
                ErrorCode::CapActionDenied,
                "single-use grant was consumed by a different task",
            ));
        }
        for approval_id in &request.approval_ids {
            state
                .consumed_approvals
                .insert(approval_id.clone(), request.task_id.clone());
        }
        state
            .consumed_grants
            .insert(request.capability_id.clone(), request.task_id.clone());
        let snapshot = snapshot(
            request.effect_id.clone(),
            request.effect_idempotency_key.clone(),
            request.fencing_token,
            EffectState::CommitIntent,
            DispatchState::NotDispatched,
            None,
            None,
        );
        state.effects.insert(
            key,
            StoredEffect {
                snapshot: snapshot.clone(),
                task_id: request.task_id.clone(),
                payload: request.payload.clone(),
            },
        );
        Ok(snapshot)
    }

    async fn commit(&self, request: &CommitRequest) -> Result<EffectSnapshot, AdapterError> {
        let mut state = self.state.lock().await;
        let key = (
            request.resource_org_id.clone(),
            request.effect_idempotency_key.clone(),
        );
        if state
            .effects
            .get(&key)
            .is_some_and(|effect| effect.snapshot.state != EffectState::CommitIntent)
        {
            return Err(AdapterError::new(
                ErrorCode::RcptInvalidStateTransition,
                "only commit_intent may enter ordinary commit",
            ));
        }
        require_fence(&state, &request.resource_org_id, request.fencing_token)?;
        let effect = state.effects.get_mut(&key).ok_or_else(|| {
            AdapterError::new(ErrorCode::RcptEffectUnknown, "effect not prepared")
        })?;
        if effect.snapshot.effect_id != request.effect_id
            || effect.snapshot.fencing_token != Some(request.fencing_token)
        {
            return Err(duplicate_effect());
        }
        if effect.snapshot.state != EffectState::Committed {
            effect.snapshot.state = EffectState::Committed;
            effect.snapshot.dispatch_state = DispatchState::Dispatched;
            effect.snapshot.external_reference = Some(format!("memory:{}", request.effect_id));
            effect.snapshot.committed_at = Some(request.occurred_at.clone());
        }
        Ok(effect.snapshot.clone())
    }

    async fn query_effect(
        &self,
        resource_org_id: &str,
        effect_idempotency_key: &str,
    ) -> Result<EffectQuery, AdapterError> {
        let state = self.state.lock().await;
        let key = (
            resource_org_id.to_string(),
            effect_idempotency_key.to_string(),
        );
        Ok(match state.effects.get(&key) {
            Some(effect) if effect.snapshot.state == EffectState::Committed => {
                EffectQuery::Committed(effect.snapshot.clone())
            }
            Some(effect)
                if matches!(
                    effect.snapshot.state,
                    EffectState::NotCommitted | EffectState::Cancelled
                ) =>
            {
                EffectQuery::NotCommitted
            }
            Some(_) => EffectQuery::Unknown,
            None => EffectQuery::Unknown,
        })
    }

    async fn compensate(
        &self,
        request: &CompensateRequest,
    ) -> Result<EffectSnapshot, AdapterError> {
        let mut state = self.state.lock().await;
        let key = (
            request.resource_org_id.clone(),
            request.effect_idempotency_key.clone(),
        );
        if let Some(existing) = state.effects.get(&key) {
            if existing.snapshot.effect_id == request.effect_id
                && existing.snapshot.compensation_of_effect_id.as_deref()
                    == Some(request.compensation_of_effect_id.as_str())
                && existing.payload == request.payload
                && existing.snapshot.state == EffectState::Compensated
            {
                return Ok(existing.snapshot.clone());
            }
            return Err(duplicate_effect());
        }
        require_fence(&state, &request.resource_org_id, request.fencing_token)?;
        let original_committed = state.effects.values().any(|effect| {
            effect.snapshot.effect_id == request.compensation_of_effect_id
                && effect.snapshot.state == EffectState::Committed
        });
        if !original_committed {
            return Err(AdapterError::new(
                ErrorCode::RcptEffectUnknown,
                "committed original effect not found",
            ));
        }
        let mut compensation = snapshot(
            request.effect_id.clone(),
            request.effect_idempotency_key.clone(),
            request.fencing_token,
            EffectState::Compensating,
            DispatchState::NotDispatched,
            Some(request.compensation_of_effect_id.clone()),
            None,
        );
        if self.fail_compensation.load(Ordering::SeqCst) {
            compensation.state = EffectState::CompensationFailed;
            state.effects.insert(
                key,
                StoredEffect {
                    snapshot: compensation,
                    task_id: request.task_id.clone(),
                    payload: request.payload.clone(),
                },
            );
            return Err(AdapterError::new(
                ErrorCode::RcptCompensationFailed,
                "injected unrecoverable compensation failure",
            ));
        }
        compensation.state = EffectState::Compensated;
        compensation.dispatch_state = DispatchState::Dispatched;
        compensation.committed_at = Some(request.occurred_at.clone());
        state.effects.insert(
            key,
            StoredEffect {
                snapshot: compensation.clone(),
                task_id: request.task_id.clone(),
                payload: request.payload.clone(),
            },
        );
        Ok(compensation)
    }

    async fn advance_fence(&self, resource_org_id: &str) -> Result<u64, AdapterError> {
        let mut state = self.state.lock().await;
        let fence = state.fences.entry(resource_org_id.into()).or_insert(1);
        *fence += 1;
        Ok(*fence)
    }
}

fn require_fence(state: &State, org: &str, expected: u64) -> Result<(), AdapterError> {
    let current = state.fences.get(org).copied().unwrap_or(1);
    if current != expected {
        return Err(AdapterError::new(
            ErrorCode::RcptFencingTokenStale,
            format!("expected fencing token {expected}, current token is {current}"),
        ));
    }
    Ok(())
}

fn snapshot(
    effect_id: String,
    effect_idempotency_key: String,
    fencing_token: u64,
    state: EffectState,
    dispatch_state: DispatchState,
    compensation_of_effect_id: Option<String>,
    committed_at: Option<String>,
) -> EffectSnapshot {
    EffectSnapshot {
        effect_id,
        effect_idempotency_key,
        state,
        dispatch_state,
        fencing_token: Some(fencing_token),
        external_reference: None,
        attempt: 1,
        compensation_of_effect_id,
        committed_at,
    }
}

fn duplicate_effect() -> AdapterError {
    AdapterError::new(
        ErrorCode::RcptDuplicateEffect,
        "idempotency key collides with a different effect",
    )
}
