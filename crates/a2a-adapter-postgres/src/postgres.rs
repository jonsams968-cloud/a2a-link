use a2a_adapter::{
    AdapterCapabilities, AdapterError, CommitRequest, CompensateRequest, DangerousAdapter,
    EffectQuery, FenceMode, PrepareRequest,
};
use a2a_protocol::{DispatchState, EffectSnapshot, EffectState, ErrorCode, SideEffect};
use async_trait::async_trait;
use sqlx::{FromRow, PgPool, Postgres, Transaction};

const EFFECT_COLUMNS: &str = "resource_org_id, effect_idempotency_key, task_id, effect_id, state, dispatch_state, fencing_token, external_reference, attempt, compensation_of_effect_id, committed_at, payload";

#[derive(Clone)]
pub struct PostgresLedgerAdapter {
    pub(crate) pool: PgPool,
}

impl PostgresLedgerAdapter {
    pub async fn connect(database_url: &str) -> Result<Self, AdapterError> {
        let pool = PgPool::connect(database_url).await.map_err(db_error)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(db_error)?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(Debug, FromRow)]
struct EffectRow {
    #[sqlx(rename = "resource_org_id")]
    _resource_org_id: String,
    effect_idempotency_key: String,
    task_id: String,
    effect_id: String,
    state: String,
    dispatch_state: String,
    fencing_token: i64,
    external_reference: Option<String>,
    attempt: i64,
    compensation_of_effect_id: Option<String>,
    committed_at: Option<String>,
    payload: Vec<u8>,
}

impl EffectRow {
    fn snapshot(&self) -> Result<EffectSnapshot, AdapterError> {
        Ok(EffectSnapshot {
            effect_id: self.effect_id.clone(),
            effect_idempotency_key: self.effect_idempotency_key.clone(),
            state: parse_effect_state(&self.state)?,
            dispatch_state: parse_dispatch_state(&self.dispatch_state)?,
            fencing_token: Some(u64::try_from(self.fencing_token).map_err(|_| invalid_row())?),
            external_reference: self.external_reference.clone(),
            attempt: u32::try_from(self.attempt).map_err(|_| invalid_row())?,
            compensation_of_effect_id: self.compensation_of_effect_id.clone(),
            committed_at: self.committed_at.clone(),
        })
    }
}

#[async_trait]
impl DangerousAdapter for PostgresLedgerAdapter {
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
        let mut transaction = self.pool.begin().await.map_err(db_error)?;
        require_fence(
            &mut transaction,
            &request.resource_org_id,
            request.fencing_token,
        )
        .await?;
        if let Some(existing) = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        {
            if existing.task_id == request.task_id
                && existing.effect_id == request.effect_id
                && existing.payload == request.payload
            {
                let snapshot = existing.snapshot()?;
                transaction.commit().await.map_err(db_error)?;
                return Ok(snapshot);
            }
            return Err(duplicate_effect());
        }
        for approval_id in &request.approval_ids {
            let inserted = sqlx::query(
                "INSERT INTO a2a_consumed_approvals (approval_id, task_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(approval_id)
            .bind(&request.task_id)
            .execute(&mut *transaction)
            .await
            .map_err(db_error)?;
            if inserted.rows_affected() == 0 {
                let task_id: String = sqlx::query_scalar(
                    "SELECT task_id FROM a2a_consumed_approvals WHERE approval_id = $1",
                )
                .bind(approval_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(db_error)?;
                if task_id != request.task_id {
                    return Err(AdapterError::new(
                        ErrorCode::ApprovalAlreadyConsumed,
                        "approval was consumed by a different task",
                    ));
                }
            }
        }
        sqlx::query("INSERT INTO a2a_consumed_grants (capability_id, task_id) VALUES ($1, $2)")
            .bind(&request.capability_id)
            .bind(&request.task_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| {
                AdapterError::new(
                    ErrorCode::CapActionDenied,
                    "single-use grant was already consumed",
                )
            })?;
        let statement = format!(
            "INSERT INTO a2a_effects ({EFFECT_COLUMNS}) VALUES ($1,$2,$3,$4,'commit_intent','not_dispatched',$5,NULL,1,NULL,NULL,$6)"
        );
        sqlx::query(&statement)
            .bind(&request.resource_org_id)
            .bind(&request.effect_idempotency_key)
            .bind(&request.task_id)
            .bind(&request.effect_id)
            .bind(token_i64(request.fencing_token)?)
            .bind(&request.payload)
            .execute(&mut *transaction)
            .await
            .map_err(db_error)?;
        let row = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        .ok_or_else(invalid_row)?;
        let snapshot = row.snapshot()?;
        transaction.commit().await.map_err(db_error)?;
        Ok(snapshot)
    }

    async fn commit(&self, request: &CommitRequest) -> Result<EffectSnapshot, AdapterError> {
        let mut transaction = self.pool.begin().await.map_err(db_error)?;
        let existing = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        .ok_or_else(|| AdapterError::new(ErrorCode::RcptEffectUnknown, "effect not prepared"))?;
        if existing.state != "commit_intent" {
            return Err(AdapterError::new(
                ErrorCode::RcptInvalidStateTransition,
                "only commit_intent may enter ordinary commit",
            ));
        }
        if existing.effect_id != request.effect_id {
            return Err(duplicate_effect());
        }
        require_fence(
            &mut transaction,
            &request.resource_org_id,
            request.fencing_token,
        )
        .await?;
        let updated = sqlx::query(
            "UPDATE a2a_effects SET state = 'committed', dispatch_state = 'dispatched', external_reference = $4, committed_at = $5 WHERE resource_org_id = $1 AND effect_idempotency_key = $2 AND fencing_token = $3 AND effect_id = $6 AND state = 'commit_intent'",
        )
        .bind(&request.resource_org_id)
        .bind(&request.effect_idempotency_key)
        .bind(token_i64(request.fencing_token)?)
        .bind(format!("postgres:{}", request.effect_id))
        .bind(&request.occurred_at)
        .bind(&request.effect_id)
        .execute(&mut *transaction)
        .await
        .map_err(db_error)?;
        let row = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        .ok_or_else(|| AdapterError::new(ErrorCode::RcptEffectUnknown, "effect not prepared"))?;
        if updated.rows_affected() == 0 && row.state != "committed" {
            return Err(AdapterError::new(
                ErrorCode::RcptFencingTokenStale,
                "conditional commit did not match the current fencing token",
            ));
        }
        if row.effect_id != request.effect_id {
            return Err(duplicate_effect());
        }
        let snapshot = row.snapshot()?;
        transaction.commit().await.map_err(db_error)?;
        Ok(snapshot)
    }

    async fn query_effect(
        &self,
        resource_org_id: &str,
        effect_idempotency_key: &str,
    ) -> Result<EffectQuery, AdapterError> {
        let statement = format!("SELECT {EFFECT_COLUMNS} FROM a2a_effects WHERE resource_org_id = $1 AND effect_idempotency_key = $2");
        let row = sqlx::query_as::<_, EffectRow>(&statement)
            .bind(resource_org_id)
            .bind(effect_idempotency_key)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_error)?;
        Ok(match row {
            Some(row) if row.state == "committed" => EffectQuery::Committed(row.snapshot()?),
            Some(row) if matches!(row.state.as_str(), "not_committed" | "cancelled") => {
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
        let mut transaction = self.pool.begin().await.map_err(db_error)?;
        require_fence(
            &mut transaction,
            &request.resource_org_id,
            request.fencing_token,
        )
        .await?;
        if let Some(existing) = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        {
            if existing.effect_id == request.effect_id
                && existing.compensation_of_effect_id.as_deref()
                    == Some(request.compensation_of_effect_id.as_str())
                && existing.payload == request.payload
                && existing.state == "compensated"
            {
                let snapshot = existing.snapshot()?;
                transaction.commit().await.map_err(db_error)?;
                return Ok(snapshot);
            }
            return Err(duplicate_effect());
        }
        let original: Option<String> = sqlx::query_scalar(
            "SELECT effect_id FROM a2a_effects WHERE resource_org_id = $1 AND effect_id = $2 AND state = 'committed' FOR UPDATE",
        )
        .bind(&request.resource_org_id)
        .bind(&request.compensation_of_effect_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(db_error)?;
        if original.is_none() {
            return Err(AdapterError::new(
                ErrorCode::RcptEffectUnknown,
                "committed original effect not found",
            ));
        }
        let statement = format!(
            "INSERT INTO a2a_effects ({EFFECT_COLUMNS}) VALUES ($1,$2,$3,$4,'compensated','dispatched',$5,$6,1,$7,$8,$9)"
        );
        sqlx::query(&statement)
            .bind(&request.resource_org_id)
            .bind(&request.effect_idempotency_key)
            .bind(&request.task_id)
            .bind(&request.effect_id)
            .bind(token_i64(request.fencing_token)?)
            .bind(format!("postgres:compensation:{}", request.effect_id))
            .bind(&request.compensation_of_effect_id)
            .bind(&request.occurred_at)
            .bind(&request.payload)
            .execute(&mut *transaction)
            .await
            .map_err(db_error)?;
        let row = find_effect_for_update(
            &mut transaction,
            &request.resource_org_id,
            &request.effect_idempotency_key,
        )
        .await?
        .ok_or_else(invalid_row)?;
        let snapshot = row.snapshot()?;
        transaction.commit().await.map_err(db_error)?;
        Ok(snapshot)
    }

    async fn advance_fence(&self, resource_org_id: &str) -> Result<u64, AdapterError> {
        let token: i64 = sqlx::query_scalar(
            "INSERT INTO a2a_fences (resource_org_id, fencing_token) VALUES ($1, 2) ON CONFLICT (resource_org_id) DO UPDATE SET fencing_token = a2a_fences.fencing_token + 1 RETURNING fencing_token",
        )
        .bind(resource_org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_error)?;
        u64::try_from(token).map_err(|_| invalid_row())
    }
}

async fn require_fence(
    transaction: &mut Transaction<'_, Postgres>,
    org: &str,
    expected: u64,
) -> Result<(), AdapterError> {
    let current: Option<i64> = sqlx::query_scalar(
        "SELECT fencing_token FROM a2a_fences WHERE resource_org_id = $1 FOR UPDATE",
    )
    .bind(org)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(db_error)?;
    let current = match current {
        Some(current) => current,
        None => {
            sqlx::query(
                "INSERT INTO a2a_fences (resource_org_id, fencing_token) VALUES ($1, 1) ON CONFLICT DO NOTHING",
            )
            .bind(org)
            .execute(&mut **transaction)
            .await
            .map_err(db_error)?;
            1
        }
    };
    if u64::try_from(current).map_err(|_| invalid_row())? != expected {
        return Err(AdapterError::new(
            ErrorCode::RcptFencingTokenStale,
            "fencing token is stale",
        ));
    }
    Ok(())
}

async fn find_effect_for_update(
    transaction: &mut Transaction<'_, Postgres>,
    org: &str,
    key: &str,
) -> Result<Option<EffectRow>, AdapterError> {
    let statement = format!("SELECT {EFFECT_COLUMNS} FROM a2a_effects WHERE resource_org_id = $1 AND effect_idempotency_key = $2 FOR UPDATE");
    sqlx::query_as::<_, EffectRow>(&statement)
        .bind(org)
        .bind(key)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(db_error)
}

fn parse_effect_state(value: &str) -> Result<EffectState, AdapterError> {
    match value {
        "prepared" => Ok(EffectState::Prepared),
        "commit_intent" => Ok(EffectState::CommitIntent),
        "commit_unknown" => Ok(EffectState::CommitUnknown),
        "not_committed" => Ok(EffectState::NotCommitted),
        "committed" => Ok(EffectState::Committed),
        "compensating" => Ok(EffectState::Compensating),
        "compensated" => Ok(EffectState::Compensated),
        "compensation_failed" => Ok(EffectState::CompensationFailed),
        "manual_required" => Ok(EffectState::ManualRequired),
        "cancelled" => Ok(EffectState::Cancelled),
        _ => Err(invalid_row()),
    }
}

fn parse_dispatch_state(value: &str) -> Result<DispatchState, AdapterError> {
    match value {
        "not_dispatched" => Ok(DispatchState::NotDispatched),
        "dispatched" => Ok(DispatchState::Dispatched),
        "unknown" => Ok(DispatchState::Unknown),
        _ => Err(invalid_row()),
    }
}

fn token_i64(token: u64) -> Result<i64, AdapterError> {
    i64::try_from(token).map_err(|_| invalid_row())
}

fn duplicate_effect() -> AdapterError {
    AdapterError::new(
        ErrorCode::RcptDuplicateEffect,
        "idempotency key collides with a different effect",
    )
}

fn invalid_row() -> AdapterError {
    AdapterError::new(ErrorCode::RcptEffectUnknown, "invalid adapter ledger row")
}

fn db_error(error: impl std::fmt::Display) -> AdapterError {
    AdapterError::new(
        ErrorCode::RcptManualInterventionRequired,
        format!("PostgreSQL adapter failure: {error}"),
    )
}
