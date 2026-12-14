#![forbid(unsafe_code)]

mod memory;
mod postgres;

pub use memory::LinearMemoryLedgerAdapter;
pub use postgres::PostgresLedgerAdapter;

use a2a_adapter::{AdapterCapabilities, DangerousAdapter, FenceMode};
use a2a_protocol::SideEffect;

pub const REFERENCE_ADAPTER_NAME: &str = "postgres-native-fence-v1";

pub fn reference_capabilities() -> AdapterCapabilities {
    AdapterCapabilities {
        fence_mode: FenceMode::NativeConditionalWrite,
        supports_authoritative_query: true,
        supports_prepare: true,
        supports_compensation: true,
        side_effect: SideEffect::Compensatable,
    }
}

pub fn assert_automatic_commit_supported(adapter: &dyn DangerousAdapter) -> bool {
    let capabilities = adapter.capabilities();
    capabilities.fence_mode == FenceMode::NativeConditionalWrite
        && capabilities.supports_authoritative_query
}

#[cfg(test)]
mod tests {
    use super::*;
    use a2a_adapter::{CommitRequest, EffectQuery, PrepareRequest};

    #[tokio::test]
    async fn postgres_commit_and_query_are_idempotent_when_database_is_configured() {
        let Ok(url) = std::env::var("A2A_TEST_DATABASE_URL") else {
            return;
        };
        let adapter = PostgresLedgerAdapter::connect(&url).await.unwrap();
        let org = format!("test-org-{}", std::process::id());
        let prepare = PrepareRequest {
            resource_org_id: org.clone(),
            task_id: "task-postgres".into(),
            effect_id: "effect-postgres".into(),
            effect_idempotency_key: "idem-postgres".into(),
            capability_id: "cap-postgres".into(),
            approval_ids: vec!["approval-postgres".into()],
            fencing_token: 1,
            payload: b"payload".to_vec(),
            occurred_at: "2026-12-11T10:00:00Z".into(),
        };
        adapter.prepare(&prepare).await.unwrap();
        adapter.prepare(&prepare).await.unwrap();
        let commit = CommitRequest {
            resource_org_id: org.clone(),
            effect_id: prepare.effect_id.clone(),
            effect_idempotency_key: prepare.effect_idempotency_key.clone(),
            fencing_token: 1,
            occurred_at: prepare.occurred_at.clone(),
        };
        let first = adapter.commit(&commit).await.unwrap();
        assert_eq!(first.state, a2a_protocol::EffectState::Committed);
        let replay = adapter.commit(&commit).await.unwrap_err();
        assert_eq!(
            replay.code,
            a2a_protocol::ErrorCode::RcptInvalidStateTransition
        );
        assert!(matches!(
            adapter
                .query_effect(&org, &prepare.effect_idempotency_key)
                .await
                .unwrap(),
            EffectQuery::Committed(_)
        ));
        sqlx::query("DELETE FROM a2a_consumed_approvals WHERE task_id = $1")
            .bind(&prepare.task_id)
            .execute(&adapter.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM a2a_consumed_grants WHERE task_id = $1")
            .bind(&prepare.task_id)
            .execute(&adapter.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM a2a_effects WHERE resource_org_id = $1")
            .bind(&org)
            .execute(&adapter.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM a2a_fences WHERE resource_org_id = $1")
            .bind(&org)
            .execute(&adapter.pool)
            .await
            .unwrap();
    }
}
